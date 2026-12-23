//! AST provenance walk used to complete interprocedural Safety CFG summaries.
use super::summary::{FnSummary, Summary, call_summary, direct_call_id, resolved_call};
use crate::ast::{Expr, ExprId, FPart, GuardAction, Stmt, StmtId};
use crate::check::{Builtin, Checked, ExprRes, FnSig};
use crate::types::{Ty, TyId};

type Mask = (u64, u64);

fn join(a: Mask, b: Mask) -> Mask {
    (a.0 | b.0, a.1 | b.1)
}
fn bit(slot: usize) -> u64 {
    if slot < 64 { 1u64 << slot } else { 0 }
}

struct Walk<'a> {
    c: &'a Checked,
    sum: &'a mut Summary,
    sig: &'a FnSig,
    fid: u32,
    locals: Vec<(String, Mask, bool)>,
    cur: FnSummary,
}

impl Walk<'_> {
    fn named(&self, name: &str) -> Mask {
        self.locals.iter().rev().find(|(n, _, _)| n == name).map_or((0, 0), |(_, m, _)| *m)
    }

    fn bind(&mut self, name: String, value: Mask) {
        if let Some((_, old, _)) = self.locals.iter_mut().rev().find(|(n, _, _)| *n == name) {
            old.0 |= value.0;
            old.1 |= value.1;
        } else {
            self.locals.push((name, value, false));
        }
    }

    fn ident(&self, id: ExprId) -> Mask {
        match self.c.expr_res.get(&id) {
            Some(ExprRes::SelfField(..)) => (1, 0),
            Some(ExprRes::WithField(name, ..)) => self.named(name),
            Some(ExprRes::Local(name)) if name == "self" => (1, 0),
            Some(ExprRes::Local(name)) => self.named(name),
            _ => (0, 0),
        }
    }

    fn direct_param(&self, id: ExprId) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::AddrOf(inner) => self.direct_param(*inner),
            _ => match self.c.expr_res.get(&id) {
                Some(ExprRes::Local(name)) => name == "self" || self.locals.iter().rev().find(|(n, _, _)| n == name).is_some_and(|(_, _, param)| *param),
                _ => false,
            },
        }
    }

    fn view(&self, id: ExprId) -> bool {
        super::super::safety_util::is_escape_ty(&self.c.types, self.c.ty_of(id), &mut Vec::new())
    }

    fn global_root(&self, mut id: ExprId) -> u64 {
        for _ in 0..12 {
            match self.c.program.arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base)
                | Expr::Index { base, .. } | Expr::Slice { base, .. } | Expr::Try(base)
                | Expr::Cast { inner: base, .. } => id = *base,
                Expr::Ident(_) => return match self.c.expr_res.get(&id) {
                    Some(ExprRes::Global(g)) => 1 << g.0.min(63), _ => 0,
                },
                _ => return 0,
            }
        }
        0
    }

    fn scoped(&mut self, body: &[StmtId], tail: bool, names: impl IntoIterator<Item = String>) -> Mask {
        let scope = self.locals.len();
        for name in names { self.locals.push((name, (0, 0), false)); }
        let out = self.stmts(body, tail);
        self.locals.truncate(scope);
        out
    }

    fn expr(&mut self, id: ExprId) -> Mask {
        let e = self.c.program.arena.get_expr(id).0.clone();
        match e {
            Expr::Ident(_) => self.ident(id),
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base) => self.expr(base),
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } => self.expr(inner),
            Expr::Index { base, idx, .. } => {
                let _ = self.expr(idx);
                self.expr(base)
            }
            Expr::Slice { base, start, end } => {
                if let Some(v) = start {
                    let _ = self.expr(v);
                }
                if let Some(v) = end {
                    let _ = self.expr(v);
                }
                self.expr(base)
            }
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => join(self.expr(lhs), self.expr(rhs)),
            Expr::ArrayLit(vals) => vals.into_iter().fold((0, 0), |m, v| join(m, self.expr(v))),
            Expr::StructLit { fields, .. } => fields.into_iter().fold((0, 0), |m, f| join(m, self.expr(f.value))),
            Expr::Call { callee, args, .. } => self.call(id, callee, &args),
            Expr::IfExpr {
                cond_bind, cond, then_body, elifs, else_body,
            } => {
                let _ = self.expr(cond);
                let mut m = self.scoped(&then_body, true, cond_bind);
                for (bind, c, b) in elifs {
                    let _ = self.expr(c);
                    m = join(m, self.scoped(&b, true, bind));
                }
                join(m, self.stmts(&else_body, true))
            }
            Expr::MatchExpr { scrut, arms } => {
                let _ = self.expr(scrut);
                let mut m = (0, 0);
                for arm in arms {
                    m = join(m, self.stmts(&arm.body, true));
                }
                m
            }
            Expr::Catch { inner, arms, .. } => {
                let mut m = self.expr(inner);
                for arm in arms {
                    m = join(m, self.stmts(&arm.body, true));
                }
                m
            }
            Expr::Trust { body, .. } => self.stmts(&body, true),
            Expr::FStr(parts) => {
                for p in parts {
                    if let FPart::Expr(e, _) = p {
                        let _ = self.expr(e);
                    }
                }
                (0, 0)
            }
            _ => (0, 0),
        }
    }

    fn add_edge(&mut self, dst: u8, src: u8) {
        if dst == src || dst >= 64 || src >= 64 {
            return;
        }
        if self.sum.stores.iter().any(|e| e.fid == self.fid && e.dst_slot == dst && e.src_slot == src) {
            return;
        }
        self.sum.stores.push(super::summary::StoreEdge {
            fid: self.fid,
            dst_slot: dst,
            src_slot: src,
        });
    }

    fn add_edges(&mut self, dst: Mask, src: Mask) {
        for d in 0..64 {
            if (dst.0 | dst.1) & bit(d) == 0 { continue; }
            for s in 0..64 {
                if (src.0 | src.1) & bit(s) != 0 { self.add_edge(d as u8, s as u8); }
            }
        }
    }

    fn call(&mut self, id: ExprId, callee: ExprId, args: &[crate::ast::CallArg]) -> Mask {
        let ce = self.c.program.arena.get_expr(callee).0.clone();
        let name = match &ce {
            Expr::Field { name, .. } | Expr::Ident(name) => name.as_str(),
            _ => "",
        };
        let mut recv = (0, 0);
        if let Expr::Field { base, .. } = &ce
            && !matches!(
                self.c.expr_res.get(base),
                None | Some(
                    ExprRes::Fn(..)
                        | ExprRes::FnVal(..)
                        | ExprRes::MethodCall { .. }
                        | ExprRes::Builtin(..)
                        | ExprRes::ExternFn(..)
                        | ExprRes::EnumVal(..)
                        | ExprRes::Const(..)
                        | ExprRes::ConstStr(..)
                        | ExprRes::ConstArray(..)
                )
            )
        {
            recv = self.expr(*base);
        }
        if matches!(&ce, Expr::Ident(_)) && direct_call_id(self.c, id.0).is_some_and(|f| self.c.fns[f as usize].recv.is_some()) { recv = (1, 0); }
        let recv_param = matches!(&ce, Expr::Field { base, .. } if self.direct_param(*base));
        let recv_global = match &ce { Expr::Field { base, .. } => self.global_root(*base), _ => 0 };
        let cs = call_summary(self.c, self.sum, id.0);
        self.cur.glob_mut |= cs.glob_mut;
        if matches!(name, "close" | "drop_val") {
            if matches!(ce, Expr::Field { .. }) { self.cur.mut_p |= recv.0 | recv.1; }
            self.cur.glob_mut |= recv_global;
            let m = match ce {
                Expr::Field { .. } if recv_param => recv,
                Expr::Ident(_) => args.first().filter(|a| self.direct_param(a.value)).map_or((0, 0), |a| self.expr(a.value)),
                _ => (0, 0),
            };
            self.cur.close_p |= m.0 | m.1;
            self.cur.mut_p |= m.0 | m.1;
            return (0, 0);
        }
        if matches!(resolved_call(self.c, id.0), Some(ExprRes::Builtin(Builtin::MemCopy))) && args.len() >= 2 {
            let d = self.expr(args[0].value);
            let s = self.expr(args[1].value);
            self.cur.mut_p |= d.0 | d.1;
            self.add_edges(d, s);
            return (0, 0);
        }
        let rm = recv.0 | recv.1;
        if cs.mut_p & 1 != 0 {
            self.cur.mut_p |= rm;
            self.cur.glob_mut |= recv_global;
        }
        if cs.scalar_mut & 1 != 0 {
            self.cur.scalar_mut |= rm;
            self.cur.glob_mut |= recv_global;
        }
        if cs.close_p & 1 != 0 {
            if recv_param {
                self.cur.close_p |= rm;
            }
            self.cur.mut_p |= rm;
            self.cur.glob_mut |= recv_global;
        }
        if cs.glob_p & 1 != 0 {
            self.cur.glob_p |= rm;
        }
        let mut out = (0, 0);
        if cs.ret_b & 1 != 0 {
            out.0 |= recv.0;
            out.1 |= recv.1;
        }
        if cs.ret_a & 1 != 0 {
            out.1 |= rm;
        }
        for (i, a) in args.iter().enumerate() {
            let m = self.expr(a.value);
            let pi = self.c.call_arg_order.get(&id).and_then(|o| o.get(i)).copied().unwrap_or(i);
            let b = bit(pi + 1);
            if cs.mut_p & b != 0 {
                self.cur.mut_p |= m.0 | m.1;
                self.cur.glob_mut |= self.global_root(a.value);
            }
            if cs.scalar_mut & b != 0 {
                self.cur.scalar_mut |= m.0 | m.1;
                self.cur.glob_mut |= self.global_root(a.value);
            }
            if cs.close_p & b != 0 {
                if self.direct_param(a.value) {
                    self.cur.close_p |= m.0 | m.1;
                }
                self.cur.mut_p |= m.0 | m.1;
                self.cur.glob_mut |= self.global_root(a.value);
            }
            if cs.glob_p & b != 0 || (cs.glob_all && pi + 1 >= 64) {
                self.cur.glob_p |= m.0 | m.1;
                self.cur.glob_all |= self.sig.params.len() >= 63 && (m.0 | m.1) & (1 << 63) != 0;
            }
            if cs.ret_b & b != 0 || (cs.ret_all && pi + 1 >= 64) {
                out = join(out, m);
            }
            if cs.ret_a & b != 0 {
                out.1 |= m.0 | m.1;
            }
            if let Some(fid) = direct_call_id(self.c, id.0) {
                let indexed = &self.sum.stores[..self.sum.indexed_stores];
                let start = indexed.partition_point(|e| e.fid < fid);
                let end = indexed.partition_point(|e| e.fid <= fid);
                let edges: Vec<_> = indexed[start..end].iter().filter(|e| e.src_slot as usize == pi + 1).copied().collect();
                for edge in edges {
                    let mut dm = if edge.dst_slot == 0 { recv } else { (0, 0) };
                    if edge.dst_slot != 0 {
                        for (j, other) in args.iter().enumerate() {
                            let pj = self.c.call_arg_order.get(&id).and_then(|o| o.get(j)).copied().unwrap_or(j);
                            if pj + 1 == edge.dst_slot as usize {
                                dm = join(dm, self.expr(other.value));
                            }
                        }
                    }
                    self.add_edges(dm, m);
                }
            }
        }
        out
    }

    fn assign(&mut self, lhs: ExprId, rhs: ExprId) {
        let r = self.expr(rhs);
        self.cur.glob_mut |= self.global_root(lhs);
        let res = self.c.expr_res.get(&lhs).cloned();
        if let Some(ExprRes::Local(name)) = res.clone() {
            self.bind(name, r);
            return;
        }
        if matches!(res, Some(ExprRes::Global(..))) {
            if self.view(rhs) {
                self.cur.glob_p |= r.0 | r.1;
                self.cur.glob_all |= self.sig.params.len() >= 63 && (r.0 | r.1) & (1 << 63) != 0;
            }
            return;
        }
        let l = self.expr(lhs);
        let lu = l.0 | l.1;
        if (matches!(self.c.program.arena.get_expr(lhs).0, Expr::Field { .. }) || matches!(res, Some(ExprRes::SelfField(..)))) && is_scalar(self.c, self.c.ty_of(lhs)) {
            self.cur.scalar_mut |= lu;
        } else {
            self.cur.mut_p |= lu;
        }
        if (self.view(rhs) || matches!(self.c.types.get(self.c.ty_of(rhs)), Ty::Ptr { .. })) && lu != 0 {
            self.add_edges(l, r);
        }
    }

    fn returned(&mut self, m: Mask) {
        self.cur.ret_all |= self.sig.params.len() >= 63 && m.0 & (1 << 63) != 0;
        self.cur.ret_b |= if self.cur.is_arena { m.0 & !1 } else { m.0 };
        self.cur.ret_a |= m.1 | if self.cur.is_arena { m.0 & 1 } else { 0 };
    }

    fn stmts(&mut self, body: &[StmtId], tail: bool) -> Mask {
        let scope = self.locals.len();
        let mut last = (0, 0);
        for (i, sid) in body.iter().copied().enumerate() {
            let st = self.c.program.arena.get_stmt(sid).0.clone();
            let is_tail = tail && i + 1 == body.len();
            last = match st {
                Stmt::Expr(e) => {
                    let m = self.expr(e);
                    if is_tail { m } else { (0, 0) }
                }
                Stmt::DeclVar { name, value: Some(e), .. } | Stmt::UseBind { name, value: e } => {
                    let m = self.expr(e);
                    self.locals.push((name, m, false));
                    (0, 0)
                }
                Stmt::DeclVar { name, .. } => { self.locals.push((name, (0, 0), false)); (0, 0) },
                Stmt::Assign { target, value, .. } => {
                    self.assign(target, value);
                    (0, 0)
                }
                Stmt::IncDec { target, .. } => {
                    let m = self.expr(target);
                    self.cur.glob_mut |= self.global_root(target);
                    if (matches!(self.c.program.arena.get_expr(target).0, Expr::Field { .. }) || matches!(self.c.expr_res.get(&target), Some(ExprRes::SelfField(..)))) && is_scalar(self.c, self.c.ty_of(target)) {
                        self.cur.scalar_mut |= m.0 | m.1;
                    } else {
                        self.cur.mut_p |= m.0 | m.1;
                    }
                    (0, 0)
                }
                Stmt::Return(Some(e)) => {
                    let m = self.expr(e);
                    self.returned(m);
                    (0, 0)
                }
                Stmt::Return(None) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => (0, 0),
                Stmt::Guard { cond, action } => {
                    let _ = self.expr(cond);
                    if let GuardAction::Return(Some(e)) = action {
                        let m = self.expr(e);
                        self.cur.ret_b |= m.0;
                        self.cur.ret_a |= m.1;
                    }
                    (0, 0)
                }
                Stmt::If {
                    cond_bind, cond, then_body, elifs, else_body,
                } => {
                    let _ = self.expr(cond);
                    let mut m = self.scoped(&then_body, is_tail, cond_bind);
                    for (bind, c, b) in elifs {
                        let _ = self.expr(c);
                        m = join(m, self.scoped(&b, is_tail, bind));
                    }
                    m = join(m, self.stmts(&else_body, is_tail));
                    if is_tail { m } else { (0, 0) }
                }
                Stmt::While { bind, cond, body, .. } => {
                    let _ = self.expr(cond);
                    let _ = self.scoped(&body, false, bind);
                    (0, 0)
                }
                Stmt::ForRange { var, start, end, body, .. } => {
                    let _ = self.expr(start);
                    let _ = self.expr(end);
                    let _ = self.scoped(&body, false, Some(var));
                    (0, 0)
                }
                Stmt::ForIter { iter, body, var, idx_var, .. } => {
                    let _ = self.expr(iter);
                    let _ = self.scoped(&body, false, idx_var.into_iter().chain(Some(var)));
                    (0, 0)
                }
                Stmt::Match { scrut, arms } => {
                    let _ = self.expr(scrut);
                    let mut m = (0, 0);
                    for arm in arms {
                        m = join(m, self.stmts(&arm.body, is_tail));
                    }
                    if is_tail { m } else { (0, 0) }
                }
                Stmt::Defer(_) => (0, 0),
                Stmt::Trust { body, .. } => {
                    let m = self.stmts(&body, is_tail);
                    if is_tail { m } else { (0, 0) }
                }
                Stmt::With(e) => {
                    let m = self.expr(e);
                    if let Some((name, _)) = self.c.stmt_with_key.get(&sid).cloned() {
                        self.locals.push((name, m, false));
                    }
                    (0, 0)
                }
                Stmt::Unpack { names, value, shadow } => {
                    let m = self.expr(value);
                    for n in names {
                        if shadow { self.locals.push((n, m, false)); } else { self.bind(n, m); }
                    }
                    (0, 0)
                }
            };
        }
        self.locals.truncate(scope);
        last
    }
}

fn is_scalar(c: &Checked, ty: TyId) -> bool {
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
}

pub(super) fn scan_ast(c: &Checked, sum: &mut Summary, sig: &FnSig, body: &[StmtId]) -> FnSummary {
    let cur = sum.fns[sig.id.0 as usize];
    let mut w = Walk {
        c,
        sum,
        sig,
        fid: sig.id.0,
        locals: Vec::new(),
        cur,
    };
    for (i, (name, _, _)) in sig.params.iter().enumerate() {
        w.locals.push((name.clone(), (1 << (i + 1).min(63), 0), true));
    }
    let m = w.stmts(body, true);
    if super::summary::is_view(c, sig.ret) {
        w.returned(m);
    }
    if sig.recv.is_some() && sig.name == "close" && sig.params.is_empty() {
        w.cur.close_p |= 1;
        w.cur.mut_p |= 1;
    }
    w.cur
}
