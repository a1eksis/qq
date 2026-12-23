//! AST provenance walk used to complete interprocedural Safety CFG summaries.
use super::summary::{FnSummary, Summary, call_summary, direct_call_id};
use super::Facts;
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
    calls: &'a Summary,
    out: &'a mut Summary,
    sig: &'a FnSig,
    fid: u32,
    locals: Vec<(String, Mask)>,
    cur: FnSummary,
}

impl Walk<'_> {
    fn named(&self, name: &str) -> Mask {
        self.locals.iter().rev().find(|(n, _)| n == name).map_or((0, 0), |(_, m)| *m)
    }

    fn bind(&mut self, name: String, value: Mask) {
        if value == (0, 0) {
            return;
        }
        if let Some((_, old)) = self.locals.iter_mut().rev().find(|(n, _)| *n == name) {
            old.0 |= value.0;
            old.1 |= value.1;
        } else {
            self.locals.push((name, value));
        }
    }

    fn ident(&self, id: ExprId) -> Mask {
        match self.c.expr_res.get(&id) {
            Some(ExprRes::SelfField(..)) => (1, 0),
            Some(ExprRes::WithField(name, ..)) => self.named(name),
            Some(ExprRes::Local(name)) => self.named(name),
            _ => (0, 0),
        }
    }

    fn direct_param(&self, id: ExprId) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::AddrOf(inner) => self.direct_param(*inner),
            _ => match self.c.expr_res.get(&id) {
                Some(ExprRes::SelfField(..)) => true,
                Some(ExprRes::Local(name)) => self.sig.params.iter().any(|p| p.0.as_str() == name),
                _ => false,
            },
        }
    }

    fn view(&self, id: ExprId) -> bool {
        super::super::safety_util::is_escape_ty(&self.c.types, self.c.ty_of(id), &mut Vec::new())
    }

    fn expr(&mut self, id: ExprId) -> Mask {
        let e = self.c.program.arena.get_expr(id).0.clone();
        match e {
            Expr::Ident(_) => self.ident(id),
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base) | Expr::GenericRef { base, .. } => self.expr(base),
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
            Expr::ChainedCmp { vals, .. } | Expr::ArrayLit(vals) => vals.into_iter().fold((0, 0), |m, v| join(m, self.expr(v))),
            Expr::InList { val, items } => {
                let mut m = self.expr(val);
                for v in items {
                    m = join(m, self.expr(v));
                }
                m
            }
            Expr::StructLit { fields, .. } => fields.into_iter().fold((0, 0), |m, f| join(m, self.expr(f.value))),
            Expr::Call { callee, args, .. } => self.call(id, callee, &args),
            Expr::IfExpr {
                cond, then_body, elifs, else_body, ..
            } => {
                let _ = self.expr(cond);
                let mut m = self.stmts(&then_body, true);
                for (_, c, b) in elifs {
                    let _ = self.expr(c);
                    m = join(m, self.stmts(&b, true));
                }
                join(m, self.stmts(&else_body, true))
            }
            Expr::MatchExpr { scrut, arms } => {
                let mut m = self.expr(scrut);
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
            Expr::Lambda { body, .. } => {
                let _ = self.stmts(&body, false);
                (0, 0)
            }
            _ => (0, 0),
        }
    }

    fn add_edge(&mut self, dst: u8, src: u8) {
        if dst == src || dst >= 64 || src >= 64 {
            return;
        }
        if self.out.stores.iter().any(|e| e.fid == self.fid && e.dst_slot == dst && e.src_slot == src) {
            return;
        }
        self.out.stores.push(super::summary::StoreEdge {
            fid: self.fid,
            dst_slot: dst,
            src_slot: src,
        });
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
                Some(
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
        let recv_param = matches!(&ce, Expr::Field { base, .. } if self.direct_param(*base));
        if matches!(name, "close" | "drop_val") {
            let m = match ce {
                Expr::Field { .. } if recv_param => recv,
                Expr::Ident(_) => args.first().filter(|a| self.direct_param(a.value)).map_or((0, 0), |a| self.expr(a.value)),
                _ => (0, 0),
            };
            self.cur.close_p |= m.0 | m.1;
            self.cur.mut_p |= m.0 | m.1;
            return (0, 0);
        }
        if matches!(self.c.expr_res.get(&callee), Some(ExprRes::Builtin(Builtin::MemCopy))) && args.len() >= 2 {
            let d = self.expr(args[0].value);
            let s = self.expr(args[1].value);
            self.cur.mut_p |= d.0 | d.1;
            for di in 0..64 {
                if d.0 & bit(di) != 0 || d.1 & bit(di) != 0 {
                    for si in 0..64 {
                        if s.0 & bit(si) != 0 || s.1 & bit(si) != 0 {
                            self.add_edge(di as u8, si as u8);
                        }
                    }
                }
            }
            return (0, 0);
        }
        let cs = call_summary(self.c, self.calls, id.0);
        let rm = recv.0 | recv.1;
        if cs.mut_p & 1 != 0 {
            self.cur.mut_p |= rm;
        }
        if cs.scalar_mut & 1 != 0 {
            self.cur.scalar_mut |= rm;
        }
        if cs.close_p & 1 != 0 {
            if recv_param {
                self.cur.close_p |= rm;
            }
            self.cur.mut_p |= rm;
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
            }
            if cs.scalar_mut & b != 0 {
                self.cur.scalar_mut |= m.0 | m.1;
            }
            if cs.close_p & b != 0 {
                if self.direct_param(a.value) {
                    self.cur.close_p |= m.0 | m.1;
                }
                self.cur.mut_p |= m.0 | m.1;
            }
            if cs.glob_p & b != 0 {
                self.cur.glob_p |= m.0 | m.1;
            }
            if cs.ret_b & b != 0 {
                out = join(out, m);
            }
            if cs.ret_a & b != 0 {
                out.1 |= m.0 | m.1;
            }
            if let Some(fid) = direct_call_id(self.c, id.0) {
                let edges: Vec<_> = self.calls.stores.iter().filter(|e| e.fid == fid && e.src_slot == (pi + 1) as u8).copied().collect();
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
                    for di in 0..64 {
                        if dm.0 & bit(di) != 0 || dm.1 & bit(di) != 0 {
                            for si in 0..64 {
                                if m.0 & bit(si) != 0 || m.1 & bit(si) != 0 {
                                    self.add_edge(di as u8, si as u8);
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }

    fn assign(&mut self, lhs: ExprId, rhs: ExprId) {
        let r = self.expr(rhs);
        let res = self.c.expr_res.get(&lhs).cloned();
        if let Some(ExprRes::Local(name)) = res.clone() {
            self.bind(name, r);
            return;
        }
        if matches!(res, Some(ExprRes::Global(..))) {
            if self.view(rhs) {
                self.cur.glob_p |= r.0 | r.1;
            }
            return;
        }
        let l = self.expr(lhs);
        let lu = l.0 | l.1;
        if matches!(self.c.program.arena.get_expr(lhs).0, Expr::Field { .. }) && is_scalar(self.c, self.c.ty_of(lhs)) {
            self.cur.scalar_mut |= lu;
        } else {
            self.cur.mut_p |= lu;
        }
        if self.view(rhs) && lu != 0 {
            for di in 0..64 {
                if lu & bit(di) != 0 {
                    for si in 0..64 {
                        if (r.0 | r.1) & bit(si) != 0 {
                            self.add_edge(di as u8, si as u8);
                        }
                    }
                }
            }
        }
    }

    fn returned(&mut self, m: Mask) {
        if !super::summary::is_view(self.c, self.sig.ret) {
            return;
        }
        self.cur.ret_b |= m.0;
        self.cur.ret_a |= m.1;
        if self.cur.is_arena && m.0 & 1 != 0 {
            self.cur.ret_b &= !1;
            self.cur.ret_a |= 1;
        }
    }

    fn stmts(&mut self, body: &[StmtId], tail: bool) -> Mask {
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
                    self.bind(name, m);
                    (0, 0)
                }
                Stmt::DeclVar { .. } => (0, 0),
                Stmt::Assign { target, value, .. } => {
                    self.assign(target, value);
                    (0, 0)
                }
                Stmt::IncDec { target, .. } => {
                    let m = self.expr(target);
                    if matches!(self.c.program.arena.get_expr(target).0, Expr::Field { .. }) && is_scalar(self.c, self.c.ty_of(target)) {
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
                        self.returned(m);
                    }
                    (0, 0)
                }
                Stmt::If {
                    cond, then_body, elifs, else_body, ..
                } => {
                    let _ = self.expr(cond);
                    let mut m = self.stmts(&then_body, is_tail);
                    for (_, c, b) in elifs {
                        let _ = self.expr(c);
                        m = join(m, self.stmts(&b, is_tail));
                    }
                    m = join(m, self.stmts(&else_body, is_tail));
                    if is_tail { m } else { (0, 0) }
                }
                Stmt::While { cond, invs, body, .. } => {
                    let _ = self.expr(cond);
                    for e in invs {
                        let _ = self.expr(e);
                    }
                    let _ = self.stmts(&body, false);
                    (0, 0)
                }
                Stmt::ForRange { start, end, filter, invs, body, .. } => {
                    let _ = self.expr(start);
                    let _ = self.expr(end);
                    if let Some(e) = filter {
                        let _ = self.expr(e);
                    }
                    for e in invs {
                        let _ = self.expr(e);
                    }
                    let _ = self.stmts(&body, false);
                    (0, 0)
                }
                Stmt::ForIter { iter, filter, invs, body, var, .. } => {
                    let m = self.expr(iter);
                    self.bind(var, m);
                    if let Some(e) = filter {
                        let _ = self.expr(e);
                    }
                    for e in invs {
                        let _ = self.expr(e);
                    }
                    let _ = self.stmts(&body, false);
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
                        self.bind(name, m);
                    }
                    (0, 0)
                }
                Stmt::Unpack { names, value, .. } => {
                    let m = self.expr(value);
                    for n in names {
                        self.bind(n, m);
                    }
                    (0, 0)
                }
            };
        }
        last
    }
}

fn is_scalar(c: &Checked, ty: TyId) -> bool {
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str | Ty::Bytes)
}

pub(super) fn scan_ast(c: &Checked, calls: &Summary, out: &mut Summary, sig: &FnSig, body: &[StmtId], is_arena: bool, facts: &Facts) -> FnSummary {
    let mut w = Walk {
        c,
        calls,
        out,
        sig,
        fid: sig.id.0,
        locals: Vec::new(),
        cur: FnSummary { is_arena, ..FnSummary::default() },
    };
    for (i, (name, _, _)) in sig.params.iter().enumerate() {
        w.bind(name.clone(), (bit(i + 1), 0));
    }
    let m = w.stmts(body, true);
    if super::summary::is_view(c, sig.ret) && !facts.owns(sig.ret) {
        w.cur.ret_b |= m.0;
        w.cur.ret_a |= m.1;
    }
    w.cur
}
