//! AST provenance walk used to complete interprocedural Safety CFG summaries.
use super::summary::{CLOSE, FnSummary, GLOBAL, INVOKE, MUTATE, NONE, Origins, RESET, SCALAR, Sources, Summary};
use crate::check::stmt::IfParts;
use crate::ast::{Expr, ExprId, FPart, GuardAction, Stmt, StmtId};
use crate::check::{Builtin, Checked, ExprRes, FnSig};
use crate::types::{Ty, TyId};

mod call;
mod close;
mod fields;
mod nested;
mod parameter;
mod return_globals;
pub(super) mod store;
#[cfg(test)]
mod tests;

pub(super) fn cell_write(c: &Checked, sig: &FnSig) -> Option<(bool, TyId)> {
    let sid = sig.recv?;
    if !matches!(sig.name.as_str(), "set" | "replace" | "swap") || c.types.structs[sid.0 as usize].module != sig.module { return None; }
    let elem = super::super::safety::thread::cell_generic_elem(&c.types, &c.program.modules, sid, "Cell")?;
    Some((sig.name == "swap", elem))
}

#[derive(Clone, Copy, Debug, Default)]
struct Mask(u64, u64, u64, u64, u64, Sources, Sources, Sources);
const EMPTY: Mask = Mask(0, 0, 0, 0, 0, NONE, NONE, NONE);
const SELF: Mask = Mask(1, 0, 1 << 63, 1 << 63, 0, NONE, NONE, NONE);

fn join(a: Mask, b: Mask, origins: &mut Origins) -> Mask {
    Mask(a.0 | b.0, a.1 | b.1, a.2 | b.2, a.3 | b.3, a.4 | b.4, origins.join(a.5, b.5), origins.join(a.6, b.6), origins.join(a.7, b.7))
}

struct Walk<'a> {
    c: &'a Checked,
    sum: &'a mut Summary,
    facts: &'a super::Facts,
    sig: &'a FnSig,
    fid: u32,
    origins: Origins,
    globals: Vec<super::solve::ReturnGlobal>,
    locals: Vec<(String, Mask, bool)>,
    cur: FnSummary,
    has_calls: bool,
    depth: usize,
    close: close::Flow,
}

impl Walk<'_> {
    fn param_mask(&mut self, slot: usize) -> Mask {
        Mask(super::ir::slot_bit(slot), 0, 0, 0, if slot == 1 { 1 << 63 } else { 0 }, self.origins.param(slot), NONE, NONE)
    }

    fn mark(&mut self, m: Mask, flags: u16) { self.mark_at(m, flags, None, false); }

    fn mark_at(&mut self, m: Mask, flags: u16, expr: Option<ExprId>, store: bool) {
        let bits = m.0 | m.1;
        let base = self.sig.params.len() + 1;
        if flags & (MUTATE | SCALAR | CLOSE | RESET) != 0 {
            let owned = bits & 1 != 0 && self.sig.recv.and_then(|s| self.c.types.owned_invoke(s)) == Some(self.sig.id);
            if owned || bits >> base.min(63) != 0 {
                self.record_writes(m, flags, expr, store, owned);
            }
        }
        self.mark_bits(m, flags);
    }

    fn record_writes(&mut self, m: Mask, flags: u16, expr: Option<ExprId>, store: bool, owned: bool) {
        // Hidden arguments need the selected path, including implicit pointer loads.
        for (slot, _) in self.origins.slots(m.0, m.1, m.5) {
            if slot as usize <= self.sig.params.len() && !(owned && slot == 0) { continue; }
            let write = super::summary::CaptureWrite {
                slot, expr: expr.map_or(super::ir::SC_NO, |e| e.0), flags, store,
            };
            let row = &mut self.sum.capture_writes[self.fid as usize];
            if !row.contains(&write) { row.push(write); }
        }
    }

    fn mark_bits(&mut self, m: Mask, flags: u16) {
        let bits = m.0 | m.1;
        if flags & MUTATE != 0 { self.cur.mut_p |= bits; }
        if flags & SCALAR != 0 { self.cur.scalar_mut |= bits; }
        if flags & INVOKE != 0 { self.cur.invoke_p |= bits; }
        if flags & CLOSE != 0 { self.cur.close_p |= bits; }
        if flags & RESET != 0 { self.cur.reset_p |= bits; }
        if flags & GLOBAL != 0 { self.cur.glob_p |= bits; }
        if m.5 != NONE {
            for &(slot, _) in self.origins.get(m.5) { self.sum.slots.record(&mut self.cur, slot, flags); }
        }
    }

    fn arena_mask(&mut self, m: Mask) -> Mask {
        Mask(0, m.0 | m.1, 0, 0, 0, self.origins.arena(m.5), NONE, m.7)
    }

    fn named(&self, name: &str) -> Mask {
        self.locals.iter().rev().find(|(n, _, _)| n == name).map_or(EMPTY, |(_, m, _)| *m)
    }

    fn bind(&mut self, name: String, value: Mask, whole: bool) {
        if let Some((_, old, _)) = self.locals.iter_mut().rev().find(|(n, _, _)| *n == name) {
            // Straight-line rebindings replace earlier choices. Field writes preserve sibling loans.
            if self.depth == 1 { old.6 = NONE; if whole { old.7 = NONE; } }
            *old = join(*old, value, &mut self.origins);
        } else {
            self.locals.push((name, value, false));
        }
    }

    fn ident(&mut self, id: ExprId) -> Mask {
        match self.c.expr_res.get(&id) {
            // Capture slots follow the thunk's environment and visible arguments.
            Some(ExprRes::Capture(i, _)) => self.param_mask(self.sig.params.len() + i + 1),
            Some(ExprRes::SelfField(_, i)) => self.field_mask(SELF, *i),
            Some(ExprRes::WithField(name, ..)) => self.named(name),
            Some(ExprRes::Global(g)) => self.global_mask(g.0, self.c.ty_of(id)),
            Some(ExprRes::Local(_)) if self.receiver_ident(id) => SELF,
            Some(ExprRes::Local(name)) => self.named(name),
            _ => EMPTY,
        }
    }

    fn direct_param(&self, id: ExprId) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::AddrOf(inner) => self.direct_param(*inner),
            _ => match self.c.expr_res.get(&id) {
                Some(ExprRes::Capture(..)) => true,
                Some(ExprRes::Local(name)) => self.receiver_ident(id) || self.locals.iter().rev().find(|(n, _, _)| n == name).is_some_and(|(_, _, param)| *param),
                _ => false,
            },
        }
    }

    fn view(&self, id: ExprId) -> bool {
        self.facts.escape(self.c.ty_of(id))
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

    fn scoped(&mut self, body: &[StmtId], result: Option<TyId>, names: impl IntoIterator<Item = String>, value: Mask) -> Mask {
        let scope = self.locals.len();
        for name in names { self.locals.push((name, value, false)); }
        let out = self.stmts(body, result);
        self.locals.truncate(scope);
        out
    }

    fn if_masks(&mut self, parts: IfParts<'_>, result: Option<TyId>) -> Mask {
        let m = self.expr(parts.cond);
        let entry = self.close.current;
        let mut out = self.scoped(parts.then_body, result, parts.cond_bind.clone(), m);
        let mut common = self.close.current;
        for (bind, condition, body) in parts.elifs {
            self.close.current = entry;
            let m = self.expr(*condition);
            out = join(out, self.scoped(body, result, bind.clone(), m), &mut self.origins);
            common = common.intersect(self.close.current, &mut self.origins);
        }
        self.close.current = entry;
        let other = self.stmts(parts.else_body, result);
        self.close.current = common.intersect(self.close.current, &mut self.origins);
        join(out, other, &mut self.origins)
    }

    fn expr(&mut self, id: ExprId) -> Mask {
        let c = self.c;
        let e = c.program.arena.get_expr(id).0;
        if self.sig.recv.is_some() && self.sig.name == "close" {
            let field = match c.expr_res.get(&id) {
                Some(ExprRes::SelfField(_, i)) => Some(*i),
                Some(ExprRes::FieldAccess(_, i)) if matches!(e, Expr::Field { base, .. } if self.receiver_ident(*base)) => Some(*i),
                _ => None,
            };
            if let Some(i) = field { self.cur.cleanup_reads |= 1 << i.min(63); }
        }
        match *e {
            Expr::Ident(_) => self.ident(id),
            Expr::Lambda { .. } if matches!(c.expr_res.get(&id), Some(ExprRes::Closure { .. })) => self.closure_mask(id),
            Expr::Field { base, .. } => {
                let value = self.expr(base);
                let mut value = match self.c.expr_res.get(&id) {
                    Some(ExprRes::Global(g)) => self.global_mask(g.0, c.ty_of(id)),
                    Some(ExprRes::FieldAccess(_, i) | ExprRes::SelfField(_, i)) => self.field_mask(value, *i),
                    _ => value,
                };
                if value.7 != NONE && let Some(ExprRes::FieldAccess(_, field)) = c.expr_res.get(&id) {
                    value.7 = self.global_field(value.7, c.ty_of(base), *field, c.ty_of(id));
                }
                if value.0 & 2 != 0 && let Some(fields) = self.param0_fields(id) {
                    let ty = self.c.ty_of(id);
                    if !self.facts.escape(ty) || self.c.vec_buf_elem(ty)
                        .is_some_and(|(_, pointer, element)| !pointer && !self.facts.escape(element)) {
                        value.4 = fields;
                    }
                }
                value
            }
            Expr::AddrOf(base) => {
                let mut value = self.expr(base);
                if value.0 & 2 != 0 { value.4 = self.param0_address(base); }
                self.anchor_receiver(base, value, false)
            }
            Expr::Deref(base) => {
                if let Expr::AddrOf(inner) = *self.c.program.arena.get_expr(base).0 { return self.expr(inner); }
                let mut value = self.expr(base);
                value.3 = 0;
                if value.0 & 2 != 0 { value.4 = 1 << 63; }
                value
            }
            Expr::Try(base) | Expr::Unary { inner: base, .. } => self.expr(base),
            Expr::Cast { inner, .. } => self.payload(inner, Some(self.cast_payload_type(id, inner))),
            Expr::Index { base, idx, .. } => {
                let _ = self.expr(idx);
                let mut value = self.expr(base);
                value.3 = 0;
                if value.0 & 2 != 0 { value.4 = 1 << 63; }
                value
            }
            Expr::Slice { base, start, end } => {
                if let Some(v) = start {
                    let _ = self.expr(v);
                }
                if let Some(v) = end {
                    let _ = self.expr(v);
                }
                let value = self.expr(base);
                if matches!(self.c.types.get(self.c.ty_of(base)), Ty::Array { .. }) {
                    self.anchor_receiver(base, value, false)
                } else { value }
            }
            Expr::Binary { op: crate::ast::BinOp::Add | crate::ast::BinOp::Sub, lhs, rhs }
                if matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. })
                    && matches!(c.types.get(c.ty_of(lhs)), Ty::Ptr { .. }) && c.types.is_int(c.ty_of(rhs)) => {
                // Counts read through parameters supply no storage. Keep possible uint addresses and unknown origins.
                let (base, n) = (self.expr(lhs), self.expr(rhs));
                let mut bits = n.0;
                for (i, (_, ty, _)) in self.sig.params.iter().take(62).enumerate() {
                    if *ty != c.types.u64_ { bits &= !(2 << i); }
                }
                if bits | n.1 == 0 && n.5 == NONE && n.6 == NONE && n.7 == NONE { base } else { join(base, n, &mut self.origins) }
            }
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => join(self.expr(lhs), self.expr(rhs), &mut self.origins),
            Expr::ArrayLit(ref vals) => {
                let elem = match self.c.types.get(self.c.ty_of(id)) { Ty::Array { inner, .. } | Ty::Slice { inner, .. } => Some(*inner), _ => None };
                vals.iter().copied().fold(EMPTY, |m, v| join(m, self.payload(v, elem), &mut self.origins))
            }
            Expr::StructLit { ref fields, .. } => {
                let fs = match c.types.get(c.ty_of(id)) { Ty::Struct(s) => c.types.structs[s.0 as usize].fields.as_slice(), _ => &[] };
                fields.iter().enumerate().fold(EMPTY, |m, (i, f)| {
                    let ty = match &f.name { Some(name) => fs.iter().find(|v| v.name == *name), None => fs.get(i) }.map(|f| f.ty);
                    join(m, self.payload(f.value, ty), &mut self.origins)
                })
            }
            Expr::Call { callee, ref args, .. } => self.call(id, callee, args),
            Expr::IfExpr {
                ref cond_bind, cond, ref then_body, ref elifs, ref else_body,
            } => {
                self.if_masks(IfParts { cond_bind, cond, then_body, elifs, else_body }, Some(c.ty_of(id)))
            }
            Expr::MatchExpr { scrut, ref arms } => {
                let _ = self.expr(scrut);
                let mut m = EMPTY;
                for arm in arms {
                    m = join(m, self.stmts(&arm.body, Some(self.c.ty_of(id))), &mut self.origins);
                }
                m
            }
            Expr::Catch { inner, ref arms, .. } => {
                let mut m = self.expr(inner);
                for arm in arms {
                    m = join(m, self.scoped(&arm.body, Some(c.ty_of(id)), arm.bind.iter().cloned(), EMPTY), &mut self.origins);
                }
                m
            }
            Expr::Trust { ref body, .. } => self.stmts(body, Some(c.ty_of(id))),
            Expr::FStr(ref parts) => {
                for p in parts {
                    if let FPart::Expr(e, _) = p {
                        let _ = self.expr(*e);
                    }
                }
                EMPTY
            }
            _ => EMPTY,
        }
    }

    fn payload(&mut self, id: ExprId, expected: Option<TyId>) -> Mask {
        let mut m = self.expr(id);
        let ty = expected.unwrap_or_else(|| self.c.ty_of(id));
        if matches!(self.c.types.get(self.c.ty_of(id)), Ty::Array { .. })
            && self.c.types.is_slice_like(self.c.types.unwrap_opts(ty)) {
            m = self.anchor_receiver(id, m, false);
        }
        if m.6 != NONE || self.facts.escape(ty) || self.facts.owns(ty) { m } else { EMPTY }
    }

    fn returned(&mut self, m: Mask) {
        if m.7 != NONE { self.record_globals(m.7); }
        if m.5 != NONE {
            for &(slot, flags) in self.origins.get(m.5) { self.sum.slots.record(&mut self.cur, slot, flags); }
        }
        self.cur.ret_b |= if self.cur.is_arena { m.0 & !1 } else { m.0 };
        self.cur.ret_a |= m.1 | if self.cur.is_arena { m.0 & 1 } else { 0 };
        if m.0 & 1 != 0 && !self.cur.is_arena {
            self.cur.ret_self_fmask |= if m.2 == 0 { 1 << 63 } else { m.2 };
            self.cur.ret_self_anchor |= m.3;
        }
        if m.0 & 2 != 0 {
            self.cur.ret_p0_fmask |= if m.4 != 0 { m.4 } else { 1 << 63 };
        }
    }

    fn stmts(&mut self, body: &[StmtId], result: Option<TyId>) -> Mask {
        let c = self.c;
        let scope = self.locals.len();
        self.depth += 1;
        let mut last = EMPTY;
        for (i, sid) in body.iter().copied().enumerate() {
            let st = c.program.arena.get_stmt(sid).0;
            let is_tail = result.is_some() && i + 1 == body.len();
            let before = self.close.current;
            last = match *st {
                Stmt::Expr(e) => {
                    let m = if is_tail { self.payload(e, result) } else { self.expr(e) };
                    if is_tail { m } else { EMPTY }
                }
                Stmt::DeclVar { ref name, value: Some(e), .. } | Stmt::UseBind { ref name, value: e } => {
                    let m = self.payload(e, self.c.stmt_var_ty.get(&sid).copied());
                    self.locals.push((name.clone(), m, false));
                    EMPTY
                }
                Stmt::DeclVar { ref name, .. } => { self.locals.push((name.clone(), EMPTY, false)); EMPTY },
                Stmt::Assign { target, value, .. } => {
                    self.assign(target, value);
                    EMPTY
                }
                // A local scalar or pointer step changes only the copied value.
                Stmt::IncDec { target, .. } if matches!(self.c.expr_res.get(&target), Some(ExprRes::Local(_)))
                    && (is_scalar(self.c, self.c.ty_of(target)) || matches!(self.c.types.get(self.c.ty_of(target)), Ty::Ptr { .. })) => EMPTY,
                Stmt::IncDec { target, .. } => {
                    let m = self.expr(target);
                    self.cur.glob_mut |= self.global_root(target);
                    if (matches!(self.c.program.arena.get_expr(target).0, Expr::Field { .. }) || matches!(self.c.expr_res.get(&target), Some(ExprRes::SelfField(..))))
                        && is_scalar(self.c, self.c.ty_of(target)) && !self.scalar_metadata_receiver(target) {
                        self.mark_at(m, SCALAR, Some(target), true);
                        if (m.0 | m.1) & 1 != 0 { self.mark_self_scalar(target); }
                    } else {
                        self.mark_at(m, MUTATE, Some(target), true);
                        if (m.0 | m.1) & 1 != 0 { self.mark_self_mut(target); }
                        if (m.0 | m.1) & 2 != 0 { self.mark_param0_mut(target); }
                    }
                    EMPTY
                }
                Stmt::Return(Some(e)) => {
                    let m = self.payload(e, Some(self.sig.ret));
                    self.returned(m);
                    EMPTY
                }
                Stmt::Return(None) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => EMPTY,
                Stmt::Guard { cond, ref action } => {
                    let _ = self.expr(cond);
                    if let GuardAction::Return(Some(e)) = *action {
                        let m = self.payload(e, Some(self.sig.ret));
                        self.returned(m);
                    }
                    EMPTY
                }
                Stmt::If {
                    ref cond_bind, cond, ref then_body, ref elifs, ref else_body,
                } => {
                    self.if_masks(IfParts { cond_bind, cond, then_body, elifs, else_body }, result.filter(|_| is_tail))
                }
                Stmt::While { ref bind, cond, ref body, .. } => {
                    let cond_value = self.expr(cond);
                    let _ = self.scoped(body, None, bind.clone(), cond_value);
                    EMPTY
                }
                Stmt::ForRange { ref var, start, end, ref body, .. } => {
                    let _ = self.expr(start);
                    let _ = self.expr(end);
                    let _ = self.scoped(body, None, Some(var.clone()), EMPTY);
                    EMPTY
                }
                Stmt::ForIter { iter, ref body, ref var, ref idx_var, .. } => {
                    let _ = self.expr(iter);
                    let _ = self.scoped(body, None, idx_var.iter().chain(Some(var)).cloned(), EMPTY);
                    EMPTY
                }
                Stmt::Match { scrut, ref arms } => {
                    let _ = self.expr(scrut);
                    let mut m = EMPTY;
                    for arm in arms {
                        m = join(m, self.stmts(&arm.body, result.filter(|_| is_tail)), &mut self.origins);
                    }
                    if is_tail { m } else { EMPTY }
                }
                Stmt::Defer(_) => EMPTY,
                Stmt::Trust { ref body, .. } => {
                    let m = self.stmts(body, result.filter(|_| is_tail));
                    if is_tail { m } else { EMPTY }
                }
                Stmt::With(e) => {
                    let m = self.expr(e);
                    if let Some((name, _)) = self.c.stmt_with_key.get(&sid).cloned() {
                        self.locals.push((name, m, false));
                    }
                    EMPTY
                }
                Stmt::Unpack { ref names, value, shadow } => {
                    let m = self.expr(value);
                    for n in names {
                        if shadow { self.locals.push((n.clone(), m, false)); } else { self.bind(n.clone(), m, true); }
                    }
                    EMPTY
                }
            };
            match st {
                Stmt::Return(_) | Stmt::Fail(_) | Stmt::Guard { action: GuardAction::Return(_) | GuardAction::Fail(_), .. } => self.close.exit(&mut self.origins),
                Stmt::While { .. } | Stmt::ForIter { .. } | Stmt::ForRange { .. } | Stmt::Match { .. } => self.close.current = before,
                _ => {}
            }
        }
        self.depth -= 1;
        self.locals.truncate(scope);
        last
    }
}

fn is_scalar(c: &Checked, ty: TyId) -> bool {
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
}

pub(super) fn scan_ast(c: &Checked, sum: &mut Summary, facts: &super::Facts, sig: &FnSig, body: &[StmtId]) -> (FnSummary, bool) {
    let cur = sum.fns[sig.id.0 as usize];
    let mut w = Walk {
        c,
        sum,
        facts,
        sig,
        fid: sig.id.0,
        origins: Origins::default(),
        globals: Vec::new(),
        locals: Vec::new(),
        cur,
        has_calls: false,
        depth: 0,
        close: close::Flow::default(),
    };
    for (i, (name, _, _)) in sig.params.iter().enumerate() {
        let mask = w.param_mask(i + 1);
        w.locals.push((name.clone(), mask, true));
    }
    if let Some(mask) = facts.cleanup.effects(w.sum, w.fid) {
        w.has_calls = true;
        w.cur.glob_mut |= mask;
    }
    let m = w.stmts(body, Some(sig.ret));
    w.finish_closes();
    if facts.escape(sig.ret) || facts.owns(sig.ret) {
        w.returned(m);
    }
    if super::summary::is_close(sig) {
        // The boxed pointer owns its storage. Only the payload can close a borrowed field.
        if let Some(sid) = sig.recv
            && let Some((module, name, args)) = &c.types.structs[sid.0 as usize].generic_origin
            && name == "Box" && *module == sig.module && crate::check::safety_util::std_short_name(&c.program.modules, *module) == Some("box")
            && let [elem] = args.as_slice() {
            w.has_calls = true;
            w.cur.close_borrow = if facts.cleanup.method(c, *elem).is_some_and(|f| w.sum.fns[f.0 as usize].close_borrow != 0) {
                1
            } else { 0 };
        }
        w.cur.close_p |= 1;
        w.cur.mut_p |= 1;
        w.cur.mut_self_fmask |= 1 << 63;
    }
    // A Cell changes its contents through shared references. Restrict this
    // exception to const validation so the loan solver still sees the write.
    if facts.const_validation && let Some((swap, _)) = cell_write(c, sig) {
        let shared = if swap { 3 } else { 1 };
        w.cur.mut_p &= !shared;
        w.cur.scalar_mut &= !shared;
    }
    (w.cur, w.has_calls)
}
