//! Causal provenance attribution for `E105` undeclared effect errors.
use super::collect::Checker;
use super::effects::EdgeKind;
use super::fx::*;
use super::safety_util::std_short_name;
use super::*;
use crate::span::EffectOrigin;
use std::cell::Cell;
use std::collections::VecDeque;

const BIT_ORDER: [Effects; 8] = [
    Effects::MEM, Effects::ALLOC, Effects::IO, Effects::NET,
    Effects::MMIO, Effects::PANIC, Effects::SYNC, Effects::STATE,
];

fn first_missing_bit(missing: Effects) -> Effects {
    BIT_ORDER.into_iter().find(|&b| missing.0 & b.0 != 0).unwrap_or(Effects::MEM)
}

fn strip_mono(name: &str) -> &str { name.find('$').map_or(name, |i| &name[..i]) }

struct BlameScan<'a, 'b> {
    ck: &'a Checker<'b>,
    arena: &'a Arena,
    from_mod: usize,
    bit: Effects,
    recv_mem: Option<ExprId>,
    eff_name: &'static str,
    plain: bool,
    first_call: Option<&'a Cell<Option<(Span, FnId)>>>,
}

impl Checker<'_> {
    fn clean_fn_label(&self, fi: usize) -> String {
        let f = &self.fns[fi];
        if f.is_test { return format!("test \"{}\"", f.name); }
        if f.recv.is_some_and(|s| self.types.owned_invoke(s).is_some())
            || self.fn_captures.contains_key(&f.id) || f.name.starts_with("__clos_") || f.name.starts_with("__lam_")
        {
            return "closure".into();
        }
        let nm = strip_mono(&f.name);
        if let Some(s) = f.recv {
            let si = &self.types.structs[s.0 as usize];
            return format!("{}.{nm}", si.generic_origin.as_ref().map_or(strip_mono(&si.name), |o| o.1.as_str()));
        }
        if let Some(e) = f.recv_enum {
            let ei = &self.types.enums[e.0 as usize];
            return format!("{}.{nm}", ei.generic_origin.as_ref().map_or(strip_mono(&ei.name), |o| o.1.as_str()));
        }
        nm.into()
    }

    fn fmt_callee_name(&self, from_mod: usize, fid: FnId) -> String {
        let fi = fid.0 as usize;
        let base = self.clean_fn_label(fi);
        let fmod = self.fns[fi].module;
        if fmod == from_mod { return base; }
        let mn = std_short_name(self.mod_meta(), fmod).unwrap_or(self.modules[fmod].name.as_str());
        format!("{mn}.{base}")
    }

    fn fmt_std_struct(&self, sid: StructId) -> String {
        let si = &self.types.structs[sid.0 as usize];
        let mn = std_short_name(self.mod_meta(), si.module).unwrap_or(self.modules[si.module].name.as_str());
        let base = si.generic_origin.as_ref().map_or(strip_mono(&si.name), |o| o.1.as_str());
        format!("{mn}.{base}")
    }

    fn build_chain(&self, root: usize, leaf: usize, parent: &FxMap<usize, usize>) -> Vec<String> {
        let mut nodes = Vec::new();
        let mut cur = leaf;
        for _ in 0..=self.fns.len() {
            nodes.push(cur);
            if cur == root { break; }
            let Some(&p) = parent.get(&cur) else { break };
            cur = p;
        }
        nodes.reverse();
        nodes.into_iter().filter(|&fi| !self.drops.helpers.contains_key(&FnId(fi as u32)))
            .map(|fi| self.clean_fn_label(fi)).collect()
    }

    fn plain_effect(&self, fi: usize, bit: Effects) -> bool {
        self.fn_type_subst.contains_key(&FnId(fi as u32)) && self.type_only.get(&fi).is_none_or(|m| m.0 & bit.0 == 0)
    }

    fn can_follow_edge(&self, caller_fi: usize, ci: usize, trusted: bool, kind: EdgeKind, bit: Effects) -> bool {
        if trusted && bit == Effects::MEM { return false; }
        let cal = &self.fns[ci];
        if cal.effective_effects().0 & bit.0 == 0 { return false; }
        let caller = FnId(caller_fi as u32);
        if self.plain_effect(caller_fi, bit) && (kind == EdgeKind::TypeDependent || self.forwarded_effects(Some(caller), ci).0 & bit.0 != 0) { return false; }
        cal.is_private || self.drops.helpers.contains_key(&cal.id) || (cal.is_mono && cal.declared_effects.0 & bit.0 == 0)
    }

    pub(super) fn blame_fn_effect_with_len(&self, arena: &Arena, root: usize, missing: Effects, len_site: Option<Span>) -> Option<EffectOrigin> {
        let Some(sp) = len_site else { return self.blame_fn_effect(arena, root, missing); };
        let (mut seen, mut parent, mut pending) = (FxSet::default(), FxMap::default(), VecDeque::from([root]));
        seen.insert(root);
        while let Some(fi) = pending.pop_front() {
            if self.len_sites.get(&fi).is_some_and(|&(s, _)| s == sp) {
                return Some(EffectOrigin { span: sp, reason: "protected length access requires mem".into(), chain: self.build_chain(root, fi, &parent) });
            }
            for &(ci, trusted, kind) in &self.eff_callees[fi] {
                if self.can_follow_edge(fi, ci, trusted, kind, Effects::MEM) && seen.insert(ci) {
                    parent.insert(ci, fi);
                    pending.push_back(ci);
                }
            }
        }
        Some(EffectOrigin { span: sp, reason: "protected length access requires mem".into(), chain: vec![self.clean_fn_label(root)] })
    }

    pub(super) fn blame_fn_effect(&self, arena: &Arena, root: usize, missing: Effects) -> Option<EffectOrigin> {
        let bit = first_missing_bit(missing);
        let (mut seen, mut parent, mut order, mut pending) = (FxSet::default(), FxMap::default(), Vec::new(), VecDeque::from([root]));
        seen.insert(root);
        while let Some(fi) = pending.pop_front() {
            order.push(fi);
            if let Some((span, reason)) = self.direct_fn_trigger(arena, fi, bit) {
                return Some(EffectOrigin { span, reason, chain: self.build_chain(root, fi, &parent) });
            }
            for &(ci, trusted, kind) in &self.eff_callees[fi] {
                if self.can_follow_edge(fi, ci, trusted, kind, bit) && seen.insert(ci) {
                    parent.insert(ci, fi);
                    pending.push_back(ci);
                }
            }
        }
        let eff_name = bit.names().first().copied().unwrap_or("mem");
        for &fi in &order {
            for &(ci, trusted, _) in &self.eff_callees[fi] {
                if trusted && bit == Effects::MEM { continue; }
                let cal = &self.fns[ci];
                if cal.effective_effects().0 & bit.0 != 0 && !self.drops.helpers.contains_key(&cal.id) {
                    let reason = format!("calling '{}' requires {eff_name}", self.fmt_callee_name(self.fns[fi].module, cal.id));
                    let span = if self.drops.helpers.contains_key(&self.fns[fi].id) { cal.span } else { self.fns[fi].span };
                    return Some(EffectOrigin { span, reason, chain: self.build_chain(root, fi, &parent) });
                }
            }
        }
        None
    }

    pub(super) fn blame_global_effect(&self, arena: &Arena, from_mod: usize, init: ExprId, eff: Effects) -> Option<EffectOrigin> {
        let bit = first_missing_bit(eff);
        let eff_name = bit.names().first().copied().unwrap_or("mem");
        let first_call = Cell::default();
        let scan = BlameScan { ck: self, arena, from_mod, bit, recv_mem: None, eff_name, plain: false, first_call: Some(&first_call) };
        if let Some((span, reason)) = scan.expr(init, false) {
            return Some(EffectOrigin { span, reason, chain: Vec::new() });
        }
        let (span, fid) = first_call.get()?;
        if let Some(mut orig) = self.blame_fn_effect(arena, fid.0 as usize, bit) {
            if orig.chain.is_empty() { orig.chain.push(self.clean_fn_label(fid.0 as usize)); }
            return Some(orig);
        }
        Some(EffectOrigin { span, reason: format!("calling '{}' requires {eff_name}", self.fmt_callee_name(from_mod, fid)), chain: Vec::new() })
    }

    pub(super) fn blame_std_recv_in_expr(&self, arena: &Arena, from_mod: usize, init: ExprId, recv: ExprId) -> Option<EffectOrigin> {
        let scan = BlameScan { ck: self, arena, from_mod, bit: Effects::MEM, recv_mem: Some(recv), eff_name: "mem", plain: false, first_call: None };
        scan.expr(init, false).map(|(span, reason)| EffectOrigin { span, reason, chain: Vec::new() })
    }

    fn direct_fn_trigger(&self, arena: &Arena, fi: usize, bit: Effects) -> Option<(Span, String)> {
        if self.drops.helpers.contains_key(&FnId(fi as u32)) { return None; }
        let body = self.fn_bodies.get(fi).filter(|b| b.0.0 as usize == fi)
            .or_else(|| self.fn_bodies.iter().find(|b| b.0.0 as usize == fi))?;
        let from_mod = self.fns[fi].module;
        let eff_name = bit.names().first().copied().unwrap_or("mem");
        let scan = BlameScan { ck: self, arena, from_mod, bit, eff_name, recv_mem: self.std_recv_mem_sites.get(&fi).copied(),
            plain: self.plain_effect(fi, bit), first_call: None };
        for &r in &body.2 { if let Some(hit) = scan.expr(r, false) { return Some(hit); } }
        if let Some(hit) = scan.stmts(&body.4, false) { return Some(hit); }
        for &e in &body.3 { if let Some(hit) = scan.expr(e, false) { return Some(hit); } }
        if scan.plain { return None; }
        let (sig, drops) = (&self.fns[fi], &self.drops.implicit);
        drops.owners.iter().enumerate().find_map(|(i, o)| {
            if o.caller != sig.id { return None; }
            let (mut span, reason) = scan.cleanup(o.method?, o.trusted, o.span, "implicit cleanup")?;
            if span == sig.span
                && let Some(pi) = (0..sig.params.len()).find(|&pi| drops.by_site.get(&implicit::Binding::Param(sig.id, pi)) == Some(&i))
                && let Some(p) = self.modules[from_mod].decls.iter().find_map(|d| match d {
                    Decl::Fn(fd) if fd.span == sig.span => fd.params.get(pi),
                    _ => None,
                }) { span = p.span; }
            Some((span, reason))
        })
    }

    fn std_ptr_field_needs_mem(&self, from_mod: usize, sid: StructId, fty: TyId) -> bool {
        let si = &self.types.structs[sid.0 as usize];
        !si.name.starts_with("__tup$") && si.module != from_mod && self.modules[si.module].is_std
            && (matches!(self.types.get(fty), Ty::Ptr { .. })
                || super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), sid)
                || super::safety::thread::is_interior_mut_struct(&self.types, self.mod_meta(), sid))
    }
}

impl BlameScan<'_, '_> {
    fn cleanup(&self, cf: FnId, in_trust: bool, span: Span, kind: &str) -> Option<(Span, String)> {
        if in_trust && self.bit == Effects::MEM { return None; }
        if self.ck.fns[cf.0 as usize].effective_effects().0 & self.bit.0 == 0 { return None; }
        // A structural helper is shared across owners. Its span is just the first use.
        let reason = if let Some(&ty) = self.ck.drops.helpers.get(&cf) {
            format!("{kind} of '{}' requires {}", self.ck.types.display(ty), self.eff_name)
        } else {
            format!("{kind} calling '{}' requires {}", self.ck.fmt_callee_name(self.from_mod, cf), self.eff_name)
        };
        Some((span, reason))
    }

    fn foreign_std_field(&self, mut target: ExprId) -> Option<(StructId, String, Span)> {
        for _ in 0..32 {
            let (e, sp) = self.arena.get_expr(target);
            match e {
                Expr::Field { base, name } => {
                    let bt = self.ck.expr_ty[base.0 as usize];
                    if bt != NO_TY && let Some((sid, _)) = self.ck.types.struct_id_of(bt) && self.ck.is_foreign_std_invariant(self.from_mod, sid) {
                        return Some((sid, name.clone(), sp));
                    }
                    target = *base;
                }
                Expr::Index { base, .. } | Expr::Deref(base) | Expr::Cast { inner: base, .. } => target = *base,
                Expr::Ident(n) => return match self.ck.expr_res.get(&target) {
                    Some(&ExprRes::WithField(_, sid, _)) if self.ck.is_foreign_std_invariant(self.from_mod, sid) => Some((sid, n.clone(), sp)),
                    _ => None,
                },
                _ => return None,
            }
        }
        None
    }

    fn stmts(&self, list: &[StmtId], in_trust: bool) -> Option<(Span, String)> {
        list.iter().find_map(|&sid| self.stmt(sid, in_trust))
    }

    fn stmt(&self, sid: StmtId, in_trust: bool) -> Option<(Span, String)> {
        let (st, span) = self.arena.get_stmt(sid);
        match st {
            Stmt::Trust { body, .. } => if self.bit == Effects::MEM { None } else { self.stmts(body, true) },
            Stmt::Expr(e) | Stmt::With(e) | Stmt::Unpack { value: e, .. } | Stmt::Return(Some(e)) => self.expr(*e, in_trust),
            Stmt::DeclVar { value: Some(v), .. } => self.expr(*v, in_trust),
            Stmt::DeclVar { value: None, .. } if self.bit == Effects::MEM && !in_trust => {
                let &vt = self.ck.stmt_var_ty.get(&sid)?;
                self.ck.ty_has_no_empty(self.from_mod, vt, &mut Vec::new())
                    .then(|| (span, format!("uninitialized protected std type '{}' requires mem", self.ck.types.display(vt))))
            }
            Stmt::UseBind { value, .. } => self.expr(*value, in_trust)
                .or_else(|| self.cleanup(*self.ck.stmt_close.get(&sid)?, in_trust, span, "cleanup")),
            Stmt::Assign { target, op, value } => self.check_lval_mem(*target, matches!(op, AssignOp::Add | AssignOp::Sub), span, in_trust)
                .or_else(|| self.expr(*target, in_trust))
                .or_else(|| self.expr(*value, in_trust)),
            Stmt::IncDec { target, .. } => self.check_lval_mem(*target, true, span, in_trust)
                .or_else(|| self.expr(*target, in_trust)),
            Stmt::Guard { cond, action } => self.expr(*cond, in_trust)
                .or_else(|| match action { GuardAction::Return(Some(e)) => self.expr(*e, in_trust), _ => None }),
            Stmt::If { cond, then_body, elifs, else_body, .. } => self.expr(*cond, in_trust)
                .or_else(|| self.stmts(then_body, in_trust))
                .or_else(|| elifs.iter().find_map(|(_, c, b)| self.expr(*c, in_trust).or_else(|| self.stmts(b, in_trust))))
                .or_else(|| self.stmts(else_body, in_trust)),
            Stmt::While { cond, invs, body, .. } => self.expr(*cond, in_trust)
                .or_else(|| invs.iter().find_map(|&e| self.expr(e, in_trust))).or_else(|| self.stmts(body, in_trust)),
            Stmt::ForRange { start, end, filter, invs, body, .. } => self.expr(*start, in_trust)
                .or_else(|| self.expr(*end, in_trust))
                .or_else(|| filter.and_then(|e| self.expr(e, in_trust)))
                .or_else(|| invs.iter().find_map(|&e| self.expr(e, in_trust))).or_else(|| self.stmts(body, in_trust)),
            Stmt::ForIter { iter, filter, invs, body, .. } => self.expr(*iter, in_trust)
                .or_else(|| filter.and_then(|e| self.expr(e, in_trust)))
                .or_else(|| invs.iter().find_map(|&e| self.expr(e, in_trust))).or_else(|| self.stmts(body, in_trust)),
            Stmt::Match { scrut, arms } => self.expr(*scrut, in_trust)
                .or_else(|| arms.iter().find_map(|a| self.stmts(&a.body, in_trust))),
            Stmt::Defer(body) => self.stmts(body, in_trust),
            _ => None,
        }
    }

    fn check_lval_mem(&self, target: ExprId, ptr_arith: bool, span: Span, in_trust: bool) -> Option<(Span, String)> {
        if self.bit != Effects::MEM || in_trust { return None; }
        if let Some((sid, fname, sp)) = self.foreign_std_field(target) {
            return Some((sp, format!("writing field '{fname}' of protected std struct '{}' requires mem. Use a public method on the struct when it provides the needed operation", self.ck.fmt_std_struct(sid))));
        }
        let tt = self.ck.expr_ty[target.0 as usize];
        if ptr_arith && tt != NO_TY && matches!(self.ck.types.get(tt), Ty::Ptr { .. }) {
            return Some((span, "pointer arithmetic requires mem".into()));
        }
        None
    }

    fn expr(&self, id: ExprId, in_trust: bool) -> Option<(Span, String)> {
        let (e, span) = self.arena.get_expr(id);
        if self.bit == Effects::ALLOC && self.ck.erased.sites.contains(&id) {
            return Some((span, "boxing 'OwnedFn' closure requires alloc".into()));
        }
        if !matches!(e, Expr::Lambda { .. }) && let Some(&ExprRes::FnVal(fid)) = self.ck.expr_res.get(&id)
            && self.ck.fns[fid.0 as usize].effective_effects().0 & self.bit.0 != 0
        {
            return Some((span, format!("taking '{}' as a function pointer requires {}", self.ck.fmt_callee_name(self.from_mod, fid), self.eff_name)));
        }
        match e {
            Expr::Trust { body, .. } => if self.bit == Effects::MEM { None } else { self.stmts(body, true) },
            Expr::Lambda { .. } => None,
            Expr::Ident(_) => {
                if self.bit == Effects::STATE && let Some(&ExprRes::Global(gid)) = self.ck.expr_res.get(&id) {
                    return Some((span, format!("accessing mutable global '{}' requires state", self.ck.globals[gid.0 as usize].name)));
                }
                if self.bit == Effects::MEM && !in_trust && let Some(&ExprRes::WithField(_, sid, idx)) = self.ck.expr_res.get(&id) {
                    let f = &self.ck.types.structs[sid.0 as usize].fields[idx];
                    if self.ck.std_ptr_field_needs_mem(self.from_mod, sid, f.ty) {
                        return Some((span, format!("reading protected field '{}' of std struct '{}' requires mem", f.name, self.ck.fmt_std_struct(sid))));
                    }
                }
                None
            }
            Expr::Field { base, name } => {
                if self.bit == Effects::STATE && let Some(&ExprRes::Global(gid)) = self.ck.expr_res.get(&id) {
                    return Some((span, format!("accessing mutable global '{}' requires state", self.ck.globals[gid.0 as usize].name)));
                }
                if self.bit == Effects::MEM && !in_trust {
                    match self.ck.expr_res.get(&id) {
                        Some(ExprRes::SlicePtr) => return Some((span, "accessing raw '.ptr' requires mem".into())),
                        Some(&ExprRes::FieldAccess(sid, idx)) if self.ck.std_ptr_field_needs_mem(self.from_mod, sid, self.ck.types.structs[sid.0 as usize].fields[idx].ty) => {
                            return Some((span, format!("reading protected field '{name}' of std struct '{}' requires mem", self.ck.fmt_std_struct(sid))));
                        }
                        _ => {}
                    }
                }
                self.expr(*base, in_trust)
            }
            Expr::Call { callee, args, .. } => self.call_expr(id, *callee, args, span, in_trust),
            Expr::Cast { inner, .. } => {
                if self.bit == Effects::MEM && !in_trust {
                    let (it, tt) = (self.ck.expr_ty[inner.0 as usize], self.ck.expr_ty[id.0 as usize]);
                    if tt != NO_TY && !self.ck.types.is_iface(tt) && self.ck.cast_needs_mem_flag(it, tt, self.ck.const_arr_exprs.contains(inner)) {
                        return Some((span, "unsafe cast requires mem".into()));
                    }
                }
                self.expr(*inner, in_trust)
            }
            Expr::Index { base, idx, .. } => {
                if self.bit == Effects::MEM && !in_trust && self.is_raw_ptr(*base) { return Some((span, "raw pointer indexing requires mem".into())); }
                self.expr(*base, in_trust).or_else(|| self.expr(*idx, in_trust))
            }
            Expr::Slice { base, start, end } => {
                if self.bit == Effects::MEM && !in_trust && self.is_raw_ptr(*base) { return Some((span, "raw pointer slicing requires mem".into())); }
                self.expr(*base, in_trust).or_else(|| start.and_then(|s| self.expr(s, in_trust))).or_else(|| end.and_then(|s| self.expr(s, in_trust)))
            }
            Expr::Binary { op, lhs, rhs } => {
                if self.bit == Effects::MEM && !in_trust && matches!(op, BinOp::Add | BinOp::Sub) && (self.is_ptr(*lhs) || self.is_ptr(*rhs)) {
                    return Some((span, "pointer arithmetic requires mem".into()));
                }
                self.expr(*lhs, in_trust).or_else(|| self.expr(*rhs, in_trust))
            }
            Expr::AddrOf(inner) => {
                if self.bit == Effects::MEM && !in_trust {
                    let pt = self.ck.expr_ty[id.0 as usize];
                    if pt != NO_TY && matches!(self.ck.types.get(pt), Ty::Ptr { is_const: false, .. })
                        && let Some((sid, fname, sp)) = self.foreign_std_field(*inner)
                    {
                        return Some((sp, format!("writing field '{fname}' of protected std struct '{}' requires mem", self.ck.fmt_std_struct(sid))));
                    }
                    let it = self.ck.expr_ty[inner.0 as usize];
                    if it != NO_TY && self.ck.types.layout(it).align > 1 && self.is_packed_place(*inner) {
                        return Some((span, "taking address of unaligned packed field requires mem".into()));
                    }
                }
                self.expr(*inner, in_trust)
            }
            Expr::StructLit { fields, .. } => {
                if self.bit == Effects::MEM && !in_trust {
                    let st = self.ck.expr_ty[id.0 as usize];
                    if st != NO_TY && let Some((sid, false)) = self.ck.types.source_record(st) && self.ck.struct_lit_needs_mem(self.from_mod, sid, fields) {
                        return Some((span, format!("constructing protected std struct '{}' requires mem", self.ck.fmt_std_struct(sid))));
                    }
                }
                fields.iter().find_map(|f| self.expr(f.value, in_trust))
            }
            Expr::ArrayLit(elems) => {
                if self.bit == Effects::ALLOC && !elems.is_empty() && self.ck.expr_ty[id.0 as usize] != NO_TY
                    && self.ck.vec_lit_elem(self.ck.expr_ty[id.0 as usize]).is_some()
                {
                    return Some((span, "allocating Vec literal requires alloc".into()));
                }
                elems.iter().find_map(|&el| self.expr(el, in_trust))
            }
            Expr::FStr(parts) => {
                if self.bit == Effects::ALLOC && matches!(self.ck.expr_res.get(&id), Some(ExprRes::FStr { mode, .. }) if *mode != FStrMode::ViewStack) {
                    return Some((span, "allocating format string requires alloc".into()));
                }
                parts.iter().find_map(|p| match p { FPart::Expr(e, _) => self.expr(*e, in_trust), FPart::Lit(_) => None })
            }
            Expr::Unary { inner, .. } | Expr::Deref(inner) | Expr::Try(inner) => self.expr(*inner, in_trust),
            Expr::Coalesce { lhs, rhs } => self.expr(*lhs, in_trust).or_else(|| self.expr(*rhs, in_trust)),
            Expr::ChainedCmp { vals, .. } => vals.iter().find_map(|&v| self.expr(v, in_trust)),
            Expr::InList { val, items } => self.expr(*val, in_trust).or_else(|| items.iter().find_map(|&v| self.expr(v, in_trust))),
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => self.expr(*cond, in_trust)
                .or_else(|| self.stmts(then_body, in_trust))
                .or_else(|| elifs.iter().find_map(|(_, c, b)| self.expr(*c, in_trust).or_else(|| self.stmts(b, in_trust))))
                .or_else(|| self.stmts(else_body, in_trust)),
            Expr::MatchExpr { scrut, arms } => self.expr(*scrut, in_trust).or_else(|| arms.iter().find_map(|a| self.stmts(&a.body, in_trust))),
            Expr::Catch { inner, arms, .. } => self.expr(*inner, in_trust).or_else(|| arms.iter().find_map(|a| self.stmts(&a.body, in_trust))),
            _ => None,
        }
    }

    fn is_ptr(&self, id: ExprId) -> bool {
        let t = self.ck.expr_ty[id.0 as usize];
        t != NO_TY && matches!(self.ck.types.get(t), Ty::Ptr { .. })
    }

    fn is_raw_ptr(&self, id: ExprId) -> bool {
        let t = self.ck.expr_ty[id.0 as usize];
        t != NO_TY && self.ck.vec_buf_elem(t).is_none() && matches!(self.ck.types.get(t), Ty::Ptr { .. })
    }

    fn call_expr(&self, id: ExprId, callee: ExprId, args: &[CallArg], span: Span, in_trust: bool) -> Option<(Span, String)> {
        let res = self.ck.expr_res.get(&id).or_else(|| self.ck.expr_res.get(&callee));
        if self.bit == Effects::MEM && !in_trust && let Some(rm) = self.recv_mem {
            let hit = match res {
                Some(&ExprRes::MethodCall { recv, func }) if recv == rm => Some((recv, self.ck.fns[func.0 as usize].name.as_str())),
                Some(&ExprRes::IfaceCall { recv, iface, method }) if recv == rm => Some((recv, self.ck.types.ifaces[iface.0 as usize].methods[method].name.as_str())),
                _ => None,
            };
            if let Some((recv, mname)) = hit && let Some((sid, fname, _)) = self.foreign_std_field(recv) {
                return Some((span, format!("calling '{}' on field '{fname}' of protected std struct '{}' requires mem. Use a public method on the struct when it provides the needed operation", strip_mono(mname), self.ck.fmt_std_struct(sid))));
            }
        }
        if !in_trust || self.bit != Effects::MEM {
            match res {
                Some(&ExprRes::ExternFn(eid)) if (self.ck.externs[eid.0 as usize].effects.0 | Effects::MEM.0) & self.bit.0 != 0 => {
                    return Some((span, format!("calling extern '{}' requires {}", self.ck.externs[eid.0 as usize].name, self.eff_name)));
                }
                Some(&ExprRes::Builtin(Builtin::DropVal(Some(cf)))) if !self.plain => {
                    if let Some(hit) = self.cleanup(cf, in_trust, span, "cleanup") { return Some(hit); }
                }
                Some(&ExprRes::Builtin(Builtin::Cast(t))) if self.bit == Effects::MEM => {
                    if let Some(a0) = args.first() && self.ck.cast_needs_mem_flag(self.ck.expr_ty[a0.value.0 as usize], t, self.ck.const_arr_exprs.contains(&a0.value)) {
                        return Some((span, "unsafe cast requires mem".into()));
                    }
                }
                Some(&ExprRes::Builtin(b)) if Checker::builtin_effects(b).0 & self.bit.0 != 0 => {
                    let bname = match self.arena.get_expr(callee).0 { Expr::Ident(n) => n.as_str(), _ => "builtin" };
                    return Some((span, format!("calling builtin '{bname}' requires {}", self.eff_name)));
                }
                Some(&ExprRes::Fn(fid) | &ExprRes::MethodCall { func: fid, .. }) => {
                    if self.bit == Effects::MEM && let Some(vty) = self.ck.map_entry_val(fid) && self.ck.ty_has_no_empty(self.from_mod, vty, &mut Vec::new()) {
                        return Some((span, "calling 'Map.entry' with protected std value type requires mem".into()));
                    }
                    let fi = fid.0 as usize;
                    let f = &self.ck.fns[fi];
                    if let Some(first) = self.first_call && first.get().is_none() && f.effective_effects().0 & self.bit.0 != 0 { first.set(Some((span, fid))); }
                    // An invoked callback has its own source body. Follow it to the actual operation.
                    let forwarded = !self.plain && self.ck.forwarded_effects(None, fi).0 & self.bit.0 != 0;
                    if !f.is_private && (forwarded || f.declared_effects.0 & self.bit.0 != 0 || (!f.is_mono && f.inferred_effects.0 & self.bit.0 != 0)) {
                        return Some((span, format!("calling '{}' requires {}", self.ck.fmt_callee_name(self.from_mod, fid), self.eff_name)));
                    }
                }
                Some(&ExprRes::IfaceCall { iface, method, .. }) => {
                    let ii = &self.ck.types.ifaces[iface.0 as usize];
                    if ii.methods[method].effects.0 & self.bit.0 != 0 {
                        return Some((span, format!("calling interface method '{}.{}' requires {}", ii.name, ii.methods[method].name, self.eff_name)));
                    }
                }
                Some(ExprRes::PushFStr { .. }) if self.bit == Effects::ALLOC => return Some((span, "allocating format string requires alloc".into())),
                _ => {
                    let ct = self.ck.expr_ty[callee.0 as usize];
                    if ct != NO_TY && let Ty::Closure { effects, .. } = *self.ck.types.get(ct) && effects.0 & self.bit.0 != 0 {
                        return Some((span, format!("calling closure requires {}", self.eff_name)));
                    }
                }
            }
        }
        let skip = self.bit == Effects::STATE && self.ck.is_private_atomic_global_call(self.arena, self.from_mod, callee);
        (!skip).then(|| self.expr(callee, in_trust)).flatten().or_else(|| args.iter().find_map(|a| self.expr(a.value, in_trust)))
    }

    fn is_packed_place(&self, mut id: ExprId) -> bool {
        loop {
            match self.arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    let bt = self.ck.expr_ty[base.0 as usize];
                    if bt != NO_TY && let Some((sid, _)) = self.ck.types.struct_id_of(bt) && self.ck.types.structs[sid.0 as usize].packed { return true; }
                    if bt != NO_TY && matches!(self.ck.types.get(bt), Ty::Ptr { .. }) { return false; }
                    id = *base;
                }
                Expr::Index { base, .. } => {
                    let bt = self.ck.expr_ty[base.0 as usize];
                    if bt == NO_TY || !matches!(self.ck.types.get(bt), Ty::Array { .. }) { return false; }
                    id = *base;
                }
                Expr::Ident(_) => return matches!(self.ck.expr_res.get(&id),
                    Some(&ExprRes::SelfField(sid, _) | &ExprRes::WithField(_, sid, _)) if self.ck.types.structs[sid.0 as usize].packed),
                _ => return false,
            }
        }
    }
}
