use crate::ast::{BinOp, Expr, ExprId, MatchArm, Pattern, StmtId, UnOp};
use crate::mir::lower::{LoopTarget, Lowerer, TailDest, Val};
use crate::mir::{BlockId, Inst, Local, MBinOp, TRAP_INV, Term};
use crate::types::{EnumId, Ty, TyId};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(super) enum Scrut {
    Scalar(Local, Option<EnumId>, bool),
    Tagged { addr: Local, tag: Local, eid: EnumId },
    Str(Local),
}

pub(super) type ElifBranch = (Option<String>, ExprId, Vec<StmtId>);

impl Lowerer<'_> {
    pub(super) fn lower_if(
        &mut self,
        first_bind: Option<(&str, Option<TyId>)>,
        cond: ExprId,
        then_body: &[StmtId],
        elifs: &[ElifBranch],
        else_body: &[StmtId],
        dest: TailDest,
    ) {
        let join_bb = self.new_block();
        let (mut any_joined, mut reached_else) = (false, true);
        let first = std::iter::once((first_bind, cond, then_body));
        let rest = elifs.iter().map(|(b, c, body)| (b.as_deref().map(|n| (n, None)), *c, body.as_slice()));

        for (bind, bcond, body) in first.chain(rest) {
            let (then_bb, next_bb) = (self.new_block(), self.new_block());
            let Some(bound) = self.lower_cond_or_bind(bind.is_some(), bcond, then_bb, next_bb) else { reached_else = false; break; };
            self.switch_to(then_bb);
            self.scopes.push(HashMap::new());
            let cd = self.cleanups.len();
            if let Some((bval, bty)) = bound {
                self.bind_cond_var(bcond, bind, bval, bty);
            }
            self.lower_tail(body, dest);
            self.finish_scope(cd);
            if !self.terminated {
                self.jump(join_bb);
                any_joined = true;
            }
            self.switch_to(next_bb);
        }

        if reached_else {
            if !else_body.is_empty() {
                self.lower_tail(else_body, dest);
            } else if let TailDest::Store(rv) = dest {
                self.zero_var(rv);
            }
            if !self.terminated {
                self.jump(join_bb);
                any_joined = true;
            }
        }
        if any_joined {
            self.switch_to(join_bb);
        } else {
            self.terminated = true;
        }
    }

    fn emit_invs(&mut self, invs: &[ExprId]) {
        if self.release { return; }
        for &inv in invs {
            let (ok_bb, fail_bb) = (self.new_block(), self.new_block());
            self.lower_cond_branch(inv, ok_bb, fail_bb);
            self.switch_to(fail_bb);
            self.emit(Inst::Trap { code: TRAP_INV });
            self.terminate(Term::Unreachable);
            self.switch_to(ok_bb);
        }
    }

    fn lower_cond_or_bind(&mut self, has_bind: bool, cond: ExprId, t_bb: BlockId, f_bb: BlockId) -> Option<Option<(Val, TyId)>> {
        if !has_bind { self.lower_cond_branch(cond, t_bb, f_bb); return Some(None); }
        let (truthy, bval, bty) = self.lower_cond_with_bind(cond);
        if self.terminated { return None; }
        self.branch(truthy, t_bb, f_bb);
        Some(Some((bval, bty)))
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_loop_body(&mut self, body_bb: BlockId, cont_bb: BlockId, exit_bb: BlockId, invs: &[ExprId], filter: Option<ExprId>, body: &[StmtId], setup: impl FnOnce(&mut Self)) {
        self.switch_to(body_bb);
        let cd = self.cleanups.len();
        self.loops.push(LoopTarget { break_bb: exit_bb, cont_bb, cleanup_depth: cd });
        self.scopes.push(HashMap::new());
        setup(self);
        self.emit_invs(invs);
        if let Some(fl) = filter { let run_bb = self.new_block(); self.lower_cond_branch(fl, run_bb, cont_bb); self.switch_to(run_bb); }
        self.lower_stmts(body);
        self.finish_scope(cd);
        self.jump(cont_bb);
        self.loops.pop();
    }

    pub(super) fn lower_while(&mut self, bind: Option<(&str, Option<TyId>)>, cond: ExprId, invs: &[ExprId], body: &[StmtId]) {
        let (head_bb, body_bb, exit_bb) = (self.new_block(), self.new_block(), self.new_block());
        self.jump(head_bb);
        self.switch_to(head_bb);
        let Some(bound) = self.lower_cond_or_bind(bind.is_some(), cond, body_bb, exit_bb) else { return };
        self.lower_loop_body(body_bb, head_bb, exit_bb, invs, None, body, |s| {
            if let Some((bval, bty)) = bound { s.bind_cond_var(cond, bind, bval, bty); }
        });
        self.switch_to(exit_bb);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn lower_for_range(&mut self, var: &str, hint: Option<TyId>, start: ExprId, end: ExprId, inclusive: bool, invs: &[ExprId], body: &[StmtId]) {
        let var_ty = hint.filter(|&t| self.c.types.is_int(t)).unwrap_or(self.c.types.u64_);
        let (st, et) = (self.c.ty_of(start), self.c.ty_of(end));
        let Some(sv) = self.lower_expr_ok(start).and_then(|v| self.coerce_ok(v, st, var_ty)) else { return };
        let Some(ev) = self.lower_expr_ok(end).and_then(|v| self.coerce_ok(v, et, var_ty)) else { return };

        self.scopes.push(HashMap::new());
        let ivar = self.bind_var_shadow(var, var_ty);
        self.write_var(ivar, sv, var_ty);
        let end_loc = self.copy_local(ev.as_scalar());
        let signed = self.c.types.is_signed(var_ty);
        let cmp = match (inclusive, signed) { (false, true) => MBinOp::LtS, (false, false) => MBinOp::LtU, (true, true) => MBinOp::LeS, (true, false) => MBinOp::LeU };
        let (body_bb, step_bb, exit_bb) = (self.new_block(), self.new_block(), self.new_block());
        let enter = self.bin(cmp, sv.as_scalar(), end_loc);
        self.branch(enter, body_bb, exit_bb);

        self.lower_loop_body(body_bb, step_bb, exit_bb, invs, None, body, |_| {});

        self.switch_to(step_bb);
        let cur_i = self.read_var(ivar).as_scalar();
        if inclusive {
            let inc_bb = self.new_block();
            let done = self.bin(if signed { MBinOp::GeS } else { MBinOp::GeU }, cur_i, end_loc);
            self.branch(done, exit_bb, inc_bb);
            self.switch_to(inc_bb);
        }
        let one = self.const_u64(1);
        let next_i = self.bin(MBinOp::Add, cur_i, one);
        let next_i = self.normalize_scalar(next_i, var_ty);
        self.write_var(ivar, Val::Scalar(next_i), var_ty);
        if inclusive {
            self.jump(body_bb);
        } else {
            let more = self.bin(cmp, next_i, end_loc);
            self.branch(more, body_bb, exit_bb);
        }

        self.scopes.pop();
        self.switch_to(exit_bb);
    }

    pub(super) fn lower_for_iter(&mut self, vars: (Option<&str>, &str, Option<TyId>), iter: ExprId, filter: Option<ExprId>, invs: &[ExprId], body: &[StmtId]) {
        let (idx_var, var, hint) = vars;
        let it = self.c.ty_of(iter);
        let elem_ty = self.c.vec_buf_elem(it).map(|x| x.2)
            .or_else(|| self.c.types.elem_ty(it))
            .or_else(|| hint.filter(|&t| t != self.c.types.error))
            .unwrap_or(self.c.types.u8_);
        let elem_sz = self.c.types.layout(elem_ty).size;
        let (base_ptr, len_loc) = self.lower_slice_parts(iter, it);
        if self.terminated {
            return;
        }
        let z = self.const_u64(0);
        let idx = self.copy_local(z);
        let (head_bb, body_bb) = (self.new_block(), self.new_block());
        let (step_bb, exit_bb) = (self.new_block(), self.new_block());
        self.jump(head_bb);
        self.switch_to(head_bb);
        let cond = self.bin(MBinOp::LtU, idx, len_loc);
        self.branch(cond, body_bb, exit_bb);

        self.lower_loop_body(body_bb, step_bb, exit_bb, invs, filter, body, |s| {
            if let Some(iv) = idx_var && iv != "_" {
                let iloc = s.bind_var_shadow(iv, s.c.types.u64_);
                s.write_var(iloc, Val::Scalar(idx), s.c.types.u64_);
            }
            if var != "_" {
                let eaddr = s.elem_addr(base_ptr, idx, elem_sz);
                let ev = s.read_addr(eaddr, elem_ty);
                let vloc = s.bind_var_shadow(var, elem_ty);
                s.write_var(vloc, ev, elem_ty);
            }
        });

        self.switch_to(step_bb);
        let one = self.const_u64(1);
        let ni = self.bin(MBinOp::Add, idx, one);
        self.emit(Inst::Copy(idx, ni));
        self.jump(head_bb);
        self.switch_to(exit_bb);
    }

    pub(super) fn lower_match(&mut self, scrut_expr: ExprId, arms: &[MatchArm], dest: TailDest) {
        let st0 = self.c.ty_of(scrut_expr);
        let Some(sval0) = self.lower_expr_ok(scrut_expr) else { return };
        let (st, sval) = match *self.c.types.get(st0) {
            Ty::Ptr { inner, .. } if matches!(self.c.types.get(inner), Ty::Enum(_)) => (inner, self.read_addr(sval0.as_scalar(), inner)),
            _ => (st0, sval0),
        };
        let scrut = match *self.c.types.get(st) {
            Ty::Enum(eid) if self.c.types.enums[eid.0 as usize].is_tagged => {
                let addr = sval.as_addr();
                Scrut::Tagged { addr, tag: self.load_scalar(addr, self.c.types.u32_, false), eid }
            }
            Ty::Enum(eid) => Scrut::Scalar(sval.as_scalar(), Some(eid), false),
            Ty::Str | Ty::Bytes | Ty::Slice(_) | Ty::Array { .. } => Scrut::Str(self.val_to_slice_addr(sval, st)),
            _ => Scrut::Scalar(sval.as_scalar(), None, self.c.types.is_signed(st)),
        };
        let join_bb = self.new_block();
        let mut next_bb = self.new_block();
        let (mut had_wild, mut any_joined) = (false, false);
        self.jump(next_bb);

        for (i, arm) in arms.iter().enumerate() {
            let key = (scrut_expr, i);
            self.switch_to(next_bb);
            let (arm_bb, fall_bb) = (self.new_block(), self.new_block());
            had_wild |= matches!(arm.pat, Pattern::Wild);
            self.scopes.push(HashMap::new());
            self.emit_pat_branch(scrut, &arm.pat, arm_bb, fall_bb, key);
            self.switch_to(arm_bb);
            let cd = self.cleanups.len();
            self.bind_tagged_fields(scrut, &arm.pat, key, 0);
            self.activate_payload(key, &arm.pat);
            self.lower_tail(&arm.body, dest);
            self.finish_scope(cd);
            if !self.terminated {
                self.jump(join_bb);
                any_joined = true;
            }
            next_bb = fall_bb;
            if had_wild {
                break;
            }
        }
        self.switch_to(next_bb);
        if had_wild {
            self.terminate(Term::Unreachable);
        } else {
            if let TailDest::Store(rv) = dest {
                self.zero_var(rv);
            }
            self.jump(join_bb);
            any_joined = true;
        }
        if any_joined {
            self.switch_to(join_bb);
        } else {
            self.terminated = true;
        }
    }

    fn bind_tagged_fields(&mut self, scrut: Scrut, pat: &Pattern, key: crate::check::implicit::Arm, alt: usize) {
        let (Scrut::Tagged { addr, eid, .. }, Pattern::Variant { name, binds, .. }) = (scrut, pat) else { return };
        if binds.is_empty() { return; }
        let en = &self.c.types.enums[eid.0 as usize];
        let Some(vidx) = en.variant_index(name) else { return };
        let fields = &en.variants[vidx].fields;
        for (i, bname) in binds.iter().enumerate() {
            if let Some(&(_, fty, foff)) = fields.get(i) {
                if bname == "_" {
                    self.close_ignored(crate::check::implicit::Binding::Ignored(key, alt, i), addr, foff, fty);
                    continue;
                }
                let fa = self.add_imm(addr, foff);
                let fv = self.read_addr(fa, fty);
                let loc = self.bind_var(bname, fty);
                self.write_var(loc, fv, fty);
            }
        }
    }

    fn branch_eq_imm(&mut self, sv: Local, val: u64, hit_bb: BlockId, miss_bb: BlockId) {
        let c = self.const_u64(val);
        let eq = self.bin(MBinOp::Eq, sv, c);
        self.branch(eq, hit_bb, miss_bb);
    }

    fn emit_pat_branch(&mut self, scrut: Scrut, pat: &Pattern, hit_bb: BlockId, miss_bb: BlockId, key: crate::check::implicit::Arm) {
        let scalar = match scrut {
            Scrut::Scalar(v, eid, signed) => Some((v, eid, signed)),
            Scrut::Tagged { tag, eid, .. } => Some((tag, Some(eid), false)),
            Scrut::Str(_) => None,
        };
        match pat {
            Pattern::Wild => self.jump(hit_bb),
            Pattern::Bool(b) => match scalar {
                Some((v, _, _)) if *b => self.branch(v, hit_bb, miss_bb),
                Some((v, _, _)) => self.branch(v, miss_bb, hit_bb),
                None => self.jump(miss_bb),
            },
            Pattern::Int(v) => match scalar {
                Some((sv, _, _)) => self.branch_eq_imm(sv, *v as u64, hit_bb, miss_bb),
                None => self.jump(miss_bb),
            },
            Pattern::Char(ch) => match scalar {
                Some((sv, _, _)) => self.branch_eq_imm(sv, u64::from(*ch), hit_bb, miss_bb),
                None => self.jump(miss_bb),
            },
            Pattern::Range { lo, hi, inclusive } => {
                let Some((sv, _, signed)) = scalar else { self.jump(miss_bb); return };
                let hi_eff = if *inclusive { *hi } else { *hi - 1 };
                let (min_v, max_v) = if signed { (i128::from(i64::MIN), i128::from(i64::MAX)) } else { (0, i128::from(u64::MAX)) };
                if *lo > hi_eff || hi_eff < min_v || *lo > max_v { self.jump(miss_bb); return; }
                let (lo_u, hi_u) = if signed { ((*lo).max(min_v) as i64 as u64, hi_eff.min(max_v) as i64 as u64) } else { ((*lo).max(0) as u64, hi_eff.min(max_v) as u64) };
                let span = hi_u.wrapping_sub(lo_u);
                if span == u64::MAX { self.jump(hit_bb); return; }
                let diff = if lo_u == 0 { sv } else { let lc = self.const_u64(lo_u); self.bin(MBinOp::Sub, sv, lc) };
                let sc = self.const_u64(span);
                let ok = self.bin(MBinOp::LeU, diff, sc);
                self.branch(ok, hit_bb, miss_bb);
            }
            Pattern::Str(bytes) => match scrut {
                Scrut::Str(saddr) => {
                    let lit = self.make_str_lit(bytes);
                    let eq = self.emit_slice_eq(saddr, lit, 1);
                    self.branch(eq, hit_bb, miss_bb);
                }
                _ => self.jump(miss_bb),
            },
            Pattern::Variant { name, dot, .. } => {
                if let Scrut::Str(saddr) = scrut && !*dot && let Some(idx) = self.resolve_pat_str_const(name) {
                    let lit = self.make_str_lit(&self.c.const_strs[idx as usize]);
                    let eq = self.emit_slice_eq(saddr, lit, 1);
                    self.branch(eq, hit_bb, miss_bb);
                } else if let Some((sv, eid, _)) = scalar && let Some(val) = self.resolve_pat_ident(eid, name, *dot) {
                    self.branch_eq_imm(sv, val, hit_bb, miss_bb);
                } else { self.jump(miss_bb); }
            }
            Pattern::Or(ps) if ps.is_empty() => self.jump(miss_bb),
            Pattern::Or(ps) => {
                for (i, p) in ps.iter().enumerate() {
                    let next = if i + 1 == ps.len() { miss_bb } else { self.new_block() };
                    // Load from the matched variant before all alternatives join the same body.
                    let extract = matches!(p, Pattern::Variant { binds, .. } if binds.iter().any(|b| b != "_"));
                    let target = if extract { self.new_block() } else { hit_bb };
                    self.emit_pat_branch(scrut, p, target, next, key);
                    if extract {
                        self.switch_to(target);
                        self.bind_tagged_fields(scrut, p, key, i);
                        self.jump(hit_bb);
                    }
                    if i + 1 < ps.len() { self.switch_to(next); }
                }
            }
        }
    }

    fn find_enum_variant(&self, module: usize, ename: &str, vname: &str) -> Option<u64> {
        self.c.types.enums.iter()
            .find(|e| e.module == module && e.name == ename)
            .and_then(|e| e.variant_index(vname))
            .map(|i| i as u64)
    }

    fn resolve_pat_str_const(&self, name: &str) -> Option<u32> {
        let (ct, v) = if let Some((m, n)) = name.split_once('.') {
            let &(ct, v, _) = self.c.consts.get(&(self.c.lookup_module(self.module, m)?, n.to_string()))?; (ct, v)
        } else if let Some(&(ct, v, _)) = self.c.consts.get(&(self.module, name.to_string())) { (ct, v) }
        else { self.c.lookup_imported_const_entry(self.module, name)? };
        (ct == self.c.types.str_).then_some(v as u32)
    }

    fn resolve_pat_ident(&self, enum_id: Option<EnumId>, name: &str, dot: bool) -> Option<u64> {
        let mut parts = name.split('.');
        let p0 = parts.next()?;
        match (parts.next(), parts.next()) {
            (Some(p1), Some(p2)) => self.find_enum_variant(self.c.lookup_module(self.module, p0)?, p1, p2),
            (Some(p1), None) => {
                if let Some(eid) = enum_id {
                    if let Some(idx) = self.c.types.enums[eid.0 as usize].variant_index(name) { return Some(idx as u64); }
                } else if let Some(v) = self.find_enum_variant(self.module, p0, p1) { return Some(v); }
                let m = self.c.lookup_module(self.module, p0)?;
                self.c.consts.get(&(m, p1.to_string())).map(|x| x.1)
            }
            _ => {
                if let Some(eid) = enum_id && let Some(idx) = self.c.types.enums[eid.0 as usize].variant_index(p0) { return Some(idx as u64); }
                if !dot {
                    if let Some(&(_, v, _)) = self.c.consts.get(&(self.module, p0.to_string())) { return Some(v); }
                    if let Some(v) = self.c.lookup_imported_const(self.module, p0) { return Some(v); }
                }
                self.c.types.enums.iter().filter(|e| e.module == self.module).find_map(|e| e.variant_index(p0)).map(|i| i as u64)
            }
        }
    }

    /// Folds `lo <= x <= hi` (and `lo <= x < hi`) with constant integer/char bounds into `(x - lo) <=u/<u (hi - lo)`.
    pub(super) fn try_fold_range_cmp(&mut self, vals: &[ExprId], ops: &[BinOp]) -> Option<Option<Local>> {
        if vals.len() != 3 { return None; }
        let cmp_op = match ops {
            [BinOp::Le, BinOp::Le] => MBinOp::LeU,
            [BinOp::Le, BinOp::Lt] => MBinOp::LtU,
            _ => return None,
        };
        let lit = |e: &Expr| match *e { Expr::Int(v) => Some(v), Expr::Char(ch) => Some(u64::from(ch)), _ => None };
        let c = self.c;
        let (lo, hi) = (lit(c.program.arena.get_expr(vals[0]).0)?, lit(c.program.arena.get_expr(vals[2]).0)?);
        let (lt, xt, ht) = (c.ty_of(vals[0]), c.ty_of(vals[1]), c.ty_of(vals[2]));
        if !(c.types.is_int(lt) && c.types.is_int(xt) && c.types.is_int(ht)) { return None; }
        let all_unsigned = !c.types.is_signed(lt) && !c.types.is_signed(xt) && !c.types.is_signed(ht);
        if lo > hi || (!all_unsigned && hi > i64::MAX as u64) { return None; }
        let Some(xv) = self.lower_scalar_ok(vals[1]) else { return Some(None) };
        let diff = if lo == 0 { xv } else { let lc = self.const_u64(lo); self.bin(MBinOp::Sub, xv, lc) };
        let span = self.const_u64(hi - lo);
        Some(Some(self.bin(cmp_op, diff, span)))
    }

    pub(super) fn lower_cond_branch(&mut self, expr: ExprId, then_bb: BlockId, else_bb: BlockId) {
        if self.terminated {
            return;
        }
        let c = self.c;
        match c.program.arena.get_expr(expr).0 {
            Expr::Bool(b) => self.jump(if *b { then_bb } else { else_bb }),
            Expr::Binary { op: BinOp::LogAnd, lhs, rhs } => {
                let mid = self.new_block();
                self.lower_cond_branch(*lhs, mid, else_bb);
                self.switch_to(mid);
                self.lower_cond_branch(*rhs, then_bb, else_bb);
            }
            Expr::Binary { op: BinOp::LogOr, lhs, rhs } => {
                let mid = self.new_block();
                self.lower_cond_branch(*lhs, then_bb, mid);
                self.switch_to(mid);
                self.lower_cond_branch(*rhs, then_bb, else_bb);
            }
            Expr::Unary { op: UnOp::Not, inner } => self.lower_cond_branch(*inner, else_bb, then_bb),
            Expr::ChainedCmp { vals, ops } => {
                if vals.is_empty() || ops.is_empty() {
                    self.jump(then_bb);
                    return;
                }
                if let Some(res) = self.try_fold_range_cmp(vals, ops) {
                    if let Some(cond) = res {
                        self.branch(cond, then_bb, else_bb);
                    }
                    return;
                }
                let mut prev_t = c.ty_of(vals[0]);
                let Some(mut prev_v) = self.lower_expr_ok(vals[0]) else { return };
                for (i, (&op, &ve)) in ops.iter().zip(&vals[1..]).enumerate() {
                    let Some(nv) = self.lower_expr_ok(ve) else { return };
                    let nt = c.ty_of(ve);
                    let cmp = self.emit_cmp(op, prev_v, prev_t, nv, nt);
                    let is_last = i + 1 == ops.len();
                    let next_bb = if is_last { then_bb } else { self.new_block() };
                    self.branch(cmp, next_bb, else_bb);
                    if !is_last {
                        self.switch_to(next_bb);
                        (prev_t, prev_v) = (nt, nv);
                    }
                }
            }
            _ => {
                let cond = self.lower_cond(expr);
                if !self.terminated {
                    self.branch(cond, then_bb, else_bb);
                }
            }
        }
    }

    pub(super) fn lower_cond(&mut self, id: ExprId) -> Local {
        self.lower_cond_with_bind(id).0
    }

    pub(super) fn lower_cond_with_bind(&mut self, id: ExprId) -> (Local, Val, TyId) {
        let ct = self.c.ty_of(id);
        let Some(v) = self.lower_expr_ok(id) else {
            return (self.const_u64(0), Val::Void, ct);
        };
        if ct == self.c.types.void || ct == self.c.types.error {
            return (self.const_u64(0), Val::Void, ct);
        }
        if let Ty::Opt(inner) = *self.c.types.get(ct) {
            let addr = v.as_addr();
            let haddr = self.opt_tag_addr(addr, inner);
            let has = self.load_scalar(haddr, self.c.types.u8_, false);
            return (has, self.read_addr(addr, inner), inner);
        }
        let s = v.as_scalar();
        (s, Val::Scalar(s), ct)
    }
}
