use crate::ast::{BinOp, CatchArm, Expr, ExprId, UnOp};
use crate::check::ExprRes;
use crate::mir::lower::{Lowerer, TailDest, Val, VarLoc};
use crate::mir::{Inst, Local, MBinOp, MUnOp, TRAP_BOUNDS, Term};
use crate::types::{Layout, StructId, Ty, TyId, hash_err_tag};

impl Lowerer<'_> {
    pub(super) fn field_addr(&mut self, base_ptr: Local, sid: StructId, idx: usize) -> Local {
        self.add_imm(base_ptr, self.c.types.structs[sid.0 as usize].fields[idx].offset)
    }

    fn struct_base_ptr(&mut self, loc: VarLoc) -> Local {
        match loc {
            VarLoc::Reg(r, _) => r,
            other => { let a = self.var_addr(other); if matches!(self.c.types.get(other.ty()), Ty::Ptr { .. }) { self.load_scalar(a, other.ty(), false) } else { a } }
        }
    }

    pub(super) fn lower_lvalue(&mut self, id: ExprId) -> Local {
        let c = self.c;
        if let Some(res) = c.expr_res.get(&id) {
            match res {
                ExprRes::Local(name) => if let Some(loc) = self.lookup_var(name) { return self.var_addr(loc); },
                ExprRes::Capture(idx, false) => return self.capture_ptr(*idx),
                ExprRes::Global(gid) => {
                    let d = self.new_local();
                    self.emit(Inst::GlobalDataAddr(d, c.globals[gid.0 as usize].offset));
                    return d;
                }
                ExprRes::ConstArray(idx) => {
                    let d = self.new_local();
                    self.emit(Inst::GlobalAddr(d, self.ca_offsets[*idx as usize]));
                    return d;
                }
                ExprRes::SelfField(sid, idx) => return self.field_addr(self.self_local.expect("self in method"), *sid, *idx),
                ExprRes::WithField(wn, sid, idx) => {
                    if let Some(loc) = self.lookup_var(wn) {
                        let bp = self.struct_base_ptr(loc);
                        return self.field_addr(bp, *sid, *idx);
                    }
                }
                ExprRes::FieldAccess(sid, idx) => {
                    if let (Expr::Field { base, .. }, _) = c.program.arena.get_expr(id) {
                        let bp = self.lower_recv_ptr(*base);
                        return if self.terminated { self.const_u64(0) } else { self.field_addr(bp, *sid, *idx) };
                    }
                }
                _ => {}
            }
        }
        match c.program.arena.get_expr(id).0 {
            Expr::Deref(inner) => self.lower_scalar_ok(*inner).unwrap_or_else(|| self.const_u64(0)),
            Expr::Index { base, idx, .. } => {
                let bt = c.ty_of(*base);
                let esz = c.types.layout(self.index_elem_ty(bt)).size;
                let (ptr, len) = self.lower_slice_parts(*base, bt);
                let Some(iv) = self.lower_scalar_ok(*idx) else { return self.const_u64(0) };
                self.emit_bounds_check(bt, iv, len);
                self.elem_addr(ptr, iv, esz)
            }
            _ => match self.lower_expr_ok(id) {
                Some(Val::Addr(a)) => a,
                Some(v @ Val::Scalar(_)) => { let ty = c.ty_of(id); let s = self.alloc_slot_ty(ty); let a = self.stack_addr(s); self.store_val(a, v, ty); a }
                _ => self.const_u64(0),
            },
        }
    }

    pub(super) fn lower_recv_ptr(&mut self, recv: ExprId) -> Local {
        if matches!(self.c.types.get(self.c.ty_of(recv)), Ty::Ptr { .. }) { self.lower_scalar_ok(recv).unwrap_or_else(|| self.const_u64(0)) }
        else { self.lower_lvalue(recv) }
    }
    pub(super) fn lower_expr(&mut self, id: ExprId) -> Val { self.lower_expr_fallible(id, false).0 }
    pub(super) fn lower_expr_discard(&mut self, id: ExprId) {
        let _ = self.lower_expr_inner(id, false, true);
    }

    pub(super) fn lower_expr_fallible(&mut self, id: ExprId, catch_err: bool) -> (Val, Option<Local>) {
        self.lower_expr_inner(id, catch_err, false)
    }

    fn lower_expr_inner(&mut self, id: ExprId, catch_err: bool, discard: bool) -> (Val, Option<Local>) {
        if self.terminated { return (Val::Void, None); }
        let c = self.c;
        let ty = c.ty_of(id);
        let e = c.program.arena.get_expr(id).0;
        let base = self.cleanups.len();
        let (mut val, err) = if let Expr::Call { callee, args, .. } = e {
            self.lower_call(id, *callee, args, ty, catch_err || discard)
        } else if let Some(res) = c.expr_res.get(&id) && let Some(val) = self.lower_expr_res(res, e, ty) {
            (val, None)
        } else if let Expr::Catch { inner, arms, propagate } = e {
            self.lower_catch(*inner, arms, *propagate, ty, catch_err, discard)
        } else if let Expr::Try(inner) = e {
            let opt_try = matches!(c.expr_res.get(&id), Some(ExprRes::OptTry));
            let (v, err) = self.lower_expr_inner(*inner, true, discard && !opt_try);
            if !self.terminated && let Some(el) = err {
                let (ok_bb, err_bb) = (self.new_block(), self.new_block());
                self.branch(el, err_bb, ok_bb);
                self.switch_to(err_bb);
                self.emit_return_err(el);
                self.switch_to(ok_bb);
            }
            if !self.terminated && opt_try && let Ty::Opt(inner_ty) = *c.types.get(c.ty_of(*inner)) {
                let src = v.as_addr();
                let haddr = self.opt_tag_addr(src, inner_ty);
                let has = self.load_scalar(haddr, c.types.u8_, false);
                let (ok_bb, none_bb) = (self.new_block(), self.new_block());
                self.branch(has, ok_bb, none_bb);
                self.switch_to(none_bb);
                self.emit_opt_return(None);
                self.switch_to(ok_bb);
                let pv = if discard { Val::Void } else { self.read_addr(src, inner_ty) };
                (pv, None)
            } else {
                (if discard || self.terminated { Val::Void } else { v }, None)
            }
        } else {
            (self.lower_expr_val(e, ty, discard).unwrap_or(Val::Void), None)
        };
        if self.cleanups.len() > base && let Expr::Call { args, .. } = e {
            let receiver = matches!(c.expr_res.get(&id), Some(ExprRes::MethodCall { recv, .. }) if c.drops.implicit.temps.contains_key(recv));
            let views = args.iter().any(|a| c.ty_of(a.value) == c.types.str_ && matches!(c.program.arena.get_expr(a.value).0, Expr::FStr(_)));
            if receiver && !views && !args.iter().any(|a| crate::check::implicit::borrowed_format(&c.program.arena, a.value).is_some()) { self.cleanups.truncate(base + 1); }
            if receiver || views { self.run_cleanups_from(base, true); }
        }
        if matches!(e, Expr::Call { .. } | Expr::StructLit { .. } | Expr::ArrayLit(_)) { self.cleanups.truncate(base); }
        if self.cleanups.len() > base && matches!(e, Expr::Field { .. } | Expr::Index { .. }) {
            val = self.finish_projection(base, val, ty, matches!(e, Expr::Field { .. }));
        }
        if !self.terminated { self.apply_owner_changes(id, val, err); }
        if !discard && !self.terminated && let Some(&vt_idx) = c.expr_iface_box.get(&id) && !c.types.is_opt(ty) {
            match val {
                Val::Scalar(p) => return (self.box_iface(p, vt_idx), err),
                Val::Addr(a) if c.types.struct_id_of(ty).is_some() => return (self.box_iface(a, vt_idx), err),
                _ => {}
            }
        }
        (val, err)
    }

    fn const_int(&mut self, v: u64, ty: TyId) -> Local {
        let l = self.const_u64(v);
        if matches!(self.c.types.get(ty), Ty::Int { bits, .. } if *bits < 64) { self.normalize_scalar(l, ty) } else { l }
    }

    fn lower_expr_res(&mut self, res: &ExprRes, e: &Expr, ty: TyId) -> Option<Val> {
        let c = self.c;
        Some(match res {
            ExprRes::Const(v) => Val::Scalar(self.const_int(*v, ty)),
            ExprRes::TypeSize(v) | ExprRes::TypeAlign(v) => Val::Scalar(self.const_u64(*v)),
            ExprRes::FloatConst(f) => Val::Scalar(self.const_float(*f, ty)),
            ExprRes::ConstStr(i) => Val::Addr(self.make_str_lit(&self.c.const_strs[*i as usize])),
            ExprRes::ConstArray(idx) => { let d = self.new_local(); self.emit(Inst::GlobalAddr(d, self.ca_offsets[*idx as usize])); Val::Addr(d) }
            ExprRes::EnumVal(eid, v) | ExprRes::EnumConstruct(eid, v) => self.lower_enum_construct(*eid, *v, &[]),
            ExprRes::FnVal(fid) | ExprRes::Fn(fid) => {
                let d = self.new_local();
                self.emit(Inst::FnAddr(d, *fid));
                Val::Scalar(d)
            }
            ExprRes::None => self.zero_val(ty),
            ExprRes::Local(name) => self.read_var(self.lookup_var(name)?),
            ExprRes::Global(gid) => {
                let d = self.new_local();
                self.emit(Inst::GlobalDataAddr(d, c.globals[gid.0 as usize].offset));
                self.read_addr(d, ty)
            }
            ExprRes::SelfField(sid, idx) => {
                let a = self.field_addr(self.self_local.expect("self in method"), *sid, *idx);
                self.read_addr(a, ty)
            }
            ExprRes::WithField(wn, sid, idx) => {
                let bp = self.struct_base_ptr(self.lookup_var(wn)?);
                let a = self.field_addr(bp, *sid, *idx);
                self.read_addr(a, ty)
            }
            ExprRes::FieldAccess(sid, idx) => {
                let Expr::Field { base, .. } = *e else { return None };
                let bp = self.lower_recv_ptr(base);
                if self.terminated { return Some(Val::Void); }
                let a = self.field_addr(bp, *sid, *idx);
                self.read_addr(a, ty)
            }
            ExprRes::SliceLen | ExprRes::SlicePtr => {
                let Expr::Field { base, .. } = *e else { return None };
                let (p, l) = self.lower_slice_parts(base, c.ty_of(base));
                if self.terminated { Val::Void } else { Val::Scalar(if matches!(res, ExprRes::SliceLen) { l } else { p }) }
            }
            ExprRes::ExternFn(_) | ExprRes::MethodCall { .. } | ExprRes::PushFStr { .. } | ExprRes::IfaceCall { .. } | ExprRes::Builtin(_) => {
                self.emit(Inst::Trap { code: 0x23 }); self.terminate(Term::Unreachable); Val::Void
            }
            ExprRes::FStr { buf_new, parts, close_fn, pending } => if let Expr::FStr(fparts) = e { return self.lower_fstr(*buf_new, parts, fparts, ty, *close_fn, *pending); } else { return None },
            ExprRes::Closure { thunk, captures } => self.lower_closure(*thunk, captures, ty),
            ExprRes::Capture(idx, is_self) => { let p = self.capture_ptr(*idx); if *is_self { Val::Scalar(p) } else { self.read_addr(p, ty) } }
            ExprRes::OptTry => return None,
        })
    }

    fn alloc_expr_dest(&mut self, ty: TyId, discard: bool) -> (Option<VarLoc>, TailDest) {
        let rv = (!discard && ty != self.c.types.void && ty != self.c.types.error).then(|| self.alloc_var_loc(ty, false));
        (rv, rv.map_or(TailDest::None, TailDest::Store))
    }

    fn lower_expr_val(&mut self, e: &Expr, ty: TyId, discard: bool) -> Option<Val> {
        let c = self.c;
        Some(match e {
            Expr::Int(v) => Val::Scalar(self.const_int(*v, ty)),
            Expr::Float(f) => Val::Scalar(self.const_float(*f, ty)),
            Expr::Bool(b) => Val::Scalar(self.const_u64(u64::from(*b))),
            Expr::Char(ch) => Val::Scalar(self.const_int(u64::from(*ch), ty)),
            Expr::None | Expr::Ident(_) | Expr::DotIdent(_) | Expr::Field { .. } => self.zero_val(ty),
            Expr::Str(bytes) => Val::Addr(self.make_str_lit(bytes)),
            Expr::FStr(_) => self.zero_val(ty),
            Expr::ArrayLit(elems) => self.lower_array_lit(elems, ty)?,
            Expr::Unary { op, inner } => {
                let s = self.lower_scalar_ok(*inner)?;
                let r = match op {
                    UnOp::Neg if ty == c.types.f32_ => self.un(MUnOp::FNeg32, s),
                    UnOp::Neg if ty == c.types.f64_ => self.un(MUnOp::FNeg64, s),
                    UnOp::Neg => { let n = self.un(MUnOp::Neg, s); self.normalize_scalar(n, ty) }
                    UnOp::BitNot => { let n = self.un(MUnOp::BitNot, s); self.normalize_scalar(n, ty) }
                    UnOp::Not => { let z = self.const_u64(0); self.bin(MBinOp::Eq, s, z) }
                };
                Val::Scalar(r)
            }
            Expr::Binary { op, lhs, rhs } => self.lower_binary(*op, *lhs, *rhs, ty)?,
            Expr::ChainedCmp { vals, ops } => self.lower_chained_cmp(vals, ops)?,
            Expr::InList { val, items } => self.lower_in_list(*val, items)?,
            Expr::Index { base, idx, checked } => self.lower_index(*base, *idx, *checked, ty)?,
            Expr::Slice { base, start, end } => self.lower_slice(*base, *start, *end)?,
            Expr::Cast { inner, .. } => {
                let iv = self.lower_expr_ok(*inner)?;
                self.coerce_ok(iv, c.ty_of(*inner), ty)?
            }
            Expr::StructLit { fields, .. } => {
                let dst = self.zero_slot(ty);
                if let Ty::Struct(sid) = *c.types.get(ty) {
                    let sfields = &c.types.structs[sid.0 as usize].fields;
                    for (i, lf) in fields.iter().enumerate() {
                        let fidx = match &lf.name {
                            Some(n) => sfields.iter().position(|f| f.name == *n),
                            None => (i < sfields.len()).then_some(i),
                        };
                        let v = self.lower_expr_ok(lf.value)?;
                        if let Some(fi) = fidx {
                            let fty = sfields[fi].ty;
                            let cv = self.coerce_ok(v, c.ty_of(lf.value), fty)?;
                            let fa = self.field_addr(dst, sid, fi);
                            self.store_val(fa, cv, fty);
                        }
                    }
                }
                Val::Addr(dst)
            }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                let (rv, dest) = self.alloc_expr_dest(ty, discard);
                self.lower_if(cond_bind.as_deref().map(|n| (n, None)), *cond, then_body, elifs, else_body, dest);
                if self.terminated { return None; }
                rv.map_or(Val::Void, |r| self.read_var(r))
            }
            Expr::MatchExpr { scrut, arms } => {
                let (rv, dest) = self.alloc_expr_dest(ty, discard);
                self.lower_match(*scrut, arms, dest);
                if self.terminated { return None; }
                rv.map_or(Val::Void, |r| self.read_var(r))
            }
            Expr::Trust { body, .. } => {
                let (rv, dest) = self.alloc_expr_dest(ty, discard);
                self.lower_tail(body, dest);
                if self.terminated { return None; }
                rv.map_or(Val::Void, |r| self.read_var(r))
            }
            Expr::Try(_) => unreachable!("Expr::Try handled in lower_expr_inner"),
            Expr::Coalesce { lhs, rhs } => {
                let (truthy, bval, bty) = self.lower_cond_with_bind(*lhs);
                if self.terminated { return None; }
                let (result, _) = self.alloc_expr_dest(ty, discard);
                let (none_bb, join_bb) = (self.new_block(), self.new_block());
                if let Some(rv) = result {
                    let some_bb = self.new_block();
                    self.branch(truthy, some_bb, none_bb);
                    self.switch_to(some_bb);
                    self.write_var(rv, bval, bty);
                    self.jump(join_bb);
                } else { self.branch(truthy, join_bb, none_bb); }
                self.switch_to(none_bb);
                if let Some(rv) = result {
                    if let Some(v) = self.lower_expr_ok(*rhs) { self.write_var(rv, v, c.ty_of(*rhs)); }
                } else { self.lower_expr_discard(*rhs); }
                self.jump(join_bb);
                self.switch_to(join_bb);
                result.map_or(Val::Void, |r| self.read_var(r))
            }
            Expr::AddrOf(inner) => Val::Scalar(self.lvalue_ok(*inner)?),
            Expr::Deref(inner) => {
                let ptr = self.lower_scalar_ok(*inner)?;
                self.read_addr(ptr, ty)
            }
            Expr::GenericRef { .. } | Expr::Lambda { .. } => return None,
            Expr::Call { .. } | Expr::Catch { .. } => unreachable!(),
        })
    }

    fn lower_array_lit(&mut self, elems: &[ExprId], ty: TyId) -> Option<Val> {
        let et = self.c.types.elem_ty(ty).unwrap_or(self.c.types.u64_);
        let elay = self.c.types.layout(et);
        let is_slice = self.c.types.is_slice_like(ty);
        let dst = if is_slice {
            self.zero_slot_layout(Layout { size: elay.size.saturating_mul(elems.len() as u64), align: elay.align.max(1) })
        } else {
            self.zero_slot(ty)
        };
        for (i, &el) in elems.iter().enumerate() {
            let v = self.lower_expr_ok(el)?;
            let cv = self.coerce_ok(v, self.c.ty_of(el), et)?;
            let ea = self.add_imm(dst, (i as u64) * elay.size);
            self.store_val(ea, cv, et);
        }
        Some(if is_slice {
            let len = self.const_u64(elems.len() as u64);
            Val::Addr(self.make_slice(dst, len))
        } else {
            Val::Addr(dst)
        })
    }

    fn lower_index(&mut self, base: ExprId, idx: ExprId, checked: bool, ty: TyId) -> Option<Val> {
        let bt = self.c.ty_of(base);
        let et = self.index_elem_ty(bt);
        let esz = self.c.types.layout(et).size;
        let (ptr, len) = self.lower_slice_parts(base, bt);
        let iv = self.lower_scalar_ok(idx)?;
        if checked {
            let dst = self.zero_slot(ty);
            let ok = self.bin(MBinOp::LtU, iv, len);
            let (ok_bb, done_bb) = (self.new_block(), self.new_block());
            self.branch(ok, ok_bb, done_bb);
            self.switch_to(ok_bb);
            let ea = self.elem_addr(ptr, iv, esz);
            let ev = self.read_addr(ea, et);
            self.write_opt_some(dst, ev, et);
            self.jump(done_bb);
            self.switch_to(done_bb);
            Some(Val::Addr(dst))
        } else {
            self.emit_bounds_check(bt, iv, len);
            let ea = self.elem_addr(ptr, iv, esz);
            Some(self.read_addr(ea, et))
        }
    }

    fn lower_slice(&mut self, base: ExprId, start: Option<ExprId>, end: Option<ExprId>) -> Option<Val> {
        let bt = self.c.ty_of(base);
        let esz = self.c.types.layout(self.index_elem_ty(bt)).size;
        let sv = match start { Some(s) => self.lower_scalar_ok(s)?, None => self.const_u64(0) };
        let ev_opt = match end { Some(en) => Some(self.lower_scalar_ok(en)?), None => None };
        let (ptr, len) = self.lower_slice_parts(base, bt);
        if self.terminated { return None; }
        let ev = ev_opt.unwrap_or(len);
        if !self.unchecked {
            let bad_ord = self.bin(MBinOp::GtU, sv, ev);
            self.emit_trap_if(bad_ord, TRAP_BOUNDS, true);
            if self.is_bounded_index(bt) {
                let bad_end = self.bin(MBinOp::GtU, ev, len);
                self.emit_trap_if(bad_end, TRAP_BOUNDS, true);
            }
        }
        let nptr = self.elem_addr(ptr, sv, esz);
        let nlen = self.bin(MBinOp::Sub, ev, sv);
        Some(Val::Addr(self.make_slice(nptr, nlen)))
    }

    fn lower_chained_cmp(&mut self, vals: &[ExprId], ops: &[BinOp]) -> Option<Val> {
        if let Some(res) = self.try_fold_range_cmp(vals, ops) {
            return res.map(Val::Scalar);
        }
        if vals.is_empty() { return Some(Val::Scalar(self.const_u64(1))); }
        let mut prev_t = self.c.ty_of(vals[0]);
        let mut prev_v = self.lower_expr_ok(vals[0])?;
        let (one, zero) = (self.const_u64(1), self.const_u64(0));
        let res = self.copy_local(one);
        let (fail_bb, done_bb) = (self.new_block(), self.new_block());
        let mut branched = false;
        for (&op, &ve) in ops.iter().zip(&vals[1..]) {
            let Some(nv) = self.lower_expr_ok(ve) else { break };
            let nt = self.c.ty_of(ve);
            let cmp = self.emit_cmp(op, prev_v, prev_t, nv, nt);
            let next_bb = self.new_block();
            self.branch(cmp, next_bb, fail_bb);
            branched = true;
            self.switch_to(next_bb);
            (prev_t, prev_v) = (nt, nv);
        }
        if self.terminated && !branched { return None; }
        self.jump(done_bb);
        self.switch_to(fail_bb);
        self.emit(Inst::Copy(res, zero));
        self.jump(done_bb);
        self.switch_to(done_bb);
        Some(Val::Scalar(res))
    }

    fn lower_in_list(&mut self, val: ExprId, items: &[ExprId]) -> Option<Val> {
        let (vt, vv) = (self.c.ty_of(val), self.lower_expr_ok(val)?);
        let (zero, one) = (self.const_u64(0), self.const_u64(1));
        let res = self.copy_local(zero);
        let (hit_bb, done_bb) = (self.new_block(), self.new_block());
        let mut branched = false;
        for &it in items {
            let Some(iv) = self.lower_expr_ok(it) else { break };
            let eq = self.emit_cmp(BinOp::Eq, vv, vt, iv, self.c.ty_of(it));
            let next_bb = self.new_block();
            self.branch(eq, hit_bb, next_bb);
            branched = true;
            self.switch_to(next_bb);
        }
        if self.terminated && !branched { return None; }
        self.jump(done_bb);
        self.switch_to(hit_bb);
        self.emit(Inst::Copy(res, one));
        self.jump(done_bb);
        self.switch_to(done_bb);
        Some(Val::Scalar(res))
    }

    fn lower_catch(&mut self, inner: ExprId, arms: &[CatchArm], propagate: bool, ty: TyId, catch_err: bool, discard: bool) -> (Val, Option<Local>) {
        let (iv, err_opt) = self.lower_expr_inner(inner, true, discard);
        if self.terminated { return (Val::Void, None); }
        let Some(el) = err_opt else { return (iv, None) };
        let (res_var, dest) = self.alloc_expr_dest(ty, discard);
        let has_wild = arms.iter().any(|a| a.tag.is_none());
        let out_err = (!has_wild && !propagate && catch_err).then(|| {
            let z = self.const_u64(0);
            self.copy_local(z)
        });
        let (ok_bb, err_bb, join_bb) = (self.new_block(), self.new_block(), self.new_block());
        self.branch(el, err_bb, ok_bb);
        self.switch_to(ok_bb);
        if let Some(rv) = res_var { self.write_var(rv, iv, self.c.ty_of(inner)); }
        self.jump(join_bb);

        let mut cur_err = err_bb;
        for arm in arms {
            self.switch_to(cur_err);
            let (arm_bb, next_bb) = (self.new_block(), self.new_block());
            if let Some(tag) = &arm.tag {
                let tc = self.const_u64(u64::from(hash_err_tag(tag)));
                let eq = self.bin(MBinOp::Eq, el, tc);
                self.branch(eq, arm_bb, next_bb);
            } else {
                self.jump(arm_bb);
            }
            self.switch_to(arm_bb);
            self.lower_tail(&arm.body, dest);
            self.jump(join_bb);
            cur_err = next_bb;
            if arm.tag.is_none() { break; }
        }
        self.switch_to(cur_err);
        if has_wild {
            self.terminate(Term::Unreachable);
        } else if let Some(oe) = out_err {
            self.emit(Inst::Copy(oe, el));
            if let Some(rv) = res_var { self.zero_var(rv); }
            self.jump(join_bb);
        } else {
            self.emit_return_err(el);
        }
        self.switch_to(join_bb);
        (res_var.map_or(Val::Void, |rv| self.read_var(rv)), out_err)
    }

    fn lower_binary(&mut self, op: BinOp, lhs: ExprId, rhs: ExprId, out_ty: TyId) -> Option<Val> {
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) {
            let res = self.new_local();
            let lc = self.lower_cond(lhs);
            if self.terminated { return None; }
            let (z, o) = (self.const_u64(0), self.const_u64(1));
            let (rhs_bb, short_bb, join_bb) = (self.new_block(), self.new_block(), self.new_block());
            let (t, f) = if op == BinOp::LogAnd { (rhs_bb, short_bb) } else { (short_bb, rhs_bb) };
            self.branch(lc, t, f);
            self.switch_to(short_bb);
            self.emit(Inst::Copy(res, if op == BinOp::LogAnd { z } else { o }));
            self.jump(join_bb);
            self.switch_to(rhs_bb);
            let rc = self.lower_cond(rhs);
            if !self.terminated { let b = self.bin(MBinOp::Ne, rc, z); self.emit(Inst::Copy(res, b)); self.jump(join_bb); }
            self.switch_to(join_bb);
            return Some(Val::Scalar(res));
        }
        let (lt, rt) = (self.c.ty_of(lhs), self.c.ty_of(rhs));
        if op.is_cmp() && let Ty::Opt(t) = *self.c.types.get(lt) { return self.lower_presence(op, lhs, rhs, t); }
        let (lv, rv) = (self.lower_expr_ok(lhs)?, self.lower_expr_ok(rhs)?);
        if op.is_cmp() { return Some(Val::Scalar(self.emit_cmp(op, lv, lt, rv, rt))); }
        let ls = self.coerce_ok(lv, lt, out_ty)?.as_scalar();
        let rs = self.coerce_ok(rv, rt, out_ty)?.as_scalar();
        let r = self.emit_arith_op(op, ls, rs, rhs, out_ty);
        Some(Val::Scalar(self.normalize_scalar(r, out_ty)))
    }
}
