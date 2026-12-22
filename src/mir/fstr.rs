use crate::ast::{ExprId, FPart};
use crate::check::FStrMode;
use crate::mir::lower::{Cleanup, Lowerer, Val, VarLoc};
use crate::mir::{Inst, Local, MBinOp};
use crate::types::{FnId, StructId, Ty, TyId};

#[derive(Clone, Copy)]
enum AliasKind {
    None,
    Slice,
    Buf,
}

enum EvalPart<'a> {
    Lit(&'a [u8], FnId),
    Expr {
        pfid: FnId,
        arg: Local,
        spec: u32,
        alias: AliasKind,
    },
}

pub(super) struct PushFStrSpec<'a> {
    pub recv: Option<ExprId>,
    pub buf_sid: StructId,
    pub buf_new: FnId,
    pub push_buf: FnId,
    pub close_fn: FnId,
    pub part_fns: &'a [FnId],
    pub fparts: &'a [FPart],
    pub need_alias_check: bool,
}

fn estimate_fstr_cap(fparts: &[FPart]) -> u64 {
    let mut est: u64 = 0;
    for p in fparts {
        match p {
            FPart::Lit(b) => est = est.saturating_add(b.len() as u64),
            FPart::Expr(_, sp) => {
                est = est.saturating_add(if sp & 0x10000 != 0 { u64::from(sp & 0xff).max(8) } else { 8 });
            }
        }
    }
    est.max(16)
}

impl Lowerer<'_> {
    fn eval_fstr_expr_part(&mut self, eid: ExprId, pfid: FnId, snap_slice: bool) -> Option<(Local, AliasKind)> {
        let et = self.c.ty_of(eid);
        let pt = self.c.fns[pfid.0 as usize].params[0].1;
        if matches!(*self.c.types.get(pt), Ty::Ptr { .. }) {
            let arg = if matches!(*self.c.types.get(et), Ty::Ptr { .. }) {
                self.lower_scalar_ok(eid)?
            } else {
                self.lvalue_ok(eid)?
            };
            Some((arg, AliasKind::Buf))
        } else {
            let v = self.lower_expr_ok(eid)?;
            let cv = self.coerce_ok(v, et, pt)?;
            let is_sl = self.c.types.is_slice_like(et);
            let arg = if self.c.types.is_scalar(pt) {
                cv.as_scalar()
            } else if snap_slice && is_sl {
                let off = self.alloc_slot_ty(pt);
                let tmp = self.stack_addr(off);
                let sz = self.const_u64(self.c.types.layout(pt).size);
                self.emit(Inst::MemCopy { dst: tmp, src: cv.as_addr(), len: sz });
                tmp
            } else {
                cv.as_addr()
            };
            let alias = if is_sl { AliasKind::Slice } else { AliasKind::None };
            Some((arg, alias))
        }
    }

    fn emit_push_evals(&mut self, target: Local, evals: &[EvalPart<'_>]) {
        for ev in evals {
            match *ev {
                EvalPart::Lit(b, pfid) => {
                    if b.is_empty() { continue; }
                    let s = self.make_str_lit(b);
                    self.emit(Inst::Call { dst: None, err: None, func: pfid, args: vec![target, s] });
                }
                EvalPart::Expr { pfid, arg, spec, .. } => {
                    let mut cargs = vec![target, arg];
                    if (spec & 0x10000) != 0 && self.c.fns[pfid.0 as usize].params.len() >= 2 {
                        cargs.push(self.const_u64(u64::from(spec & 0xffff)));
                    }
                    self.emit(Inst::Call { dst: None, err: None, func: pfid, args: cargs });
                }
            }
        }
    }

    pub(super) fn lower_fstr(&mut self, buf_new: FnId, part_fns: &[FnId], fparts: &[FPart], ty: TyId, close_fn: Option<FnId>, mode: FStrMode) -> Option<Val> {
        let ty = if ty == self.c.types.str_ { self.c.fns[buf_new.0 as usize].ret } else { ty };
        let stack_buf = mode == FStrMode::ViewStack;
        let sret = if stack_buf {
            let off = self.alloc_slot(288, 16);
            let base = self.stack_addr(off);
            let scratch = self.add_imm(base, 25);
            let zero = self.const_u64(0);
            let cap = self.const_u64(256);
            self.store_scalar(base, scratch, self.c.types.u64_);
            let la = self.add_imm(base, 8);
            self.store_scalar(la, zero, self.c.types.u64_);
            let ca = self.add_imm(base, 16);
            self.store_scalar(ca, cap, self.c.types.u64_);
            base
        } else {
            self.zero_slot(ty)
        };
        // A surrounding use binding takes ownership only after every interpolation succeeds.
        let base = self.cleanups.len();
        if let Some(method) = close_fn {
            self.cleanups.push(Cleanup::Close {
                var_loc: VarLoc::AddrRef(sret, ty), is_ptr: false, method, flag: None,
                is_guard: mode == FStrMode::ArgGuard, is_stack_buf: stack_buf,
            });
        }
        let result = self.fill_fstr(buf_new, part_fns, fparts, sret, stack_buf);
        if mode == FStrMode::Owned || result.is_none() { self.cleanups.truncate(base); }
        result
    }

    fn fill_fstr(&mut self, buf_new: FnId, part_fns: &[FnId], fparts: &[FPart], sret: Local, stack_buf: bool) -> Option<Val> {
        if !stack_buf {
            let cap = self.const_u64(estimate_fstr_cap(fparts));
            self.emit(Inst::Call { dst: None, err: None, func: buf_new, args: vec![sret, cap] });
        }
        for (p, &pfid) in fparts.iter().zip(part_fns.iter()) {
            let base = self.cleanups.len();
            let mut cargs = vec![sret];
            match p {
                FPart::Lit(b) => {
                    if b.is_empty() { continue; }
                    cargs.push(self.make_str_lit(b));
                }
                FPart::Expr(eid, spec) => {
                    let (arg, _) = self.eval_fstr_expr_part(*eid, pfid, false)?;
                    cargs.push(arg);
                    if (*spec & 0x10000) != 0 && self.c.fns[pfid.0 as usize].params.len() >= 2 {
                        cargs.push(self.const_u64(u64::from(*spec & 0xffff)));
                    }
                }
            }
            self.emit(Inst::Call { dst: None, err: None, func: pfid, args: cargs });
            if self.cleanups.len() > base { self.run_cleanups_from(base, true); }
        }
        Some(Val::Addr(sret))
    }

    pub(super) fn lower_push_fstr(&mut self, spec: PushFStrSpec<'_>) -> Val {
        let recv_ptr = match spec.recv {
            Some(r) => {
                let p = self.lower_recv_ptr(r);
                if self.terminated { return Val::Void; }
                p
            }
            None => self.self_local.unwrap_or_else(|| self.const_u64(0)),
        };
        let mut seen_ref = false;
        let mut ref_before_eff = false;
        for p in spec.fparts {
            if let FPart::Expr(eid, _) = p {
                if seen_ref && self.expr_may_mutate(*eid) {
                    ref_before_eff = true;
                    break;
                }
                let et = self.c.ty_of(*eid);
                let is_ref = self.c.types.is_slice_like(et)
                    || matches!(*self.c.types.get(et), Ty::Struct(s) if s == spec.buf_sid)
                    || matches!(*self.c.types.get(et), Ty::Ptr { inner, .. } if matches!(*self.c.types.get(inner), Ty::Struct(s) if s == spec.buf_sid));
                if is_ref { seen_ref = true; }
            }
        }
        if ref_before_eff {
            let p0 = self.c.fns[spec.push_buf.0 as usize].params[0].1;
            let buf_ty = match *self.c.types.get(p0) { Ty::Ptr { inner, .. } => inner, _ => p0 };
            let Some(tmp) = self.lower_fstr(spec.buf_new, spec.part_fns, spec.fparts, buf_ty, Some(spec.close_fn), FStrMode::Owned) else { return Val::Void };
            let ta = tmp.as_addr();
            self.emit(Inst::Call { dst: None, err: None, func: spec.push_buf, args: vec![recv_ptr, ta] });
            self.emit(Inst::Call { dst: None, err: None, func: spec.close_fn, args: vec![ta] });
            return Val::Void;
        }
        let mut evals = Vec::with_capacity(spec.fparts.len());
        for (p, &pfid) in spec.fparts.iter().zip(spec.part_fns.iter()) {
            match p {
                FPart::Lit(b) => evals.push(EvalPart::Lit(b.as_slice(), pfid)),
                FPart::Expr(eid, fspec) => {
                    let Some((arg, alias)) = self.eval_fstr_expr_part(*eid, pfid, true) else {
                        return Val::Void;
                    };
                    evals.push(EvalPart::Expr { pfid, arg, spec: *fspec, alias });
                }
            }
        }
        if !spec.need_alias_check {
            self.emit_push_evals(recv_ptr, &evals);
            return Val::Void;
        }
        let u64_ = self.c.types.u64_;
        let zero = self.const_u64(0);
        let rptr_addr = self.field_addr(recv_ptr, spec.buf_sid, 0);
        let rptr = self.load_scalar(rptr_addr, u64_, false);
        let rcap_addr = self.field_addr(recv_ptr, spec.buf_sid, 2);
        let rcap = self.load_scalar(rcap_addr, u64_, false);
        let mut aliased: Option<Local> = None;
        for ev in &evals {
            let EvalPart::Expr { arg, alias, .. } = *ev else { continue };
            let cond = match alias {
                AliasKind::None => continue,
                AliasKind::Slice => {
                    let tptr = self.load_scalar(arg, u64_, false);
                    let tlen_addr = self.add_imm(arg, 8);
                    let tlen = self.load_scalar(tlen_addr, u64_, false);
                    let nz = self.bin(MBinOp::Ne, tlen, zero);
                    let diff = self.bin(MBinOp::Sub, tptr, rptr);
                    let in_buf = self.bin(MBinOp::LtU, diff, rcap);
                    self.bin(MBinOp::And, nz, in_buf)
                }
                AliasKind::Buf => {
                    let same = self.bin(MBinOp::Eq, arg, recv_ptr);
                    let tptr_addr = self.field_addr(arg, spec.buf_sid, 0);
                    let tptr = self.load_scalar(tptr_addr, u64_, false);
                    let tlen_addr = self.field_addr(arg, spec.buf_sid, 1);
                    let tlen = self.load_scalar(tlen_addr, u64_, false);
                    let nz = self.bin(MBinOp::Ne, tlen, zero);
                    let diff = self.bin(MBinOp::Sub, tptr, rptr);
                    let in_buf = self.bin(MBinOp::LtU, diff, rcap);
                    let buf_in = self.bin(MBinOp::And, nz, in_buf);
                    self.bin(MBinOp::Or, same, buf_in)
                }
            };
            aliased = Some(match aliased {
                None => cond,
                Some(prev) => self.bin(MBinOp::Or, prev, cond),
            });
        }
        let Some(aliased) = aliased else {
            self.emit_push_evals(recv_ptr, &evals);
            return Val::Void;
        };
        let buf_lay = self.c.types.structs[spec.buf_sid.0 as usize].layout;
        let tmp_slot = self.alloc_slot(buf_lay.size, buf_lay.align);
        let tmp_addr = self.stack_addr(tmp_slot);
        let target_slot = self.alloc_slot(8, 8);
        let target_slot_addr = self.stack_addr(target_slot);
        let (slow_bb, fast_bb, push_bb) = (self.new_block(), self.new_block(), self.new_block());
        self.branch(aliased, slow_bb, fast_bb);

        self.switch_to(slow_bb);
        if buf_lay.size > 0 {
            let sz = self.const_u64(buf_lay.size);
            self.emit(Inst::MemZero { dst: tmp_addr, len: sz });
        }
        let cap = self.const_u64(estimate_fstr_cap(spec.fparts));
        self.emit(Inst::Call { dst: None, err: None, func: spec.buf_new, args: vec![tmp_addr, cap] });
        self.store_scalar(target_slot_addr, tmp_addr, u64_);
        self.jump(push_bb);

        self.switch_to(fast_bb);
        self.store_scalar(target_slot_addr, recv_ptr, u64_);
        self.jump(push_bb);

        self.switch_to(push_bb);
        let target = self.load_scalar(target_slot_addr, u64_, false);
        self.emit_push_evals(target, &evals);
        let (finish_slow_bb, done_bb) = (self.new_block(), self.new_block());
        self.branch(aliased, finish_slow_bb, done_bb);

        self.switch_to(finish_slow_bb);
        self.emit(Inst::Call { dst: None, err: None, func: spec.push_buf, args: vec![recv_ptr, tmp_addr] });
        self.emit(Inst::Call { dst: None, err: None, func: spec.close_fn, args: vec![tmp_addr] });
        self.jump(done_bb);

        self.switch_to(done_bb);
        Val::Void
    }
}
