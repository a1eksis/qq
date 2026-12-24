use crate::ast::{Expr, ExprId, GuardAction, Stmt, StmtId};
use crate::check::{Checked, FnSig};
use crate::mir::{BasicBlock, BlockId, ExternFn, ExternTy, Inst, Local, MirFn, MirProgram, TRAP_REQ, Term, fn_is_fallible, fn_uses_sret};
use crate::span::Span;
use crate::types::{Effects, ErrSet, FnId, MAX_TYPE_BYTES, StructId, Ty, TyId, TypeArena, align_up};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy)]
pub(super) enum Val {
    Void,
    Scalar(Local),
    Addr(Local),
}

impl Val {
    pub(super) fn as_scalar(self) -> Local {
        match self {
            Self::Scalar(l) | Self::Addr(l) => l,
            Self::Void => panic!("expected scalar MIR value, got Void"),
        }
    }

    pub(super) fn as_addr(self) -> Local {
        match self {
            Self::Addr(l) | Self::Scalar(l) => l,
            Self::Void => panic!("expected address MIR value, got Void"),
        }
    }

    pub(super) fn as_arg(self, is_scalar: bool) -> Local {
        if is_scalar { self.as_scalar() } else { self.as_addr() }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum VarLoc {
    Reg(Local, TyId),
    Slot(u32, TyId),
    AddrRef(Local, TyId),
}

impl VarLoc {
    pub(super) fn ty(self) -> TyId {
        match self {
            Self::Reg(_, t) | Self::Slot(_, t) | Self::AddrRef(_, t) => t,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum Cleanup {
    Defer(StmtId, usize),
    Close { var_loc: VarLoc, is_ptr: bool, method: FnId, flag: Option<Local>, is_guard: bool, is_stack_buf: bool },
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LoopTarget {
    pub(super) break_bb: BlockId,
    pub(super) cont_bb: BlockId,
    pub(super) break_depth: usize,
    pub(super) cont_depth: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum TailDest {
    None,
    Return(TyId),
    Store(VarLoc),
}

#[derive(Default)]
pub(super) struct RodataPool {
    pub(super) bytes: Vec<u8>,
    map: HashMap<Vec<u8>, u32>,
}

impl RodataPool {
    pub(super) fn intern(&mut self, data: &[u8]) -> u32 {
        if let Some(&off) = self.map.get(data) {
            return off;
        }
        let off = self.bytes.len() as u32;
        self.bytes.extend_from_slice(data);
        self.bytes.push(0);
        self.map.insert(data.to_vec(), off);
        off
    }

    pub(super) fn intern_aligned(&mut self, data: &[u8], align: u32) -> u32 {
        let a = (align.max(1) as usize).min(16);
        while !self.bytes.len().is_multiple_of(a) {
            self.bytes.push(0);
        }
        let off = self.bytes.len() as u32;
        self.bytes.extend_from_slice(data);
        off
    }
}

pub(super) struct Lowerer<'a> {
    pub(super) c: &'a Checked,
    pub(super) sig: &'a FnSig,
    pub(super) module: usize,
    pub(super) ens: &'a [ExprId],
    pub(super) vt_offsets: &'a [u32],
    pub(super) ca_offsets: &'a [u32],
    pub(super) rodata: &'a mut RodataPool,
    pub(super) release: bool,
    pub(super) unchecked: bool,
    pub(super) locals: u32,
    pub(super) frame_size: u32,
    pub(super) frame_overflow: bool,
    pub(super) blocks: Vec<BasicBlock>,
    pub(super) cur: BlockId,
    pub(super) terminated: bool,
    pub(super) params: Vec<Local>,
    pub(super) sret_local: Option<Local>,
    none_exit: Option<BlockId>,
    pub(super) self_local: Option<Local>,
    pub(super) addr_taken: HashSet<String>,
    pub(super) scopes: Vec<HashMap<String, VarLoc>>,
    pub(super) cleanups: Vec<Cleanup>,
    pub(super) drop_flags: HashMap<usize, Local>,
    pub(super) pending_cleanups: Vec<Cleanup>,
    pub(super) in_cleanup: bool,
    pub(super) cleanup_base: usize,
    pub(super) cleanup_end: usize,
    pub(super) loops: Vec<LoopTarget>,
    pub(super) fallible: bool,
}

struct LowerCtx<'a> {
    c: &'a Checked,
    vt_offsets: &'a [u32],
    ca_offsets: &'a [u32],
    release: bool,
    unchecked: bool,
}

impl<'a> Lowerer<'a> {
    fn new(ctx: &LowerCtx<'a>, sig: &'a FnSig, ens: &'a [ExprId], rodata: &'a mut RodataPool, addr_taken: HashSet<String>) -> Self {
        Self {
            c: ctx.c, sig, module: sig.module, ens, vt_offsets: ctx.vt_offsets, ca_offsets: ctx.ca_offsets, rodata, release: ctx.release, unchecked: ctx.unchecked,
            locals: 0, frame_size: 0, frame_overflow: false,
            blocks: vec![BasicBlock { id: BlockId(0), insts: Vec::new(), term: Term::Unreachable }],
            cur: BlockId(0), terminated: false, params: Vec::new(), sret_local: None, none_exit: None, self_local: None,
            drop_flags: HashMap::new(),
            addr_taken, scopes: vec![HashMap::new()], cleanups: Vec::new(), pending_cleanups: Vec::new(),
            in_cleanup: false, cleanup_base: 0, cleanup_end: 0, loops: Vec::new(), fallible: fn_is_fallible(sig),
        }
    }

    pub(super) fn emit_opt_return(&mut self, value: Option<Val>) {
        let dst = self.sret_local.expect("optional return slot");
        let inner = self.c.types.unwrap_opt(self.sig.ret).expect("optional return type");
        // Share absent returns only when no postcondition or pending cleanup can run.
        if value.is_none() && self.cleanups.is_empty() && !self.in_cleanup && (self.release || self.ens.is_empty()) {
            if let Some(bb) = self.none_exit { self.jump(bb); return; }
            let bb = self.new_block();
            self.none_exit = Some(bb);
            self.jump(bb);
            self.switch_to(bb);
        }
        if self.c.types.is_scalar(inner) && self.scalar_bytes(inner) == 8 {
            // Zero the full tag word including padding, and the payload only when absent.
            let zero = self.const_u64(0);
            let tag = self.opt_tag_addr(dst, inner);
            self.store_scalar(tag, zero, self.c.types.u64_);
            if value.is_none() { self.store_scalar(dst, zero, self.c.types.u64_); }
        } else {
            self.zero_var(VarLoc::AddrRef(dst, self.sig.ret));
        }
        if let Some(v) = value { self.write_opt_some(dst, v, inner); }
        self.emit_return_ok(Some(Val::Addr(dst)));
    }

    fn push_param(&mut self) -> Local {
        let p = self.new_local();
        self.params.push(p);
        p
    }

    fn bind_param(&mut self, name: &str, p: Local, ty: TyId) {
        let loc = if self.c.types.is_scalar(ty) {
            if self.addr_taken.contains(name) {
                let slot = self.alloc_slot_ty(ty);
                let a = self.stack_addr(slot);
                self.store_scalar(a, p, ty);
                VarLoc::Slot(slot, ty)
            } else {
                VarLoc::Reg(p, ty)
            }
        } else {
            let slot = self.alloc_slot_ty(ty);
            let dst = self.stack_addr(slot);
            let sz = self.c.types.layout(ty).size;
            if sz > 0 {
                let lc = self.const_u64(sz);
                self.emit(Inst::MemCopy { dst, src: p, len: lc });
            }
            VarLoc::Slot(slot, ty)
        };
        self.scopes[0].insert(name.to_string(), loc);
    }

    fn finish_fn(self, name: String, returns_val: bool) -> Result<MirFn, String> {
        let fs = align_up(u64::from(self.frame_size), 16);
        if self.frame_overflow || fs > MAX_TYPE_BYTES {
            return Err(format!("function '{name}' stack frame exceeds 1 GiB"));
        }
        let is_std_capture = crate::backend::c11::is_std_os_capture_sig(self.c, self.sig);
        Ok(MirFn {
            id: self.sig.id, name, params: self.params, fallible: self.fallible,
            returns_val, has_sret: self.sret_local.is_some(), is_std_capture, sret_size: if self.sret_local.is_some() { self.c.types.layout(self.sig.ret).size as u32 } else { 0 }, frame_size: fs as u32, locals: self.locals, blocks: self.blocks,
        })
    }
}

pub fn lower(checked: &Checked, release: bool) -> MirProgram {
    lower_opts(checked, release, false)
}

pub fn lower_opts(checked: &Checked, release: bool, unchecked: bool) -> MirProgram {
    try_lower_opts(checked, release, unchecked).unwrap_or_else(|e| panic!("mir::lower_opts: {e}"))
}

pub fn try_lower_opts(checked: &Checked, release: bool, unchecked: bool) -> Result<MirProgram, String> {
    let mut vt_offsets = Vec::with_capacity(checked.vtables.len());
    let mut globals_size = checked.globals_size;
    if u64::from(globals_size) > i32::MAX as u64 { return Err("globals exceed 2 GiB".into()); }
    if !checked.vtables.is_empty() {
        let mut off = align_up(u64::from(globals_size), 8);
        for (_, _, methods) in &checked.vtables {
            if off > i32::MAX as u64 { return Err("vtable section exceeds 2 GiB".into()); }
            vt_offsets.push(off as u32);
            let sz = (methods.len() as u64).checked_mul(8).ok_or_else(|| "vtable overflow".to_string())?;
            off = off.checked_add(sz).ok_or_else(|| "vtable section overflow".to_string())?;
        }
        let end = align_up(off, 16);
        if end > i32::MAX as u64 { return Err("globals+vtables exceed 2 GiB".into()); }
        globals_size = end as u32;
    }
    let mut rodata = RodataPool::default();
    let ca_offsets: Vec<u32> = checked.const_arrays.iter().map(|ca| rodata.intern_aligned(&ca.bytes, ca.align)).collect();
    let ctx = LowerCtx { c: checked, vt_offsets: &vt_offsets, ca_offsets: &ca_offsets, release, unchecked };
    let mut fns = Vec::with_capacity(checked.fns.len() + 1);
    let mut main_fn = None;
    let mut tests = Vec::new();
    for (fid, _, reqs, ens, body) in &checked.fn_bodies {
        let sig = &checked.fns[fid.0 as usize];
        if sig.is_test { tests.push((sig.name.clone(), *fid)); }
        else if sig.recv.is_none() && sig.recv_enum.is_none() && sig.name == "main" && (main_fn.is_none() || sig.module == 0) {
            main_fn = Some(*fid);
        }
        fns.push(lower_fn(&ctx, sig, reqs, ens, body, &mut rodata)?);
    }
    fns.sort_by_key(|f| f.id.0);

    let need_init = checked.globals.iter().any(|g| g.init.is_some()) || !checked.vtables.is_empty();
    let init_fn = if need_init {
        let id = FnId(fns.len() as u32);
        fns.push(lower_init_fn(&ctx, id, &mut rodata)?);
        Some(id)
    } else { None };

    let extern_ty = |id| match *checked.types.get(id) {
        Ty::Void => ExternTy::Void,
        Ty::Bool => ExternTy::Bool,
        Ty::Int { bits, signed } => ExternTy::Int { bits, signed },
        Ty::Float { bits: 32 } => ExternTy::F32,
        Ty::Float { .. } => ExternTy::F64,
        Ty::Enum(_) if checked.types.is_scalar(id) => ExternTy::Int { bits: 32, signed: false },
        Ty::Ptr { is_const, .. } => ExternTy::Ptr { is_const },
        // Aggregate addresses and qq function pointers retain their word ABI.
        _ => ExternTy::Int { bits: 64, signed: false },
    };
    let externs = checked
        .externs
        .iter()
        .map(|e| ExternFn {
            id: e.id,
            link_name: e.link_name.clone(),
            params: e.params.iter().map(|p| extern_ty(p.1)).collect(),
            ret: extern_ty(e.ret),
        })
        .collect();

    let mut addr_taken_fns: Vec<FnId> = fns
        .iter()
        .flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts))
        .filter_map(|i| match *i {
            Inst::FnAddr(_, fid) => Some(fid),
            _ => None,
        })
        .collect();
    addr_taken_fns.sort_by_key(|f| f.0);
    addr_taken_fns.dedup();

    if rodata.bytes.is_empty() {
        rodata.bytes.push(0);
    }
    Ok(MirProgram {
        fns,
        externs,
        rodata: rodata.bytes,
        globals_size,
        init_fn,
        addr_taken_fns,
        err_tags: checked.types.err_tags.clone(),
        main_fn,
        main_errors: main_fn.into_iter().flat_map(|id| &checked.fns[id.0 as usize].errs)
            .map(|tag| crate::types::hash_err_tag(tag)).collect(),
        tests,
    })
}

fn lower_init_fn(ctx: &LowerCtx<'_>, id: FnId, rodata: &mut RodataPool) -> Result<MirFn, String> {
    let checked = ctx.c;
    let sig = FnSig {
        id, module: 0, recv: None, recv_enum: None, name: "__qq_init".into(), params: Vec::new(), defaults: Vec::new(),
        ret: checked.types.void, ret_inferred: false, fallible: false, errs_explicit: None,
        errs: ErrSet::new(), declared_effects: Effects::EMPTY, inferred_effects: Effects::EMPTY,
        is_test: false, is_private: false, is_mono: false, has_trust: false, has_arena_trust: false, trust_blocks: 0, sole_write: false, doc: String::new(), span: Span::default(),
    };
    let mut addr_taken = HashSet::new();
    for init in checked.globals.iter().filter_map(|g| g.init) { collect_expr_addr(checked, init, &mut addr_taken); }
    let mut l = Lowerer::new(ctx, &sig, &[], rodata, addr_taken);
    for (vi, (_, _, methods)) in checked.vtables.iter().enumerate() {
        let base = ctx.vt_offsets[vi];
        for (mi, &fid) in methods.iter().enumerate() {
            let (fp, slot) = (l.new_local(), l.new_local());
            l.emit(Inst::FnAddr(fp, fid));
            let slot_off = u64::from(base).checked_add((mi as u64).saturating_mul(8)).filter(|&v| v <= i32::MAX as u64).ok_or_else(|| "vtable slot overflow".to_string())? as u32;
            l.emit(Inst::GlobalDataAddr(slot, slot_off));
            l.store_scalar(slot, fp, checked.types.u64_);
        }
    }
    for g in &checked.globals {
        let Some(init) = g.init else { continue };
        l.module = g.module;
        let it = checked.ty_of(init);
        let Some(val) = l.lower_expr_ok(init).and_then(|v| l.coerce_ok(v, it, g.ty)) else { break };
        let addr = l.new_local();
        l.emit(Inst::GlobalDataAddr(addr, g.offset));
        l.store_val(addr, val, g.ty);
    }
    l.terminate(Term::Return { val: None, err: None });
    l.finish_fn("__qq_init".into(), false)
}

fn find_ptr_to_struct(types: &TypeArena, sid: StructId) -> TyId {
    types
        .tys
        .iter()
        .enumerate()
        .find_map(|(i, t)| matches!(*t, Ty::Ptr { inner, .. } if *types.get(inner) == Ty::Struct(sid)).then_some(TyId(i as u32)))
        .unwrap_or(types.u64_)
}

fn lower_fn(ctx: &LowerCtx<'_>, sig: &FnSig, reqs: &[ExprId], ens: &[ExprId], body: &[StmtId], rodata: &mut RodataPool) -> Result<MirFn, String> {
    let checked = ctx.c;
    let mut addr_taken = HashSet::new();
    for &e in reqs.iter().chain(ens) { collect_expr_addr(checked, e, &mut addr_taken); }
    collect_addr_taken(checked, body, &mut addr_taken);

    let mut l = Lowerer::new(ctx, sig, ens, rodata, addr_taken);
    if let Some(&ty) = checked.drops.helpers.get(&sig.id) {
        let ptr = l.push_param();
        l.lower_destructor(ptr, ty);
        l.terminate(Term::Return { val: None, err: None });
        return l.finish_fn(sig.name.clone(), false);
    }
    if fn_uses_sret(&checked.types, sig) {
        l.sret_local = Some(l.push_param());
    }
    if let Some(sid) = sig.recv {
        let p = l.push_param(); l.self_local = Some(p);
        l.bind_param("self", p, find_ptr_to_struct(&checked.types, sid));
    } else if let Some(eid) = sig.recv_enum {
        let p = l.push_param(); l.self_local = Some(p);
        let pty = checked.types.tys.iter().enumerate().find_map(|(i, t)| matches!(*t, Ty::Ptr { inner, .. } if *checked.types.get(inner) == Ty::Enum(eid)).then_some(TyId(i as u32))).unwrap_or(checked.types.u64_);
        l.bind_param("self", p, pty);
    }
    for (i, (pname, pty, _)) in sig.params.iter().enumerate() {
        let p = l.push_param();
        l.bind_param(pname, p, *pty);
        l.bind_drop(crate::check::implicit::Binding::Param(sig.id, i), l.lookup_var(pname).unwrap());
    }
    if !(l.release && l.unchecked) {
        for &r in reqs {
            let cond = l.lower_cond(r);
            if l.terminated {
                break;
            }
            l.emit_trap_if_zero(cond, TRAP_REQ);
        }
    }

    let want_ret = sig.ret != checked.types.void;
    if !l.terminated {
        if want_ret {
            l.lower_tail(body, TailDest::Return(sig.ret));
        } else {
            l.lower_stmts(body);
        }
    }
    if !l.terminated {
        let z = want_ret.then(|| l.zero_val(sig.ret));
        l.emit_return_ok(z);
    }

    let name = if sig.is_test {
        format!("test_{}", sig.name)
    } else if let Some(sid) = sig.recv {
        format!("{}_{}", checked.types.structs[sid.0 as usize].name, sig.name)
    } else if let Some(eid) = sig.recv_enum {
        format!("{}_{}", checked.types.enums[eid.0 as usize].name, sig.name)
    } else {
        format!("{}_{}", checked.program.modules[sig.module].name, sig.name)
    };
    l.finish_fn(name, want_ret && !fn_uses_sret(&checked.types, sig))
}

fn collect_addr_taken(c: &Checked, stmts: &[StmtId], out: &mut HashSet<String>) {
    let arena = &c.program.arena;
    for &sid in stmts {
        match arena.get_stmt(sid).0 {
            Stmt::Assign { target, value, .. } => { collect_expr_addr(c, *target, out); collect_expr_addr(c, *value, out); }
            Stmt::IncDec { target, .. } => collect_expr_addr(c, *target, out),
            Stmt::DeclVar { value: Some(e), .. } | Stmt::Return(Some(e)) | Stmt::Expr(e) | Stmt::With(e) | Stmt::Unpack { value: e, .. } => collect_expr_addr(c, *e, out),
            Stmt::UseBind { name, value } => {
                if c.stmt_close.contains_key(&sid) && matches!(c.types.get(c.ty_of(*value)), Ty::Enum(_)) {
                    out.insert(name.clone());
                }
                collect_expr_addr(c, *value, out);
            }
            Stmt::Guard { cond, action } => { collect_expr_addr(c, *cond, out); if let GuardAction::Return(Some(e)) = action { collect_expr_addr(c, *e, out); } }
            Stmt::If { cond, then_body, elifs, else_body, .. } => collect_if_addr(c, *cond, then_body, elifs, else_body, out),
            Stmt::While { cond, invs, body, .. } => { collect_expr_addr(c, *cond, out); invs.iter().for_each(|&e| collect_expr_addr(c, e, out)); collect_addr_taken(c, body, out); }
            Stmt::ForRange { start, end, filter, invs, body, .. } => {
                collect_expr_addr(c, *start, out);
                collect_expr_addr(c, *end, out);
                for &e in filter.iter().chain(invs) { collect_expr_addr(c, e, out); }
                collect_addr_taken(c, body, out);
            }
            Stmt::ForIter { iter, filter, invs, body, .. } => { collect_expr_addr(c, *iter, out); if let Some(f) = filter { collect_expr_addr(c, *f, out); } invs.iter().for_each(|&e| collect_expr_addr(c, e, out)); collect_addr_taken(c, body, out); }
            Stmt::Match { scrut, arms } => { collect_expr_addr(c, *scrut, out); arms.iter().for_each(|a| collect_addr_taken(c, &a.body, out)); }
            Stmt::Defer(b) | Stmt::Trust { body: b, .. } => collect_addr_taken(c, b, out),
            Stmt::DeclVar { value: None, .. } | Stmt::Return(None) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => {}
        }
    }
}

fn collect_if_addr(c: &Checked, cond: ExprId, then_body: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], else_body: &[StmtId], out: &mut HashSet<String>) {
    collect_expr_addr(c, cond, out);
    collect_addr_taken(c, then_body, out);
    for (_, ec, eb) in elifs { collect_expr_addr(c, *ec, out); collect_addr_taken(c, eb, out); }
    collect_addr_taken(c, else_body, out);
}

fn mark_place_addr(c: &Checked, mut id: ExprId, out: &mut HashSet<String>) {
    let arena = &c.program.arena;
    while let Expr::Cast { inner, .. } = arena.get_expr(id).0 && c.ty_of(id) == c.ty_of(*inner) { id = *inner; }
    if let (Expr::Ident(n), _) = arena.get_expr(id) { out.insert(n.clone()); }
}

fn collect_expr_addr(c: &Checked, id: ExprId, out: &mut HashSet<String>) {
    let arena = &c.program.arena;
    match arena.get_expr(id).0 {
        Expr::AddrOf(inner) => { mark_place_addr(c, *inner, out); collect_expr_addr(c, *inner, out); }
        Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) | Expr::Field { base: inner, .. } => collect_expr_addr(c, *inner, out),
        Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } => { collect_expr_addr(c, *lhs, out); collect_expr_addr(c, *rhs, out); }
        Expr::FStr(ps) => for p in ps { if let crate::ast::FPart::Expr(e, _) = p { mark_place_addr(c, *e, out); collect_expr_addr(c, *e, out); } },
        Expr::ChainedCmp { vals, .. } | Expr::ArrayLit(vals) => vals.iter().for_each(|&v| collect_expr_addr(c, v, out)),
        Expr::InList { val, items } => { collect_expr_addr(c, *val, out); items.iter().for_each(|&it| collect_expr_addr(c, it, out)); }
        Expr::Call { callee, args, .. } => {
            if let Expr::Field { base, .. } = arena.get_expr(*callee).0 { mark_place_addr(c, *base, out); }
            collect_expr_addr(c, *callee, out); args.iter().for_each(|a| collect_expr_addr(c, a.value, out));
        }
        Expr::Slice { base, start, end } => {
            collect_expr_addr(c, *base, out);
            if let Some(s) = start { collect_expr_addr(c, *s, out); }
            if let Some(en) = end { collect_expr_addr(c, *en, out); }
        }
        Expr::StructLit { fields, .. } => fields.iter().for_each(|f| collect_expr_addr(c, f.value, out)),
        Expr::IfExpr { cond, then_body, elifs, else_body, .. } => collect_if_addr(c, *cond, then_body, elifs, else_body, out),
        Expr::MatchExpr { scrut, arms } => { collect_expr_addr(c, *scrut, out); arms.iter().for_each(|a| collect_addr_taken(c, &a.body, out)); }
        Expr::Catch { inner, arms, .. } => { collect_expr_addr(c, *inner, out); arms.iter().for_each(|a| collect_addr_taken(c, &a.body, out)); }
        Expr::Trust { body: b, .. } => collect_addr_taken(c, b, out),
        Expr::Lambda { .. } => if let Some(crate::check::ExprRes::Closure { captures, .. }) = c.expr_res.get(&id) {
            for (cn, oc, is_s) in captures { if oc.is_none() && !is_s { out.insert(cn.clone()); } }
        },
        Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) | Expr::GenericRef { .. } => {}
    }
}
