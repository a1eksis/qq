use super::collect::Checker;
use super::{Builtin, ExprRes};
use crate::ast::{Arena, EnumVariant, Expr, ExprId, FieldDecl, StmtId};
use crate::mir::RuntimeFn;
use crate::span::Span;
use crate::types::{Effects, EnumId, ErrSet, FnId, IfaceId, StructId, Ty, TyId};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash, Hasher};

pub(super) const NO_TY: TyId = TyId(u32::MAX);
pub(super) const MODE_VAL: u8 = 0;
pub(super) const MODE_CALLEE: u8 = 1;
pub(super) const MODE_ALLOW_ERR: u8 = 2;
pub(super) const MODE_DISCARD: u8 = 4;
pub(super) const MODE_STMT: u8 = 8;
pub(super) const MODE_CAUGHT: u8 = 64; // A '?' on this value would skip an enclosing handler.

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Default)]
pub(crate) struct FxHasher(u64);

impl FxHasher {
    #[inline]
    fn add(&mut self, i: u64) { self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(FX_K); }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 { self.add(u64::from_le_bytes(bytes[..8].try_into().unwrap())); bytes = &bytes[8..]; }
        if bytes.len() >= 4 { self.add(u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()))); bytes = &bytes[4..]; }
        if bytes.len() >= 2 { self.add(u64::from(u16::from_le_bytes(bytes[..2].try_into().unwrap()))); bytes = &bytes[2..]; }
        if let Some(&b) = bytes.first() { self.add(u64::from(b)); }
    }
    #[inline] fn write_u8(&mut self, i: u8) { self.add(u64::from(i)); }
    #[inline] fn write_u16(&mut self, i: u16) { self.add(u64::from(i)); }
    #[inline] fn write_u32(&mut self, i: u32) { self.add(u64::from(i)); }
    #[inline] fn write_u64(&mut self, i: u64) { self.add(i); }
    #[inline] fn write_usize(&mut self, i: usize) { self.add(i as u64); }
    #[inline] fn finish(&self) -> u64 { self.0 }
}

pub(super) type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
pub(super) type FxSet<T> = HashSet<T, BuildHasherDefault<FxHasher>>;
pub(super) type MonoKey = (usize, String, Vec<TyId>);
pub(super) type MethodMonoKey = (StructId, String, Vec<TyId>);

pub(super) fn vec_fx<V>(n: usize) -> Vec<FxMap<String, V>> {
    (0..n).map(|_| FxMap::default()).collect()
}

pub(super) fn fx_to_std<K: Eq + Hash, V>(m: FxMap<K, V>) -> HashMap<K, V> {
    let mut out = HashMap::with_capacity(m.len());
    out.extend(m);
    out
}

pub(super) fn mod_maps_to_std<V>(vs: Vec<FxMap<String, V>>) -> HashMap<(usize, String), V> {
    let n: usize = vs.iter().map(HashMap::len).sum();
    let mut out = HashMap::with_capacity(n);
    for (mi, m) in vs.into_iter().enumerate() {
        for (k, v) in m { out.insert((mi, k), v); }
    }
    out
}

pub(super) fn ty_vec_to_std<K: Eq + Hash>(v: Vec<TyId>, mk: impl Fn(u32) -> K) -> HashMap<K, TyId> {
    let n = v.iter().filter(|&&t| t != NO_TY).count();
    let mut out = HashMap::with_capacity(n);
    for (i, t) in v.into_iter().enumerate() {
        if t != NO_TY { out.insert(mk(i as u32), t); }
    }
    out
}

#[derive(Clone)]
pub(super) struct GenericStructTmpl { pub packed: bool, pub type_params: Vec<String>, pub fields: Vec<FieldDecl>, pub span: Span }

#[derive(Clone)]
pub(super) struct GenericEnumTmpl { pub type_params: Vec<String>, pub variants: Vec<EnumVariant>, pub span: Span }

pub(super) struct PendingMono {
    pub fid: FnId,
    pub mi: usize,
    pub reqs: Vec<ExprId>,
    pub ens: Vec<ExprId>,
    pub body: Vec<StmtId>,
    pub subst: FxMap<String, TyId>,
}

#[derive(Clone, Copy)]
pub(super) enum ConstVal { Int(i128), Float(f64), Str(u32) }

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum TypeNode { Struct(StructId), Enum(EnumId) }

#[derive(Clone, Copy)]
pub(super) enum ImplicitField { SelfField(StructId, usize), WithField(usize, StructId, usize) }

// Keep loop bindings read-only across captures without qualifying copied values.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BindingKind { Local, Loop, Receiver, Closure(u32), FnValue(ExprId) }
pub(super) type ScopeBinding = (Box<str>, TyId, BindingKind);

#[derive(Default)]
pub(super) struct FnCtx {
    pub fn_id: Option<FnId>,
    pub module: usize,
    pub recv: Option<StructId>,
    pub recv_enum: Option<EnumId>,
    pub scopes: super::locals::Locals,
    pub captures: Vec<ScopeBinding>,
    pub withs: Vec<(String, StructId)>,
    pub type_subst: FxMap<String, TyId>,
    pub used_effects: Effects,
    pub drop_effects: Effects,
    pub raised_errs: ErrSet,
    pub inferred_ret: Option<TyId>,
    pub inferred_ret_ca: bool,
    pub loop_depth: u32,
    pub in_defer: bool,
    pub in_trust: bool,
    pub has_arena_trust: bool,
    pub declares_mem: bool,
    pub in_inf_ret_tail: bool,
    // A discarded branch may still have a type hint from an earlier arm.
    pub discard_tail: bool,
    // Only peer inference and the enclosing handler follow a block result.
    pub tail_mode: u8,
    pub called_extern: bool,
    pub trust_blocks: u32,
    pub sole_write: bool,
    pub report: bool,
    pub in_probe: bool,
    pub value_return: bool,
    pub empty_return: Option<Span>,
}

impl FnCtx {
    pub fn reset(&mut self, fn_id: Option<FnId>, module: usize, recv: Option<StructId>, report: bool) {
        (self.fn_id, self.module, self.recv, self.recv_enum, self.report) = (fn_id, module, recv, None, report);
        self.value_return = false;
        self.empty_return = None;
        self.discard_tail = false;
        self.tail_mode = MODE_VAL;
        self.scopes.clear(); self.captures.clear(); self.withs.clear();
        if !self.type_subst.is_empty() { self.type_subst.clear(); }
        (self.used_effects, self.drop_effects) = (Effects::EMPTY, Effects::EMPTY);
        if !self.raised_errs.is_empty() { self.raised_errs.clear(); }
        (self.trust_blocks, self.has_arena_trust, self.sole_write) = (0, false, false);
        (self.inferred_ret, self.inferred_ret_ca, self.loop_depth, self.in_defer, self.in_trust, self.declares_mem, self.in_inf_ret_tail, self.called_extern) = (None, false, 0, false, false, false, false, false);
    }

    #[inline] pub fn lookup_capture(&self, name: &str) -> Option<(usize, TyId, bool)> { self.captures.iter().enumerate().find_map(|(i, (n, t, s))| (n.as_ref() == name).then_some((i, *t, *s == BindingKind::Receiver))) }
}

impl Checker<'_> {
    #[inline]
    pub(super) fn lookup_implicit_field(&self, ctx: &FnCtx, name: &str) -> Option<ImplicitField> {
        for (wi, (_, sid)) in ctx.withs.iter().enumerate().rev() {
            if let Some(idx) = self.types.structs[sid.0 as usize].field_index(name) {
                return Some(ImplicitField::WithField(wi, *sid, idx));
            }
        }
        ctx.recv.and_then(|sid| self.types.structs[sid.0 as usize].field_index(name).map(|i| ImplicitField::SelfField(sid, i)))
    }

    #[inline]
    pub(super) fn implicit_field_ty(&self, im: ImplicitField) -> TyId {
        match im {
            ImplicitField::SelfField(sid, idx) | ImplicitField::WithField(_, sid, idx) => self.types.structs[sid.0 as usize].fields[idx].ty,
        }
    }

    pub(super) fn implicit_to_res(&self, ctx: &FnCtx, im: ImplicitField) -> ExprRes {
        match im {
            ImplicitField::SelfField(sid, idx) => ExprRes::SelfField(sid, idx),
            ImplicitField::WithField(wi, sid, idx) => ExprRes::WithField(ctx.withs[wi].0.clone(), sid, idx),
        }
    }

    #[inline]
    pub(super) fn unwrap_exp(&self, expected: Option<TyId>) -> Option<TyId> {
        expected.map(|t| self.types.unwrap_opts(t))
    }

    #[inline]
    pub(super) fn const_res(&self, ct: TyId, raw: u64) -> ExprRes {
        if ct == self.types.str_ { ExprRes::ConstStr(raw as u32) }
        else if self.types.is_float(ct) { ExprRes::FloatConst(f64::from_bits(raw)) }
        else { ExprRes::Const(raw) }
    }

    #[inline]
    pub(super) fn size_align_res(&self, ty: TyId, is_size: bool) -> ExprRes {
        let l = self.types.layout(ty);
        if is_size { ExprRes::TypeSize(l.size) } else { ExprRes::TypeAlign(l.align) }
    }

    #[inline]
    pub(super) fn is_value_ident(&self, ctx: &FnCtx, name: &str) -> bool {
        ctx.lookup(name).is_some() || ctx.lookup_capture(name).is_some() || self.lookup_implicit_field(ctx, name).is_some()
            || self.has_non_fn_value(ctx.module, name)
            || matches!(self.find_imported_mod_ro(ctx.module, name, Self::has_non_fn_value), Ok(Some(_)))
    }

    #[inline]
    pub(super) fn as_mod_prefix<'a>(&self, arena: &'a Arena, ctx: &FnCtx, id: ExprId) -> Option<(usize, &'a str)> {
        let (Expr::Ident(m), _) = arena.get_expr(id) else { return None };
        (!self.is_value_ident(ctx, m)).then(|| self.lookup_module(ctx.module, m).map(|t| (t, m.as_str()))).flatten()
    }

    pub(super) fn resolve_dot_variant(&self, module: usize, vname: &str, exp_in: Option<TyId>) -> Option<(EnumId, usize)> {
        if let Some(exp) = exp_in && let Ty::Enum(eid) = *self.types.get(exp)
            && let Some(idx) = self.types.enums[eid.0 as usize].variant_index(vname)
        {
            return Some((eid, idx));
        }
        self.types.enums.iter().enumerate().find_map(|(ei, en)| {
            (en.module == module).then(|| en.variant_index(vname).map(|i| (EnumId(ei as u32), i))).flatten()
        })
    }
    pub(super) fn resolve_type_expr_node(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> Option<TyId> {
        let (e, span) = arena.get_expr(id);
        match e {
            Expr::Ident(n) if let Some(ty) = super::reflect::parse_rf_ty(n) => Some(ty),
            Expr::Ident(n) if !self.is_value_ident(ctx, n) => {
                ctx.type_subst.get(n).copied().or_else(|| self.resolve_unqual_type(ctx.module, n, span, ctx.report).unwrap_or(Some(self.types.error)))
            }
            Expr::Field { base, name } => {
                let Expr::Ident(n) = arena.get_expr(*base).0 else { return None };
                let tmi = self.lookup_module(ctx.module, n)?;
                let ty = self.lookup_user_type(tmi, name)?;
                self.check_privacy(ctx.module, tmi, name, span, ctx.report);
                Some(ty)
            }
            Expr::GenericRef { base, type_args } => self.resolve_generic_type_node(arena, ctx, *base, type_args, span),
            _ => None,
        }
    }

    pub(super) fn resolve_enum_field_base(&mut self, arena: &Arena, ctx: &FnCtx, base: ExprId, vname: &str, span: Span) -> Option<(EnumId, usize)> {
        let eid = match arena.get_expr(base).0 {
            Expr::Ident(en) if !self.is_value_ident(ctx, en) => match self.enum_map[ctx.module].get(en).copied() {
                Some(e) => e,
                None => { let tmi = self.resolve_imported_mod(ctx.module, en, span, ctx.report, Self::has_enum).ok()??; *self.enum_map[tmi].get(en)? }
            },
            Expr::Field { base: mb, name: en } => {
                let (tmi, _) = self.as_mod_prefix(arena, ctx, *mb)?;
                let eid = *self.enum_map[tmi].get(en)?;
                if !self.check_privacy(ctx.module, tmi, en, span, ctx.report) { return None; }
                eid
            }
            Expr::GenericRef { .. } => if let Some(ty) = self.resolve_type_expr_node(arena, ctx, base) && let Ty::Enum(eid) = *self.types.get(ty) { eid } else { return None },
            _ => return None,
        };
        self.checked_variant(ctx, eid, vname, span)
    }

    pub(super) fn satisfies_iface(&mut self, sid: StructId, iid: IfaceId) -> Result<u32, String> {
        if let Some(&idx) = self.vtable_map.get(&(iid, sid)) { return Ok(idx); }
        self.ensure_iface_methods(sid, iid, self.struct_spans[sid.0 as usize]);
        let (sname, iname) = (&self.types.structs[sid.0 as usize].name, &self.types.ifaces[iid.0 as usize].name);
        let methods = &self.types.ifaces[iid.0 as usize].methods;
        let mut fns = Vec::with_capacity(methods.len());
        for m in methods {
            let Some(&fid) = self.method_map[sid.0 as usize].get(&m.name) else {
                return Err(format!("type '{sname}' does not implement interface '{iname}': missing method '{}'", m.name));
            };
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                return Err(format!("method '{sname}.{}' cannot be fallible to implement '{iname}'", m.name));
            }
            if sig.params.len() != m.params.len() {
                return Err(format!("method '{sname}.{}' has {} param(s), '{iname}' expects {}", m.name, sig.params.len(), m.params.len()));
            }
            for (pi, ((_, pt, _), (_, mt))) in sig.params.iter().zip(&m.params).enumerate() {
                if pt != mt {
                    return Err(format!("method '{sname}.{}' param {} has type '{}', '{iname}' expects '{}'", m.name, pi + 1, self.types.display(*pt), self.types.display(*mt)));
                }
            }
            if sig.ret != m.ret {
                return Err(format!("method '{sname}.{}' returns '{}', '{iname}' expects '{}'", m.name, self.types.display(sig.ret), self.types.display(m.ret)));
            }
            fns.push(fid);
        }
        let idx = self.vtables.len() as u32;
        self.vtables.push((iid, sid, fns));
        self.vtable_map.insert((iid, sid), idx);
        Ok(idx)
    }

    pub(super) fn check_compat_expr(&mut self, arena: &Arena, ctx: &FnCtx, eid: ExprId, from: TyId, to: TyId, span: Span) {
        let to_in = self.types.unwrap_opts(to);
        if !ctx.report {
            if let Ty::Iface(iid) = *self.types.get(to_in) && let Ty::Ptr { is_const: false, inner } = *self.types.get(from) && let Ty::Struct(sid) = *self.types.get(inner) { self.ensure_iface_methods(sid, iid, span); }
            return;
        }
        if !ctx.in_trust && !ctx.declares_mem && self.const_arr_exprs.contains(&eid) && matches!(self.types.get(to_in), Ty::Slice { is_const: false, .. } | Ty::Bytes) {
            self.diags.error("E114", span, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
            return;
        }
        if self.types.can_widen(from, to) || self.fits_result(arena, eid, from, to_in) { return; }
        if let Ty::Iface(iid) = *self.types.get(to_in) {
            if let Ty::Ptr { is_const, inner } = *self.types.get(from) && let Ty::Struct(sid) = *self.types.get(inner) {
                if is_const {
                    self.diags.error("E116", span, "cannot box const pointer into interface");
                } else {
                    match self.satisfies_iface(sid, iid) {
                        Ok(vt) => { self.expr_iface_box.insert(eid, vt); }
                        Err(msg) => { self.diags.error("E116", span, msg); }
                    }
                }
                return;
            }
            if matches!(self.types.get(from), Ty::Struct(_)) {
                let d = self.types.display(from);
                self.diags.error("E116", span, format!("cannot coerce '{d}' to interface '{}' (pass '*{d}')", self.types.display(to_in)));
                return;
            }
        }
        self.diags.error("E116", span, format!("type mismatch: expected '{}', got '{}'", self.types.display(to), self.types.display(from)));
    }

    #[inline]
    pub(super) fn unify_ty(&self, a: TyId, b: TyId) -> TyId {
        if a == self.types.error || a == self.types.void { b }
        else if b == self.types.error || b == self.types.void || self.types.can_widen(b, a) { a }
        else if self.types.can_widen(a, b) { b }
        else { a }
    }

    fn is_deep_const(&self, arena: &Arena, ctx: &FnCtx, mut id: ExprId) -> bool {
        let ty_at = |e: ExprId| (self.expr_ty[e.0 as usize] != NO_TY).then(|| self.types.get(self.expr_ty[e.0 as usize]));
        loop {
            match arena.get_expr(id).0 {
                Expr::Ident(n) => return self.is_const_array_expr(arena, ctx, id) || self.is_const_str_expr(arena, ctx, id)
                    || (ctx.local(n).is_none() && ctx.withs.iter().rev().find(|(_, sid)| self.types.structs[sid.0 as usize].field_index(n).is_some())
                        .is_some_and(|(wn, _)| ctx.lookup(wn).is_some_and(|t| matches!(self.types.get(t), Ty::Ptr { is_const: true, .. })))),
                Expr::Deref(b) => { if ty_at(*b).is_some_and(|t| matches!(t, Ty::Ptr { is_const: true, .. })) { return true; } id = *b; }
                Expr::Field { base: b, .. } => { if self.is_const_array_expr(arena, ctx, id) || self.is_const_str_expr(arena, ctx, id) || ty_at(*b).is_some_and(|t| matches!(t, Ty::Ptr { is_const: true, .. })) { return true; } id = *b; }
                Expr::Index { base: b, .. } => { if ty_at(*b).is_some_and(|t| matches!(t, Ty::Ptr { is_const: true, .. } | Ty::Slice { is_const: true, .. } | Ty::Str)) { return true; } id = *b; }
                _ => return false,
            }
        }
    }

    pub(super) fn is_const_lvalue(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        if self.is_deep_const(arena, ctx, id) { return true; }
        let ty_at = |e: ExprId| (self.expr_ty[e.0 as usize] != NO_TY).then(|| self.types.get(self.expr_ty[e.0 as usize]));
        match arena.get_expr(id).0 {
            Expr::Ident(n) => ctx.binding(n).is_some_and(|b| matches!(b.2, BindingKind::Loop | BindingKind::Receiver)),
            Expr::Field { base, .. } => matches!(ty_at(*base), Some(Ty::Struct(_))) && self.is_const_lvalue(arena, ctx, *base),
            Expr::Index { base, .. } => matches!(ty_at(*base), Some(Ty::Array { .. })) && self.is_const_lvalue(arena, ctx, *base),
            _ => false,
        }
    }

    pub(super) fn check_mutation(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId, span: Span) {
        self.retire_local_fn(arena, ctx, id);
        // Type checking and provenance analysis can reject the same write.
        if !ctx.report || !self.is_const_lvalue(arena, ctx, id) || !self.seen_e114.insert(id.0) { return; }
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) if ctx.local(n).is_some_and(|b| b.2 == BindingKind::Receiver) =>
                self.diags.error("E114", span, "cannot assign to method receiver 'self'"),
            Some(ExprRes::Local(n)) => self.diags.error("E114", span, format!("cannot assign to loop variable '{n}'")),
            Some(ExprRes::Capture(i, _)) => self.diags.error("E114", span, format!("cannot assign to immutable captured variable '{}'", ctx.captures[*i].0)),
            _ => self.diags.error("E114", span, "cannot mutate through 'const' pointer or immutable target"),
        }
    }

    pub(super) fn resolve_builtin(&self, name: &str) -> Option<Builtin> {
        use RuntimeFn as R;
        Some(match name {
            "puts" => Builtin::Rt(R::PrintStr), "eputs" => Builtin::Rt(R::EprintStr),
            "print_u" => Builtin::Rt(R::PrintU), "print_i" => Builtin::Rt(R::PrintI), "print_f" => Builtin::Rt(R::PrintF),
            "alloc" => Builtin::Rt(R::Alloc), "realloc" => Builtin::Rt(R::Realloc), "free" => Builtin::Rt(R::Free),
            "write_fd" => Builtin::Rt(R::WriteFd), "read_fd" => Builtin::Rt(R::ReadFd), "open_fd" => Builtin::Rt(R::OpenFd),
            "close_fd" => Builtin::Rt(R::CloseFd), "file_size" => Builtin::Rt(R::FileSize), "file_exists" => Builtin::Rt(R::FileExists),
            "remove_file" => Builtin::Rt(R::RemoveFile), "mkdir" => Builtin::Rt(R::Mkdir), "chmod_exec" => Builtin::Rt(R::ChmodExec),
            "sys_path_kind" => Builtin::Rt(R::PathKind), "sys_read_dir" => Builtin::ReadDir, "sys_rename" => Builtin::Rt(R::Rename),
            "sys_rmdir" => Builtin::Rt(R::RemoveDir), "sys_realpath" => Builtin::RealPath, "sys_getpid" => Builtin::Rt(R::GetPid),
            "args_len" => Builtin::Rt(R::ArgsLen), "arg" => Builtin::Arg, "run_proc" => Builtin::Rt(R::RunProc),
            "getenv" => Builtin::Getenv, "clock_ns" => Builtin::Rt(R::ClockNs), "exit" => Builtin::Rt(R::Exit),
            "sys_unix_ms" => Builtin::Rt(R::UnixMs),
            "atomic_load" => Builtin::Rt(R::AtomicLoad), "atomic_store" => Builtin::Rt(R::AtomicStore),
            "atomic_add" => Builtin::Rt(R::AtomicAdd), "atomic_sub" => Builtin::Rt(R::AtomicSub),
            "atomic_xchg" => Builtin::Rt(R::AtomicXchg), "atomic_cas" => Builtin::Rt(R::AtomicCas),
            "thread_spawn" => Builtin::Rt(R::ThreadSpawn), "thread_join" => Builtin::Rt(R::ThreadJoin),
            "sleep_ns" => Builtin::Rt(R::SleepNs), "cpu_count" => Builtin::Rt(R::CpuCount),
            "mutex_new" => Builtin::Rt(R::MutexNew), "mutex_free" => Builtin::Rt(R::MutexFree),
            "mutex_lock" => Builtin::Rt(R::MutexLock), "mutex_unlock" => Builtin::Rt(R::MutexUnlock),
            "cond_new" => Builtin::Rt(R::CondNew), "cond_free" => Builtin::Rt(R::CondFree),
            "cond_wait" => Builtin::Rt(R::CondWait), "cond_signal" => Builtin::Rt(R::CondSignal), "cond_broadcast" => Builtin::Rt(R::CondBroadcast),
            "tcp_listen" => Builtin::Rt(R::TcpListen), "tcp_local_port" => Builtin::Rt(R::TcpLocalPort),
            "tcp_accept" => Builtin::Rt(R::TcpAccept), "tcp_connect" => Builtin::Rt(R::TcpConnect),
            "fd_set_nonblock" => Builtin::Rt(R::FdSetNonblock), "poll_fds" => Builtin::Rt(R::PollFds),
            "crc32_u8" => Builtin::Rt(R::Crc32U8), "crc32_u32" => Builtin::Rt(R::Crc32U32), "crc32_u64" => Builtin::Rt(R::Crc32U64),
            "popcnt" => Builtin::Rt(R::Popcnt), "clz" => Builtin::Rt(R::Clz), "ctz" => Builtin::Rt(R::Ctz),
            "bswap32" => Builtin::Rt(R::Bswap32), "bswap64" => Builtin::Rt(R::Bswap64), "umulh" => Builtin::Rt(R::Umulh),
            "sys_random" => Builtin::Rt(R::SysRandom), "asm_u32" => Builtin::AsmU32(0), "sha256_block" => Builtin::Rt(R::Sha256Block),
            "assert" => Builtin::Assert, "trap" => Builtin::Trap, "load" => Builtin::Load, "store" => Builtin::Store,
            "memzero" => Builtin::MemZero, "memcpy" => Builtin::MemCopy, "align_up" => Builtin::AlignUp,
            "sizeof" => Builtin::SizeOf, "alignof" => Builtin::AlignOf, "drop_val" => Builtin::DropVal(None),
            _ => return self.types.scalar_by_name(name).map(Builtin::Cast),
        })
    }

    pub(super) fn check_mem_builtin(&mut self, ctx: &mut FnCtx, b: Builtin, name: &str, call: &super::call::CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        let want = match b { Builtin::Load => 1, Builtin::MemCopy => 3, _ => 2 };
        self.check_arity(ctx, name, want, call.args.len(), call.span);
        let mut dst_inner = None;
        for (i, a) in call.args.iter().enumerate() {
            let sp = call.arena.get_expr(a.value).1;
            if i == 0 {
                let at = self.check_expr(call.arena, ctx, a.value, None);
                match *self.types.get(at) {
                    Ty::Ptr { is_const: true, .. } if b != Builtin::Load && ctx.report => {
                        self.diags.error("E114", sp, format!("'{name}' cannot write through 'const' pointer"));
                    }
                    Ty::Ptr { inner, .. } => dst_inner = Some(inner),
                    _ if ctx.report && at != self.types.error => self.diags.error("E116", sp, format!("'{name}' expects a pointer")),
                    _ => {}
                }
            } else if b == Builtin::Store && i == 1 {
                let vt = self.check_expr(call.arena, ctx, a.value, dst_inner);
                if let Some(et) = dst_inner { self.check_compat_expr(call.arena, ctx, a.value, vt, et, sp); }
            } else if b == Builtin::MemCopy && i == 1 {
                let st = self.check_expr(call.arena, ctx, a.value, None);
                if ctx.report && st != self.types.error && !matches!(self.types.get(st), Ty::Ptr { .. }) {
                    self.diags.error("E116", sp, "memcpy source expects a pointer");
                }
            } else {
                let lt = self.check_expr(call.arena, ctx, a.value, Some(self.types.u64_));
                if i < want { self.check_compat_expr(call.arena, ctx, a.value, lt, self.types.u64_, sp); }
            }
        }
        if b == Builtin::Load { dst_inner.unwrap_or(self.types.u64_) } else { self.types.void }
    }

    pub(super) fn check_sha256_block(&mut self, ctx: &mut FnCtx, call: &super::call::CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        self.check_arity(ctx, "sha256_block", 2, call.args.len(), call.span);
        let (pw, cpb) = (self.types.ptr(false, self.types.u32_), self.types.ptr(true, self.types.u8_));
        for (i, a) in call.args.iter().enumerate() {
            let sp = call.arena.get_expr(a.value).1;
            let at = self.check_expr(call.arena, ctx, a.value, match i { 0 => Some(pw), 1 => Some(cpb), _ => None });
            if i == 0 && ctx.report && at != self.types.error {
                match *self.types.get(at) {
                    Ty::Ptr { is_const: true, .. } => self.diags.error("E114", sp, "'sha256_block' cannot write through 'const' pointer"),
                    Ty::Ptr { is_const: false, inner } if inner == self.types.u32_ => {}
                    _ => self.diags.error("E116", sp, format!("'sha256_block' expects '*word' as argument 1, got '{}'", self.types.display(at))),
                }
            } else if i == 1 { self.check_compat_expr(call.arena, ctx, a.value, at, cpb, sp); }
        }
        self.types.void
    }

    pub(super) fn check_alloc_builtin(&mut self, ctx: &mut FnCtx, is_realloc: bool, name: &str, call: &super::call::CallSite<'_>) -> TyId {
        let (u, u8t) = (self.types.u64_, self.types.u8_);
        ctx.used_effects = ctx.used_effects.union(Effects::ALLOC).union(Effects::MEM);
        self.check_arity(ctx, name, if is_realloc { 2 } else { 1 }, call.args.len(), call.span);
        if let Some(a0) = call.args.first() {
            let sp = call.arena.get_expr(a0.value).1;
            let at = self.check_expr(call.arena, ctx, a0.value, None);
            match *self.types.get(at) {
                Ty::Ptr { is_const: false, .. } => {}
                Ty::Ptr { is_const: true, .. } if ctx.report => self.diags.error("E114", sp, format!("'{name}' cannot accept 'const' pointer")),
                _ if ctx.report && at != self.types.error => self.diags.error("E116", sp, format!("'{name}' expects a non-const pointer, got '{}'", self.types.display(at))),
                _ => {}
            }
        }
        for (k, a) in call.args.iter().enumerate().skip(1) {
            let t = self.check_expr(call.arena, ctx, a.value, (is_realloc && k == 1).then_some(u));
            if is_realloc && k == 1 { self.check_compat_expr(call.arena, ctx, a.value, t, u, call.arena.get_expr(a.value).1); }
        }
        if is_realloc { self.types.ptr(false, u8t) } else { self.types.void }
    }

    pub(super) fn check_fd_call(&mut self, ctx: &mut FnCtx, name: &str, rest: &[TyId], call: &super::call::CallSite<'_>) -> TyId {
        let (u, i) = (self.types.u64_, self.types.i64_);
        ctx.used_effects = ctx.used_effects.union(if rest.is_empty() { Effects::IO } else { Effects::IO.union(Effects::MEM) });
        self.check_arity(ctx, name, 1 + rest.len(), call.args.len(), call.span);
        if let Some(a0) = call.args.first() {
            let sp = call.arena.get_expr(a0.value).1;
            let at = self.check_expr(call.arena, ctx, a0.value, Some(u));
            if ctx.report && at != u && at != i && !self.types.can_widen(at, u) && !self.types.can_widen(at, i) {
                self.diags.error("E116", sp, format!("'{name}' expects 'int' or 'uint' fd, got '{}'", self.types.display(at)));
            }
        }
        for (k, a) in call.args.iter().enumerate().skip(1) {
            let exp = rest.get(k - 1).copied();
            let at = self.check_expr(call.arena, ctx, a.value, exp);
            if let Some(et) = exp { self.check_compat_expr(call.arena, ctx, a.value, at, et, call.arena.get_expr(a.value).1); }
        }
        i
    }
}
