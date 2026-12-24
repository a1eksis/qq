use crate::ast::{Arena, Expr, ExprId, FPart, Stmt, StmtId};
use crate::span::Span;
use crate::types::{Effects, FnId, StructId, Ty, TyId};

use super::call::CallSite;
use super::collect::Checker;
use super::fx::FnCtx;
use super::safety_state::SCtx;
use super::safety_sum::SafetySummaries;
use super::{Builtin, ExprRes, FStrMode, RuntimeFn};

pub(super) const FORMAT_MISMATCH: &str = "type mismatch: expected 'str', got 'Buf' (bind the buffer as b and pass b.as_str())";

// Keep simple operands off the cleanup path, as in selfhost fstr._expr_may_mut.
pub(super) fn may_exit(a: &Arena, id: ExprId) -> bool {
    match a.get_expr(id).0 {
        Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Char(_) | Expr::Bool(_) | Expr::None
        | Expr::Ident(_) | Expr::DotIdent(_) | Expr::GenericRef { .. } => false,
        Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Field { base: inner, .. }
        | Expr::AddrOf(inner) | Expr::Deref(inner) => may_exit(a, *inner),
        Expr::Index { base: l, idx: r, .. } | Expr::Binary { lhs: l, rhs: r, .. }
        | Expr::Coalesce { lhs: l, rhs: r } => may_exit(a, *l) || may_exit(a, *r),
        Expr::ChainedCmp { vals, .. } => vals.iter().any(|&v| may_exit(a, v)),
        Expr::StructLit { fields, .. } => fields.iter().any(|f| may_exit(a, f.value)),
        Expr::Slice { base, start, end } => may_exit(a, *base) || start.is_some_and(|x| may_exit(a, x)) || end.is_some_and(|x| may_exit(a, x)),
        _ => true,
    }
}

impl<'a> Checker<'a> {
    // Guard only freshly constructed temporaries. Existing owners, including
    // those passed by address, keep their lexical cleanup and are never armed here.
    pub(super) fn guard_call_temps(&mut self, ctx: &FnCtx, call: &CallSite<'_>) {
        let a = call.arena;
        let mut guard = |arg, start| {
            let id = match a.get_expr(arg).0 { Expr::AddrOf(x) => *x, _ => arg };
            let (Expr::FStr(_), span) = a.get_expr(id) else { return };
            if matches!(self.expr_res.get(&call.id), Some(ExprRes::EnumConstruct(..) | ExprRes::Builtin(_))) { return; }
            if !call.args[start..].iter().any(|x| may_exit(a, x.value)) { return; }
            let ty = self.expr_ty[id.0 as usize];
            if ty == super::fx::NO_TY { return; }
            let Ty::Struct(sid) = *self.types.get(ty) else { return };
            if !self.is_str_buf(sid) { return; }
            if let Some(cf) = self.lookup_close_fn(a, ty, span, false) {
                self.record_call(ctx, cf);
                if ctx.report && let Some(ExprRes::FStr { close_fn, mode, .. }) = self.expr_res.get_mut(&id) {
                    *close_fn = Some(cf);
                    if *mode == FStrMode::Owned { *mode = FStrMode::ArgGuard; }
                }
            }
        };
        if let Expr::Field { base, .. } = a.get_expr(call.callee).0 { guard(*base, 0); }
        for (i, arg) in call.args[..call.args.len() - 1].iter().enumerate() { guard(arg.value, i + 1); }
    }

    // Allow one optional or error tag. Only scalar results are independent by type.
    fn view_result(&self, f: &super::FnSig) -> TyId {
        if f.fallible { f.ret } else { self.types.unwrap_opt(f.ret).unwrap_or(f.ret) }
    }

    pub(super) fn independent_result(&self, f: &super::FnSig) -> bool {
        f.ret == self.types.void || matches!(self.types.get(self.view_result(f)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
    }

    // A direct, synchronous call may view a formatted literal until dispatch
    // completes. Soundness is proved by completed summaries (slot_readonly + may_keep_view).
    pub(super) fn accepts_format_views(&mut self, fid: FnId) -> bool {
        let f = &self.fns[fid.0 as usize];
        self.independent_result(f) || f.params.len() <= 63
    }

    // The temporary ends at dispatch, even when the receiver is a local.
    // Wait for completed summaries so declaration order cannot affect this proof.
    pub(super) fn reject_format_view(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries,
        (fid, slot): (FnId, usize), recv: Option<ExprId>, arg: ExprId) -> bool {
        let f = &self.fns[fid.0 as usize];
        let scalar = self.independent_result(f);
        if self.may_keep_view(sum, fid, slot) {
            let span = arena.get_expr(arg).1;
            if scalar {
                self.emit_e122(sc, span, "callee may retain formatted argument beyond this call, pass a longer-lived string".into());
            } else if sc.seen_e122.insert((span.file.0, span.start)) {
                // A record whose independence is unproven keeps the original type diagnostic.
                self.diags.error("E116", span, FORMAT_MISMATCH);
            }
            return true;
        }
        let Some(r) = recv else { return false };
        if !sum.is_owning_expr(&self.types, &self.expr_ty, r) || self.drops.implicit.temps.contains_key(&r) { return false; }
        let mut root = r;
        while let Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Cast { inner: base, .. } | Expr::Try(base) = arena.get_expr(root).0 { root = *base; }
        if matches!(arena.get_expr(root).0, Expr::Ident(_) | Expr::Deref(_)) || !sum.is_owning_expr(&self.types, &self.expr_ty, root) { return false; }
        self.emit_e123(sc, r, arena.get_expr(r).1, "bind the temporary receiver for automatic cleanup before passing a formatted argument".into());
        true
    }

    // These browser imports decode the bytes into JS strings before returning.
    pub(super) fn sync_write(&self, arena: &Arena, body: &[StmtId]) -> bool {
        let [s] = body else { return false };
        let Stmt::Expr(e) = *arena.get_stmt(*s).0 else { return false };
        if !Self::simple_call(arena, e) { return false; }
        match self.expr_res.get(&e) {
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::WriteFd))) => true,
            Some(ExprRes::ExternFn(id)) => {
                let x = &self.externs[id.0 as usize];
                x.is_private && x.ret == self.types.void && x.reqs.is_empty() && x.ens.is_empty()
                    && super::safety_util::std_short_name(self.mod_meta(), x.module) == Some("web")
                    && matches!(x.link_name.as_str(), "web_set_text" | "web_set_attr" | "web_set_style" | "web_fill_text")
            }
            _ => false,
        }
    }

    pub(super) fn std_view_safe(&self, fi: usize) -> bool {
        let f = &self.fns[fi];
        let Some(m) = super::safety_util::std_short_name(self.mod_meta(), f.module) else { return false };
        let free = f.recv.is_none() && f.recv_enum.is_none();
        let recv_is = |nm: &str| f.recv.is_some_and(|s| self.types.structs[s.0 as usize].name == nm);
        match m {
            // Both conversions copy into Buf storage without retaining the source view.
            "str" if recv_is("Buf") => matches!(f.name.as_str(), "append_hex" | "decode_hex"),
            "str" => free && matches!(f.name.as_str(),
                "eq" | "cmp" | "starts_with" | "ends_with" | "contains"
                | "index_of_byte" | "last_index_of_byte" | "eq_ignore_ascii" | "find" | "rfind"
                | "_skip_run" | "count" | "is_utf8" | "read_digits8" | "parse_u64"),
            "io" => free && f.name == "_write_all",
            "mem" => recv_is("Arena") && f.name == "dup",
            "bytes" => free && matches!(f.name.as_str(), "starts_with" | "ends_with" | "find_byte" | "index_of" | "crc32" | "crc32_bytes"),
            "json" => free && matches!(f.name.as_str(), "validate" | "obj_get" | "arr_len"),
            "collections" => recv_is("StrSet") && matches!(f.name.as_str(), "has" | "remove"),
            "map" => (free && f.name == "siphash13")
                || (recv_is("StrMap") && matches!(f.name.as_str(), "get" | "has" | "remove"))
                || (f.recv.is_some_and(|s| self.types.structs[s.0 as usize].generic_origin.as_ref().is_some_and(|o| o.1 == "Map"))
                    && matches!(f.name.as_str(), "get" | "get_ref" | "get_mut" | "has" | "remove")),
            "fs" => (free && matches!(f.name.as_str(),
                "read_into" | "read_all" | "read_buf" | "read_lines" | "real_path" | "list_dir" | "remove_all"
                | "write_atomic" | "write_atomic_ex" | "walk_dir"))
                || (recv_is("File") && matches!(f.name.as_str(), "read" | "write" | "pwrite")),
            "net" => recv_is("TcpStream") && matches!(f.name.as_str(), "write" | "write_all" | "write_some" | "write_str"),
            "log" => free && matches!(f.name.as_str(), "debug" | "info" | "warn" | "err"),
            _ => false,
        }
    }

    pub(super) fn may_keep_view(&mut self, sum: &SafetySummaries, fid: FnId, slot: usize) -> bool {
        self.may_keep_call_view(sum, fid, slot, false)
    }

    pub(super) fn may_keep_call_view(&mut self, sum: &SafetySummaries, fid: FnId, slot: usize, writable: bool) -> bool {
        let ok = if writable { Self::slot_nonretaining(sum, fid, slot) } else { Self::slot_readonly(sum, fid, slot) };
        if !ok { return true; }
        // A raw helper can retain an address outside the typed store model.
        // Follow reference-taking callees, stopping at audited read-only stdlib helpers.
        let mut todo = vec![fid.0 as usize];
        let (mut i, mut seen) = (0, Vec::new());
        while i < todo.len() {
            let fi = todo[i];
            i += 1;
            if self.std_view_safe(fi) { continue; }
            let f = &self.fns[fi];
            if f.has_arena_trust || (f.declared_effects.0 | f.inferred_effects.0) & Effects::MEM.0 != 0 { return true; }
            if f.has_trust && !f.sole_write { return true; }
            for &(j, _, kind) in &self.eff_callees[fi] {
                if kind == super::effects::EdgeKind::LiteralStr || todo.contains(&j) { continue; }
                let g = &self.fns[j];
                if g.name == "push" && g.recv.is_some_and(|s| self.is_str_buf(s)) && !g.fallible && g.ret == self.types.void
                    && g.params.len() == 1 && g.params[0].1 == self.types.str_ { continue; }
                seen.clear();
                if g.params.iter().any(|p| super::safety_util::is_escape_ty(&self.types, p.1, &mut seen)) { todo.push(j); continue; }
                // A helper can also receive the view through a local record.
                if let Some(ty) = g.recv.map(Ty::Struct).or_else(|| g.recv_enum.map(Ty::Enum)) {
                    let rt = self.types.intern(ty);
                    if super::safety_util::can_store_escape(&self.types, self.mod_meta(), rt, &mut seen) { todo.push(j); }
                }
            }
        }
        false
    }

    pub(super) fn is_format_view_ty(&self, ty: TyId) -> bool {
        ty == self.types.str_ || matches!(self.types.get(ty), Ty::Slice { is_const: true, inner } if *inner == self.types.u8_)
    }

    pub(super) fn borrow_format(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, ty: TyId, view_ty: TyId) -> bool {
        if !self.is_format_view_ty(view_ty) { return false; }
        let (Expr::FStr(_), span) = arena.get_expr(id) else { return false };
        let Ty::Struct(sid) = *self.types.get(ty) else { return false };
        if !self.is_str_buf(sid) { return false; }
        // All value backends copy the {ptr, len} prefix as the str descriptor.
        let si = &self.types.structs[sid.0 as usize];
        let fields = &si.fields;
        let [ptr, len, ..] = fields.as_slice() else { return false };
        if ptr.name != "ptr" || ptr.offset != 0 || len.name != "len" || len.offset != 8 || len.ty != self.types.u64_
            || !matches!(self.types.get(ptr.ty), Ty::Ptr { inner, .. } if *inner == self.types.u8_) { return false; }
        let stack = fields.len() == 3 && si.layout.size == 24
            && fields[2].name == "cap" && fields[2].offset == 16 && fields[2].ty == self.types.u64_
            && self.consts[si.module].contains_key("_STACK_SCRATCH");
        let Some(cf) = self.lookup_close_fn(arena, ty, span, false) else { return false };
        self.record_call(ctx, cf);
        if ctx.report {
            let Some(ExprRes::FStr { close_fn, mode, .. }) = self.expr_res.get_mut(&id) else { return false };
            *close_fn = Some(cf);
            *mode = if stack { FStrMode::ViewStack } else { FStrMode::ViewHeap };
            self.expr_ty[id.0 as usize] = view_ty;
        }
        true
    }

    pub(super) fn is_str_buf(&self, sid: StructId) -> bool {
        let si = &self.types.structs[sid.0 as usize];
        self.modules[si.module].is_std
            && si.name == "Buf"
            && matches!(self.modules[si.module].name.as_str(), "str" | "std_str" | "std/str")
    }

    fn fstr_constructor(&mut self, ctx: &FnCtx, sid: StructId, span: Span) -> Option<(FnId, TyId)> {
        let smi = self.types.structs[sid.0 as usize].module;
        if let Some(&fid) = self.fn_map[smi].get("buf_with_cap") {
            let ty = self.types.intern(Ty::Struct(sid));
            let sig = &self.fns[fid.0 as usize];
            if !ctx.report || (sig.params.len() == 1 && sig.params[0].1 == self.types.u64_
                && !sig.fallible && sig.errs.is_empty() && sig.ret == ty)
            {
                self.record_call(ctx, fid);
                return Some((fid, ty));
            }
        }
        if ctx.report {
            self.diags.error("E108", span, "f-string requires a non-generic, infallible 'str.buf_with_cap(uint) Buf'");
        }
        None
    }

    pub(super) fn check_fstr(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, parts: &[FPart], span: Span) -> TyId {
        let Some(&smi) = self.mod_names.get("std/str").or_else(|| self.mod_names.get("str")).or_else(|| self.mod_names.get("std_str")) else {
            if ctx.report { self.diags.error("E108", span, "f-string requires 'std/str' module"); }
            return self.types.error;
        };
        let Some(&buf_sid) = self.struct_map[smi].get("Buf") else {
            if ctx.report { self.diags.error("E108", span, "f-string requires 'str.Buf'"); }
            return self.types.error;
        };
        let Some((buf_new, buf_ty)) = self.fstr_constructor(ctx, buf_sid, span) else { return self.types.error };
        ctx.used_effects = ctx.used_effects.union(Effects::ALLOC);
        let (pfns, _) = self.check_fstr_parts(arena, ctx, buf_sid, buf_new, parts, span);
        let close_fn = if self.is_str_buf(buf_sid) && parts.iter().any(|p| matches!(p, FPart::Expr(x, _) if may_exit(arena, *x))) {
            self.lookup_close_fn(arena, buf_ty, span, false)
        } else { None };
        if let Some(f) = close_fn { self.record_call(ctx, f); }
        if ctx.report { self.expr_res.insert(id, ExprRes::FStr { buf_new, parts: pfns, close_fn, mode: FStrMode::Owned }); }
        buf_ty
    }

    pub(super) fn try_push_fstr(
        &mut self,
        ctx: &mut FnCtx,
        recv: Option<ExprId>,
        sid: StructId,
        push_fn: FnId,
        name: &str,
        call: &CallSite<'_>,
    ) -> Option<TyId> {
        if name != "push"
            || !call.type_args.is_empty()
            || call.args.len() != 1
            || !call.args[0].name.as_deref().is_none_or(|n| n == "s")
            || !self.is_str_buf(sid)
        {
            return None;
        }
        let arg_id = call.args[0].value;
        let (Expr::FStr(parts), fspan) = call.arena.get_expr(arg_id) else { return None };
        let Some((buf_new, _)) = self.fstr_constructor(ctx, sid, fspan) else { return Some(self.types.void) };
        self.record_call(ctx, push_fn);
        ctx.used_effects = ctx.used_effects.union(Effects::ALLOC);
        let (pfns, need_alias_check) = self.check_fstr_parts(call.arena, ctx, sid, buf_new, parts, fspan);
        let (push_buf, close_fn) = if need_alias_check {
            let Some(push) = self.fstr_method(ctx, sid, "push_buf", 1, fspan) else { return Some(self.types.void) };
            let Some(close) = self.fstr_method(ctx, sid, "close", 0, fspan) else { return Some(self.types.void) };
            (push, close)
        } else { (buf_new, buf_new) };
        self.expr_ty[arg_id.0 as usize] = self.types.void;
        if ctx.report {
            self.expr_res.insert(call.id, ExprRes::PushFStr {
                recv, push_fn, buf_sid: sid, buf_new, push_buf, close_fn, parts: pfns, need_alias_check,
            });
        }
        Some(self.types.void)
    }

    // FPart keeps only a numeric code. Recover the spelling on errors, including
    // redundant width zeros. Closing parentheses may follow the expression span.
    #[cold]
    fn bad_fstr_spec(&mut self, span: Span, expr: Span, code: u32, ty: TyId) {
        let spec = self.sm.files.get(expr.file.0 as usize)
            .and_then(|f| f.src.get(expr.end as usize..span.end as usize))
            .and_then(|s| s.split_once('}')?.0.trim_end().rsplit_once(':'))
            .map(|(_, sp)| sp);
        let msg = match (code, spec) {
            (0x20000, Some(sp)) => format!("invalid f-string format spec ':{sp}'"),
            (0x20000, None) => "invalid format specifier in f-string".into(),
            (_, Some(sp)) => {
                let want = if code & 0x40000 != 0 { "float" } else if code == u32::from(b'c') { "integer/byte" } else { "integer" };
                format!("format ':{sp}' requires {want} type, got '{}'", self.types.display(ty))
            }
            (_, None) => format!("numeric format specifier requires integer type, got '{}'", self.types.display(ty)),
        };
        self.diags.error("E116", expr, msg);
    }

    // Generated calls supply no type arguments, result slot or error handler.
    fn fstr_method(&mut self, ctx: &mut FnCtx, sid: StructId, name: &str, argc: usize, span: Span) -> Option<FnId> {
        if let Some(&f) = self.method_map[sid.0 as usize].get(name) {
            let sig = &self.fns[f.0 as usize];
            let first = match name {
                "push" => self.types.str_,
                "push_buf" => {
                    let inner = self.types.intern(Ty::Struct(sid));
                    self.types.intern(Ty::Ptr { is_const: true, inner })
                }
                "push_bool" => self.types.bool_,
                "push_byte" => self.types.u8_,
                "push_i64" | "push_int_fmt" | "_push_int_space" => self.types.i64_,
                "push_f64" | "push_fixed" => self.types.f64_,
                _ => self.types.u64_,
            };
            if sig.params.len() == argc && !sig.fallible && sig.errs.is_empty() && sig.ret == self.types.void
                && (argc == 0 || sig.params[0].1 == first)
                && (argc < 2 || sig.params[1].1 == self.types.u64_)
            {
                self.record_call(ctx, f);
                return Some(f);
            }
        }
        if ctx.report {
            self.diags.error("E108", span, format!("f-string requires a non-generic, infallible 'str.Buf.{name}' with matching argument types and no result (arity {argc})"));
        }
        None
    }

    fn check_fstr_parts(
        &mut self,
        arena: &Arena,
        ctx: &mut FnCtx,
        buf_sid: StructId,
        fallback: FnId,
        parts: &[FPart],
        span: Span,
    ) -> (Vec<FnId>, bool) {
        let mut pfns: Vec<FnId> = Vec::with_capacity(parts.len());
        let mut need_alias_check = false;
        for p in parts {
            let mname: Option<&str> = match p {
                FPart::Lit(_) => Some("push"),
                FPart::Expr(eid, spec) => {
                    let et = self.check_expr(arena, ctx, *eid, None);
                    let esp = arena.get_expr(*eid).1;
                    if et == self.types.error {
                        None
                    } else if *spec != 0 {
                        let fixed = *spec & 0x40000 != 0;
                        if fixed && self.types.is_float(et) {
                            Some("push_fixed")
                        } else if fixed || *spec == 0x20000 || !self.types.is_int(et) {
                            if ctx.report { self.bad_fstr_spec(span, esp, *spec, et); }
                            None
                        } else if *spec == u32::from(b'x') {
                            Some("push_hex")
                        } else if *spec == u32::from(b'c') {
                            Some("push_byte")
                        } else {
                            let signed = matches!(self.types.get(et), Ty::Int { signed: true, .. });
                            Some(match ((*spec >> 8) & 0xff, signed) {
                                (0, true) => "push_int_fmt",
                                (4, _) => "_push_octal",
                                (5, true) => "_push_int_space",
                                (5, false) => "_push_uint_space",
                                _ => "push_uint_fmt",
                            })
                        }
                    } else {
                        match *self.types.get(et) {
                            Ty::Str | Ty::Bytes => { need_alias_check = true; Some("push") }
                            Ty::Slice { inner: inn, .. } if inn == self.types.u8_ => { need_alias_check = true; Some("push") }
                            Ty::Bool => Some("push_bool"),
                            Ty::Int { signed: true, .. } => Some("push_i64"),
                            Ty::Int { signed: false, .. } => Some("push_u64"),
                            Ty::Float { .. } => Some("push_f64"),
                            Ty::Struct(s) if s == buf_sid => { need_alias_check = true; Some("push_buf") }
                            Ty::Ptr { inner, .. } if matches!(*self.types.get(inner), Ty::Struct(s) if s == buf_sid) => {
                                need_alias_check = true;
                                Some("push_buf")
                            }
                            _ => {
                                if ctx.report { self.diags.error("E116", esp, format!("cannot format type '{}' in f-string", self.types.display(et))); }
                                None
                            }
                        }
                    }
                }
            };
            let argc = if matches!(p, FPart::Expr(_, code) if code & 0x10000 != 0) { 2 } else { 1 };
            let fid = mname.and_then(|m| self.fstr_method(ctx, buf_sid, m, argc, span));
            pfns.push(fid.unwrap_or(fallback));
        }
        (pfns, need_alias_check)
    }
}
