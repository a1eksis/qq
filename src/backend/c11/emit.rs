use super::extern_abi::extern_repr;
use super::analyze::{FnInfo, LK, analyze_fn, bin_result_kind, branch_layout, is_self_recursive, un_result_kind};
use super::{push_u64, u64_params};
use crate::mir::{ExternTy, Inst, Local, MBinOp, MUnOp, MirFn, MirProgram, RuntimeFn, Term};

pub(crate) fn emit_sig(s: &mut String, prog: &MirProgram, f: &MirFn, f_ptr_params: &[bool]) {
    let small = (f.blocks.len() <= 3 && f.blocks.iter().map(|b| b.insts.len()).sum::<usize>() <= 32)
        || super::rt::std_sqrt_kind(prog, f) != 0;
    // The splitter copies static inline functions into every translation unit.
    let shared = prog.addr_taken_fns.binary_search_by_key(&f.id.0, |id| id.0).is_ok();
    let qual = if small && f.name != MirFn::TEST_THREAD && !shared && !is_self_recursive(f) { "static inline " } else { "static " };
    let ret = if f.fallible { "qq_res qq_f" } else if f.returns_val { "uint64_t qq_f" } else { "void qq_f" };
    s.push_str(qual); s.push_str(ret);
    push_u64(s, u64::from(f.id.0));
    s.push('(');
    if f.params.is_empty() {
        s.push_str("void");
    } else {
        for (i, &p) in f.params.iter().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(if f_ptr_params[i] { "uint8_t *" } else { "uint64_t " });
            push_reg(s, p);
        }
    }
    s.push(')');
}

pub(crate) fn emit_fn(s: &mut String, prog: &MirProgram, f: &MirFn, ptr_params: &[Vec<bool>], callbacks: &[bool], symbols: Option<&crate::mir::Symbols>) {
    let fpp = &ptr_params[f.id.0 as usize];
    if super::rt_proc::is_capture_proc(f) {
        emit_sig(s, prog, f, fpp);
        super::rt_proc::emit_capture_body(s, f, fpp);
        return;
    }
    let info = analyze_fn(f, fpp);
    let sk = if fpp.first() == Some(&false) { super::rt::std_sqrt_kind(prog, f) } else { 0 };
    emit_sig(s, prog, f, fpp);
    s.push_str("{\n");
    if f.name == MirFn::TEST_THREAD { s.push_str(" static _Thread_local char key; return (uint64_t)(uintptr_t)&key;\n}\n"); return; }
    if fpp.first() == Some(&false) && super::crc32::is_std_bytes_crc32_str(f) { super::crc32::emit_pclmul_guard(s, f.params[0], f.params[1], fpp[1]); }
    if sk != 0 {
        s.push_str("#if defined(__GNUC__) || defined(__clang__)\n ");
        if sk == 2 {
            s.push_str("double r=__builtin_sqrt(qq_as_f64("); push_reg(s, f.params[0]);
            s.push_str(")); if(QQ_UNLIKELY(r!=r)){ uint64_t q=0x7ff8000000000000ULL; __asm__(\"\":\"+r\"(q)); return q; } return qq_u64f(r);\n#else\n");
        } else {
            s.push_str("float r=__builtin_sqrtf(qq_as_f32("); push_reg(s, f.params[0]);
            s.push_str(")); if(QQ_UNLIKELY(r!=r)){ uint64_t q=0x7fc00000ULL; __asm__(\"\":\"+r\"(q)); return q; } return qq_u32f(r);\n#else\n");
        }
    }
    if f.frame_size > 0 {
        s.push_str(" _Alignas(16) uint8_t frame[");
        push_u64(s, u64::from(f.frame_size));
        s.push_str("];\n");
    }
    for (want, base, star) in [
        (LK::Int, " uint64_t ", ""),
        (LK::Ptr, " uint8_t ", "*"),
        (LK::F32, " float ", ""),
        (LK::F64, " double ", ""),
    ] {
        let mut first = true;
        for l in 0..f.locals as usize {
            if info.kind[l] == want && info.need_decl(l) {
                s.push_str(if first { base } else { "," });
                first = false;
                s.push_str(star);
                push_reg(s, Local(l as u32));
                s.push_str("=0");
            }
        }
        if !first { s.push_str(";\n"); }
    }
    if let Some(names) = symbols { super::trap::enter(s, names, f.id); }
    let mut ctx = Ctx { info: &info, callbacks, symbols, exprs: vec![None; f.locals as usize] };
    for (bi, bb) in f.blocks.iter().enumerate() {
        if info.label_used[bi] {
            s.push_str("bb"); push_u64(s, u64::from(bb.id.0)); s.push_str(":\n");
        }
        for inst in &bb.insts { emit_inst(s, &mut ctx, prog, ptr_params, inst); }
        emit_term(s, &mut ctx, f, bi, &bb.term);
    }
    if !matches!(f.blocks.last().map(|b| &b.term), Some(Term::Return { .. } | Term::Unreachable | Term::Jump(_))) {
        if symbols.is_some() { s.push_str(super::trap::LEAVE); }
        if f.fallible { s.push_str(" return (qq_res){0,0};\n"); }
        else if f.returns_val { s.push_str(" return 0;\n"); }
    }
    if sk != 0 { s.push_str("#endif\n"); }
    s.push_str("}\n");
}

struct Ctx<'a> {
    info: &'a FnInfo,
    callbacks: &'a [bool],
    symbols: Option<&'a crate::mir::Symbols>,
    exprs: Vec<Option<(LK, String)>>,
}

impl Ctx<'_> {
    fn kind_of(&self, l: Local) -> LK {
        self.exprs[l.0 as usize].as_ref().map_or(self.info.kind[l.0 as usize], |e| e.0)
    }

    fn is_zero(&self, l: Local) -> bool {
        self.info.const_val[l.0 as usize] == Some(0)
    }

    fn write_val(&mut self, out: &mut String, want: LK, l: Local) {
        if let Some(v) = self.info.const_val[l.0 as usize] {
            write_const(out, want, v);
            return;
        }
        if let Some((sk, e)) = self.exprs[l.0 as usize].take() {
            let (pre, post) = coerce_wrap(want, sk);
            out.push_str(pre);
            out.push_str(&e);
            out.push_str(post);
            return;
        }
        let (pre, post) = coerce_wrap(want, self.info.kind[l.0 as usize]);
        out.push_str(pre);
        push_reg(out, l);
        out.push_str(post);
    }

    fn emit_def(&mut self, s: &mut String, d: Local, sk: LK, f: impl FnOnce(&mut Self, &mut String)) {
        let di = d.0 as usize;
        if self.info.inlined[di] {
            let mut buf = String::with_capacity(32);
            f(self, &mut buf);
            self.exprs[di] = Some((sk, buf));
        } else if self.info.is_live(d) {
            let (pre, post) = coerce_wrap(self.info.kind[di], sk);
            s.push(' '); push_reg(s, d); s.push('='); s.push_str(pre);
            f(self, s);
            s.push_str(post); s.push_str(";\n");
        }
    }

    fn emit_call(&mut self, s: &mut String, dst: Option<Local>, ret: Option<LK>, void_cast: bool, f: impl FnOnce(&mut Self, &mut String)) {
        if let Some(rk) = ret && let Some(d) = dst && self.info.is_emitted(d) {
            self.emit_def(s, d, rk, f);
        } else if ret.is_some() && void_cast {
            s.push_str(" (void)("); f(self, s); s.push_str(");\n");
        } else {
            s.push(' '); f(self, s); s.push_str(";\n");
        }
    }
}

fn push_reg(s: &mut String, l: Local) { s.push('r'); push_u64(s, u64::from(l.0)); }

fn write_const(out: &mut String, want: LK, v: u64) {
    match want {
        LK::Int => { push_u64(out, v); out.push_str("ULL"); }
        LK::Ptr if v == 0 => out.push_str("((uint8_t*)0)"),
        LK::Ptr => { out.push_str("((uint8_t*)(uintptr_t)"); push_u64(out, v); out.push_str("ULL)"); }
        LK::F32 if v as u32 == 0 => out.push_str("0.0f"),
        LK::F32 => { out.push_str("qq_as_f32("); push_u64(out, v); out.push_str("ULL)"); }
        LK::F64 if v == 0 => out.push_str("0.0"),
        LK::F64 => { out.push_str("qq_as_f64("); push_u64(out, v); out.push_str("ULL)"); }
    }
}

fn coerce_wrap(dst: LK, src: LK) -> (&'static str, &'static str) {
    if dst == src { return ("", ""); }
    match (dst, src) {
        (LK::Int, LK::Ptr) => ("(uint64_t)(uintptr_t)(", ")"),
        (LK::Int, LK::F32) => ("qq_u32f(", ")"),
        (LK::Int, LK::F64) => ("qq_u64f(", ")"),
        (LK::Ptr, LK::Int) => ("(uint8_t*)(uintptr_t)(", ")"),
        (LK::Ptr, LK::F32) => ("(uint8_t*)(uintptr_t)qq_u32f(", ")"),
        (LK::Ptr, LK::F64) => ("(uint8_t*)(uintptr_t)qq_u64f(", ")"),
        (LK::F32, LK::Int) => ("qq_as_f32(", ")"),
        (LK::F32, LK::Ptr) => ("qq_as_f32((uint64_t)(uintptr_t)(", "))"),
        (LK::F32, LK::F64) => ("qq_as_f32(qq_u64f(", "))"),
        (LK::F64, LK::Int) => ("qq_as_f64(", ")"),
        (LK::F64, LK::Ptr) => ("qq_as_f64((uint64_t)(uintptr_t)(", "))"),
        (LK::F64, LK::F32) => ("qq_as_f64(qq_u32f(", "))"),
        _ => ("", ""),
    }
}

fn emit_addr(s: &mut String, ctx: &mut Ctx<'_>, d: Local, off: u32, zero: &str, pre: &str) {
    ctx.emit_def(s, d, LK::Ptr, |_, out| {
        if off == 0 { out.push_str(zero); }
        else { out.push_str(pre); push_u64(out, u64::from(off)); out.push_str("])"); }
    });
}

fn emit_inst(s: &mut String, ctx: &mut Ctx<'_>, prog: &MirProgram, ptr_params: &[Vec<bool>], inst: &Inst) {
    match inst {
        Inst::Const(d, v) if ctx.info.const_val[d.0 as usize].is_none() && ctx.info.is_live(*d) => {
            s.push(' '); push_reg(s, *d); s.push('='); write_const(s, ctx.info.kind[d.0 as usize], *v); s.push_str(";\n");
        }
        Inst::Const(..) => {}
        Inst::Copy(d, a) => {
            let sk = if ctx.info.const_val[a.0 as usize].is_some() { ctx.info.kind[d.0 as usize] } else { ctx.kind_of(*a) };
            ctx.emit_def(s, *d, sk, |c, out| c.write_val(out, sk, *a));
        }
        Inst::GlobalAddr(d, o) => emit_addr(s, ctx, *d, *o, "((uint8_t*)qq_rodata)", "((uint8_t*)&qq_rodata["),
        Inst::GlobalDataAddr(d, o) => emit_addr(s, ctx, *d, *o, "qq_globals", "(&qq_globals["),
        Inst::StackAddr(d, o) => emit_addr(s, ctx, *d, *o, "frame", "(&frame["),
        Inst::FnAddr(d, fid) => ctx.emit_def(s, *d, LK::Int, |c, out| {
            let thunk = prog.callbacks.by_fn.get(fid).is_some_and(|&n| c.callbacks[n]);
            out.push_str(if thunk { "(uint64_t)(uintptr_t)&qq_cbfn" } else { "(uint64_t)(uintptr_t)&qq_f" });
            push_u64(out, u64::from(fid.0));
        }),
        Inst::Bin { dst, op, a, b } => {
            if !ctx.info.is_emitted(*dst) { return; }
            let rk = bin_result_kind(*op, ctx.kind_of(*a).is_ptr(), ctx.kind_of(*b).is_ptr());
            ctx.emit_def(s, *dst, rk, |c, out| write_bin(c, out, *op, *a, *b));
        }
        Inst::Un { dst, op, a } => {
            if !ctx.info.is_emitted(*dst) { return; }
            ctx.emit_def(s, *dst, un_result_kind(*op), |c, out| write_un(c, out, *op, *a));
        }
        Inst::Load { dst, addr, bytes, volatile } => emit_load(s, ctx, *dst, *addr, *bytes, *volatile),
        Inst::Store { addr, val, bytes, volatile } => emit_store(s, ctx, *addr, *val, *bytes, *volatile),
        Inst::MemCopy { dst, src, len } => emit_memop(s, ctx, *dst, Some(*src), *len),
        Inst::MemZero { dst, len } => emit_memop(s, ctx, *dst, None, *len),
        Inst::Call { dst, err, func, args } => {
            let cf = &prog.fns[func.0 as usize];
            let cpp = &ptr_params[func.0 as usize];
            let write_call = |c: &mut Ctx<'_>, out: &mut String| {
                out.push_str("qq_f"); push_u64(out, u64::from(func.0)); out.push('(');
                for (i, &a) in args.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    c.write_val(out, if cpp[i] { LK::Ptr } else { LK::Int }, a);
                }
                out.push(')');
            };
            if cf.fallible {
                s.push_str(" {qq_res _t="); write_call(ctx, s); s.push(';');
                if cf.returns_val && let Some(d) = dst && ctx.info.is_live(*d) { push_reg(s, *d); s.push_str("=_t.v;"); }
                if let Some(e) = err && ctx.info.is_live(*e) { push_reg(s, *e); s.push_str("=_t.e;"); }
                s.push_str("}\n");
            } else {
                ctx.emit_call(s, *dst, cf.returns_val.then_some(LK::Int), false, write_call);
            }
        }
        Inst::CallIndirect { dst, callee, sig, args } => {
            if let Some(&n) = sig.fn_ptr.and_then(|t| prog.callbacks.by_type.get(&t)) && ctx.callbacks[n] {
                let cb = &prog.callbacks.sigs[n];
                emit_foreign(ctx, s, *dst, args, &cb.params, cb.ret, (n as u32, Some(*callee)));
                return;
            }
            let ret = if sig.returns_val { "uint64_t" } else { "void" };
            let ps = u64_params(sig.params);
            ctx.emit_call(s, *dst, sig.returns_val.then_some(LK::Int), false, |c, out| {
                out.push_str("(("); out.push_str(ret); out.push_str("(*)("); out.push_str(&ps);
                out.push_str("))(uintptr_t)"); c.write_val(out, LK::Int, *callee); out.push_str(")(");
                write_int_args(c, out, args); out.push(')');
            });
        }
        Inst::ExternCall { dst, func, args } => {
            let ex = &prog.externs[func.0 as usize];
            emit_foreign(ctx, s, *dst, args, &ex.params, ex.ret, (func.0, None));
        }
        Inst::Runtime { dst, func, args } => {
            let rk = if matches!(func, RuntimeFn::Alloc | RuntimeFn::Realloc) { LK::Ptr } else { LK::Int };
            ctx.emit_call(s, *dst, func.returns_val().then_some(rk), true, |c, out| write_rt(c, out, *func, args));
        }
        Inst::Site { file, line, bounds } => if let Some(names) = ctx.symbols {
            super::trap::mark(s, names, *file, *line, *bounds, |s, l| ctx.write_val(s, LK::Int, l));
        },
        Inst::Trap { code } => { s.push_str(" qq_trap("); push_u64(s, u64::from(*code)); s.push_str(");\n"); }
    }
}

fn emit_foreign(ctx: &mut Ctx<'_>, s: &mut String, dst: Option<Local>, args: &[Local], params: &[ExternTy], ret: ExternTy, (id, fp): (u32, Option<Local>)) {
    let sret = matches!(ret, ExternTy::Record(_));
    let kind = (!sret && !matches!(ret, ExternTy::Void)).then(|| extern_repr(ret).1);
    ctx.emit_call(s, dst, kind, false, |c, out| {
        out.push_str(if fp.is_some() { "qq_call" } else { "qqx_" }); push_u64(out, u64::from(id)); out.push('(');
        if let Some(f) = fp { c.write_val(out, LK::Int, f); }
        let types = sret.then_some(ret).into_iter().chain(params.iter().copied());
        for (i, (&arg, param)) in args.iter().zip(types).enumerate() {
            if i != 0 || fp.is_some() { out.push(','); }
            let (ty, k) = extern_repr(param);
            if matches!(param, ExternTy::Int { signed: true, .. }) { out.push('('); out.push_str(ty); out.push(')'); }
            c.write_val(out, k, arg);
        }
        out.push(')');
    });
}

fn emit_memop(s: &mut String, ctx: &mut Ctx<'_>, dst: Local, src: Option<Local>, len: Local) {
    if ctx.is_zero(len) { return; }
    s.push(' ');
    if ctx.info.const_val[len.0 as usize].is_none() {
        s.push_str("if ("); ctx.write_val(s, LK::Int, len); s.push_str(") ");
    }
    if let Some(sr) = src {
        s.push_str("memmove("); ctx.write_val(s, LK::Ptr, dst); s.push(','); ctx.write_val(s, LK::Ptr, sr);
    } else {
        s.push_str("memset("); ctx.write_val(s, LK::Ptr, dst); s.push_str(",0");
    }
    s.push_str(",(size_t)"); ctx.write_val(s, LK::Int, len); s.push_str(");\n");
}

fn write_int_args(c: &mut Ctx<'_>, out: &mut String, args: &[Local]) {
    for (i, &a) in args.iter().enumerate() {
        if i > 0 { out.push(','); }
        c.write_val(out, LK::Int, a);
    }
}

fn emit_load(s: &mut String, ctx: &mut Ctx<'_>, dst: Local, addr: Local, bytes: u8, volatile: bool) {
    let di = dst.0 as usize;
    if volatile {
        let pre = match bytes { 1 => "qq_vld1(", 2 => "qq_vld2(", 4 => "qq_vld4(", _ => "qq_vld8(" };
        ctx.emit_call(s, Some(dst), Some(LK::Int), true, |c, out| {
            out.push_str(pre); c.write_val(out, LK::Ptr, addr); out.push(')');
        });
    } else if ctx.info.is_emitted(dst) {
        let (sk, pre) = match (bytes, ctx.info.kind[di]) {
            (8, LK::F64) => (LK::F64, "(*(const qq_f64t*)("),
            (4, LK::F32) => (LK::F32, "(*(const qq_f32t*)("),
            (1, _) => (LK::Int, "((uint64_t)*(const uint8_t*)("),
            (2, _) => (LK::Int, "((uint64_t)*(const qq_u16*)("),
            (4, _) => (LK::Int, "((uint64_t)*(const qq_u32*)("),
            _ => (LK::Int, "(*(const qq_u64*)("),
        };
        ctx.emit_def(s, dst, sk, |c, out| { out.push_str(pre); c.write_val(out, LK::Ptr, addr); out.push_str("))"); });
    }
}

fn emit_store(s: &mut String, ctx: &mut Ctx<'_>, addr: Local, val: Local, bytes: u8, volatile: bool) {
    s.push(' ');
    if volatile {
        s.push_str(match bytes { 1 => "qq_vst1(", 2 => "qq_vst2(", 4 => "qq_vst4(", _ => "qq_vst8(" });
        ctx.write_val(s, LK::Ptr, addr); s.push(','); ctx.write_val(s, LK::Int, val); s.push_str(");\n");
    } else {
        let (ty, want, cast) = match (bytes, ctx.kind_of(val)) {
            (8, LK::F64) => ("*(qq_f64t*)(", LK::F64, ")="),
            (4, LK::F32) => ("*(qq_f32t*)(", LK::F32, ")="),
            (1, _) => ("*(uint8_t*)(", LK::Int, ")=(uint8_t)"),
            (2, _) => ("*(qq_u16*)(", LK::Int, ")=(uint16_t)"),
            (4, _) => ("*(qq_u32*)(", LK::Int, ")=(uint32_t)"),
            _ => ("*(qq_u64*)(", LK::Int, ")="),
        };
        s.push_str(ty); ctx.write_val(s, LK::Ptr, addr); s.push_str(cast); ctx.write_val(s, want, val); s.push_str(";\n");
    }
}

fn write_ptr_off(c: &mut Ctx<'_>, out: &mut String, base: Local, off: Local, is_sub: bool) {
    if c.is_zero(off) { c.write_val(out, LK::Ptr, base); return; }
    out.push_str(if is_sub { "qq_ptr_sub(" } else { "qq_ptr_add(" });
    c.write_val(out, LK::Ptr, base);
    out.push(',');
    c.write_val(out, LK::Int, off);
    out.push(')');
}

fn write_bin(c: &mut Ctx<'_>, out: &mut String, op: MBinOp, a: Local, b: Local) {
    use MBinOp as O;
    let (ka, kb) = (c.kind_of(a), c.kind_of(b));
    if op == O::Add && ka.is_ptr() ^ kb.is_ptr() {
        let (p, o) = if ka.is_ptr() { (a, b) } else { (b, a) };
        write_ptr_off(c, out, p, o, false); return;
    }
    if op == O::Sub && ka.is_ptr() && !kb.is_ptr() { write_ptr_off(c, out, a, b, true); return; }
    if matches!(op, O::Eq | O::Ne)
        && ((ka.is_ptr() && (kb.is_ptr() || c.is_zero(b))) || (kb.is_ptr() && c.is_zero(a)))
    {
        out.push_str("((uint64_t)("); c.write_val(out, LK::Ptr, a);
        out.push_str(if op == O::Eq { "==" } else { "!=" });
        c.write_val(out, LK::Ptr, b); out.push_str("))"); return;
    }
    let infix = |c: &mut Ctx<'_>, out: &mut String, k: LK, sym: &str| {
        out.push('('); c.write_val(out, k, a); out.push_str(sym); c.write_val(out, k, b); out.push(')');
    };
    let cmp = |c: &mut Ctx<'_>, out: &mut String, k: LK, pre: &str, sym: &str| {
        out.push_str("((uint64_t)("); out.push_str(pre); c.write_val(out, k, a);
        out.push_str(sym); out.push_str(pre); c.write_val(out, k, b); out.push_str("))");
    };
    let mm = |c: &mut Ctx<'_>, out: &mut String, pre: &str, sym: &str| {
        out.push('('); out.push_str(pre); c.write_val(out, LK::Int, a); out.push_str(sym);
        out.push_str(pre); c.write_val(out, LK::Int, b); out.push('?');
        c.write_val(out, LK::Int, a); out.push(':'); c.write_val(out, LK::Int, b); out.push(')');
    };
    let fn2 = |c: &mut Ctx<'_>, out: &mut String, name: &str| {
        out.push_str(name); out.push('('); c.write_val(out, LK::Int, a); out.push(','); c.write_val(out, LK::Int, b); out.push(')');
    };
    match op {
        O::Add => infix(c, out, LK::Int, "+"), O::Sub => infix(c, out, LK::Int, "-"),
        O::Mul => infix(c, out, LK::Int, "*"), O::UDiv => infix(c, out, LK::Int, " / "),
        O::URem => infix(c, out, LK::Int, " % "), O::SDiv => fn2(c, out, "qq_sdiv"),
        O::SRem => fn2(c, out, "qq_srem"), O::ShrS => fn2(c, out, "qq_shrs"),
        O::And => infix(c, out, LK::Int, "&"), O::Or => infix(c, out, LK::Int, "|"), O::Xor => infix(c, out, LK::Int, "^"),
        O::Shl | O::ShrU => {
            out.push('('); c.write_val(out, LK::Int, a);
            out.push_str(if op == O::Shl { "<<(" } else { ">>(" }); c.write_val(out, LK::Int, b); out.push_str("&63))");
        }
        O::Eq => cmp(c, out, LK::Int, "", "=="), O::Ne => cmp(c, out, LK::Int, "", "!="),
        O::LtU => cmp(c, out, LK::Int, "", "<"), O::LeU => cmp(c, out, LK::Int, "", "<="),
        O::GtU => cmp(c, out, LK::Int, "", ">"), O::GeU => cmp(c, out, LK::Int, "", ">="),
        O::LtS => cmp(c, out, LK::Int, "(int64_t)", "<"), O::LeS => cmp(c, out, LK::Int, "(int64_t)", "<="),
        O::GtS => cmp(c, out, LK::Int, "(int64_t)", ">"), O::GeS => cmp(c, out, LK::Int, "(int64_t)", ">="),
        O::MinU => mm(c, out, "", "<"), O::MaxU => mm(c, out, "", ">"),
        O::MinS => mm(c, out, "(int64_t)", "<"), O::MaxS => mm(c, out, "(int64_t)", ">"),
        O::FAdd32 => infix(c, out, LK::F32, "+"), O::FSub32 => infix(c, out, LK::F32, "-"),
        O::FMul32 => infix(c, out, LK::F32, "*"), O::FDiv32 => infix(c, out, LK::F32, " / "),
        O::FEq32 => cmp(c, out, LK::F32, "", "=="), O::FNe32 => cmp(c, out, LK::F32, "", "!="),
        O::FLt32 => cmp(c, out, LK::F32, "", "<"), O::FLe32 => cmp(c, out, LK::F32, "", "<="),
        O::FGt32 => cmp(c, out, LK::F32, "", ">"), O::FGe32 => cmp(c, out, LK::F32, "", ">="),
        O::FAdd64 => infix(c, out, LK::F64, "+"), O::FSub64 => infix(c, out, LK::F64, "-"),
        O::FMul64 => infix(c, out, LK::F64, "*"), O::FDiv64 => infix(c, out, LK::F64, " / "),
        O::FEq64 => cmp(c, out, LK::F64, "", "=="), O::FNe64 => cmp(c, out, LK::F64, "", "!="),
        O::FLt64 => cmp(c, out, LK::F64, "", "<"), O::FLe64 => cmp(c, out, LK::F64, "", "<="),
        O::FGt64 => cmp(c, out, LK::F64, "", ">"), O::FGe64 => cmp(c, out, LK::F64, "", ">="),
    }
}

fn write_un(c: &mut Ctx<'_>, out: &mut String, op: MUnOp, a: Local) {
    use MUnOp as O;
    let (k, pre, post) = match op {
        O::Neg => (LK::Int, "(0ULL-", ")"), O::BitNot => (LK::Int, "(~", ")"),
        O::Sext8 => (LK::Int, "((uint64_t)(int64_t)(int8_t)", ")"),
        O::Sext16 => (LK::Int, "((uint64_t)(int64_t)(int16_t)", ")"),
        O::Sext32 => (LK::Int, "((uint64_t)(int64_t)(int32_t)", ")"),
        O::Zext8 => (LK::Int, "(", "&0xffULL)"), O::Zext16 => (LK::Int, "(", "&0xffffULL)"),
        O::Zext32 => (LK::Int, "(", "&0xffffffffULL)"),
        O::FNeg32 => (LK::F32, "(-(", "))"), O::FNeg64 => (LK::F64, "(-(", "))"),
        O::I64ToF64 => (LK::Int, "((double)(int64_t)", ")"), O::U64ToF64 => (LK::Int, "((double)", ")"),
        O::I64ToF32 => (LK::Int, "((float)(int64_t)", ")"), O::U64ToF32 => (LK::Int, "((float)", ")"),
        O::F64ToI64 => (LK::F64, "qq_as_f64_i64(", ")"), O::F64ToU64 => (LK::F64, "qq_as_f64_u64(", ")"),
        O::F32ToI64 => (LK::F32, "qq_as_f64_i64((double)", ")"), O::F32ToU64 => (LK::F32, "qq_as_f64_u64((double)", ")"),
        O::F32ToF64 => (LK::F32, "((double)", ")"), O::F64ToF32 => (LK::F64, "((float)", ")"),
    };
    out.push_str(pre); c.write_val(out, k, a); out.push_str(post);
}

fn write_rt(c: &mut Ctx<'_>, out: &mut String, func: RuntimeFn, args: &[Local]) {
    use RuntimeFn::*;
    let a = |i: usize| args.get(i).copied().unwrap_or(Local(0));
    match func {
        Alloc => { out.push_str("qq_alloc("); c.write_val(out, LK::Int, a(0)); out.push(')'); }
        Realloc => {
            out.push_str("qq_realloc("); c.write_val(out, LK::Ptr, a(0)); out.push(',');
            c.write_val(out, LK::Int, a(1)); out.push(')');
        }
        Free => { out.push_str("free("); c.write_val(out, LK::Ptr, a(0)); out.push(')'); }
        CloseFd => { out.push_str("(uint64_t)(int64_t)close((int)"); c.write_val(out, LK::Int, a(0)); out.push(')'); }
        ArgsLen => out.push_str("(uint64_t)qq_argc"),
        ClockNs => out.push_str("qq_clock_ns()"),
        PrintStr | EprintStr => {
            out.push_str("qq_fputs("); c.write_val(out, LK::Int, a(0)); out.push(',');
            c.write_val(out, LK::Int, a(1));
            out.push_str(if func == PrintStr { ",stdout)" } else { ",stderr)" });
        }
        PrintU => { out.push_str("printf(\"%llu\\n\",(unsigned long long)"); c.write_val(out, LK::Int, a(0)); out.push(')'); }
        PrintI => { out.push_str("printf(\"%lld\\n\",(long long)(int64_t)"); c.write_val(out, LK::Int, a(0)); out.push(')'); }
        PrintF => { out.push_str("printf(\"%.15g\\n\","); c.write_val(out, LK::F64, a(0)); out.push(')'); }
        _ => {
            out.push_str(super::rt::rt_helper_name(func)); out.push('('); write_int_args(c, out, args); out.push(')');
        }
    }
}

fn emit_term(s: &mut String, ctx: &mut Ctx<'_>, f: &MirFn, bi: usize, term: &Term) {
    let next = f.blocks.get(bi + 1).map_or(u32::MAX, |b| b.id.0);
    match term {
        Term::Jump(t) if t.0 != next => { s.push_str(" goto bb"); push_u64(s, u64::from(t.0)); s.push_str(";\n"); }
        Term::Jump(_) => {}
        Term::Branch { then_bb, else_bb, .. } if then_bb == else_bb => {
            if then_bb.0 != next { s.push_str(" goto bb"); push_u64(s, u64::from(then_bb.0)); s.push_str(";\n"); }
        }
        Term::Branch { cond, then_bb, else_bb } => {
            let (flip, unlikely, tgt, fall) = branch_layout(f, bi, *then_bb, *else_bb);
            s.push_str(" if (");
            if unlikely { s.push_str("QQ_UNLIKELY("); }
            if flip { s.push('!'); }
            ctx.write_val(s, LK::Int, *cond);
            if unlikely { s.push(')'); }
            s.push_str(") goto bb"); push_u64(s, u64::from(tgt)); s.push(';');
            if let Some(fb) = fall { s.push_str(" else goto bb"); push_u64(s, u64::from(fb)); s.push(';'); }
            s.push('\n');
        }
        Term::Return { val, err } => {
            if ctx.symbols.is_some() { s.push_str(super::trap::LEAVE); }
            if f.fallible {
                s.push_str(" return (qq_res){");
                if let Some(v) = val { ctx.write_val(s, LK::Int, *v); } else { s.push('0'); }
                s.push(',');
                if let Some(e) = err { s.push_str("(uint32_t)"); ctx.write_val(s, LK::Int, *e); } else { s.push('0'); }
                s.push_str("};\n");
            } else if f.returns_val {
                s.push_str(" return ");
                if let Some(v) = val { ctx.write_val(s, LK::Int, *v); } else { s.push('0'); }
                s.push_str(";\n");
            } else {
                s.push_str(" return;\n");
            }
        }
        Term::Unreachable => s.push_str(" qq_trap(0xfd);\n"),
    }
}
