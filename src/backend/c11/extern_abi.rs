//! Let the C compiler classify aggregate arguments and results for the host ABI.
use super::{Used, analyze::LK};
use crate::mir::{ExternRecordPtr, ExternSig, ExternTy, MirProgram};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

pub(super) fn extern_repr(ty: ExternTy) -> (&'static str, LK) {
    use ExternTy::*;
    match ty {
        Void => ("void", LK::Int),
        Bool => ("_Bool", LK::Int),
        F32 => ("float", LK::F32),
        F64 => ("double", LK::F64),
        Record(_) => ("void*", LK::Ptr),
        Callback(_) => ("uint64_t", LK::Int),
        Ptr { is_const, .. } => (if is_const { "const void*" } else { "void*" }, LK::Ptr),
        Int { bits, signed } => (match (bits, signed) {
            (8, true) => "int8_t", (8, false) => "uint8_t",
            (16, true) => "int16_t", (16, false) => "uint16_t",
            (32, true) => "int32_t", (32, false) => "uint32_t",
            (_, true) => "int64_t", (_, false) => "uint64_t",
        }, LK::Int),
    }
}

fn record_ptr(prog: &MirProgram, ty: ExternTy) -> Option<&ExternRecordPtr> {
    let ExternTy::Ptr { source: Some(id), .. } = ty else { return None };
    prog.extern_record_ptrs.get(&id)
}

fn c_type(s: &mut String, prog: &MirProgram, ty: ExternTy) {
    if let ExternTy::Record(n) = ty {
        let _ = write!(s, "qq_rec{n}");
    } else if let ExternTy::Callback(n) = ty {
        let _ = write!(s, "qq_cb{n}");
    } else if let Some(ptr) = record_ptr(prog, ty) {
        let mut qualifiers = ptr.qualifiers.iter().rev();
        if qualifiers.next() == Some(&true) { s.push_str("const "); }
        let _ = write!(s, "qq_rec{}*", ptr.record);
        for &is_const in qualifiers { s.push_str(if is_const { " const*" } else { "*" }); }
    } else {
        s.push_str(extern_repr(ty).0);
    }
}

pub(super) fn active<'a>(prog: &'a MirProgram, used: &'a Used) -> impl Iterator<Item = (usize, &'a ExternSig)> {
    prog.callbacks.sigs.iter().enumerate().filter(|&(n, _)| used.callbacks[n])
}

// C11 requires compatible tags and matching member names across translation units.
// Keep a private spelling for records without a unique, usable C name.
fn c_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.starts_with("qq") && !name.starts_with("QQ_")
        && !matches!(name,
            "auto" | "bool" | "break" | "case" | "char" | "const" | "continue" | "default" | "do"
            | "double" | "else" | "enum" | "extern" | "float" | "for" | "goto" | "if" | "inline"
            | "int" | "long" | "register" | "restrict" | "return" | "short" | "signed" | "sizeof"
            | "static" | "struct" | "switch" | "typedef" | "union" | "unsigned" | "void" | "volatile" | "while")
}

fn record_tags(prog: &MirProgram) -> Vec<Option<&str>> {
    let mut tags = vec![None; prog.extern_records.len()];
    let mut seen = HashMap::new();
    for (i, r) in prog.extern_records.iter().enumerate() {
        if r.layout.is_none() && let Some(name) = r.name.as_deref() {
            tags[i] = Some(name);
            seen.insert(name, None);
        }
    }
    for (i, r) in prog.extern_records.iter().enumerate() {
        let Some(name) = r.name.as_deref().filter(|_| r.layout.is_some()) else { continue };
        // Count all extern records, so reachability cannot change a shared tag.
        if let Some(prev) = seen.insert(name, Some(i)) {
            if let Some(prev) = prev { tags[prev] = None; }
        } else if name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            && c_name(name) && r.fields.iter().all(|(f, _, _)| c_name(f))
        {
            tags[i] = Some(name);
        }
    }
    tags
}

fn write_tag(s: &mut String, i: usize, name: Option<&str>) {
    if let Some(tag) = name { s.push_str(tag); }
    else { let _ = write!(s, "qq_rec{i}"); }
}

fn emit_types(s: &mut String, prog: &MirProgram, used: &Used) {
    let mut live = vec![false; prog.extern_records.len()];
    let mut forward = live.clone();
    let mut mark = |ty, live: &mut [bool]| {
        if let ExternTy::Record(n) = ty { live[n] = true; }
        else if let Some(ptr) = record_ptr(prog, ty) { forward[ptr.record] = true; }
    };
    for &i in &used.externs {
        let ex = &prog.externs[i as usize];
        for ty in ex.params.iter().chain([&ex.ret]) {
            mark(*ty, &mut live);
        }
    }
    for (_, sig) in active(prog, used) {
        for ty in sig.params.iter().chain([&sig.ret]) {
            mark(*ty, &mut live);
        }
    }
    for (i, record) in prog.extern_records.iter().enumerate().rev() {
        if live[i] {
            for (_, ty, _) in &record.fields {
                mark(*ty, &mut live);
            }
        }
    }
    let tags = record_tags(prog);
    let mut names = BTreeSet::new();
    for (i, record) in prog.extern_records.iter().enumerate() {
        if (live[i] || forward[i]) && let Some(tag) = tags[i] {
            names.insert(tag);
            if live[i] { names.extend(record.fields.iter().map(|(name, _, _)| name.as_str())); }
        }
    }
    // Shield declarations from header macros. C forbids even #undef defined.
    names.remove("defined");
    for name in &names {
        let _ = writeln!(s, "#pragma push_macro(\"{name}\")\n#undef {name}");
    }
    for (i, &needed) in live.iter().enumerate() {
        if !needed && !forward[i] { continue; }
        s.push_str("typedef struct ");
        write_tag(s, i, tags[i]);
        let _ = writeln!(s, " qq_rec{i};");
    }
    for (i, sig) in active(prog, used) {
        s.push_str("typedef ");
        c_type(s, prog, sig.ret);
        let _ = write!(s, " (*qq_cb{i})(");
        prototype(s, prog, &sig.params, false);
        s.push_str(");\n");
    }
    for (i, record) in prog.extern_records.iter().enumerate() {
        let Some(layout) = record.layout.filter(|_| live[i]) else { continue };
        s.push_str("struct ");
        if record.packed { s.push_str("__attribute__((packed)) "); }
        write_tag(s, i, tags[i]);
        s.push('{');
        for (k, (name, ty, dims)) in record.fields.iter().enumerate() {
            c_type(s, prog, *ty);
            if tags[i].is_some() { let _ = write!(s, " {name}"); }
            else { let _ = write!(s, " f{k}"); }
            for n in dims { let _ = write!(s, "[{n}]"); }
            s.push(';');
        }
        s.push_str("};\n");
        let _ = writeln!(s, "_Static_assert(sizeof(qq_rec{i})=={} && _Alignof(qq_rec{i})=={},\"extern record layout\");", layout.size, layout.align);
    }
    for name in names {
        let _ = writeln!(s, "#pragma pop_macro(\"{name}\")");
    }
}

fn prototype(s: &mut String, prog: &MirProgram, params: &[ExternTy], names: bool) {
    if params.is_empty() { s.push_str("void"); }
    for (i, &ty) in params.iter().enumerate() {
        if i != 0 { s.push(','); }
        c_type(s, prog, ty);
        if names { let _ = write!(s, " a{i}"); }
    }
}

// MIR uses addresses for record values. Copy through memcpy because an address
// can refer to a packed field. The C compiler classifies arguments and results.
fn bridge(s: &mut String, prog: &MirProgram, id: u32, params: &[ExternTy], ret: ExternTy, indirect: bool) {
    use ExternTy::*;
    let sret = matches!(ret, Record(_));
    let result = if sret { "void" } else { extern_repr(ret).0 };
    let name = if indirect { "qq_call" } else { "qqx_" };
    let _ = write!(s, "static inline {result} {name}{id}(");
    if indirect { s.push_str("uint64_t fp"); }
    else if !sret && params.is_empty() { s.push_str("void"); }
    if sret {
        if indirect { s.push(','); }
        s.push_str("void *dst");
    }
    for (i, &ty) in params.iter().enumerate() {
        if i != 0 || sret || indirect { s.push(','); }
        let _ = write!(s, "{} a{i}", extern_repr(ty).0);
    }
    s.push_str("){");
    for (i, &ty) in params.iter().enumerate() {
        if let Record(n) = ty {
            let _ = write!(s, "qq_rec{n} v{i};memcpy(&v{i},a{i},sizeof(v{i}));");
        }
    }
    match ret {
        Record(n) => { let _ = write!(s, "qq_rec{n} r="); }
        Callback(_) => s.push_str("return (uint64_t)(uintptr_t)"),
        Void => {}
        _ if record_ptr(prog, ret).is_some() => { let _ = write!(s, "return ({result})"); }
        _ => s.push_str("return "),
    }
    if indirect { let _ = write!(s, "((qq_cb{id})(uintptr_t)fp)("); }
    else { let _ = write!(s, "qq_ext{id}("); }
    for (i, &ty) in params.iter().enumerate() {
        if i != 0 { s.push(','); }
        if let Callback(n) = ty { let _ = write!(s, "(qq_cb{n})(uintptr_t)"); }
        else if record_ptr(prog, ty).is_some() {
            s.push('('); c_type(s, prog, ty); s.push(')');
        }
        let prefix = if matches!(ty, Record(_)) { 'v' } else { 'a' };
        let _ = write!(s, "{prefix}{i}");
    }
    s.push_str(");");
    if sret { s.push_str("memcpy(dst,&r,sizeof(r));"); }
    s.push_str("}\n");
}

// Address-taken qq functions use word parameters. Give C one stable, typed
// entry point per function, including when the translation unit is split.
fn thunk(s: &mut String, prog: &MirProgram, id: u32, sig: &ExternSig, decl: bool) {
    use ExternTy::*;
    s.push_str("static ");
    c_type(s, prog, sig.ret);
    let _ = write!(s, " qq_cbfn{id}(");
    prototype(s, prog, &sig.params, true);
    if decl { s.push_str(");\n"); return; }
    s.push_str(") {\n");
    match sig.ret {
        Record(n) => { let _ = write!(s, "qq_rec{n} r;"); }
        Void => {}
        F32 => s.push_str("return qq_as_f32("),
        F64 => s.push_str("return qq_as_f64("),
        ty => {
            s.push_str("return ("); c_type(s, prog, ty); s.push(')');
            if matches!(ty, Ptr { .. } | Callback(_)) { s.push_str("(uintptr_t)"); }
        }
    }
    let _ = write!(s, "qq_f{id}(");
    let sret = matches!(sig.ret, Record(_));
    if sret { s.push_str("(uint64_t)(uintptr_t)&r"); }
    for (i, ty) in sig.params.iter().enumerate() {
        if i != 0 || sret { s.push(','); }
        let pre = match ty {
            Record(_) => "(uint64_t)(uintptr_t)&",
            Callback(_) | Ptr { .. } => "(uint64_t)(uintptr_t)",
            F32 => "qq_u32f(",
            F64 => "qq_u64f(",
            _ => "(uint64_t)",
        };
        let _ = write!(s, "{pre}a{i}");
        if matches!(ty, F32 | F64) { s.push(')'); }
    }
    if matches!(sig.ret, F32 | F64) { s.push(')'); }
    s.push_str(");");
    if sret { s.push_str("return r;"); }
    s.push_str("\n}\n");
}

pub(super) fn emit_thunks(s: &mut String, prog: &MirProgram, live: &[bool], callbacks: &[bool]) {
    if prog.callbacks.by_fn.is_empty() { return; }
    for decl in [true, false] {
        for &fid in &prog.addr_taken_fns {
            if live[fid.0 as usize] && let Some(&idx) = prog.callbacks.by_fn.get(&fid) && callbacks[idx] {
                thunk(s, prog, fid.0, &prog.callbacks.sigs[idx], decl);
            }
        }
    }
}

pub(super) fn emit(s: &mut String, prog: &MirProgram, used: &Used) {
    if used.externs.is_empty() { return; }
    // Private function identifiers avoid collisions with libc declarations and macros.
    s.push_str("#ifdef __APPLE__\n#define QQ_SYM(s) __asm__(\"_\" s)\n#else\n#define QQ_SYM(s) __asm__(s)\n#endif\n");
    emit_types(s, prog, used);
    for (n, sig) in active(prog, used) {
        bridge(s, prog, n as u32, &sig.params, sig.ret, true);
    }
    for &i in &used.externs {
        let ex = &prog.externs[i as usize];
        let adapter = ex.params.iter().chain([&ex.ret]).any(|&ty| {
            matches!(ty, ExternTy::Record(_) | ExternTy::Callback(_)) || record_ptr(prog, ty).is_some()
        });
        s.push_str("extern ");
        c_type(s, prog, ex.ret);
        let name = if adapter { "qq_ext" } else { "qqx_" };
        let _ = write!(s, " {name}{i}(");
        prototype(s, prog, &ex.params, false);
        s.push_str(") QQ_SYM(\"");
        for b in ex.link_name.bytes() {
            if b.is_ascii_alphanumeric() || b == b'_' { s.push(b as char); }
            else { let _ = write!(s, "\\{b:03o}"); }
        }
        s.push_str("\");\n");
        if adapter { bridge(s, prog, i, &ex.params, ex.ret, false); }
    }
}
