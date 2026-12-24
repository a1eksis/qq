//! Let the C compiler classify aggregate arguments and results for the host ABI.
use super::analyze::LK;
use crate::mir::{ExternFn, ExternTy, MirProgram};
use std::collections::BTreeSet;
use std::fmt::Write;

pub(super) fn extern_repr(ty: ExternTy) -> (&'static str, LK) {
    use ExternTy::*;
    match ty {
        Void => ("void", LK::Int),
        Bool => ("_Bool", LK::Int),
        F32 => ("float", LK::F32),
        F64 => ("double", LK::F64),
        Record(_) => ("void*", LK::Ptr),
        Ptr { is_const } => (if is_const { "const void*" } else { "void*" }, LK::Ptr),
        Int { bits, signed } => (match (bits, signed) {
            (8, true) => "int8_t", (8, false) => "uint8_t",
            (16, true) => "int16_t", (16, false) => "uint16_t",
            (32, true) => "int32_t", (32, false) => "uint32_t",
            (_, true) => "int64_t", (_, false) => "uint64_t",
        }, LK::Int),
    }
}

fn c_type(s: &mut String, ty: ExternTy) {
    if let ExternTy::Record(n) = ty {
        let _ = write!(s, "qq_rec{n}");
    } else {
        s.push_str(extern_repr(ty).0);
    }
}

fn emit_types(s: &mut String, prog: &MirProgram, used: &BTreeSet<u32>) {
    let mut live = vec![false; prog.extern_records.len()];
    for &i in used {
        let ex = &prog.externs[i as usize];
        for ty in ex.params.iter().chain([&ex.ret]) {
            if let ExternTy::Record(n) = ty { live[*n] = true; }
        }
    }
    for (i, record) in prog.extern_records.iter().enumerate().rev() {
        if live[i] {
            for (ty, _) in &record.fields {
                if let ExternTy::Record(n) = ty { live[*n] = true; }
            }
        }
    }
    for (i, record) in prog.extern_records.iter().enumerate() {
        if !live[i] { continue; }
        s.push_str("typedef struct ");
        if record.packed { s.push_str("__attribute__((packed)) "); }
        s.push('{');
        for (k, (ty, dims)) in record.fields.iter().enumerate() {
            c_type(s, *ty);
            let _ = write!(s, " f{k}");
            for n in dims { let _ = write!(s, "[{n}]"); }
            s.push(';');
        }
        let _ = writeln!(s, "}} qq_rec{i};");
        let _ = writeln!(s, "_Static_assert(sizeof(qq_rec{i})=={} && _Alignof(qq_rec{i})=={},\"extern record layout\");", record.layout.size, record.layout.align);
    }
}

// Copy via memcpy, since a MIR address can refer to bytes or a packed field.
fn bridge(s: &mut String, ex: &ExternFn) {
    let id = ex.id.0;
    let sret = matches!(ex.ret, ExternTy::Record(_));
    let ret = if sret { "void" } else { extern_repr(ex.ret).0 };
    let _ = write!(s, "static inline {ret} qqx_{id}(");
    if sret { s.push_str("void *dst"); }
    for (i, &ty) in ex.params.iter().enumerate() {
        if i != 0 || sret { s.push(','); }
        let _ = write!(s, "{} a{i}", extern_repr(ty).0);
    }
    s.push_str("){");
    for (i, &ty) in ex.params.iter().enumerate() {
        if let ExternTy::Record(n) = ty {
            let _ = write!(s, "qq_rec{n} v{i};memcpy(&v{i},a{i},sizeof(v{i}));");
        }
    }
    match ex.ret {
        ExternTy::Record(n) => { let _ = write!(s, "qq_rec{n} r="); }
        ExternTy::Void => {}
        _ => s.push_str("return "),
    }
    let _ = write!(s, "qq_ext{id}(");
    for (i, ty) in ex.params.iter().enumerate() {
        if i != 0 { s.push(','); }
        let prefix = if matches!(ty, ExternTy::Record(_)) { 'v' } else { 'a' };
        let _ = write!(s, "{prefix}{i}");
    }
    s.push_str(");");
    if sret { s.push_str("memcpy(dst,&r,sizeof(r));"); }
    s.push_str("}\n");
}

pub(super) fn emit(s: &mut String, prog: &MirProgram, used: &BTreeSet<u32>) {
    if used.is_empty() { return; }
    // Private identifiers avoid collisions with libc declarations and macros.
    s.push_str("#ifdef __APPLE__\n#define QQ_SYM(s) __asm__(\"_\" s)\n#else\n#define QQ_SYM(s) __asm__(s)\n#endif\n");
    if !prog.extern_records.is_empty() { emit_types(s, prog, used); }
    for &i in used {
        let ex = &prog.externs[i as usize];
        let adapter = ex.params.iter().chain([&ex.ret]).any(|t| matches!(t, ExternTy::Record(_)));
        s.push_str("extern ");
        c_type(s, ex.ret);
        let name = if adapter { "qq_ext" } else { "qqx_" };
        let _ = write!(s, " {name}{i}(");
        if ex.params.is_empty() { s.push_str("void"); }
        for (pi, &ty) in ex.params.iter().enumerate() {
            if pi > 0 { s.push(','); }
            c_type(s, ty);
        }
        s.push_str(") QQ_SYM(\"");
        for b in ex.link_name.bytes() {
            if b.is_ascii_alphanumeric() || b == b'_' { s.push(b as char); }
            else { let _ = write!(s, "\\{b:03o}"); }
        }
        s.push_str("\");\n");
        if adapter { bridge(s, ex); }
    }
}
