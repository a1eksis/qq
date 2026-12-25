use crate::ast::Module;
use crate::sha256::Hasher;
use crate::types::{Ty, TyId, TypeArena};

pub(super) fn try_mangle(
    types: &TypeArena,
    modules: &[Module],
    base: &str,
    args: &[TyId],
) -> String {
    if base.len() > 4096 {
        return compact_name(types, modules, base, args);
    }
    let mut out = String::with_capacity(base.len().min(4096));
    out.push_str(base);
    for &arg in args {
        if out.len() > 4096 {
            break;
        }
        push(&mut out, "$");
        mangle_ty(types, arg, &mut out);
    }
    if out.len() > 4096 {
        compact_name(types, modules, base, args)
    } else {
        out
    }
}

fn push(out: &mut String, s: &str) {
    if out.len() > 4096 {
        return;
    }
    if s.len() > 4096 - out.len() {
        out.push_str(&"_".repeat(4097 - out.len()));
    } else {
        out.push_str(s);
    }
}

fn push_name(out: &mut String, s: &str) {
    if out.len() > 4096 {
        return;
    }
    for c in s.chars() {
        push_char(out, if c.is_ascii_alphanumeric() { c } else { '_' });
        if out.len() > 4096 {
            return;
        }
    }
}

fn push_char(out: &mut String, c: char) {
    if out.len() > 4096 {
        return;
    }
    out.push(c);
}

fn mangle_ty(types: &TypeArena, ty: TyId, out: &mut String) {
    if out.len() > 4096 {
        return;
    }
    match types.get(ty) {
        Ty::Error => push(out, "err"),
        Ty::Void => push(out, "void"),
        Ty::Bool => push(out, "bool"),
        Ty::Int { bits, signed } => {
            push(out, &format!("{}{bits}", if *signed { 'i' } else { 'u' }))
        }
        Ty::Float { bits } => push(out, &format!("f{bits}")),
        Ty::Str => push(out, "str"),
        Ty::Bytes => push(out, "bytes"),
        Ty::Ptr { is_const, inner } => {
            push(out, if *is_const { "cptr_" } else { "ptr_" });
            mangle_ty(types, *inner, out);
        }
        Ty::Slice { is_const, inner } => {
            push(out, if *is_const { "cslice_" } else { "slice_" });
            mangle_ty(types, *inner, out);
        }
        Ty::Opt(inner) => {
            push(out, "opt_");
            mangle_ty(types, *inner, out);
        }
        Ty::Array { inner, len } => {
            push(out, &format!("arr_{len}_"));
            mangle_ty(types, *inner, out);
        }
        Ty::Struct(sid) => push_name(out, &types.structs[sid.0 as usize].name),
        Ty::Enum(eid) => push_name(out, &types.enums[eid.0 as usize].name),
        Ty::Iface(iid) => push_name(out, &types.ifaces[iid.0 as usize].name),
        Ty::FnPtr { params, ret } => {
            push(out, "fn");
            for &p in params {
                push(out, "_");
                mangle_ty(types, p, out);
            }
            push(out, "_");
            mangle_ty(types, *ret, out);
        }
        Ty::Closure {
            params,
            ret,
            effects,
        } => {
            push(out, &format!("cl{}_", effects.0));
            for &p in params {
                mangle_ty(types, p, out);
                push(out, "_");
            }
            mangle_ty(types, *ret, out);
        }
    }
}

fn compact_name(types: &TypeArena, modules: &[Module], base: &str, args: &[TyId]) -> String {
    let mut h = Hasher::new();
    h.update(b"qq-mono-name-v1");
    hash_string(&mut h, base);
    h.update_u64(args.len() as u64);
    for &arg in args {
        hash_ty(types, modules, arg, &mut h);
    }
    format!("{}$h{}", compact_prefix(base), h.finish_hex())
}

pub(super) fn is_compact_name(name: &str) -> bool {
    if !(67..=78).contains(&name.len()) {
        return false;
    }
    let bytes = name.as_bytes();
    let start = bytes.len() - 66;
    bytes[start..start + 2] == *b"$h"
        && bytes[start + 2..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

pub(super) fn has_compact_fn_name_collision(
    fns: &[super::FnSig],
    module: usize,
    recv: Option<crate::types::StructId>,
    recv_enum: Option<crate::types::EnumId>,
    name: &str,
) -> bool {
    is_compact_name(name)
        && fns.iter().any(|f| {
            f.module == module && f.recv == recv && f.recv_enum == recv_enum && f.name == name
        })
}

fn compact_prefix(base: &str) -> String {
    let mut prefix = String::with_capacity(12);
    for (i, &b) in base.as_bytes().iter().take(12).enumerate() {
        let valid = b.is_ascii_alphanumeric() || b == b'_';
        prefix.push(if valid {
            b as char
        } else if i == 0 {
            'q'
        } else {
            '_'
        });
    }
    if prefix.is_empty() {
        return "q".into();
    }
    prefix
}

fn hash_string(h: &mut Hasher, s: &str) {
    h.update_u64(s.len() as u64);
    h.update(s.as_bytes());
}

fn hash_module(h: &mut Hasher, modules: &[Module], module: usize) {
    if let Some(m) = modules.get(module) {
        hash_string(h, &m.name);
    } else {
        hash_string(h, "");
    }
}

fn hash_ty(types: &TypeArena, modules: &[Module], ty: TyId, h: &mut Hasher) {
    match types.get(ty) {
        Ty::Error => h.update(&[0]),
        Ty::Void => h.update(&[1]),
        Ty::Bool => h.update(&[2]),
        Ty::Int { bits, signed } => {
            h.update(&[3]);
            h.update_u64(*bits as u64);
            h.update(&[*signed as u8]);
        }
        Ty::Float { bits } => {
            h.update(&[4]);
            h.update_u64(*bits as u64);
        }
        Ty::Str => h.update(&[5]),
        Ty::Bytes => h.update(&[6]),
        Ty::Ptr { is_const, inner } => {
            h.update(&[7, *is_const as u8]);
            hash_ty(types, modules, *inner, h);
        }
        Ty::Slice { is_const, inner } => {
            h.update(&[8, *is_const as u8]);
            hash_ty(types, modules, *inner, h);
        }
        Ty::Array { inner, len } => {
            h.update(&[9]);
            h.update_u64(*len);
            hash_ty(types, modules, *inner, h);
        }
        Ty::Opt(inner) => {
            h.update(&[10]);
            hash_ty(types, modules, *inner, h);
        }
        Ty::Struct(sid) => {
            let s = &types.structs[sid.0 as usize];
            if let Some(sig) = s.erased_signature {
                h.update(&[17]);
                hash_ty(types, modules, sig, h);
            } else if s.name.starts_with("__tup$") {
                h.update(&[16]);
                h.update_u64(s.fields.len() as u64);
                for f in &s.fields {
                    hash_ty(types, modules, f.ty, h);
                }
            } else {
                h.update(&[11]);
                if let Some((mi, name, args)) = &s.generic_origin {
                    h.update(&[1]);
                    hash_module(h, modules, *mi);
                    hash_string(h, name);
                    h.update_u64(args.len() as u64);
                    for &arg in args {
                        hash_ty(types, modules, arg, h);
                    }
                } else {
                    h.update(&[0]);
                    hash_module(h, modules, s.module);
                    hash_string(h, &s.name);
                    h.update_u64(0);
                }
            }
        }
        Ty::Enum(eid) => {
            let e = &types.enums[eid.0 as usize];
            h.update(&[12]);
            if let Some((mi, name, args)) = &e.generic_origin {
                h.update(&[1]);
                hash_module(h, modules, *mi);
                hash_string(h, name);
                h.update_u64(args.len() as u64);
                for &arg in args {
                    hash_ty(types, modules, arg, h);
                }
            } else {
                h.update(&[0]);
                hash_module(h, modules, e.module);
                hash_string(h, &e.name);
                h.update_u64(0);
            }
        }
        Ty::Iface(iid) => {
            let i = &types.ifaces[iid.0 as usize];
            h.update(&[13]);
            hash_module(h, modules, i.module);
            hash_string(h, &i.name);
        }
        Ty::FnPtr { params, ret } => {
            h.update(&[14]);
            h.update_u64(params.len() as u64);
            for &p in params {
                hash_ty(types, modules, p, h);
            }
            hash_ty(types, modules, *ret, h);
        }
        Ty::Closure {
            params,
            ret,
            effects,
        } => {
            h.update(&[15]);
            h.update_u64(effects.0 as u64);
            h.update_u64(params.len() as u64);
            for &p in params {
                hash_ty(types, modules, p, h);
            }
            hash_ty(types, modules, *ret, h);
        }
    }
}
