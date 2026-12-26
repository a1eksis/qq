//! Validate resolved extern signatures after all close methods are registered.
use super::collect::Checker;
use crate::ast::Decl;
use crate::types::{Ty, TyId};

struct Abi {
    seen: Vec<bool>,
    pending: Vec<TyId>,
    error_seen: Vec<bool>,
    error_pending: Vec<TyId>,
}

impl Abi {
    // Arrays decay at a C call boundary. Only record fields retain their layout.
    fn add(&mut self, c: &Checker<'_>, mut ty: TyId, mut void: bool, mut field: bool) -> bool {
        loop {
            match *c.types.get(ty) {
                Ty::Void => return void,
                Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str | Ty::Bytes => return true,
                Ty::Ptr { inner, .. } => {
                    if let Ty::Struct(id) = *c.types.get(inner) && c.types.structs[id.0 as usize].opaque {
                        return true;
                    }
                    ty = inner;
                    void = true;
                    field = false;
                }
                Ty::Array { inner, len } if field && len > 0 => ty = inner,
                Ty::Slice { inner, .. } => match c.types.get(inner) {
                    Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str => return true,
                    Ty::Struct(_) => ty = inner,
                    _ => return false,
                },
                Ty::Enum(id) => {
                    return !c.types.enums[id.0 as usize].is_tagged && !c.explicit_close(ty);
                }
                Ty::Struct(_) | Ty::FnPtr { .. } => {
                    if !self.seen[ty.0 as usize] {
                        self.seen[ty.0 as usize] = true;
                        self.pending.push(ty);
                    }
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn members(&mut self, c: &Checker<'_>, ty: TyId) -> bool {
        match c.types.get(ty) {
            Ty::Struct(sid) => {
                let s = &c.types.structs[sid.0 as usize];
                s.generic_origin.is_none()
                    && s.layout.size != 0
                    && !s.fields.is_empty()
                    && !s.name.starts_with("__tup$")
                    && !c.is_owned_closure(ty)
                    && !c.explicit_close(ty)
                    && s.fields
                        .iter()
                        .all(|f| c.types.layout(f.ty).size != 0 && self.add(c, f.ty, false, true))
            }
            Ty::FnPtr { params, ret } => {
                params.iter().all(|&p| self.add(c, p, false, false))
                    && self.add(c, *ret, true, false)
            }
            _ => false,
        }
    }

    fn contains_error(&mut self, c: &Checker<'_>, root: TyId) -> bool {
        self.error_pending.clear();
        self.error_pending.push(root);
        let mut found = false;
        let mut i = 0;
        while i < self.error_pending.len() {
            let ty = self.error_pending[i];
            i += 1;
            let id = ty.0 as usize;
            if id >= self.error_seen.len() {
                found = true;
                break;
            }
            if ty == c.types.error {
                found = true;
                break;
            }
            if self.error_seen[id] {
                continue;
            }
            self.error_seen[id] = true;
            match c.types.get(ty) {
                Ty::Ptr { inner, .. }
                | Ty::Slice { inner, .. }
                | Ty::Array { inner, .. }
                | Ty::Opt(inner) => self.error_pending.push(*inner),
                Ty::Struct(sid) => {
                    let s = &c.types.structs[sid.0 as usize];
                    if let Some((_, _, args)) = &s.generic_origin {
                        self.error_pending.extend(args.iter().copied());
                    }
                    self.error_pending.extend(s.fields.iter().map(|f| f.ty));
                }
                Ty::Enum(eid) => {
                    let e = &c.types.enums[eid.0 as usize];
                    if let Some((_, _, args)) = &e.generic_origin {
                        self.error_pending.extend(args.iter().copied());
                    }
                    self.error_pending
                        .extend(e.variants.iter().flat_map(|v| v.fields.iter().map(|f| f.1)));
                }
                Ty::FnPtr { params, ret } | Ty::Closure { params, ret, .. } => {
                    self.error_pending.extend(params.iter().copied());
                    self.error_pending.push(*ret);
                }
                Ty::Iface(iid) => {
                    for method in &c.types.ifaces[iid.0 as usize].methods {
                        self.error_pending.extend(method.params.iter().map(|p| p.1));
                        self.error_pending.push(method.ret);
                    }
                }
                _ => {}
            }
        }
        for ty in self.error_pending.drain(..) {
            let id = ty.0 as usize;
            if id < self.error_seen.len() {
                self.error_seen[id] = false;
            }
        }
        found
    }

    fn accepts(&mut self, c: &Checker<'_>, ty: TyId, result: bool) -> bool {
        self.pending.clear();
        if self.contains_error(c, ty) {
            return true;
        }
        if !self.add(c, ty, result, false) {
            return false;
        }
        // Pointer cycles share marks. Cache them only if the entire graph passed.
        let mut i = 0;
        while i < self.pending.len() {
            if !self.members(c, self.pending[i]) {
                for id in &self.pending {
                    self.seen[id.0 as usize] = false;
                }
                return false;
            }
            i += 1;
        }
        true
    }
}

fn valid_link_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
}

impl Checker<'_> {
    pub(super) fn check_extern_types(&mut self) {
        if self.externs.is_empty() {
            return;
        }
        let mut abi = Abi {
            seen: vec![false; self.types.tys.len()],
            pending: Vec::new(),
            error_seen: vec![false; self.types.tys.len()],
            error_pending: Vec::new(),
        };
        for (mi, names) in self.extern_map.iter().enumerate() {
            if names.is_empty() {
                continue;
            }
            for (di, decl) in self.modules[mi].decls.iter().enumerate() {
                let Decl::ExternFn { name, link_name, params, .. } = decl else {
                    continue;
                };
                if self.is_dup(mi, di) {
                    continue;
                }
                let ex = &self.externs[names[name].0 as usize];
                if let Some(link) = link_name
                    && !valid_link_name(link)
                {
                    self.diags.error(
                        "E116",
                        ex.span,
                        "extern link name must start with an ASCII letter or _ and contain only ASCII letters, digits, _ . $",
                    );
                }
                for (param, &(_, ty)) in params.iter().zip(&ex.params) {
                    if !abi.accepts(self, ty, false) {
                        self.diags.error(
                            "E116",
                            param.span,
                            format!("extern parameter '{}' is not FFI-safe", param.name),
                        );
                    }
                }
                if !abi.accepts(self, ex.ret, true) {
                    self.diags
                        .error("E116", ex.span, "extern return type is not FFI-safe");
                }
            }
        }
    }
}
