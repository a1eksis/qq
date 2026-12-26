//! Bounded destination projections for retained call stores.
use super::*;
use super::super::ir::SC_NO;
use super::super::summary::StoreEdge;

const MAX_PATH: u32 = 0x0fff_ffff;

pub(in crate::check::scfg) fn decode_path(path: u32) -> Option<([u32; 6], usize)> {
    if path > MAX_PATH { return None; }
    let mut fields = [0; 6];
    let (mut tag, mut len) = (path, 0);
    while tag != 0 {
        if len == fields.len() { return None; }
        fields[len] = (tag - 1) % 31;
        tag = (tag - 1) / 31;
        len += 1;
    }
    fields[..len].reverse();
    Some((fields, len))
}

pub(in crate::check::scfg) fn compose_path(prefix: u32, suffix: u32) -> u32 {
    let Some((fields, len)) = decode_path(suffix) else { return SC_NO };
    if decode_path(prefix).is_none() { return SC_NO; }
    fields[..len].iter().try_fold(prefix, |tag, field|
        tag.checked_mul(31)?.checked_add(field + 1).filter(|tag| *tag <= MAX_PATH)).unwrap_or(SC_NO)
}

impl Walk<'_> {
    pub(super) fn store_path(&self, mut id: ExprId, slot: u32) -> u32 {
        let mut fields = [0; 6];
        let (mut len, mut deref) = (0, false);
        for _ in 0..16 {
            match self.c.program.arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    let Some(ExprRes::FieldAccess(_, field) | ExprRes::SelfField(_, field)) = self.c.expr_res.get(&id) else { return SC_NO };
                    if *field >= 31 || len == fields.len() { return SC_NO; }
                    fields[len] = *field as u32; len += 1; id = *base;
                }
                Expr::AddrOf(inner) => id = *inner,
                Expr::Deref(inner) if !deref && matches!(self.c.program.arena.get_expr(*inner).0, Expr::Ident(_)) => {
                    deref = true; id = *inner;
                }
                Expr::Cast { inner, .. } if self.c.ty_of(id) == self.c.ty_of(*inner) => id = *inner,
                Expr::Ident(_) => {
                    let root = match self.c.expr_res.get(&id) {
                        Some(ExprRes::SelfField(_, field)) if slot == 0 && self.receiver() => {
                            if *field >= 31 || len == fields.len() { return SC_NO; }
                            fields[len] = *field as u32; len += 1; true
                        }
                        Some(ExprRes::Capture(i, _)) => self.sig.params.len() + i + 1 == slot as usize,
                        Some(ExprRes::Local(name)) if slot == 0 => self.receiver_ident(id) && name == "self",
                        Some(ExprRes::Local(name)) => self.sig.params.get(slot as usize - 1).is_some_and(|p| p.0 == *name)
                            && self.locals.iter().rev().find(|(n, ..)| n == name).is_some_and(|(_, _, param)| *param),
                        _ => false,
                    };
                    if !root { return SC_NO; }
                    return fields[..len].iter().rev().try_fold(0u32, |tag, field|
                        tag.checked_mul(31)?.checked_add(field + 1).filter(|tag| *tag <= MAX_PATH)).unwrap_or(SC_NO);
                }
                _ => return SC_NO,
            }
        }
        SC_NO
    }

    pub(super) fn source_path(&self, id: ExprId, slot: u32, suffix: u32) -> u32 {
        let mut cur = id;
        for _ in 0..16 {
            match self.c.program.arena.get_expr(cur).0 {
                Expr::Field { base, .. } => {
                    if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. })
                        && !matches!(self.c.program.arena.get_expr(*base).0, Expr::Ident(_)) { return SC_NO; }
                    cur = *base;
                }
                Expr::AddrOf(inner) if cur == id && suffix != 0 => cur = *inner,
                Expr::Cast { inner, .. } if self.c.ty_of(cur) == self.c.ty_of(*inner) => cur = *inner,
                Expr::Ident(_) => return compose_path(self.store_path(id, slot), suffix),
                _ => return SC_NO,
            }
        }
        SC_NO
    }

    // A pointer stored inside a parameter can expose a different field of that same parameter.
    fn sibling_source(&self, slot: u32, dst_path: u32, lhs: Option<ExprId>, inherited: bool,
                      rhs: Option<(ExprId, u32, bool)>) -> Option<(u32, bool)> {
        if dst_path == SC_NO || dst_path <= 31 { return None; }
        if !inherited {
            let Expr::Field { base, .. } = self.c.program.arena.get_expr(lhs?).0 else { return None };
            if !matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. }) { return None; }
        }
        let (id, suffix, borrow) = rhs?;
        let (source, borrow) = match self.c.program.arena.get_expr(id).0 {
            Expr::AddrOf(inner) if suffix == 0 => (*inner, true),
            Expr::Slice { base, .. } if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Array { .. }) => (*base, true),
            Expr::Call { callee, .. } if suffix == 0 => {
                let Expr::Field { base, .. } = self.c.program.arena.get_expr(*callee).0 else { return None };
                // The preceding RHS walk or enclosing call has marked this summary dependency.
                let cs = super::super::summary::call_summary(self.c, self.sum, id.0);
                if cs.ret_b != 1 || cs.ret_a != 0 || cs.ret_all || !(self.facts.owns(self.c.ty_of(*base)) || cs.ret_self_anchor != 0) {
                    return None;
                }
                (*base, true)
            }
            _ => (id, borrow),
        };
        let path = compose_path(self.store_path(source, slot), suffix);
        (path != SC_NO && path != 0 && path != dst_path).then_some((path, borrow))
    }

    pub(super) fn add_store_edges(&mut self, dst: Mask, src: Mask, lhs: Option<ExprId>, suffix: u32, rhs: Option<(ExprId, u32, bool)>) {
        for (dst_slot, _) in self.origins.slots(dst.0, dst.1, dst.5) {
            let default_path = if dst_slot == 0 && self.receiver() { 0 } else { SC_NO };
            let prefix = lhs.map_or(default_path, |lhs| self.store_path(lhs, dst_slot));
            let dst_path = compose_path(prefix, suffix);
            for (src_slot, arena_src) in self.origins.slots(src.0, src.1, src.5) {
                // Only a concrete method can expose its environment. The dispatch
                // receiver is a separate wrapper, and each pack checks that method.
                if src_slot == 0 && dst_slot != 0 && self.sig.recv.is_some_and(|s| self.c.types.structs[s.0 as usize].erased_signature.is_some()) { continue; }
                let (src_path, borrow_src) = if src_slot == dst_slot {
                    let Some(path) = self.sibling_source(src_slot, dst_path, lhs, suffix != 0, rhs) else { continue };
                    path
                } else {
                    (rhs.map_or(SC_NO, |(id, suffix, _)| self.source_path(id, src_slot, suffix)), false)
                };
                let edge = StoreEdge { fid: self.fid, dst_slot, src_slot, dst_path, src_path, borrow_src, arena_src };
                if !self.sum.stores.contains(&edge) { self.sum.stores.push(edge); }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::{DiagBag, SourceMap};

    fn checked(source: &str) -> (Checked, SourceMap) {
        let mut sm = SourceMap::new();
        let file = sm.add("store.qq", None, source.into());
        let mut diags = DiagBag::default();
        let mut arena = Arena::default();
        let tokens = crate::lexer::lex(file, source, &mut diags);
        let module = crate::parser::parse_module("store".into(), file, &tokens, &mut arena, &mut diags);
        let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
        (c, sm)
    }

    #[test]
    fn bounded_paths_compose_without_wrapping() {
        assert_eq!(compose_path(1, 2), 33);
        assert_eq!(compose_path(0, 33), 33);
        assert_eq!(compose_path(33, 0), 33);
        assert_eq!(compose_path(SC_NO, 0), SC_NO);
        assert_eq!(compose_path(MAX_PATH, 1), SC_NO);
        let (fields, len) = decode_path(33).unwrap();
        assert_eq!(&fields[..len], &[0, 1]);
    }

    #[test]
    fn typed_destination_paths_keep_fields_and_reject_unknown_roots() {
        let source = "struct Leaf: text str\nstruct Pair: left,right Leaf\nf(out *Pair,v str) { out.left.text=v; out.right.text=v }\n";
        let (c, _) = checked(source);
        let facts = super::super::super::Facts::new(&c);
        let mut sum = Summary::default();
        let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
        let mask = Mask(2, 0, 0, 0, 0, NONE, NONE, NONE);
        let mut walk = Walk { c: &c, sum: &mut sum, facts: &facts, sig, fid: sig.id.0,
            origins: Origins::default(), globals: Vec::new(), locals: vec![("out".into(), mask, true)], cur: FnSummary::default(), has_calls: false, depth: 0, close: Default::default() };
        let mut paths = Vec::new();
        for (stmt, _) in &c.program.arena.stmts {
            if let Stmt::Assign { target, .. } = stmt {
                paths.push(walk.store_path(*target, 1));
                assert_eq!(walk.store_path(*target, 2), SC_NO);
            }
        }
        assert_eq!(paths, [32, 63]);
        walk.locals.push(("out".into(), Default::default(), false));
        let Stmt::Assign { target, .. } = &c.program.arena.stmts[0].0 else { panic!() };
        assert_eq!(walk.store_path(*target, 1), SC_NO);
    }

    #[test]
    fn implicit_receiver_wrappers_keep_projected_store_paths() {
        let source = concat!(
            "struct Leaf: text str\nstruct Holder: pad uint,leaf Leaf,spare str\n",
            "Holder.keep(v str): leaf.text=v\n",
            "Holder.implicit(v str): keep(v)\n",
            "Holder.explicit(v str): self.keep(v)\n",
            "Holder.relay(v str): implicit(v)\n",
        );
        let (c, sm) = checked(source);
        let facts = super::super::super::Facts::new(&c);
        let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
        for name in ["keep", "implicit", "explicit", "relay"] {
            let fid = c.fns.iter().find(|f| f.name == name).unwrap().id.0;
            let edges: Vec<_> = sum.stores.iter().filter(|e| e.fid == fid)
                .map(|e| (e.dst_slot, e.src_slot, e.dst_path)).collect();
            assert_eq!(edges, [(0, 1, 63)], "{name}");
        }
    }
}
