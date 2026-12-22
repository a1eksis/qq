// Only wide scopes need a lookup index. Keep the ordered bindings for shadowing
// and suggestions. A bucket links its entries newest first using slot numbers.
use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxHasher, FxMap, FxSet, ScopeBinding};
use super::ExprRes;
use crate::ast::{Arena, Expr, ExprId};
use crate::types::{FnId, Ty, TyId};
use std::hash::Hasher;

const LINEAR_LIMIT: usize = 16;

// Keep call expressions indirect. A write or alias anywhere invalidates the
// whole binding, including calls preceding a write on a loop back edge.
#[derive(Default)]
pub(super) struct FnValues {
    calls: FxMap<ExprId, (ExprId, ExprId)>, // binding initializer, selected function
    retired: FxSet<ExprId>,
}

impl FnValues {
    pub fn retire(&mut self, kind: BindingKind) {
        if let BindingKind::FnValue(init) = kind { self.retired.insert(init); }
    }
}

impl Checker<'_> {
    fn named_fn_value(&self, arena: &Arena, id: ExprId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::FnPtr { .. }))
            && matches!(self.expr_res.get(&id), Some(ExprRes::FnVal(_)))
            && !matches!(arena.get_expr(id).0, Expr::Lambda { .. })
    }

    fn contains_named_fn(&self, arena: &Arena, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::StructLit { fields, .. } => fields.iter().any(|f| self.contains_named_fn(arena, f.value)),
            _ => self.named_fn_value(arena, id),
        }
    }

    pub(super) fn fn_value_kind(&self, arena: &Arena, ctx: &FnCtx, value: Option<ExprId>, ty: TyId) -> BindingKind {
        if ctx.report && let Some(init) = value && self.expr_ty[init.0 as usize] == ty
            && self.contains_named_fn(arena, init)
        { BindingKind::FnValue(init) } else { BindingKind::Local }
    }

    // Resolve each checked field against the corresponding literal, retaining
    // the original local's initializer as the retirement key for every leaf.
    fn fn_source(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> Option<(ExprId, ExprId)> {
        match (arena.get_expr(id).0, self.expr_res.get(&id)?) {
            (Expr::Ident(_), ExprRes::Local(name)) => {
                let &(_, ty, BindingKind::FnValue(init)) = ctx.local(name)? else { return None };
                (self.expr_ty[id.0 as usize] == ty).then_some((init, init))
            }
            (Expr::Field { base, .. }, &ExprRes::FieldAccess(sid, slot)) => {
                let (init, parent) = self.fn_source(arena, ctx, *base)?;
                let Expr::StructLit { fields, .. } = arena.get_expr(parent).0 else { return None };
                let info = &self.types.structs[sid.0 as usize];
                if self.types.source_record(self.expr_ty[parent.0 as usize]) != Some((sid, false)) { return None; }
                let field = &info.fields[slot];
                let arg = fields.get(slot).filter(|f| f.name.is_none())
                    .or_else(|| fields.iter().find(|f| f.name.as_ref() == Some(&field.name)))?;
                (self.expr_ty[arg.value.0 as usize] == field.ty).then_some((init, arg.value))
            }
            _ => None,
        }
    }

    pub(super) fn note_fn_call(&mut self, arena: &Arena, ctx: &FnCtx, callee: ExprId) {
        if !ctx.report || ctx.in_trust || ctx.in_defer || ctx.declares_mem { return; }
        if let Some((init, target)) = self.fn_source(arena, ctx, callee)
            && self.named_fn_value(arena, target)
        { self.fn_values.calls.insert(callee, (init, target)); }
    }

    pub(super) fn retire_local_fn(&mut self, arena: &Arena, ctx: &FnCtx, mut id: ExprId) {
        if !ctx.report { return; }
        while let Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base)
            | Expr::AddrOf(base) | Expr::Cast { inner: base, .. } = arena.get_expr(id).0
        { id = *base; }
        if self.is_ty(id, |t| matches!(t, Ty::FnPtr { .. } | Ty::Struct(_)))
            && let Expr::Ident(name) = arena.get_expr(id).0 && let Some(binding) = ctx.local(name)
        { self.fn_values.retire(binding.2); }
    }

    pub(super) fn known_fn(&self, callee: ExprId, nargs: usize) -> Option<FnId> {
        let (init, target) = self.fn_values.calls.get(&callee)?;
        if self.fn_values.retired.contains(init) || nargs >= 64 { return None; }
        let &ExprRes::FnVal(f) = self.expr_res.get(target)? else { return None };
        let sig = &self.fns[f.0 as usize];
        (sig.recv.is_none() && sig.recv_enum.is_none() && !sig.fallible && sig.errs.is_empty()
            && sig.params.len() == nargs).then_some(f)
    }
}

#[derive(Default)]
pub(super) struct Locals {
    entries: Vec<ScopeBinding>,
    marks: Vec<usize>,
    heads: Vec<usize>,
    prev: Vec<usize>,
}

impl Locals {
    pub fn iter(&self) -> impl Iterator<Item = &ScopeBinding> { self.entries.iter() }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.marks.clear();
        self.heads.clear();
        self.prev.clear();
    }

    fn bucket(&self, name: &str) -> usize {
        let mut h = FxHasher::default();
        h.write(name.as_bytes());
        (h.finish() >> (u64::BITS - self.heads.len().ilog2())) as usize
    }

    fn link(&mut self, i: usize) {
        let slot = self.bucket(&self.entries[i].0);
        self.prev.push(std::mem::replace(&mut self.heads[slot], i));
    }

    pub fn push(&mut self, (name, ty): (String, TyId)) { self.insert((name.into_boxed_str(), ty, BindingKind::Local)); }

    fn insert(&mut self, binding: ScopeBinding) {
        let n = self.entries.len();
        self.entries.push(binding);
        if n < LINEAR_LIMIT && self.heads.is_empty() { return; }
        // Promote once per function. Rebuild at powers of two and retain the
        // index on scope exit so a series of sibling blocks reuses it.
        if n >= self.heads.len() * 2 {
            self.heads.clear();
            self.heads.resize(n, usize::MAX);
            self.prev.clear();
            for i in 0..=n { self.link(i); }
        } else {
            self.link(n);
        }
    }

    fn bucket_entries(&self, name: &str) -> impl Iterator<Item = usize> + '_ {
        // usize::MAX ends a chain. Callers still compare the entire name.
        let mut i = self.heads[self.bucket(name)];
        std::iter::from_fn(move || {
            let pos = i;
            i = *self.prev.get(pos)?;
            Some(pos)
        })
    }
}

impl FnCtx {
    #[inline]
    pub fn push_scope(&mut self) { self.scopes.marks.push(self.scopes.entries.len()); }

    pub fn pop_scope(&mut self) {
        let s = &mut self.scopes;
        let Some(mark) = s.marks.pop() else { return };
        if !s.heads.is_empty() {
            for i in (mark..s.entries.len()).rev() {
                let slot = s.bucket(&s.entries[i].0);
                s.heads[slot] = s.prev[i];
            }
            s.prev.truncate(mark);
        }
        s.entries.truncate(mark);
    }

    #[inline]
    pub fn local(&self, name: &str) -> Option<&ScopeBinding> {
        let s = &self.scopes;
        if s.heads.is_empty() {
            return s.entries.iter().rev().find(|(n, ..)| n.as_ref() == name);
        }
        s.bucket_entries(name).find_map(|i| (s.entries[i].0.as_ref() == name).then_some(&s.entries[i]))
    }

    #[inline]
    pub fn lookup(&self, name: &str) -> Option<TyId> { self.local(name).map(|b| b.1) }

    pub fn binding(&self, name: &str) -> Option<&ScopeBinding> {
        self.local(name).or_else(|| self.captures.iter().find(|b| b.0.as_ref() == name))
    }

    pub fn define(&mut self, name: &str, ty: TyId) { self.bind(name, ty, BindingKind::Local); }

    pub fn bind(&mut self, name: &str, ty: TyId, kind: BindingKind) {
        let s = &mut self.scopes;
        let start = s.marks.last().copied().unwrap_or(0);
        // Redefinition targets the first match in this block. Lookup sees
        // the newest entry, including parameters appended by the lambda checker.
        let slot = if s.heads.is_empty() {
            s.entries[start..].iter().position(|(n, ..)| n.as_ref() == name).map(|i| i + start)
        } else {
            s.bucket_entries(name).take_while(|&i| i >= start).filter(|&i| s.entries[i].0.as_ref() == name).last()
        };
        if let Some(i) = slot { s.entries[i].1 = ty; s.entries[i].2 = kind; }
        else { s.insert((name.into(), ty, kind)); }
    }
}
