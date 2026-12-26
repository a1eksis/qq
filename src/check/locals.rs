// Only wide scopes need a lookup index. Keep the ordered bindings for shadowing
// and suggestions. A bucket links its entries newest first using slot numbers.
use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxHasher, FxMap, FxSet, NO_TY, ScopeBinding};
use super::{Checked, ExprRes, FnSig};
use crate::ast::{Arena, Expr, ExprId, StmtId, TypeExpr};
use crate::span::Level;
use crate::types::{Effects, FnId, Ty, TyId};
use std::hash::Hasher;
use std::collections::HashMap;

const LINEAR_LIMIT: usize = 16;

// Keep call expressions indirect. A write or alias anywhere invalidates the
// whole binding, including calls preceding a write on a loop back edge.
#[derive(Default)]
pub(super) struct FnValues {
    // Keep the immediate source binding and either the selected function leaf
    // or, for a whole-record copy, the original literal used for field lookup.
    links: FxMap<ExprId, (ExprId, ExprId)>,
    retired: FxSet<ExprId>,
}

impl FnValues {
    fn known_fn<S: std::hash::BuildHasher>(&self, expr_res: &HashMap<ExprId, ExprRes, S>, fns: &[FnSig], callee: ExprId, nargs: usize) -> Option<FnId> {
        let target = self.target(callee)?;
        let &ExprRes::FnVal(f) = expr_res.get(&target)? else { return None };
        let sig = &fns[f.0 as usize];
        (sig.recv.is_none() && sig.recv_enum.is_none() && !sig.fallible && sig.errs.is_empty()
            && sig.params.len() == nargs).then_some(f)
    }

    pub fn retire(&mut self, kind: BindingKind) {
        if let BindingKind::FnValue(init) | BindingKind::Closure(_, Some(init)) = kind { self.retired.insert(init); }
    }

    // Check every binding after all writes are known. A copy chain may span
    // arbitrarily many statements, but cannot visit more links than we recorded.
    fn target(&self, callee: ExprId) -> Option<ExprId> {
        let &(mut init, mut leaf) = self.links.get(&callee)?;
        for _ in 0..self.links.len() {
            if self.retired.contains(&init) { return None; }
            // A field selection must survive the walk through its record copies.
            // For a function-pointer local the initializer itself is the leaf.
            if init != leaf && let Some(&(parent, _)) = self.links.get(&init) {
                init = parent;
                continue;
            }
            let Some(&next) = self.links.get(&leaf) else { return Some(leaf) };
            (init, leaf) = next;
        }
        None
    }
}

impl Checker<'_> {
    pub(super) fn check_local_decl(&mut self, arena: &Arena, ctx: &mut FnCtx, sid: StmtId, name: &str, ty: Option<&TypeExpr>, value: Option<ExprId>) {
        let (vt, kind) = if let Some(ty) = ty {
            let span = arena.get_stmt(sid).1;
            let vt = self.resolve_type_ctx(arena, ctx, ty, span);
            if ctx.report && vt == self.types.void { self.diags.error("E116", span, "local cannot have type void"); }
            if let Some(v) = value {
                self.check_initializer(arena, ctx, v, Some(vt), span);
            } else if self.ty_has_no_empty(ctx.module, vt, &mut Vec::new()) {
                ctx.used_effects = ctx.used_effects.union(Effects::MEM);
            }
            (vt, self.fn_value_kind(arena, ctx, value, vt))
        } else {
            let v = value.expect("let binding has an initializer");
            let vt = self.check_let_else(arena, ctx, v);
            (vt, self.binding_kind(arena, ctx, v, vt))
        };
        ctx.bind(name, vt, kind);
        if ctx.report { self.stmt_var_ty.insert(sid, vt); }
    }

    // Bind the name only after checking both the initializer and the exit.
    fn check_let_else(&mut self, arena: &Arena, ctx: &mut FnCtx, value: ExprId) -> TyId {
        let before = self.diags.items.len();
        let vt = self.check_expr(arena, ctx, value, None);
        if vt == self.types.void { return self.value_error(ctx, arena.get_expr(value).1); }
        if ctx.report && !self.diags.items[before..].iter().any(|d| d.level == Level::Error)
            && let Expr::IfExpr { else_body, .. } = arena.get_expr(value).0
            && let Some(&first) = else_body.first()
            && !self.stmts_diverge(arena, else_body)
        {
            self.diags.error("E018", arena.get_stmt(first).1, "the 'else' block of a 'let' binding must exit");
        }
        vt
    }

    fn named_fn_value(&self, arena: &Arena, id: ExprId) -> bool {
        matches!(self.expr_res.get(&id), Some(ExprRes::FnVal(_)))
            && !matches!(arena.get_expr(id).0, Expr::Lambda { .. })
    }

    fn record_fn_values(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        if let Expr::StructLit { fields, .. } = arena.get_expr(id).0 {
            // Each field can introduce a separate link, even after a named function.
            let mut found = false;
            for f in fields { found |= self.record_fn_values(arena, ctx, f.value); }
            return found;
        }
        self.is_ty(id, |t| matches!(t, Ty::FnPtr { .. }))
            && (self.named_fn_value(arena, id) || self.link_fn_source(arena, ctx, id))
    }

    // The effect origin can include inferred parameters and partial branch joins.
    // Keep a separate initializer link only for a literal or its whole local copy.
    pub(super) fn closure_init(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId, ty: TyId) -> Option<ExprId> {
        (ctx.report && self.expr_ty[id.0 as usize] == ty
            && (matches!(self.expr_res.get(&id), Some(ExprRes::Closure { .. }))
                || matches!(arena.get_expr(id).0, Expr::Ident(_)) && self.link_fn_source(arena, ctx, id))).then_some(id)
    }

    pub(super) fn closure_target(&self, callee: ExprId) -> Option<FnId> {
        let id = self.fn_values.target(callee).unwrap_or(callee);
        match self.expr_res.get(&id)? { ExprRes::Closure { thunk, .. } => Some(*thunk), _ => None }
    }

    pub(super) fn fn_value_kind(&mut self, arena: &Arena, ctx: &FnCtx, value: Option<ExprId>, ty: TyId) -> BindingKind {
        let Some(init) = value else { return BindingKind::Local };
        if !ctx.report || ty == NO_TY || self.expr_ty[init.0 as usize] != ty { return BindingKind::Local; }
        // Only a whole local can be copied here. A nested record would need
        // separate retirement keys for its enclosing literal and its source.
        let copy = matches!(arena.get_expr(init).0, Expr::Ident(_))
            && matches!(self.types.source_record(ty), Some((_, false)));
        if matches!(self.types.get(ty), Ty::Closure { .. }) {
            return self.closure_init(arena, ctx, init, ty).map_or(BindingKind::Local, BindingKind::FnValue);
        }
        if self.record_fn_values(arena, ctx, init) || copy && self.link_fn_source(arena, ctx, init) {
            BindingKind::FnValue(init)
        } else { BindingKind::Local }
    }

    // Resolve each checked field against the corresponding literal, retaining
    // the accessed local's initializer as the retirement key for every leaf.
    fn fn_source(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> Option<(ExprId, ExprId)> {
        match (arena.get_expr(id).0, self.expr_res.get(&id)?) {
            (Expr::Ident(_), ExprRes::Local(name)) => {
                let &(_, ty, BindingKind::FnValue(init) | BindingKind::Closure(_, Some(init))) = ctx.local(name)? else { return None };
                if self.expr_ty[id.0 as usize] != ty { return None; }
                let source = if matches!(self.types.get(ty), Ty::Struct(_)) {
                    self.fn_values.links.get(&init).map_or(init, |&(_, literal)| literal)
                } else { init };
                Some((init, source))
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

    fn link_fn_source(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        if !ctx.report || ctx.in_trust || ctx.in_defer || ctx.declares_mem { return false; }
        let Some((init, leaf)) = self.fn_source(arena, ctx, id) else { return false };
        if self.expr_ty[id.0 as usize] != self.expr_ty[leaf.0 as usize]
            || !(self.named_fn_value(arena, leaf) || self.fn_values.links.contains_key(&leaf)
                || matches!(self.expr_res.get(&leaf), Some(ExprRes::Closure { .. }))
                || matches!(arena.get_expr(leaf).0, Expr::StructLit { .. }))
        { return false; }
        self.fn_values.links.insert(id, (init, leaf));
        true
    }

    pub(super) fn note_fn_call(&mut self, arena: &Arena, ctx: &FnCtx, callee: ExprId) {
        self.link_fn_source(arena, ctx, callee);
    }

    pub(super) fn retire_local_fn(&mut self, arena: &Arena, ctx: &FnCtx, mut id: ExprId) {
        if !ctx.report { return; }
        while let Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base)
            | Expr::AddrOf(base) | Expr::Cast { inner: base, .. } = arena.get_expr(id).0
        { id = *base; }
        if self.is_ty(id, |t| matches!(t, Ty::FnPtr { .. } | Ty::Closure { .. } | Ty::Struct(_)))
            && let Expr::Ident(name) = arena.get_expr(id).0 && let Some(binding) = ctx.local(name)
        { self.fn_values.retire(binding.2); }
    }

    pub(super) fn known_fn(&self, callee: ExprId, nargs: usize) -> Option<FnId> {
        // Legacy callers still use a fixed-width argument mask.
        if nargs >= 64 { return None; }
        self.fn_values.known_fn(&self.expr_res, &self.fns, callee, nargs)
    }
}

impl Checked {
    pub(super) fn known_fn(&self, callee: ExprId, nargs: usize) -> Option<FnId> {
        self.fn_values.known_fn(&self.expr_res, &self.fns, callee, nargs)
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
