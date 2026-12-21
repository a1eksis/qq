// Only wide scopes need a lookup index. Keep the ordered bindings for shadowing
// and suggestions. A bucket links its entries newest first using slot numbers.
use super::fx::{BindingKind, FnCtx, FxHasher, ScopeBinding};
use crate::types::TyId;
use std::hash::Hasher;

const LINEAR_LIMIT: usize = 16;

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
