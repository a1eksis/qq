//! A tag has one schema per error set. Independent functions may disagree.
use super::TyId;
use crate::span::Span;
use std::collections::{BTreeMap, btree_map::Keys};

#[derive(Debug, Clone, Default)]
pub struct ErrSet(BTreeMap<String, (Option<TyId>, Span)>);

impl PartialEq for ErrSet {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.iter().zip(&other.0).all(|((a, (at, _)), (b, (bt, _)))| a == b && at == bt)
    }
}

impl ErrSet {
    pub fn new() -> Self { Self::default() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn has_payloads(&self) -> bool { self.0.values().any(|(ty, _)| ty.is_some()) }
    pub fn contains(&self, tag: &str) -> bool { self.0.contains_key(tag) }
    pub fn iter(&self) -> Keys<'_, String, (Option<TyId>, Span)> { self.0.keys() }
    pub fn payload(&self, tag: &str) -> Option<TyId> { self.0.get(tag)?.0 }
    pub(crate) fn member(&self, tag: &str) -> Option<(Option<TyId>, Span)> { self.0.get(tag).copied() }
    pub(crate) fn add(&mut self, tag: &str, ty: Option<TyId>, span: Span) {
        self.0.insert(tag.into(), (ty, span));
    }
    pub(crate) fn insert(&mut self, tag: String) { self.0.insert(tag, (None, Span::default())); }
    pub(crate) fn remove(&mut self, tag: &str) { self.0.remove(tag); }
    pub(crate) fn clear(&mut self) { self.0.clear(); }
    pub(crate) fn difference<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a String> {
        self.iter().filter(|t| !other.contains(t))
    }
}

impl<'a> IntoIterator for &'a ErrSet {
    type Item = &'a String;
    type IntoIter = Keys<'a, String, (Option<TyId>, Span)>;
    fn into_iter(self) -> Self::IntoIter { self.iter() }
}
