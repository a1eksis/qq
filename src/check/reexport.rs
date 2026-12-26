//! Resolve a qualified name to its original declaration.
use super::collect::Checker;
use super::fx::FxMap;
use super::Checked;

#[derive(Default)]
pub(super) struct Exports(pub(super) Vec<FxMap<String, usize>>);

impl Exports {
    #[inline]
    pub(super) fn owner(&self, mi: usize, name: &str) -> usize {
        self.0.get(mi).and_then(|m| m.get(name)).copied().unwrap_or(mi)
    }
}

impl Checker<'_> {
    #[inline]
    pub(super) fn lookup_module(&self, from_mod: usize, name: &str) -> Option<usize> {
        self.mod_aliases[from_mod].get(name).or_else(|| self.mod_names.get(name)).copied()
    }

    pub(super) fn lookup_member_mod(&self, from: usize, prefix: &str, name: &str) -> Option<usize> {
        self.lookup_module(from, prefix).map(|mi| self.exports.owner(mi, name))
    }
}

impl Checked {
    pub(crate) fn lookup_member_mod(&self, from: usize, prefix: &str, name: &str) -> Option<usize> {
        self.lookup_module(from, prefix).map(|mi| self.exports.owner(mi, name))
    }
}
