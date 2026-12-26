use super::{State, VarId};
use crate::span::Span;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::check) struct ClosedPath {
    pub maybe: bool,
    pub site: Option<Span>,
}

pub(super) fn mark_closed(state: &mut State, vid: VarId, path: &str, maybe: bool, span: Span) {
    if path.is_empty() {
        state.closed.insert(vid);
        return;
    }
    let site = (!maybe).then_some(span);
    let entry = state.closed_paths.entry((vid, path.to_string())).or_insert(ClosedPath { maybe, site });
    entry.maybe = maybe;
    if entry.site != site { entry.site = None; }
}

pub(super) fn merge(dst: &mut State, src: &State) {
    for (key, entry) in &mut dst.closed_paths {
        let peer = src.closed_paths.get(key);
        entry.maybe |= peer.is_none_or(|p| p.maybe);
        if entry.maybe || peer.is_some_and(|p| p.site != entry.site) { entry.site = None; }
    }
    for key in src.closed_paths.keys() {
        dst.closed_paths.entry(key.clone()).or_insert(ClosedPath { maybe: true, site: None });
    }
}
