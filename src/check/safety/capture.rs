//! Closure capture provenance retained for standalone thunk safety checks.
use super::*;
use super::super::safety::intra::{IntraBorrow, IntraLocal};
use super::super::safety_pointer::Origin;

fn capture_pointer_aliases(
    caps: &[Option<VarId>], owner: VarId, pointers: &[(VarId, usize, VarId, Origin)],
    borrows: &FxMap<VarId, FxSet<VarId>>, pointer_sources: &FxSet<VarId>,
) -> Vec<usize> {
    let mut work = vec![owner];
    let mut seen = FxSet::default();
    let mut out = Vec::new();
    while let Some(cur) = work.pop() {
        if !seen.insert(cur) { continue; }
        for &(src, _, pointee, _) in pointers {
            if pointee != cur { continue; }
            for (ci, v) in caps.iter().enumerate() {
                if *v == Some(src) && !out.contains(&ci) { out.push(ci); }
            }
            work.push(src);
        }
        // A pointer assignment can be represented by the borrow table when
        // no address fact was retained. Follow only known pointer sources so
        // ordinary view-to-owner edges do not become pointer aliases.
        for (&src, owners) in borrows {
            if !pointer_sources.contains(&src) || !owners.contains(&cur) { continue; }
            for (ci, v) in caps.iter().enumerate() {
                if *v == Some(src) && !out.contains(&ci) { out.push(ci); }
            }
            work.push(src);
        }
    }
    out
}

fn intra_capture_bases(
    src: VarId, pointers: &[(VarId, usize, VarId, Origin)],
    borrows: &FxMap<VarId, FxSet<VarId>>, pointer_sources: &FxSet<VarId>,
) -> Vec<VarId> {
    let mut work = vec![src];
    let mut seen = FxSet::default();
    let mut out = Vec::new();
    while let Some(cur) = work.pop() {
        if !seen.insert(cur) { continue; }
        out.push(cur);
        for &(from, _, pointee, _) in pointers {
            if from == cur { work.push(pointee); }
        }
        if pointer_sources.contains(&cur) && let Some(owners) = borrows.get(&cur) {
            work.extend(owners.iter().copied());
        }
    }
    out
}

pub(super) fn remember_capture_edges(
    map: &mut FxMap<FnId, Vec<Vec<usize>>>, thunk: FnId, caps: &[Option<VarId>],
    edges: &FxMap<VarId, FxSet<VarId>>, pointers: &[(VarId, usize, VarId, Origin)],
    borrows: &FxMap<VarId, FxSet<VarId>>, pointer_sources: &FxSet<VarId>,
) {
    let rows = map.entry(thunk).or_insert_with(|| vec![Vec::new(); caps.len()]);
    if rows.len() < caps.len() { rows.resize_with(caps.len(), Vec::new); }
    for (ci, src) in caps.iter().enumerate().filter_map(|(i, v)| v.map(|v| (i, v))) {
        let Some(owners) = edges.get(&src) else { continue };
        for owner in owners {
            let direct = caps.iter().enumerate().filter_map(|(oi, v)| (*v == Some(*owner)).then_some(oi));
            for oi in direct.chain(capture_pointer_aliases(caps, *owner, pointers, borrows, pointer_sources)) {
                if !rows[ci].contains(&oi) { rows[ci].push(oi); }
            }
        }
    }
}

pub(super) fn remember_capture_intra(
    map: &mut FxMap<FnId, Vec<Option<IntraBorrow>>>, thunk: FnId, caps: &[Option<VarId>],
    intra: &FxMap<VarId, IntraBorrow>, pointers: &[(VarId, usize, VarId, Origin)],
    borrows: &FxMap<VarId, FxSet<VarId>>, pointer_sources: &FxSet<VarId>,
) {
    let rows = map.entry(thunk).or_insert_with(|| vec![None; caps.len()]);
    if rows.len() < caps.len() { rows.resize_with(caps.len(), || None); }
    for (ci, src) in caps.iter().enumerate().filter_map(|(i, v)| v.map(|v| (i, v))) {
        for base in intra_capture_bases(src, pointers, borrows, pointer_sources) {
            let Some(found) = intra.get(&base) else { continue };
            let dst = rows[ci].get_or_insert_with(Default::default);
            for &e in &found.edges { dst.add_edge(e); }
            for &iv in &found.invalid { dst.add_inv(iv); }
            for &l in &found.locals {
                for (oi, v) in caps.iter().enumerate() {
                    if *v == Some(l.own) { dst.add_local(IntraLocal { own: oi as VarId, ..l }); }
                }
            }
        }
    }
}

pub(super) fn restore_capture_edges(edges: Option<&Vec<Vec<usize>>>, caps: &[VarId], dst: &mut FxMap<VarId, FxSet<VarId>>) {
    let Some(edges) = edges else { return };
    for (ci, owners) in edges.iter().enumerate() {
        let Some(&cv) = caps.get(ci) else { continue };
        for &oi in owners { if let Some(&ov) = caps.get(oi) { dst.entry(cv).or_default().insert(ov); } }
    }
}

pub(super) fn restore_capture_intra(edges: Option<&Vec<Option<IntraBorrow>>>, caps: &[VarId], dst: &mut FxMap<VarId, IntraBorrow>) {
    let Some(edges) = edges else { return };
    for (ci, found) in edges.iter().enumerate() {
        let Some(&cv) = caps.get(ci) else { continue };
        if let Some(found) = found {
            let ent = dst.entry(cv).or_default();
            for &e in &found.edges { ent.add_edge(e); }
            for &iv in &found.invalid { ent.add_inv(iv); }
            for &l in &found.locals {
                if let Some(&ov) = caps.get(l.own as usize) { ent.add_local(IntraLocal { own: ov, ..l }); }
            }
        }
    }
}
