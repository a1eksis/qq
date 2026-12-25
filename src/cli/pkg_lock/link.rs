//! Link a static archive before any libraries that supply its symbols.
use super::{Manifest, edges::LivePaths, metadata, parse};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

pub(in crate::cli) fn link_inputs(mf: &Manifest) -> Result<Vec<(String, PathBuf, String)>, String> {
    if mf.deps.is_empty() { return Ok(Vec::new()); }
    let text = metadata(&mf.lock_root.join("qq.lock"))?.ok_or("missing_lock")?;
    let pins = parse(&text)?;
    let mut live = LivePaths::new(&mf.deps, &pins);
    let mut parents = BTreeMap::new();
    let mut active: Vec<_> = mf.deps.keys().collect();
    for name in &active { parents.insert(*name, 0usize); }
    let mut next = 0;
    while next < active.len() {
        let name = active[next];
        let pin = pins.get(name).ok_or_else(|| format!("link_lock_missing:{name}"))?;
        for child in &pin.deps {
            *parents.entry(child).or_insert_with(|| {
                active.push(child);
                0
            }) += 1;
        }
        next += 1;
    }
    let mut queue: VecDeque<_> = active.into_iter().filter(|name| parents[name] == 0).collect();
    let mut dirs = Vec::with_capacity(parents.len());
    while let Some(name) = queue.pop_front() {
        let pin = &pins[name];
        let origin = live.origin(mf, &pins, pin)?;
        let (dir, text) = origin.link_manifest()?;
        let deps = super::child_deps(&text)?;
        live.check(&mf.lock_root, &pins, pin, &deps)?;
        dirs.push((name.clone(), dir, text));
        for child in &pin.deps {
            let n = parents.get_mut(child).unwrap();
            *n -= 1;
            if *n == 0 { queue.push_back(child); }
        }
    }
    if dirs.len() != parents.len() { return Err("link_cycle".into()); }
    Ok(dirs)
}
