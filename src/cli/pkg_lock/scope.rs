//! Keep snapshots with no current declarations available to older projects.
use super::{Manifest, Pin, metadata, parse_tables};
use std::collections::{BTreeMap, BTreeSet};

fn reachable(pins: &BTreeMap<String, Pin>, mut roots: BTreeSet<String>) -> BTreeSet<String> {
    let mut stack: Vec<_> = roots.iter().filter_map(|name| pins.get(name)).collect();
    while let Some(pin) = stack.pop() {
        for child in &pin.deps {
            if roots.insert(child.clone()) && let Some(next) = pins.get(child) { stack.push(next); }
        }
    }
    roots
}

#[derive(Default)]
pub(super) struct Scope {
    active: Option<BTreeSet<String>>,
    inactive: Option<BTreeSet<String>>,
    siblings_read: bool,
}

impl Scope {
    pub(super) fn visible(
        &mut self, mf: &Manifest, pins: &BTreeMap<String, Pin>, name: &str,
    ) -> Result<bool, String> {
        if mf.siblings.is_empty() && (mf.include_dev || mf.dev_deps.is_empty()) {
            return Ok(true);
        }
        let active = self.active.get_or_insert_with(|| {
            reachable(pins, mf.deps.keys().cloned().collect())
        });
        if active.contains(name) { return Ok(true); }
        let blocked = self.inactive.get_or_insert_with(|| {
            if mf.include_dev { BTreeSet::new() }
            else { reachable(pins, mf.dev_deps.keys().cloned().collect()) }
        });
        if blocked.contains(name) { return Ok(false); }
        if self.siblings_read { return Ok(true); }

        // A pin outside either local graph may be an older lock-only snapshot.
        let mut inactive = BTreeSet::new();
        for project in &mf.siblings {
            let text = metadata(&project.join("qq.toml"))?.ok_or("workspace_missing_member")?;
            let (regular, dev, _) = parse_tables(&text, false)?;
            inactive.extend(regular.into_keys().chain(dev.into_keys()).filter(|k| pins.contains_key(k)));
        }
        blocked.extend(reachable(pins, inactive));
        self.siblings_read = true;
        Ok(!blocked.contains(name))
    }
}
