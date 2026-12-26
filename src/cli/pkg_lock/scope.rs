//! Keep snapshots with no current declarations available to older projects.
use super::{Manifest, Pin, metadata, parse_tables, requirement};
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

fn registry_matches(pin: &Pin, spec: &str) -> bool {
    let registry = pin.source.starts_with("registry:");
    match spec.strip_prefix("registry:") {
        Some(req) => registry && requirement::satisfies(&pin.version, req),
        None => !registry,
    }
}

#[derive(Default)]
pub(super) struct Scope {
    active: Option<BTreeSet<String>>,
    inactive: Option<BTreeSet<String>>,
    siblings_read: bool,
}

impl Scope {
    fn mark_active(&mut self, mf: &Manifest, pins: &BTreeMap<String, Pin>) {
        let mut current = BTreeSet::new();
        let mut stale = BTreeSet::new();
        for (name, spec) in &mf.deps {
            let Some(pin) = pins.get(name) else { continue; };
            let dev = mf.dev_deps.get(name).filter(|d| mf.include_dev && *d != spec);
            let roots = if registry_matches(pin, spec)
                && dev.is_none_or(|req| registry_matches(pin, req)) {
                &mut current
            } else {
                &mut stale
            };
            roots.insert(name.clone());
        }
        self.active = Some(reachable(pins, current));
        // A stale route cannot supply a lock-only snapshot. A current route wins.
        if !stale.is_empty() {
            if !mf.include_dev { stale.extend(mf.dev_deps.keys().cloned()); }
            self.inactive = Some(reachable(pins, stale));
        }
    }

    pub(super) fn visible(
        &mut self, mf: &Manifest, pins: &BTreeMap<String, Pin>, name: &str,
    ) -> Result<bool, String> {
        // Keep the source loader's diagnostics for direct requirements.
        if mf.deps.contains_key(name) {
            return Ok(true);
        }
        if mf.deps.is_empty() && mf.siblings.is_empty() && (mf.include_dev || mf.dev_deps.is_empty()) {
            return Ok(true);
        }
        if self.active.is_none() { self.mark_active(mf, pins); }
        if self.active.as_ref().is_some_and(|active| active.contains(name)) { return Ok(true); }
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
