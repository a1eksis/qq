//! Registry requirements mirror the resolver in selfhost/src/pkg_semver.qq.
use std::cmp::Ordering;

fn atoms(clause: &str) -> impl Iterator<Item = (&str, &str)> {
    clause.trim_matches([' ', '\t', '\r', '\n']).split([' ', '\t', ','])
        .filter(|s| !s.is_empty()).map(|s| {
            let n = if s.starts_with(">=") || s.starts_with("<=") { 2 }
                else if s.starts_with(['^', '~', '>', '<', '=']) { 1 } else { 0 };
            s.split_at(n)
        })
}

// Keep the final separator so 1.x cannot match 10.0.0.
fn wildcard(s: &str) -> Option<&str> {
    let (prefix, tail) = s.split_at(s.rfind('.').map_or(0, |i| i + 1));
    if !matches!(tail, "*" | "x" | "X") { return None; }
    for (i, part) in prefix.split_terminator('.').enumerate() {
        if i >= 2 || part.is_empty() || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit()) { return None; }
    }
    Some(prefix)
}

fn same_release(a: &str, b: &str) -> bool {
    a.strip_prefix('v').unwrap_or(a) == b.strip_prefix('v').unwrap_or(b)
}

pub(super) fn valid(req: &str) -> bool {
    req.split("||").all(|clause| {
        let mut terms = atoms(clause).peekable();
        terms.peek().is_some() && terms.all(|(op, s)| {
            super::version(s) || (op.is_empty() && (s == "latest" || wildcard(s).is_some()))
        })
    })
}

#[derive(Clone, Copy)]
struct Version<'a> {
    core: &'a str,
    pre: Option<&'a str>,
}

impl<'a> Version<'a> {
    fn parse(s: &'a str) -> Self {
        let s = s.strip_prefix('v').unwrap_or(s);
        let s = s.split_once('+').map_or(s, |(v, _)| v);
        let (core, pre) = s.split_once('-').map_or((s, None), |(v, p)| (v, Some(p)));
        Self { core, pre }
    }

    // Valid numeric fields have no leading zeros and no fixed integer width.
    fn cmp(self, other: Self) -> Ordering {
        fn key(s: &str) -> (bool, usize, &str) {
            let numeric = s.bytes().all(|b| b.is_ascii_digit());
            (!numeric, if numeric { s.len() } else { 0 }, s)
        }
        self.core.split('.').map(key).cmp(other.core.split('.').map(key)).then_with(|| {
            match (self.pre, other.pre) {
                (Some(a), Some(b)) => a.split('.').map(key).cmp(b.split('.').map(key)),
                (a, b) => b.cmp(&a),
            }
        })
    }

    fn matches(self, op: &str, bound: Self) -> bool {
        let cmp = self.cmp(bound);
        match op {
            "<" => cmp.is_lt(),
            "<=" => cmp.is_le(),
            ">" => cmp.is_gt(),
            ">=" => cmp.is_ge(),
            "^" | "~" => {
                let parts = bound.core.split('.');
                let n = if op == "~" { 2 } else { 1 + parts.take(2).take_while(|p| *p == "0").count() };
                cmp.is_ge() && self.core.split('.').take(n).eq(bound.core.split('.').take(n))
            }
            _ => cmp.is_eq(),
        }
    }
}

pub(super) fn satisfies(version: &str, req: &str) -> bool {
    if !super::version(version) || !valid(req) { return false; }
    let v = Version::parse(version);
    req.split("||").any(|clause| {
        let mut allowed = v.pre.is_none();
        for (op, s) in atoms(clause) {
            if s == "latest" { continue; }
            if let Some(prefix) = wildcard(s) {
                if !v.core.starts_with(prefix) { return false; }
                continue;
            }
            // A bare version names the exact release, including its build and any prerelease.
            if op.is_empty() {
                if !same_release(version, s) { return false; }
                allowed = true;
                continue;
            }
            let bound = Version::parse(s);
            allowed |= bound.pre.is_some() && bound.core == v.core;
            if !v.matches(op, bound) { return false; }
        }
        allowed
    })
}
