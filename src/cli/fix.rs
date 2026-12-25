//! Plan each pass once. Preview and atomic checks use the same marks as direct fixes.
use crate::span::{DiagBag, SourceMap, json_esc};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::{fs, process};

struct Mark<'a> {
    at: usize,
    end: usize,
    code: &'static str,
    text: &'a str,
}

fn group_end(group: &[Mark<'_>]) -> usize {
    group.iter().map(|m| m.end).max().unwrap()
}

pub(super) struct Edit {
    pub path: PathBuf,
    before: String,
    pub after: String,
}

#[derive(Default)]
pub(super) struct Batch {
    pub dry_run: bool,
    pub atomic: bool,
    pub edits: Vec<Edit>,
    pub preview: String,
}

impl Batch {
    fn stage(&mut self, path: &Path, before: &str, after: String) {
        if let Some(e) = self.edits.iter_mut().find(|e| e.path == path) {
            e.after = after;
        } else {
            self.edits.push(Edit { path: path.to_owned(), before: before.to_owned(), after });
        }
    }

    pub(super) fn publish(&self) -> Result<(), &Path> {
        for (i, e) in self.edits.iter().enumerate() {
            if matches!(publish_fix(&e.path, &e.before, &e.after), Ok(true)) { continue; }
            // Restore only files that still contain the exact revision we published.
            for old in self.edits[..i].iter().rev() {
                if !matches!(publish_fix(&old.path, &old.after, &old.before), Ok(true)) {
                    eprintln!("qqc: rollback failed: {}", old.path.display());
                }
            }
            return Err(&e.path);
        }
        Ok(())
    }

    fn preview(&mut self, file: &str, marks: &[Mark<'_>]) {
        let file = json_esc(file);
        for group in marks.chunk_by(|a, b| a.at == b.at).rev() {
            let at = group[0].at;
            let end = group_end(group);
            if !self.preview.is_empty() { self.preview.push(','); }
            let _ = write!(self.preview, "{{\"file\":\"{file}\",\"p\":[{at},{end}],\"s\":\"");
            for m in group { self.preview.push_str(&json_esc(m.text)); }
            self.preview.push_str("\"}");
        }
    }
}

// A failed or stale rewrite must never truncate the user's source.
fn publish_fix(path: &Path, before: &str, after: &str) -> std::io::Result<bool> {
    use std::io::Write;
    if !fs::symlink_metadata(path)?.is_file() { return Ok(false); }
    let perms = fs::OpenOptions::new().write(true).open(path)?.metadata()?.permissions();
    let tmp = path.with_file_name(format!(".qq-fix-{}.tmp", process::id()));
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.write(true).create_new(true).open(&tmp)?;
    let result = (|| {
        file.write_all(after.as_bytes())?;
        file.set_permissions(perms)?;
        drop(file);
        if !fs::symlink_metadata(path)?.is_file() || fs::read_to_string(path)? != before { return Ok(false); }
        fs::rename(&tmp, path)?;
        Ok(true)
    })();
    if !matches!(result, Ok(true)) { let _ = fs::remove_file(tmp); }
    result
}

pub(super) fn apply_fixes(sm: &mut SourceMap, diags: &DiagBag, files: &[PathBuf], manifest_src: Option<&Path>, batch: &mut Batch, json: bool) -> usize {
    let mut per_file = BTreeMap::new();
    for d in &diags.items {
        if let Some(fx) = &d.fix && fx.old != fx.new {
            per_file.entry(d.span.file).or_insert_with(Vec::new).push((d, fx));
        }
    }
    let entry = files.first().filter(|_| manifest_src.is_some()).and_then(|p| p.parent());
    let roots = [entry, manifest_src].map(|dir| dir.and_then(|p| p.canonicalize().ok()));
    let mut applied = 0;
    for (id, fixes) in per_file {
        let f = sm.get(id);
        let Some(path) = &f.path else { continue };
        if !files.contains(path) && (f.in_sdk || path.components().any(|c| c.as_os_str() == "std")
            || !roots.iter().flatten().any(|r| path.starts_with(r))) { continue; }
        let mut seen = BTreeSet::new();
        let mut marks = Vec::new();
        for (d, fx) in fixes {
            if d.code == "E112" {
                if let Some(pair) = f.try_marks(d.span) && seen.insert((d.span.end as usize, d.code)) {
                    marks.extend(pair.into_iter().filter(|(_, text)| !text.is_empty()).map(|(at, text)| Mark { at, end: at, code: d.code, text }));
                }
            } else if (fx.old.is_empty() || d.code == "E010" || d.code == "E016" || (d.code == "E017" && fx.old == ":" && matches!(fx.new.as_str(), "" | " ")))
                && f.src.get(fx.at..).is_some_and(|s| s.starts_with(&fx.old)) && seen.insert((fx.at, d.code))
            {
                marks.push(Mark { at: fx.at, end: fx.at + fx.old.len(), code: d.code, text: &fx.new });
            }
        }
        let n = seen.len();
        if n == 0 { continue; }
        // At equal offsets add error tags (E104) before the uses clause (E105).
        marks.sort_unstable_by_key(|m| (m.at, m.code, m.text));
        if batch.dry_run {
            if json {
                batch.preview(&f.name, &marks);
                sm.files[id.0 as usize].sdk_name = None;
            }
            applied += n;
            continue;
        }
        let added = marks.iter().map(|m| m.text.len()).sum::<usize>();
        let mut out = String::with_capacity(f.src.len() + added);
        let mut pos = 0;
        for group in marks.chunk_by(|a, b| a.at == b.at) {
            out.push_str(&f.src[pos..group[0].at]);
            for m in group { out.push_str(m.text); }
            pos = group_end(group);
        }
        out.push_str(&f.src[pos..]);
        if batch.atomic {
            batch.stage(path, &f.src, out);
            applied += n;
        } else {
            match publish_fix(path, &f.src, &out) {
                Ok(true) => applied += n,
                Ok(false) => eprintln!("qqc: fix skipped, source changed: {}", path.display()),
                Err(e) => eprintln!("qqc: cannot fix {}: {e}", path.display()),
            }
        }
    }
    applied
}
