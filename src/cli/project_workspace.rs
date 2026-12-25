use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_MEMBERS: usize = 512;

use crate::cli::pkg_lock::{array, component, fields, metadata, unquoted, value};

fn member_value(raw: &str) -> Result<Vec<String>, String> {
    let values = array(raw).ok_or("workspace_bad_members")?;
    if values.is_empty() || values.len() > MAX_MEMBERS { return Err("workspace_member_count".into()); }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let rel = crate::cli::pkg_tree::relative(&value)
            .map_err(|_| format!("workspace_unsafe_member:{value}"))?;
        if rel.is_empty() || rel == "." { return Err(format!("workspace_unsafe_member:{value}")); }
        if !seen.insert(rel.to_string()) { return Err(format!("workspace_duplicate_member:{value}")); }
        out.push(rel.into_owned());
    }
    Ok(out)
}

// Only a root workspace table affects nested package discovery. A project
// called "workspace" is a valid dependency under [deps].
fn workspace_key(s: &str) -> bool {
    let raw = s.trim_start_matches('[').trim_start();
    if let Some((key, _)) = super::manifest_field(raw, true)
        && (key == "workspace" || key.starts_with("workspace."))
    {
        return true;
    }
    let bare = raw.trim_start_matches(['"', '\'']);
    bare.strip_prefix("workspace").is_some_and(|tail| {
        tail.is_empty() || tail.starts_with(['.', ']', '=', ' ', '\t', '"', '\''])
    })
}

fn parse_members(text: &str) -> Result<Option<Vec<String>>, String> {
    if !text.contains("workspace") && !text.contains("\\u") && !text.contains("\\U") { return Ok(None); }
    let (mut top, mut inside, mut workspace) = (true, false, false);
    let mut members = None;
    let hinted = || text.lines().any(|s| workspace_key(s.trim_start()));
    let mut lines = fields(text);
    while let Some(line) = lines.next() {
        if line.is_empty() {
            if workspace || hinted() { return Err("bad_workspace_manifest".into()); }
            return Ok(None);
        }
        if let Some(raw) = line.strip_prefix('[') {
            top = false;
            inside = false;
            let Some(header) = raw.strip_suffix(']') else {
                if workspace_key(line) { return Err("bad_workspace_manifest".into()); }
                continue;
            };
            let repeated = raw.starts_with('[');
            let header = if repeated { header.trim_start_matches('[').trim_end_matches(']') } else { header };
            let Ok((key, tail)) = component(header) else {
                if workspace_key(line) { return Err("bad_workspace_manifest".into()); }
                continue;
            };
            if key == "workspace" || key.starts_with("workspace.") {
                if workspace || repeated || !tail.is_empty() || key != "workspace" {
                    return Err("workspace_bad_table".into());
                }
                workspace = true;
                inside = true;
            }
            continue;
        }
        let Some(eq) = unquoted(line, b'=') else {
            if (top && workspace_key(line)) || inside { return Err("bad_workspace_manifest".into()); }
            continue;
        };
        let raw = line[eq+1..].trim();
        let Ok((key, tail)) = component(&line[..eq]) else { continue };
        let mut member_key = inside && key == "members";
        if top && (key == "workspace" || key.starts_with("workspace.")) {
            if tail.is_empty() { return Err("workspace_bad_table".into()); }
            workspace = true;
            let (field, rest) = component(tail)?;
            member_key = key == "workspace" && field == "members" && rest.is_empty();
        }
        let body = value(raw, &mut lines, "workspace_bad_members");
        if member_key {
            if members.is_some() || (inside && !tail.is_empty()) { return Err("workspace_bad_members".into()); }
            members = Some(member_value(&body?)?);
        } else if body.is_err() && hinted() {
            return Err("bad_workspace_manifest".into());
        }
    }
    if workspace && members.is_none() { return Err("workspace_missing_members".into()); }
    Ok(members)
}

fn member_dirs(root: &Path, members: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::with_capacity(members.len());
    for member in members {
        let path = super::safe_manifest_path(root, member)
            .ok_or_else(|| format!("workspace_unsafe_member:{member}"))?;
        if !path.is_dir() { return Err(format!("workspace_missing_member:{member}")); }
        let manifest = path.join("qq.toml");
        let meta = fs::symlink_metadata(&manifest)
            .map_err(|_| format!("workspace_missing_member:{member}"))?;
        if meta.file_type().is_symlink() { return Err(format!("symlinked manifest: {}", manifest.display())); }
        if !meta.is_file() { return Err(format!("workspace_missing_member:{member}")); }
        dirs.push(fs::canonicalize(path).map_err(|e| e.to_string())?);
    }
    Ok(dirs)
}

pub(super) fn lock_root(project: &Path) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let project_canon = fs::canonicalize(project).map_err(|e| format!("canonicalize {}: {e}", project.display()))?;
    for dir in project_canon.ancestors().take(64) {
        if let Some(text) = metadata(&dir.join("qq.toml"))?
            && let Some(members) = parse_members(&text)?
        {
            // A member load has not parsed the ancestor's remaining package tables yet.
            if dir != project_canon {
                super::pkg_lock::child_deps(&text).map_err(|_| "bad_workspace_manifest")?;
            }
            let mut dirs = member_dirs(dir, &members)?;
            if project_canon != dir && !dirs.contains(&project_canon) {
                return Err("workspace_package_missing".into());
            }
            dirs.retain(|d| d != &project_canon);
            if dir != project_canon { dirs.push(dir.to_owned()); }
            return Ok((dir.to_owned(), dirs));
        }
    }
    Ok((project_canon, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::parse_members;

    #[test]
    fn parses_multiline_workspace_members_and_rejects_escapes() {
        let parsed = parse_members("[workspace]\nmembers = [\n  \"./apps/api/\",\n  'libs/base',\n]\n").unwrap();
        assert_eq!(parsed.unwrap(), ["apps/api", "libs/base"]);
        assert_eq!(parse_members(r#""workspace"."memb\u0065rs"=["lib"]"#).unwrap().unwrap(), ["lib"]);
        assert_eq!(parse_members("[deps]\nworkspace = \"1.2.3\"\n").unwrap(), None);
        assert!(parse_members("[workspace]]\nmembers = [\"apps/api\"]\n").is_err());
        assert_eq!(parse_members("name = [oops\n").unwrap(), None);
        assert_eq!(parse_members("note = \"\\q\"").unwrap(), None);
        assert!(parse_members("note = \"\\q\"\n[workspace]\nmembers = ['src']").is_err());
        assert_eq!(parse_members("[workspace]\nversion = \"1.0.0\"\n").unwrap_err(), "workspace_missing_members");
        assert!(parse_members("[workspace]\nmembers = [\"../outside\"]\n").is_err());
        assert!(parse_members("[[workspace]]\nmembers = [\"apps/api\"]\n").is_err());
    }
}
