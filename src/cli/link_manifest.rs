//! Declarative native link settings for one project and its active package graph.

use super::{valid_dir, valid_lib};
use crate::cli::{pkg_lock, project::Manifest};
#[path = "link_manifest/bundles.rs"]
mod bundles;
#[path = "link_manifest/pkg_config.rs"]
mod pkg_config;
pub use bundles::BundleStage;
use bundles::{stage_bundles, valid_bundle_path};
use pkg_config::{Mode, tokens};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_ITEMS: usize = 256;

#[derive(Default, Debug)]
struct Spec {
    libs: Vec<String>,
    search: Vec<String>,
    pkg_config: Vec<String>,
    pkg_config_headers: Vec<String>,
    c_sources: Vec<String>,
    include_dirs: Vec<String>,
    bundle_root: Option<String>,
}

fn valid_config(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) && valid_lib(name)
}

fn parse(text: &str) -> Result<Option<Spec>, String> {
    let mut spec = Spec::default();
    let mut lines = pkg_lock::fields(text);
    let (mut top, mut active, mut found) = (true, false, false);
    let mut keys = BTreeSet::new();
    while let Some(line) = lines.next() {
        if line.starts_with('[') {
            let repeated = line.starts_with("[[");
            let (open, close) = if repeated { ("[[", "]]") } else { ("[", "]") };
            let raw = line
                .strip_prefix(open)
                .and_then(|s| s.strip_suffix(close))
                .ok_or("bad_link_manifest")?;
            let (key, tail) = pkg_lock::component(raw)?;
            top = false;
            active = key == "link";
            if key.starts_with("link.") || (active && (repeated || !tail.is_empty())) {
                return Err("link_bad_table".into());
            }
            if active && found {
                return Err("bad_link_manifest".into());
            }
            found |= active;
            continue;
        }
        // Consume full arrays in other tables too. A row can look like a TOML header.
        let eq = pkg_lock::unquoted(line, b'=').ok_or("bad_link_manifest")?;
        let raw = pkg_lock::value(line[eq + 1..].trim(), &mut lines, "bad_link_manifest")?;
        if !active && !top {
            continue;
        }
        let (key, tail) = pkg_lock::component(&line[..eq])?;
        if top {
            if key == "link" || key.starts_with("link.") {
                return Err("link_bad_table".into());
            }
            continue;
        }
        if !tail.is_empty() {
            return Err("link_bad_table".into());
        }
        if !keys.insert(key.clone()) {
            return Err("bad_link_manifest".into());
        }
        let (target, validate): (_, fn(&str) -> bool) = match key.as_ref() {
            "libs" => (&mut spec.libs, valid_lib),
            "search" => (&mut spec.search, valid_dir),
            "pkg_config" => (&mut spec.pkg_config, valid_config),
            "pkg_config_headers" => (&mut spec.pkg_config_headers, valid_config),
            "c_sources" => (&mut spec.c_sources, |s| valid_bundle_path(s, false)),
            "include_dirs" => (&mut spec.include_dirs, |s| valid_bundle_path(s, true)),
            _ => return Err(format!("link_unknown_key:{key}")),
        };
        let values = pkg_lock::array(&raw).ok_or_else(|| format!("link_bad_{key}"))?;
        if values.len() > MAX_ITEMS {
            return Err("link_item_limit".into());
        }
        let mut seen = BTreeSet::new();
        let mut previous = None;
        for value in &values {
            if !validate(value) {
                return Err(format!("link_bad_{key}:{value}"));
            }
            let duplicate = if key == "libs" {
                previous == Some(value)
            } else {
                !seen.insert(value)
            };
            if duplicate {
                return Err(format!("link_duplicate_{key}:{value}"));
            }
            previous = Some(value);
        }
        *target = values;
    }
    if !spec.pkg_config_headers.is_empty() && spec.c_sources.is_empty() {
        return Err("link_headers_require_c_sources".into());
    }
    if found && spec.libs.is_empty() && spec.search.is_empty() && spec.pkg_config.is_empty()
        && spec.c_sources.is_empty() && spec.include_dirs.is_empty()
    {
        return Err("link_empty".into());
    }
    Ok(found.then_some(spec))
}

#[derive(Default)]
struct Flags {
    dirs: Vec<String>,
    libs: Vec<String>,
    objects: Vec<String>,
}

impl Flags {
    fn search(&mut self, dir: &Path, path: &str) -> Result<(), String> {
        let path = dir.join(path);
        let text = path.to_str().ok_or("link_bad_search")?;
        self.dirs.push(format!("-L{text}"));
        Ok(())
    }

    fn scan(&mut self, dir: &Path, output: &str) -> Result<(), String> {
        for flag in tokens(output)? {
            if let Some(path) = flag.strip_prefix("-L").filter(|s| !s.is_empty()) {
                if !valid_dir(path) {
                    return Err("link_pkg_config_bad_dir".into());
                }
                self.search(dir, path)?;
            } else if let Some(lib) = flag.strip_prefix("-l").filter(|s| !s.is_empty()) {
                if !valid_lib(lib) {
                    return Err("link_pkg_config_bad_lib".into());
                }
                self.libs.push(flag);
            } else {
                return Err(format!("link_pkg_config_unsupported:{flag}"));
            }
        }
        Ok(())
    }

    fn append(
        &mut self,
        dir: &Path,
        spec: &mut Spec,
        queries: &mut BTreeMap<String, String>,
    ) -> Result<(), String> {
        for path in &spec.search {
            self.search(dir, path)?;
        }
        self.libs.extend(spec.libs.iter().map(|s| format!("-l{s}")));
        for package in spec.pkg_config.drain(..) {
            // Share the query but rebase its flags at each declaring package.
            let output = pkg_config::cached(queries, package, Mode::Libs)?;
            self.scan(dir, output)?;
        }
        Ok(())
    }

    fn finish(self) -> (Vec<String>, Vec<String>) {
        // A static archive may need another pass after its dependents.
        let mut seen = BTreeSet::new();
        let mut args = Vec::with_capacity(self.dirs.len() + self.libs.len());
        args.extend(self.dirs
            .iter()
            .filter(|s| seen.insert(*s))
            .cloned()
            .chain(self.libs));
        (self.objects, args)
    }
}

// Relative includes use the same snapshot as the bundled source.
fn append_headers(
    root: &Path,
    dirs: &mut Vec<String>,
    output: &str,
) -> Result<(), String> {
    for flag in tokens(output)? {
        let Some(path) = flag.strip_prefix("-I").filter(|s| !s.is_empty()) else {
            return Err(format!("link_pkg_config_unsupported:{flag}"));
        };
        if !valid_dir(path) || (!Path::new(path).is_absolute() && !valid_bundle_path(path, true)) {
            return Err("link_pkg_config_bad_dir".into());
        }
        let path = root.join(path);
        let path = path.to_str().ok_or("link_pkg_config_bad_dir")?;
        if !dirs.iter().any(|dir| dir == path) {
            dirs.push(path.into());
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct Collected {
    pub args: Vec<String>,
    pub objects: Vec<String>,
    pub stage: BundleStage,
}

pub(super) fn collect(mf: &Manifest, packages: &[String], opt: &str, debug: bool) -> Result<Collected, String> {
    let mut specs = Vec::new();
    let mut stage = BundleStage::default();
    let inputs = pkg_lock::link_inputs(mf, packages)?;
    let mut package_roots = Vec::with_capacity(inputs.len() + 1);
    for root in std::iter::once(&mf.root).chain(inputs.iter().map(|(_, dir, _, _)| dir)) {
        let canonical = std::fs::canonicalize(root).map_err(|_| format!("missing:{}", root.display()))?;
        if !package_roots.contains(&canonical) { package_roots.push(canonical); }
    }
    let text = pkg_lock::metadata(&mf.root.join("qq.toml"))?.unwrap_or_default();
    if let Some(mut root) = parse(&text)? {
        stage_bundles(&mf.root, &package_roots, &mut root, &mut stage, None)?;
        specs.push((mf.root.clone(), root));
    }
    for (name, dir, text, expected_sha) in inputs {
        if let Some(mut spec) = parse(&text)? {
            if !mf.allow_unsafe.allows_extern(&name) {
                return Err(format!("link_requires_extern:{name}"));
            }
            stage_bundles(&dir, &package_roots, &mut spec, &mut stage, expected_sha.as_deref())?;
            for path in &mut spec.search {
                let resolved = crate::cli::pkg_tree::subdirectory(&dir, path)
                    .map_err(|_| format!("link_bad_search:{path}"))?;
                *path = resolved.into_os_string().into_string().map_err(|_| "link_bad_search")?;
            }
            specs.push((dir, spec));
        }
    }
    // Validate every declaration and grant before querying pkg-config.
    let mut flags = Flags::default();
    let mut header_queries = BTreeMap::new();
    let mut queries = BTreeMap::new();
    for (dir, spec) in &mut specs {
        if let Some(root) = spec.bundle_root.as_deref() {
            for name in spec.pkg_config_headers.drain(..) {
                let output = pkg_config::cached(&mut header_queries, name, Mode::Headers)?;
                append_headers(Path::new(root), &mut spec.include_dirs, output)?;
            }
        }
        flags.append(dir, spec, &mut queries)?;
    }
    // Resolve every SDK before handing bundled sources to the C compiler.
    for (_, spec) in specs {
        if let Some(root) = spec.bundle_root.as_deref() {
            flags.objects.extend(stage.compile_sources(
                Path::new(root), &spec.c_sources, &spec.include_dirs, opt, debug,
            )?);
        }
    }
    let (objects, args) = flags.finish();
    Ok(Collected { args, objects, stage })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_objects_end_stdin_language_before_archive_inputs() {
        let mut flags = Flags::default();
        flags.objects.extend(["/tmp/left.o".into(), "/tmp/right.o".into()]);
        flags.libs.push("-lbridge".into());
        let (objects, args) = flags.finish();
        assert_eq!(objects, ["/tmp/left.o", "/tmp/right.o"]);
        assert_eq!(args, ["-lbridge"]);
    }

    #[test]
    fn multiline_descriptions_are_data_for_both_tables() {
        for delimiter in ["\"\"\"", "'''"] {
            let text = format!(r#"[tool.docs]
note = "\u0000"
[package]
description = {delimiter}
[link]
libs = ["sample"]
[allow-unsafe]
helper = ["extern"]
# end {delimiter}
"#);
            let (_, _, policy) = pkg_lock::tables(&text).unwrap();
            assert!(!policy.allows_extern("helper"));
            assert!(parse(&text).unwrap().is_none());
            let text = text.trim_end().strip_suffix(delimiter).unwrap();
            assert!(pkg_lock::tables(text).is_err() && parse(text).is_err());
        }
    }

    #[test]
    fn reads_complete_arrays_and_decodes_keys_before_validation() {
        let text = r#"
            matrix = [
                ["link"],
            ]
            ["l\u0069nk"]
            search = [
                'third party/#lib', # data before the comment
            ]
            "l\u0069bs" = ["sqlite3", "stdc++"]
            pkg_config = ['libfoo-1.0']
            c_sources = ['src/bridge.c']
            include_dirs = ['include']
        "#;
        let spec = parse(text).unwrap().unwrap();
        assert_eq!(spec.search, ["third party/#lib"]);
        assert_eq!(spec.libs, ["sqlite3", "stdc++"]);
        assert_eq!(spec.pkg_config, ["libfoo-1.0"]);
        assert_eq!(spec.c_sources, ["src/bridge.c"]);
        assert_eq!(spec.include_dirs, ["include"]);
        let repeated = parse("[link]\nlibs = ['m', 'n', 'm']").unwrap().unwrap();
        assert_eq!(repeated.libs, ["m", "n", "m"]);
        for (bad, expected) in [
            ("'link'.libs = ['m']", "link_bad_table"),
            ("[[link]]\nlibs = ['m']", "link_bad_table"),
            ("[link.other]\nlibs = ['m']", "link_bad_table"),
            ("[link\nlibs = ['m']", "bad_link_manifest"),
            ("[link]\nlibs = [\"\\q\"]", "bad_link_manifest"),
            ("[link]\nlibs = [3]", "link_bad_libs"),
            ("[link]\nlibs = ['m']\n['link']", "bad_link_manifest"),
            ("[link]\nlibs = ['m', '\\u006d']", "link_bad_libs:\\u006d"),
            ("[link]\nlibs = ['m', \"\\u006d\"]", "link_duplicate_libs:m"),
            (
                "[link]\nsearch = ['lib', 'lib']",
                "link_duplicate_search:lib",
            ),
            (
                "[link]\npkg_config = ['foo', 'foo']",
                "link_duplicate_pkg_config:foo",
            ),
            ("[link]\npkg_config = [':sqlite3']", "link_bad_pkg_config::sqlite3"),
            ("[link]\npkg_config = ['lib:x']", "link_bad_pkg_config:lib:x"),
            ("[link]\npkg_config = ['.lib']", "link_bad_pkg_config:.lib"),
            ("[link]\npkg_config = ['--libs']", "link_bad_pkg_config:--libs"),
            ("[link]\nsearch = ['-o']", "link_bad_search:-o"),
            ("[link]\nlibs = []", "link_empty"),
            ("[link]\nc_sources = ['../bridge.c']", "link_bad_c_sources:../bridge.c"),
            ("[link]\nc_sources = ['C:bridge.c']", "link_bad_c_sources:C:bridge.c"),
            ("[link]\nc_sources = ['bridge.cc']", "link_bad_c_sources:bridge.cc"),
            ("[link]\nc_sources = ['@rsp.c']", "link_bad_c_sources:@rsp.c"),
            ("[link]\nc_sources = ['-rsp.c']", "link_bad_c_sources:-rsp.c"),
            ("[link]\nc_sources = ['src/-rsp.c']", "link_bad_c_sources:src/-rsp.c"),
            ("[link]\nc_sources = ['src/name@rsp.c']", "link_bad_c_sources:src/name@rsp.c"),
            ("[link]\nc_sources = ['src/.env.bridge.c']", "link_bad_c_sources:src/.env.bridge.c"),
            ("[link]\nc_sources = ['src/x./bridge.c']", "link_bad_c_sources:src/x./bridge.c"),
            ("[link]\nc_sources = ['src/con.qq/bridge.c']", "link_bad_c_sources:src/con.qq/bridge.c"),
            ("[link]\nc_sources = ['.c']", "link_bad_c_sources:.c"),
            ("[link]\ninclude_dirs = ['include/']", "link_bad_include_dirs:include/"),
            ("[link]\ninclude_dirs = ['../include']", "link_bad_include_dirs:../include"),
            ("[link]\ninclude_dirs = ['@rsp']", "link_bad_include_dirs:@rsp"),
            ("[link]\ninclude_dirs = ['include/@rsp']", "link_bad_include_dirs:include/@rsp"),
            ("[link]\ninclude_dirs = ['include', 'include']", "link_duplicate_include_dirs:include"),
            ("[link]\nbuild = 'make'", "link_unknown_key:build"),
        ] {
            assert_eq!(parse(bad).unwrap_err(), expected, "{bad}");
        }
        let too_deep = format!("[link]\nc_sources = ['{}/bridge.c']", vec!["a"; 64].join("/"));
        assert!(parse(&too_deep).unwrap_err().starts_with("link_bad_c_sources:"));
    }

    #[test]
    fn preserves_archive_order_and_resolves_quoted_search_paths() {
        let root = Path::new("project");
        let dep = root.join("dep");
        let mut spec = parse("[link]\nsearch = ['lib dir']\nlibs = ['first']")
            .unwrap()
            .unwrap();
        let mut flags = Flags::default();
        flags.append(root, &mut spec, &mut BTreeMap::new()).unwrap();
        flags.scan(root, "-L'lib dir' -lsecond").unwrap();
        flags.scan(&dep, r#"-Llib\ dir "-lfirst""#).unwrap();
        let path = |dir: &Path| format!("-L{}", dir.join("lib dir").display());
        let (objects, args) = flags.finish();
        assert!(objects.is_empty());
        assert_eq!(
            args,
            [
                path(root),
                path(&dep),
                "-lfirst".into(),
                "-lsecond".into(),
                "-lfirst".into()
            ]
        );
        for bad in [
            "-L'lib",
            "-Llib\\",
            "-Llib -Wl,x",
            "-L -lbad",
            "-lbad/path",
            "-lfoo ''",
        ] {
            assert!(Flags::default().scan(root, bad).is_err(), "{bad}");
        }
        for empty in ["", " \t\r\n"] {
            let mut flags = Flags::default();
            flags.scan(root, empty).unwrap();
            assert_eq!(flags.finish(), (Vec::new(), Vec::new()));
        }
    }

}
