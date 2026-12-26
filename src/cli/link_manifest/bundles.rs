use super::Spec;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_DEPTH: usize = 64;
const MAX_INPUTS: usize = 65536;
static NEXT: AtomicU64 = AtomicU64::new(0);

fn stage_name() -> String {
    let mut hash = RandomState::new().build_hasher();
    std::process::id().hash(&mut hash);
    NEXT.fetch_add(1, Ordering::Relaxed).hash(&mut hash);
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .hash(&mut hash);
    format!("qq-bundle-{:016x}", hash.finish())
}

#[cfg(unix)]
fn create_stage_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_stage_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

fn safe_stage_bases(temp: &Path, package_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut candidates = vec![temp.to_path_buf()];
    #[cfg(unix)]
    candidates.extend([PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        candidates.push(PathBuf::from(root).join("Temp"));
    }

    let mut bases = Vec::new();
    for candidate in candidates {
        let Ok(path) = fs::canonicalize(candidate) else {
            continue;
        };
        if path.to_str().is_some_and(|text| !text.contains('='))
            && !package_roots.iter().any(|root| path.starts_with(root))
            && !bases.contains(&path)
        {
            bases.push(path);
        }
    }
    bases
}

fn create_stage_root_at(temp: &Path, package_roots: &[PathBuf]) -> Result<PathBuf, String> {
    for base in safe_stage_bases(temp, package_roots) {
        for _ in 0..64 {
            let path = base.join(stage_name());
            match create_stage_dir(&path) {
                Ok(()) => return Ok(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(format!("link_stage:{}: {error}", path.display())),
            }
        }
    }
    Err("link_stage_create".into())
}

fn create_stage_root(package_roots: &[PathBuf]) -> Result<PathBuf, String> {
    create_stage_root_at(&std::env::temp_dir(), package_roots)
}

pub(super) fn valid_bundle_path(path: &str, is_dir: bool) -> bool {
    crate::cli::project::is_safe_rel_import(path)
        && !path.split('/').any(crate::cli::pkg_tree::sensitive)
        && !path.chars().any(|c| matches!(c, '\\' | ':'))
        && path.split('/').all(|part| {
            !matches!(part, ".git" | "target" | ".DS_Store" | "qq.lock")
                && !matches!(part.as_bytes()[0], b'-' | b'@')
                && !part.contains('@')
        })
        && (is_dir || (path.ends_with(".c") && path != ".c" && !path.ends_with("/.c")))
}

#[derive(Default)]
pub struct BundleStage {
    roots: Vec<PathBuf>,
}

impl Drop for BundleStage {
    fn drop(&mut self) {
        for root in &self.roots {
            let _ = fs::remove_dir_all(root);
        }
    }
}

impl BundleStage {
    fn create(&mut self, package: &Path, package_roots: &[PathBuf], expected_sha: Option<&str>) -> Result<PathBuf, String> {
        let root =
            fs::canonicalize(package).map_err(|_| format!("missing:{}", package.display()))?;
        let (before, bundle_before) = crate::cli::pkg_tree::hash_package_hashes(&root)?;
        if expected_sha.is_some_and(|sha| sha != before) {
            return Err("sha_mismatch".into());
        }
        let mut roots = package_roots.to_vec();
        if !roots.contains(&root) { roots.push(root.clone()); }
        let stage_root = create_stage_root(&roots)?;
        let path = stage_root.join("package");
        if let Err(error) = create_stage_dir(&path) {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(format!("link_stage:{}: {error}", path.display()));
        }
        self.roots.push(stage_root.clone());
        let mut count = 0;
        if let Err(error) = copy_tree(&root, &path, 0, true, &mut count) {
            let _ = fs::remove_dir_all(&stage_root);
            self.roots.pop();
            return Err(error);
        }
        let staged = crate::cli::pkg_tree::hash_bundle_package(&path)?;
        if bundle_before != staged {
            let _ = fs::remove_dir_all(&stage_root);
            self.roots.pop();
            return Err(if expected_sha.is_some() {
                "sha_mismatch".into()
            } else {
                "link_bundle_changed".into()
            });
        }
        Ok(path)
    }

    pub(super) fn compile_sources(
        &self,
        root: &Path,
        sources: &[String],
        include_dirs: &[String],
        opt: &str,
        debug: bool,
    ) -> Result<Vec<String>, String> {
        if sources.is_empty() {
            return Ok(Vec::new());
        }
        let root = root.to_str().ok_or("link_bad_bundle_path")?;
        let stage_root = Path::new(root).parent().ok_or("link_bad_bundle_path")?;
        let object_dir = stage_root.join("objects");
        create_stage_dir(&object_dir)
            .map_err(|error| format!("link_stage:{}: {error}", object_dir.display()))?;
        let opt_flag = format!("-O{opt}");
        let prefix_map = format!("-ffile-prefix-map={root}=.");
        let debug_map = format!("-fdebug-prefix-map={root}=.");
        let mut objects = Vec::with_capacity(sources.len());
        for (index, source) in sources.iter().enumerate() {
            let object = object_dir.join(format!("qq-bundle-{index}.o"));
            let mut args = vec![
                "-std=c11".to_owned(),
                opt_flag.clone(),
                "-fno-strict-aliasing".to_owned(),
                "-ffp-contract=off".to_owned(),
                prefix_map.clone(),
            ];
            if debug {
                args.extend([
                    "-g".to_owned(),
                    "-fdebug-compilation-dir=.".to_owned(),
                    debug_map.clone(),
                ]);
            }
            #[cfg(target_os = "windows")]
            args.push("-mno-incremental-linker-compatible".to_owned());
            #[cfg(target_os = "linux")]
            args.push("-pthread".to_owned());
            for dir in include_dirs {
                args.push("-I".to_owned());
                args.push(dir.clone());
            }
            args.extend(["-c".to_owned(), source.clone(), "-o".to_owned()]);
            args.push(object.to_str().ok_or("link_bad_bundle_path")?.to_owned());
            let arg_refs = args.iter().map(String::as_str).collect::<Vec<_>>();
            let (success, _, stderr) = crate::backend::run_cmd_with_stdin_in_temp_dir(
                "clang",
                &arg_refs,
                &[],
                &object_dir,
            )
            .map_err(|error| format!("link_bundle_compiler:{error}"))?;
            if !success {
                let stderr = String::from_utf8_lossy(&stderr).replace(root, "<package>");
                return Err(format!("link_bundle_compile:{source}: {stderr}"));
            }
            objects.push(object.to_str().ok_or("link_bad_bundle_path")?.to_owned());
        }
        Ok(objects)
    }
}

fn copy_tree(
    src: &Path,
    dst: &Path,
    depth: usize,
    at_root: bool,
    count: &mut usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("link_path_too_deep".into());
    }
    for entry in fs::read_dir(src).map_err(|e| format!("link_readdir:{}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("link_readdir:{}: {e}", src.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "link_bad_filename".to_string())?;
        if at_root && crate::cli::pkg_tree::sensitive(&name) {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let kind = fs::symlink_metadata(&from).map_err(|e| format!("link_stat:{name}: {e}"))?;
        if crate::cli::pkg_tree::sensitive(&name) && !at_root {
            return Err("link_sensitive_input".into());
        }
        let ignored = matches!(name.as_str(), ".git" | "target" | ".DS_Store" | "qq.lock");
        if ignored {
            if kind.file_type().is_symlink() {
                return Err(format!("symlink:{}", from.display()));
            }
            if at_root {
                continue;
            }
            return Err(format!("link_unhashed_input:{}", from.display()));
        }
        *count += 1;
        if *count > MAX_INPUTS {
            return Err("link_input_limit".into());
        }
        if kind.file_type().is_symlink() {
            return Err(format!("symlink:{}", from.display()));
        }
        if kind.is_dir() {
            fs::create_dir(&to).map_err(|e| format!("link_mkdir:{}: {e}", to.display()))?;
            copy_tree(
                &from,
                &to,
                depth + 1,
                false,
                count,
            )?;
        } else if kind.is_file() {
            fs::copy(&from, &to).map_err(|e| format!("link_copy:{}: {e}", from.display()))?;
        } else {
            return Err(format!("non_regular:{}", from.display()));
        }
    }
    Ok(())
}

fn checked_path(root: &Path, path: &str, is_dir: bool) -> Result<String, String> {
    if !valid_bundle_path(path, is_dir) {
        let field = if is_dir { "include_dirs" } else { "c_sources" };
        return Err(format!("link_bad_{field}:{path}"));
    }
    let target = root.join(path);
    let meta = fs::symlink_metadata(&target).map_err(|_| format!("missing:{path}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink:{}", target.display()));
    }
    if is_dir && !meta.is_dir() {
        return Err(format!("not_dir:{path}"));
    }
    if !is_dir && !meta.is_file() {
        return Err(format!("non_regular:{}", target.display()));
    }
    target
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "link_bad_bundle_path".into())
}

pub(super) fn stage_bundles(
    dir: &Path,
    package_roots: &[PathBuf],
    spec: &mut Spec,
    stage: &mut BundleStage,
    expected_sha: Option<&str>,
) -> Result<(), String> {
    if spec.c_sources.is_empty() && spec.include_dirs.is_empty() {
        return Ok(());
    }
    let root = stage.create(dir, package_roots, expected_sha)?;
    for path in &mut spec.c_sources {
        *path = checked_path(&root, path, false)?;
    }
    for path in &mut spec.include_dirs {
        *path = checked_path(&root, path, true)?;
    }
    spec.bundle_root = Some(root.to_str().ok_or("link_bad_bundle_path")?.to_owned());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn temp_inside_any_package_root_uses_an_external_bundle_stage() {
        static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
        let graph = std::env::temp_dir().join(format!("qq-stage-root-{}-{id}", std::process::id()));
        let package = graph.join("package");
        let dependency = graph.join("dependency");
        let temp = dependency.join("tmp");
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(&temp).unwrap();
        let package = fs::canonicalize(package).unwrap();
        let dependency = fs::canonicalize(dependency).unwrap();
        let temp = fs::canonicalize(temp).unwrap();
        let stage = create_stage_root_at(&temp, &[package.clone(), dependency.clone()]).unwrap();
        assert!(!stage.starts_with(&package), "{}", stage.display());
        assert!(!stage.starts_with(&dependency), "{}", stage.display());
        #[cfg(unix)]
        {
            let standard_temps = [
                fs::canonicalize("/tmp").ok(),
                fs::canonicalize("/var/tmp").ok(),
            ];
            assert!(
                standard_temps
                    .iter()
                    .flatten()
                    .any(|base| stage.parent() == Some(base.as_path()))
            );
        }
        fs::remove_dir_all(stage).unwrap();
        fs::remove_dir_all(graph).unwrap();
    }

    #[test]
    fn stage_matches_pin_and_uses_a_private_tree() {
        static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("qq-bundle-pin-{}-{id}", std::process::id()));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/bridge.c"),
            "int bridge(void) { return 7; }\n",
        )
        .unwrap();
        fs::write(root.join(".env-canary"), "private\n").unwrap();
        let root = fs::canonicalize(root).unwrap();
        let pin = crate::cli::pkg_tree::hash_package(&root).unwrap();
        let mut spec = Spec {
            libs: Vec::new(),
            search: Vec::new(),
            pkg_config: Vec::new(),
            c_sources: vec!["src/bridge.c".into()],
            include_dirs: Vec::new(),
            objects: Vec::new(),
            bundle_root: None,
        };
        let mut stage = BundleStage::default();
        stage_bundles(&root, std::slice::from_ref(&root), &mut spec, &mut stage, Some(&pin)).unwrap();
        assert!(Path::new(&spec.c_sources[0]).ends_with(Path::new("src").join("bridge.c")));
        assert!(!stage.roots[0].join("package/.env-canary").exists());
        assert_eq!(
            crate::cli::pkg_tree::hash_bundle_package(&root).unwrap(),
            crate::cli::pkg_tree::hash_bundle_package(&stage.roots[0].join("package")).unwrap()
        );
        assert_ne!(pin, crate::cli::pkg_tree::hash_package(&stage.roots[0].join("package")).unwrap());
        let objects = stage
            .compile_sources(
                Path::new(spec.bundle_root.as_deref().unwrap()),
                &spec.c_sources,
                &spec.include_dirs,
                "2",
                false,
            )
            .unwrap();
        assert_eq!(objects.len(), 1);
        assert!(Path::new(&objects[0]).starts_with(stage.roots[0].join("objects")));
        assert!(!Path::new(&objects[0]).starts_with(spec.bundle_root.as_deref().unwrap()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&stage.roots[0]).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        fs::write(
            root.join("src/bridge.c"),
            "int bridge(void) { return 8; }\n",
        )
        .unwrap();
        let mut changed = Spec {
            libs: Vec::new(),
            search: Vec::new(),
            pkg_config: Vec::new(),
            c_sources: vec!["src/bridge.c".into()],
            include_dirs: Vec::new(),
            objects: Vec::new(),
            bundle_root: None,
        };
        let error = stage_bundles(
            &root, std::slice::from_ref(&root), &mut changed, &mut BundleStage::default(), Some(&pin),
        ).unwrap_err();
        assert_eq!(error, "sha_mismatch");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn environment_paths_are_case_insensitive_and_hashed() {
        assert!(!valid_bundle_path(".ENV/bridge.c", false));
        assert!(!valid_bundle_path("src/.eNv-secret/bridge.c", false));
        assert!(!valid_bundle_path("include/", true));

        static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("qq-env-tree-{}-{id}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("qq.toml"), "name = 'env-tree'\n").unwrap();
        let before = crate::cli::pkg_tree::hash_package(&root).unwrap();
        fs::write(root.join(".ENV-canary"), "private\n").unwrap();
        let after = crate::cli::pkg_tree::hash_package(&root).unwrap();
        assert_ne!(before, after);
        fs::remove_dir_all(root).unwrap();
    }
}
