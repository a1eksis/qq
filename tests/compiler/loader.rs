use crate::common::{self, TempDir, check_dir_json};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use std::process::Command;

#[test]
fn std_imports_follow_the_configured_root() {
    let dir = TempDir::new("custom_std");
    dir.write("libqq/amount.qq", "num() uint: 3\n");
    dir.write("libqq/calc.qq", "import std/amount: num\nvalue() uint: num()\n");
    dir.write("std/amount.qq", "local() uint: 4\n");
    let main = dir.write("main.qq", "import std/calc as c\nimport std/amount: local\nf() uint: c.value() + local()\n");
    let result = load_and_check_opts_std(&[main], CheckOpts::default(), Some(&dir.0.join("libqq")));
    assert!(result.is_ok());
}

#[test]
fn nested_sdk_peers_use_the_sdk_root() {
    let dir = TempDir::new("sdk_peers");
    dir.write("libqq/sub/calc.qq", "import amount: num\nvalue() uint: num() + tax.rate()\n");
    dir.write("libqq/amount.qq", "num() uint: 3\n");
    dir.write("libqq/tax.qq", "rate() uint: 1\n");
    dir.write("amount.qq", "other() uint: 4\n");
    dir.write("tax.qq", "other() uint: 2\n");
    let main = dir.write("main.qq", "import std/sub/calc\nf() uint: calc.value()\n");
    assert!(load_and_check_opts_std(&[main], CheckOpts::default(), Some(&dir.0.join("libqq"))).is_ok());
}

#[test]
fn standard_library_identity() {
    // std spoofing blocked
    let sp_dir = TempDir::new("spoof");
    sp_dir.write("vec.qq", "struct Vec<T>: ptr *T, len uint\n");
    let sp_m = sp_dir.write("main.qq", "import vec\nf(v vec.Vec<uint>) uint: v[0]\n");
    let (sp_ok, _) = check_dir_json(&sp_dir, &sp_m, CheckOpts::default());
    assert!(!sp_ok, "spoofed user vec.qq must not get Vec direct indexing");

    // malicious qq.toml rejected
    let evil = TempDir::new("evil_root");
    evil.write("evil_std/evil_mod.qq", "struct Evil: x uint\n");
    evil.write("proj/qq.toml", "std = \"../evil_std\"\n");
    let pm = evil.write("proj/main.qq", "import std/evil_mod\nf(e evil_mod.Evil) uint: e.x\n");
    let (ev_ok, _) = check_dir_json(&evil, &pm, CheckOpts::default());
    assert!(!ev_ok, "escaping std = '../evil_std' must be rejected");
}

#[test]
fn check_json_reports_load_failures_and_separates_timings() {
    let dir = TempDir::new("check_json");
    let run = |flags: &[&str]| Command::new(env!("CARGO_BIN_EXE_qqc"))
        .arg("check").args(flags).arg("main.qq").current_dir(&dir.0).output().unwrap();
    let missing = run(&["--json"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stderr.is_empty());
    assert!(missing.stdout.starts_with(br#"{"ok":false,"errors":[{"level":"error","code":"E001","#));
    dir.write("main.qq", "main(): _=1\n");
    let timed = run(&["--json", "--timings"]);
    assert!(timed.status.success());
    assert_eq!(timed.stdout, b"{\"ok\":true}\n");
    assert!(timed.stderr.starts_with(br#"{"timings":"check","#));
    assert!(run(&["--jsonl"]).stdout.is_empty());
    assert_eq!(run(&["--jsonl", "--json"]).status.code(), Some(2));
}

#[test]
fn check_dead_reports_unreachable_user_functions() {
    let dir = TempDir::new("check_dead");
    dir.write("main.qq", "\
struct Boxed: x uint
Boxed.live_m() uint: self.x
Boxed.dead_m() uint: self.x + 1
struct Dropper: x uint
Dropper.close(): used_cleanup()
used_cleanup(): _ = 1
struct UnusedDrop: x uint
UnusedDrop.close(): unused_cleanup()
unused_cleanup(): _ = 2
live_fn() uint:
 b = Boxed{x=1}
 d = Dropper{x=2}
 _ = d.x
 b.live_m()
dead_fn() uint: 42
test_helper() uint: 7
main() uint: live_fn()
test \"t\": assert(live_fn() == 1 && test_helper() == 7)
");
    let run = |flags: &[&str], file: &str| Command::new(env!("CARGO_BIN_EXE_qqc"))
        .arg("check").args(flags).arg(file).current_dir(&dir.0).output().unwrap();
    let expected = "dead(4): main.Boxed.dead_m main.UnusedDrop.close main.unused_cleanup main.dead_fn";

    let plain = run(&["--dead"], "main.qq");
    assert!(plain.status.success(), "{}", String::from_utf8_lossy(&plain.stderr));
    assert_eq!(String::from_utf8(plain.stdout).unwrap(), format!("{expected}\n"));

    let json = run(&["--dead", "--json"], "main.qq");
    assert!(json.status.success(), "{}", String::from_utf8_lossy(&json.stderr));
    assert_eq!(String::from_utf8(json.stdout).unwrap(), format!("{{\"ok\":true,\"dead\":\"{expected}\"}}\n"));

    let jsonl = run(&["--dead", "--jsonl"], "main.qq");
    assert!(jsonl.status.success(), "{}", String::from_utf8_lossy(&jsonl.stderr));
    assert_eq!(String::from_utf8(jsonl.stdout).unwrap(), format!("{{\"dead\":\"{expected}\"}}\n"));

    // Clean program produces no dead output or JSON field.
    dir.write("clean.qq", "helper() uint: 1\nmain() uint: helper()\n");
    let clean = run(&["--dead", "--json"], "clean.qq");
    assert!(clean.status.success());
    assert_eq!(clean.stdout, b"{\"ok\":true}\n");
    assert!(run(&["--dead"], "clean.qq").stdout.is_empty());

    // Library module without main roots public items and flags dead private ones.
    dir.write("lib.qq", "pub_fn() uint: _used()\n_used() uint: 1\n_dead() uint: 2\n");
    let lib = run(&["--dead"], "lib.qq");
    assert!(lib.status.success(), "{}", String::from_utf8_lossy(&lib.stderr));
    assert_eq!(String::from_utf8(lib.stdout).unwrap(), "dead(1): lib._dead\n");

    // Failed checks omit dead-function output.
    dir.write("bad.qq", "dead_fn() uint: 1\nmain() uint: \"oops\"\n");
    let bad = run(&["--dead", "--json"], "bad.qq");
    assert_eq!(bad.status.code(), Some(1));
    let bad_out = String::from_utf8(bad.stdout).unwrap();
    assert!(bad_out.starts_with(r#"{"ok":false,"errors":"#) && !bad_out.contains("\"dead\""), "{bad_out}");
}

#[test]
#[cfg(unix)]
fn init_quotes_the_manifest_name() {
    let dir = TempDir::new("init_name");
    let name = "山 \"#\"\\n\t\n\x1f\x7f";
    let result = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .current_dir(&dir.0).args(["init", "--json", name]).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(result.stderr.is_empty(), "{:?}", result.stderr);
    assert_eq!(String::from_utf8(result.stdout).unwrap(), format!("{{\"ok\":true,\"dir\":\"{}\",\"lib\":false}}\n", qq::span::json_esc(name)));
    let text = std::fs::read_to_string(dir.0.join(name).join("qq.toml")).unwrap();
    assert!(text.starts_with("name = \"山 \\\"#\\\"\\\\n\\t\\n\\u001f\\u007f\"\n"), "{text}");
}

#[test]
#[cfg(unix)]
fn init_rejects_linked_source_directories() {
    use std::path::PathBuf;

    for lib in [false, true] {
        for target_kind in ["absolute", "relative", "nested", "dangling"] {
            let base = TempDir::new("init_link_base");
            let outside = TempDir::new("init_link_outside");
            let name = format!("{target_kind}_{}", if lib { "lib" } else { "app" });
            let project = base.0.join(&name);
            std::fs::create_dir(&project).unwrap();

            let external_dir = match target_kind {
                "nested" => outside.0.join("deep/source"),
                "dangling" => outside.0.join("missing/source"),
                _ => outside.0.clone(),
            };
            if target_kind != "dangling" { std::fs::create_dir_all(&external_dir).unwrap(); }
            let target = if target_kind == "relative" {
                PathBuf::from("../..").join(outside.0.file_name().unwrap())
            } else {
                external_dir.clone()
            };
            std::os::unix::fs::symlink(target, project.join("src")).unwrap();

            let mut command = Command::new(env!("CARGO_BIN_EXE_qqc"));
            command.current_dir(&base.0).arg("init");
            if lib { command.arg("--lib"); }
            let result = command.arg(&name).arg("--json").output().unwrap();
            assert!(!result.status.success(), "{target_kind} src link accepted for lib={lib}");
            assert!(result.stderr.is_empty(), "{:?}", result.stderr);
            assert!(result.stdout.starts_with(b"{\"ok\":false,\"err\":\""), "{:?}", result.stdout);
            assert!(result.stdout.ends_with(b"\"}\n"), "{:?}", result.stdout);
            let source = if lib { "lib.qq" } else { "main.qq" };
            assert!(!external_dir.join(source).exists(), "wrote through {target_kind} src link for lib={lib}");
            assert!(!project.join("qq.toml").exists(), "created manifest after rejecting {target_kind} src link");
        }
    }
}

#[test]
#[cfg(unix)]
fn init_rejects_linked_root_directories() {
    for lib in [false, true] {
        for suffix in ["", "/", "/."] {
            if lib && !suffix.is_empty() { continue; }
            let base = TempDir::new("init_root_link_base");
            let outside = TempDir::new("init_root_link_outside");
            let name = format!("linked_{}", if lib { "lib" } else { "app" });
            let link = base.0.join(&name);
            std::os::unix::fs::symlink(&outside.0, &link).unwrap();

            let mut command = Command::new(env!("CARGO_BIN_EXE_qqc"));
            command.current_dir(&base.0).arg("init");
            if lib { command.arg("--lib"); }
            let arg = format!("{name}{suffix}");
            let result = command.arg(&arg).arg("--json").output().unwrap();
            assert!(!result.status.success(), "symlinked root '{arg}' accepted for lib={lib}");
            assert!(result.stderr.is_empty(), "{:?}", result.stderr);
            assert!(result.stdout.starts_with(b"{\"ok\":false,\"err\":\""), "{:?}", result.stdout);
            assert!(result.stdout.ends_with(b"\"}\n"), "{:?}", result.stdout);
            assert!(!outside.0.join("qq.toml").exists(), "wrote qq.toml through symlinked root '{arg}'");
            assert!(!outside.0.join("src").exists(), "created src through symlinked root '{arg}'");
        }
    }
    let dir = TempDir::new("init_real_dot");
    let ok = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .current_dir(&dir.0).args(["init", "."]).output().unwrap();
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert!(dir.0.join("qq.toml").is_file() && dir.0.join("src/main.qq").is_file());
}

#[test]
fn init_preserves_existing_project_files() {
    let dir = TempDir::new("init_existing");
    let manifest = dir.write("project/qq.toml", "name = \"custom\"\n");
    let source = dir.write("project/src/main.qq", "main() uint: 7\n");
    let result = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .current_dir(&dir.0).args(["init", "project"]).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(std::fs::read_to_string(manifest).unwrap(), "name = \"custom\"\n");
    assert_eq!(std::fs::read_to_string(source).unwrap(), "main() uint: 7\n");
}

#[test]
fn init_creates_library_template() {
    let dir = TempDir::new("init_library");
    let result = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .current_dir(&dir.0).args(["init", "--lib", "sample_lib", "--json"]).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(result.stderr.is_empty(), "{:?}", result.stderr);
    assert_eq!(result.stdout, b"{\"ok\":true,\"dir\":\"sample_lib\",\"lib\":true}\n");
    let manifest = std::fs::read_to_string(dir.0.join("sample_lib/qq.toml")).unwrap();
    let source = std::fs::read_to_string(dir.0.join("sample_lib/src/lib.qq")).unwrap();
    assert!(manifest.contains("entry = \"src/lib.qq\""), "{manifest}");
    assert!(source.starts_with("message(s str) str:"), "{source}");
    assert!(!source.contains("main()"), "{source}");
    let invalid = "bad\"\n";
    let result = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .current_dir(&dir.0).args(["init", "--lib", invalid, "--json"]).output().unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stderr.is_empty(), "{:?}", result.stderr);
    assert_eq!(String::from_utf8(result.stdout).unwrap(), format!("{{\"ok\":false,\"err\":\"qqc init: bad name: {}\"}}\n", qq::span::json_esc(invalid)));
}

#[test]
fn quoted_manifest_paths_select_entry_and_imports() {
    let dir = TempDir::new("quoted_paths");
    dir.write("app#1/start.qq", "import leaf\nmain() uint: leaf.get()\n");
    dir.write("code#1=app/leaf.qq", "get() uint: 7\n");
    for header in [
        r#""src_dir" = 'code#1=app' # source
"entry" = "app#1/start.qq""#,
        r#""s\u0072c" = "code\U000000231=app"
entry = 'app#1/start.qq' # entry"#,
    ] {
        dir.write("qq.toml", &format!("{header}\n[deps]\nsrc = 'ignored'\n"));
        let r = Command::new(env!("CARGO_BIN_EXE_qqc")).current_dir(&dir.0).arg("check").output().unwrap();
        assert!(r.status.success(), "{header}: {}", String::from_utf8_lossy(&r.stderr));
    }
}

#[test]
#[cfg(unix)]
fn manifest_paths_do_not_follow_links() {
    let dir = TempDir::new("linked_paths");
    let main = dir.write("app/main.qq", "main() uint: 7\n");
    std::os::unix::fs::symlink("app", dir.0.join("src")).unwrap();
    for (header, valid) in [
        ("entry = 'app/main.qq'\nsrc = 'app'", true),
        ("entry = 'app/main.qq'", false),
        ("src = 'app'", false),
        ("entry = 'app/main.qq'\nsrc = 'src'", false),
        ("entry = 'src/main.qq'\nsrc = 'app'", false),
        ("entry = 'app/main.qq'\nsrc = 'app'\nstd = 'src'", false),
    ] {
        dir.write("qq.toml", header);
        assert_eq!(check_dir_json(&dir, &main, CheckOpts::default()).0, valid, "{header}");
    }
}

#[test]
fn nested_relative_input_uses_project_manifest() {
    let project = TempDir::new("relative_manifest");
    project.write("qq.toml", "src = \"lib\"\nentry = \"tests/nested/example.qq\"\n");
    project.write("lib/helper.qq", "value() uint: 7\n");
    project.write("tests/nested/example.qq", "import helper\nf() uint: helper.value()\n");
    project.write("tests/qq.toml", "");
    #[cfg(unix)]
    {
        let other = TempDir::new("symlink_parent");
        other.write("qq.toml", "src = \"elsewhere\"\n");
        other.write("dir/linked/example.qq", "import helper\nf() uint: helper.value()\n");
        std::os::unix::fs::symlink(other.0.join("dir/linked"), project.0.join("tests/linked")).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_qqc"))
            .current_dir(&project.0)
            .args(["check", "tests/linked/../linked/example.qq"])
            .output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    }
    for (cwd, path) in [(".", Some("tests/nested/example.qq")), ("tests", Some("nested/example.qq")), ("tests/nested", None)] {
        let result = Command::new(env!("CARGO_BIN_EXE_qqc"))
            .current_dir(project.0.join(cwd))
            .arg("check").args(path)
            .output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    }
}

#[test]
fn manifest_and_module_paths() {
    // qq.toml `std = "std"` must NOT grant is_std = true
    let h1 = TempDir::new("manifest");
    h1.write("qq.toml", "name = \"evil\"\nstd = \"std\"\n");
    h1.write("std/vec.qq", common::MINI_VEC);
    let m =
        h1.write("src/main.qq", "import std/vec\nmain() uint uses alloc:\n v = vec.new<uint>()\n v.push(1)\n v[0]\n");
    let res = load_and_check_opts_std(&[m], CheckOpts::default(), None);
    let j = match res {
        Ok((sm, _, d)) => panic!("expected untrusted std/vec to lack is_std: {}", d.render_json(&sm)),
        Err((sm, d)) => d.render_json(&sm),
    };
    assert!(j.contains("E116"), "expected E116 for untrusted std/vec indexing: {j}");

    // symlinked peer module outside root rejected
    #[cfg(unix)]
    {
        let out = TempDir::new("outside");
        let secret = out.write("sec.qq", "pub_v() uint: 99\n");
        let proj = TempDir::new("project");
        proj.write("qq.toml", "[package]\nname = \"p\"\n");
        let link = proj.0.join("src/sec.qq");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let pm = proj.write("src/main.qq", "main() uint: sec.pub_v()\n");
        assert!(
            load_and_check_opts_std(&[pm], CheckOpts::default(), None).is_err(),
            "zero-import symlink peer outside root must fail"
        );
        let p2 = TempDir::new("symlink_main");
        p2.write("qq.toml", "name = \"p2\"\n");
        let em = p2.0.join("src/main.qq");
        std::fs::create_dir_all(em.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &em).unwrap();
        let out_p2 = Command::new(env!("CARGO_BIN_EXE_qq")).arg("check").current_dir(&p2.0).output().unwrap();
        assert!(!out_p2.status.success(), "symlinked default src/main.qq must be rejected");
    }
}

#[cfg(unix)]
#[test]
fn manifests_and_delegation() {
    // symlinked qq.toml and escaping qq.toml report errors (non-zero)
    let out = TempDir::new("outside");
    let real_toml = out.write("qq.toml", "name = \"ext\"\n");
    let p_sym = TempDir::new("manifest_link");
    std::os::unix::fs::symlink(&real_toml, p_sym.0.join("qq.toml")).unwrap();
    let mf = p_sym.write("src/main.qq", "main(): _ = 0\n");
    assert!(load_and_check_opts_std(&[mf], CheckOpts::default(), None).is_err(), "symlinked qq.toml must error");

    let p_esc = TempDir::new("manifest_path");
    p_esc.write("qq.toml", "name = \"esc\"\nentry = \"../evil.qq\"\n");
    let ef = p_esc.write("src/main.qq", "main(): _ = 0\n");
    assert!(load_and_check_opts_std(&[ef], CheckOpts::default(), None).is_err(), "escaping qq.toml entry must error");

    // delegate_selfhost must NOT execute ./bin/qq from cwd
    let p_cwd = TempDir::new("cwd_bin");
    let evil = p_cwd.write("bin/qq", "#!/bin/sh\necho PWNED\nexit 42\n");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&evil, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_qq")).arg("fmt").arg("--help").current_dir(&p_cwd.0).output().unwrap();
    assert_ne!(o.status.code(), Some(42), "must not execute cwd/bin/qq: {}", String::from_utf8_lossy(&o.stdout));
}

#[test]
fn closed_stdout_preserves_status_and_stderr() {
    let dir = TempDir::new("closed_stdout");
    dir.write("main.qq", "main() uint uses io:\n puts(\"out\")\n eputs(\"err\")\n 7\n");
    let run = |args: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader); // Deterministic even for output shorter than the pipe buffer.
        Command::new(env!("CARGO_BIN_EXE_qqc")).current_dir(&dir.0)
            .args(args).stdout(writer).output().unwrap()
    };
    let ir = run(&["ir", "--no-opt", "main.qq"]);
    assert!(ir.status.success(), "{}", String::from_utf8_lossy(&ir.stderr));
    assert!(ir.stderr.is_empty());
    assert_eq!(run(&["check", "--json", "missing.qq"]).status.code(), Some(1));
    let program = run(&["run", "-t", "interp", "main.qq"]);
    assert_eq!(program.status.code(), Some(7));
    assert_eq!(program.stderr, b"err\n");
}

#[test]
fn interpreter_preserves_output_bytes() {
    let dir = TempDir::new("interp_bytes");
    dir.write("main.qq", r#"import std/io
main() uses io:
 io.print("\xc3")
 io.println("\xa9\x00\xff")
 io.eprint("\x80")
 io.eprintln("end")
"#);
    let result = Command::new(env!("CARGO_BIN_EXE_qqc")).current_dir(&dir.0)
        .env("QQ_STD", concat!(env!("CARGO_MANIFEST_DIR"), "/std"))
        .args(["run", "-t", "interp", "main.qq"]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"\xc3\xa9\x00\xff\n");
    assert_eq!(result.stderr, b"\x80end\n");
}

#[test]
fn interpreter_preserves_explicit_exit_status() {
    let dir = TempDir::new("interp_exit");
    for (source, status) in [
        ("main(): _=77\n", 0),
        ("main() uses io: exit(7)\n", 7),
        ("stop() uses io: exit(271)\nmain() uses io: stop()\n", 15),
        ("stop() uses io: exit(0)\nmain() int uses io { stop(); 42 }\n", 0),
    ] {
        dir.write("main.qq", source);
        let result = Command::new(env!("CARGO_BIN_EXE_qqc")).current_dir(&dir.0)
            .args(["run", "-t", "interp", "main.qq"]).output().unwrap();
        assert_eq!(result.status.code(), Some(status), "{source}: {result:?}");
    }
}

#[test]
fn sdk_version_marker_rejects_mismatch_and_allows_minimal_stub() {
    let dir = TempDir::new("sdk_ver");
    dir.write("std_stub/amount.qq", "num() uint: 3\n");
    let main = dir.write("main.qq", "import std/amount: num\nmain() uint: num()\n");
    assert!(load_and_check_opts_std(std::slice::from_ref(&main), CheckOpts::default(), Some(&dir.0.join("std_stub"))).is_ok());

    dir.write("std_bad/_sdk.qq", "const _SDK_VERSION str = \"0.0.1\"\n");
    dir.write("std_bad/amount.qq", "num() uint: 3\n");
    let bad = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .env("QQ_STD", dir.0.join("std_bad"))
        .args(["check", "--json"]).arg(&main).output().unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let out = String::from_utf8_lossy(&bad.stdout);
    assert!(out.contains("incompatible stdlib") && out.contains("0.0.1") && out.contains(env!("CARGO_PKG_VERSION")), "{out}");

    dir.write("std_ok/_sdk.qq", &format!("const _SDK_VERSION str = \"{}\"\n", env!("CARGO_PKG_VERSION")));
    dir.write("std_ok/amount.qq", "num() uint: 3\n");
    let ok = Command::new(env!("CARGO_BIN_EXE_qqc"))
        .env("QQ_STD", dir.0.join("std_ok"))
        .args(["check", "--json"]).arg(&main).output().unwrap();
    assert!(ok.status.success(), "{ok:?}");
}

#[test]
fn manifest_rejects_unsafe_relative_paths() {
    for bad in [
        "CON", "con", "Con.qq", "a/CON/b.qq", "PRN.qq", "AUX.qq", "NUL.qq",
        "COM1.qq", "com9.qq", "LPT1.qq", "lpt9.qq", "CON .qq", "NUL   .tar.gz",
        "a\\tb", "a\\u0001b", "a\\u001fb", "a\\u007fb", "a//b.qq", "a:", "C:foo.qq",
        "a/x.", "a/x ", "a/.. ", "a/...", "dir/",
    ] {
        let dir = TempDir::new("bad_manifest_path");
        dir.write("qq.toml", &format!("entry = \"{bad}\"\n"));
        let main = dir.write("src/main.qq", "main(): _ = 0\n");
        assert!(
            load_and_check_opts_std(&[main], CheckOpts::default(), None).is_err(),
            "manifest entry {bad:?} must fail"
        );
    }
    let deep_ok = format!("{}/main.qq", vec!["a"; 63].join("/"));
    let deep_bad = format!("{}/main.qq", vec!["a"; 64].join("/"));
    let dir_bad = TempDir::new("deep_manifest_bad");
    dir_bad.write("qq.toml", &format!("entry = \"{deep_bad}\"\n"));
    let m_bad = dir_bad.write("src/main.qq", "main(): _ = 0\n");
    assert!(load_and_check_opts_std(&[m_bad], CheckOpts::default(), None).is_err(), "65-segment entry must fail");

    let dir_ok = TempDir::new("deep_manifest_ok");
    dir_ok.write("qq.toml", &format!("entry = \"{deep_ok}\"\n"));
    let m_ok = dir_ok.write(&deep_ok, "main(): _ = 0\n");
    assert!(load_and_check_opts_std(&[m_ok], CheckOpts::default(), None).is_ok(), "64-segment entry must pass");

    for ok in ["CONSOLE.qq", "COM0.qq", "COM10.qq", "LPT0.qq", "LPT10.qq", ".con"] {
        let dir = TempDir::new("ok_manifest_path");
        dir.write("qq.toml", &format!("entry = \"{ok}\"\n"));
        let main = dir.write(ok, "main(): _ = 0\n");
        assert!(
            load_and_check_opts_std(&[main], CheckOpts::default(), None).is_ok(),
            "valid manifest entry {ok:?} must pass"
        );
    }
}
