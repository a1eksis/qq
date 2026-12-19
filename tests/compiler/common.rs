use qq::ast::{Arena, Program};
use qq::backend::{c11, run_bin_reported};
use qq::check::{self, CheckOpts};
use qq::cli::load_and_check_opts_std;
use qq::interp;
use qq::lexer;
use qq::mir;
use qq::parser;
use qq::span::{DiagBag, SourceMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("qq_test_{tag}_{}_{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create {}: {e}", path.display()),
            }
        }
    }

    pub fn with_std() -> Self {
        let dir = Self::new("std");
        dir.write(".qq_test_trust", "");
        dir.write("std/vec.qq", MINI_VEC);
        dir.write("std/str.qq", MINI_STR);
        dir.write("std/sync.qq", MINI_SYNC);
        dir.write("std/math.qq", MINI_MATH);
        dir
    }

    pub fn with_handles() -> Self {
        let dir = Self::with_std();
        let sync = format!(
            "{}\nstruct Mutex:\n h uint\nstruct Cond:\n h uint\nstruct Thread:\n h uint\nstruct WaitGroup:\n n uint\nstruct Atomic:\n v uint\nstruct SpinLock:\n state uint\n",
            MINI_SYNC
        );
        dir.write("std/sync.qq", &sync);
        dir.write("std/net.qq", "struct TcpStream:\n fd int\nstruct TcpListener:\n fd int\nstruct UdpSocket:\n fd int\nstruct Poller:\n fd int\n");
        dir.write("std/http.qq", "import std/str\nstruct Req:\n method str\n path str\n raw str.Buf\nstruct Resp:\n status uint\n raw str.Buf\n");
        dir
    }

    pub fn with_resources() -> Self {
        let dir = Self::with_std();
        let sync = format!(
            "{}\nstruct Mutex:\n h uint\nMutex.lock() uses sync: _ = h\nstruct Cond:\n h uint\nstruct Thread:\n h uint\nstruct WaitGroup:\n mu Mutex\n cv Cond\n n uint\n",
            MINI_SYNC
        );
        dir.write("std/sync.qq", &sync);
        dir.write("std/net.qq", "struct TcpStream:\n fd int\nstruct TcpListener:\n fd int\nstruct Poller:\n fd int\n");
        dir.write("std/async.qq", "import std/net\nstruct Runtime:\n poller net.Poller\n");
        dir.write("std/http.qq", "import std/str\nimport std/vec\nstruct Req:\n method str\n path str\n raw str.Buf\n headers vec.Vec<str>\nstruct Resp:\n status uint\n raw str.Buf\n headers vec.Vec<str>\n");
        dir.write("std/regex.qq", "import std/vec\nstruct Regex:\n ops vec.Vec<uint>\n");
        dir
    }

    pub fn with_mutex() -> Self {
        let dir = Self::with_std();
        let sync = format!("{}\nstruct Mutex:\n h uint\n", MINI_SYNC);
        dir.write("std/sync.qq", &sync);
        dir
    }

    // A fresh file name per case would let zero-import lookup load earlier test inputs as peers.
    fn check_case(&self, body: &str) -> (bool, String) {
        let path = self.write("case.qq", body);
        check_dir_json(self, &path, CheckOpts::default())
    }

    #[track_caller]
    pub fn rejects(&self, name: &str, body: &str, code: &str) {
        let (ok, json) = self.check_case(body);
        assert!(!ok, "{name} unexpectedly compiled");
        assert!(json.contains(&format!("\"code\":\"{code}\"")), "{name}: expected {code}, got {json}");
    }

    #[track_caller]
    pub fn accepts(&self, name: &str, body: &str) {
        let (ok, json) = self.check_case(body);
        assert!(ok, "{name} failed to compile: {json}");
    }

    pub fn write(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).expect("mkdir parent");
        }
        fs::write(&p, body).expect("write temp");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn compile_src(src: &str) -> Result<(SourceMap, check::Checked, mir::MirProgram), String> {
    compile_src_opts(src, CheckOpts::default(), false, false)
}

pub fn compile_src_opts(
    src: &str,
    copts: CheckOpts,
    release: bool,
    unchecked: bool,
) -> Result<(SourceMap, check::Checked, mir::MirProgram), String> {
    compile_mods_opts(&[("test", src)], copts, release, unchecked)
}

pub fn compile_mods_opts(
    mods: &[(&str, &str)],
    copts: CheckOpts,
    release: bool,
    unchecked: bool,
) -> Result<(SourceMap, check::Checked, mir::MirProgram), String> {
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let mut parsed = Vec::with_capacity(mods.len());
    for &(name, src) in mods {
        let fid = sm.add(format!("{name}.qq"), None, src.to_string());
        let toks = lexer::lex(fid, src, &mut diags);
        let mut m = parser::parse_module(name.into(), fid, &toks, &mut arena, &mut diags);
        m.is_std = name.starts_with("std/");
        parsed.push(m);
    }
    let checked = check::check_with_opts(Program { arena, modules: parsed }, &sm, &mut diags, copts);
    if diags.has_errors() {
        return Err(diags.render_json(&sm));
    }
    let mut prog = mir::lower_opts(&checked, release, unchecked);
    mir::optimize(&mut prog);
    Ok((sm, checked, prog))
}

#[track_caller]
pub fn assert_error(src: &str, code: &str) {
    let json = check_src_json(src, CheckOpts::default());
    assert!(json.contains(&format!("\"code\":\"{code}\"")), "expected {code} for {src:?}, got {json}");
}

pub fn check_src_json(src: &str, copts: CheckOpts) -> String {
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let fid = sm.add("test.qq", None, src.to_string());
    let toks = lexer::lex(fid, src, &mut diags);
    let m = parser::parse_module("test".into(), fid, &toks, &mut arena, &mut diags);
    let _ = check::check_with_opts(Program { arena, modules: vec![m] }, &sm, &mut diags, copts);
    diags.render_json(&sm)
}

pub fn load_dir_main(dir: &TempDir, main: &Path) -> Result<(check::Checked, mir::MirProgram), String> {
    let sd = dir.0.join("std");
    let ts = (sd.is_dir() && dir.0.join(".qq_test_trust").is_file()).then_some(sd.as_path());
    match load_and_check_opts_std(&[main.to_path_buf()], CheckOpts::default(), ts) {
        Ok((_, checked, _)) => {
            let mut prog = mir::lower(&checked, false);
            mir::optimize(&mut prog);
            Ok((checked, prog))
        }
        Err((sm, diags)) => Err(diags.render_json(&sm)),
    }
}

pub fn check_dir_json(dir: &TempDir, main: &Path, copts: CheckOpts) -> (bool, String) {
    let sd = dir.0.join("std");
    let ts = (sd.is_dir() && dir.0.join(".qq_test_trust").is_file()).then_some(sd.as_path());
    match load_and_check_opts_std(&[main.to_path_buf()], copts, ts) {
        Ok((sm, _, diags)) => (true, diags.render_json(&sm)),
        Err((sm, diags)) => (false, diags.render_json(&sm)),
    }
}

pub fn run_all_backends(tag: &str, prog: &mir::MirProgram, want_val: u64, want_trap: Option<u32>) {
    let entry = prog.main_fn.expect("main");
    let ri = interp::run_opts(prog, entry, &[], true);
    assert_eq!(ri.trapped, want_trap, "{tag} interp trap (stderr: {})", ri.stderr);
    if want_trap.is_none() {
        assert_eq!((ri.err_tag, ri.value), (0, want_val), "{tag} interp val");
    }

    let tmp = TempDir::new(tag);
    let c_src = c11::emit_c(prog, Some(entry), true);
    let c_bin = tmp.0.join("c11_bin");
    c11::compile_c_to_bin(&c_src, &c_bin, "0").unwrap_or_else(|e| panic!("{tag} c11 compile: {e}"));
    let rc = run_bin_reported(&c_bin, &[]).unwrap_or_else(|e| panic!("{tag} c11 run: {e}"));
    assert_eq!(rc.trapped, want_trap, "{tag} c11 trap (stderr: {})", rc.stderr);
    if want_trap.is_none() {
        assert_eq!((rc.err_tag, rc.value), (0, want_val), "{tag} c11 val");
    }
}

pub const MINI_VEC: &str = "\
struct Vec<T>:
 ptr *T
 len uint
 cap uint

new<T>() Vec<T>:
 trust { Vec<T>{ptr=0 as *T len=0 cap=0} }

Vec<T>.push(val T) uses alloc:
 trust:
  if len == cap:
   nc = if cap < 4: 4 else: cap * 2
   ptr = realloc(ptr, nc * T.size) as *T
   cap = nc
  ptr[len] = val
  len++

Vec<T>.as_slice() []T:
 trust { ptr[0..len] }

Vec<T>.push_from(other const *Vec<T>) uses alloc:
 for i..other.len:
  push(other[i])

Vec<T>.close() uses alloc:
 trust:
  if (ptr as uint) != 0:
   free(ptr)
   ptr = 0 as *T
   len = 0
   cap = 0
";

pub const MINI_STR: &str = "\
trim(s str) str:
 lo = 0
 while lo < s.len && s[lo] == ' ': lo++
 s[lo..s.len]

struct Buf:
 ptr *byte
 len uint
 cap uint

buf_new() Buf:
 trust { Buf{ptr=0 as *byte len=0 cap=0} }

Buf.push_byte(b byte) uses alloc:
 trust:
  if len == cap:
   nc = if cap < 8: 8 else: cap * 2
   ptr = realloc(ptr, nc)
   cap = nc
  ptr[len] = b
  len++

Buf.push(s str) uses alloc:
 for i..s.len:
  push_byte(s[i])

Buf.as_str() str:
 trust { ptr[0..len] as str }

Buf.close() uses alloc:
 trust:
  if (ptr as uint) != 0:
   free(ptr)
   ptr = 0 as *byte
   len = 0
   cap = 0
";

pub const MINI_SYNC: &str = "\
struct Chan<T>:
 buf *T
 cap uint

chan<T>(cap uint) Chan<T> uses alloc sync:
 trust:
  p = alloc((if cap == 0: 1 else: cap) * T.size) as *T
  Chan<T>{buf=p cap=cap}

Chan<T>.close() uses alloc sync:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *T
";

pub const MINI_MATH: &str = "\
abs_i(x int) int: if x < 0: -x else: x
min_u(a, b) uint: if a < b: a else: b
clamp_u(x, lo, hi) uint: if x < lo: lo elif x > hi: hi else: x
";
