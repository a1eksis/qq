use crate::common::{TempDir, check_dir_json, compile_src, compile_src_opts, run_all_backends};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::interp;
use qq::mir::{Inst, TRAP_BOUNDS, TRAP_DIV0, lower_opts, optimize};
use qq::span::{DiagBag, Fix, SourceMap, Span};

fn has_trap(prog: &qq::mir::MirProgram, code: u32) -> bool {
    prog.fns
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
        .any(|i| matches!(i, Inst::Trap { code: c } if *c == code))
}

#[test]
fn trust_blocks_and_sigs() {
    let src = "\
_priv_mem(p *uint) uint: p[0]
pub_mem(p *uint) uint uses mem: p[0]

safe_read(p *uint) uint:
 a = trust { p[0] }
 b = trust: _priv_mem(p)
 trust:
  c = pub_mem(p)
  a + b + c

gen_trust<T>(x T) T:
 trust { x }

trust_alloc() uses alloc:
 trust:
  p = alloc(8)
  free(p)

main() uint uses alloc:
 x = 14
 trust_alloc()
 safe_read(&x)
";
    let (_, checked, prog) = compile_src(src).expect("compile trust");
    run_all_backends("trust_ok", &prog, 42, None);

    let sr = checked.fns.iter().find(|f| f.name == "safe_read").unwrap();
    assert!(sr.has_trust && sr.trust_blocks == 3);
    let txt = checked.format_sigs();
    assert!(txt.contains("safe_read(p *uint) uint [trust]"), "sigs: {txt}");
    assert!(txt.contains("gen_trust<T>(x T) T [trust]"), "sigs: {txt}");
    assert!(txt.contains("trust_alloc() uses alloc [trust]"), "sigs: {txt}");
    let js = checked.format_sigs_json();
    assert!(js.contains("\"name\":\"safe_read\"") && js.contains("\"trust\":true"), "json: {js}");

    // `trust` must NOT mask alloc or io, and non-trust calls still need mem (without auto-fix).
    for (label, bad, want, has_fix) in [
        ("alloc_leaks", "f():\n trust { p = alloc(8); free(p) }\n", "uses alloc", true),
        ("io_leaks", "f():\n trust { puts(\"x\") }\n", "uses io", true),
        ("outside_call", "g() uses mem:\n _ = 0 as *int\nf():\n trust { g() }\n g()\n", "undeclared effect(s): mem", false),
    ] {
        let err = compile_src(bad).err().unwrap_or_else(|| panic!("{label} compiled"));
        assert!(err.contains("E105") && err.contains(want) && err.contains("\"fix\"") == has_fix, "{label}: got {err}");
    }
}

#[test]
fn slice_checks_only_compare_present_bounds() {
    for (range, checks) in [("..", 0), ("i..", 1), ("..j", 1), ("i..j", 2)] {
        let src = format!("cut(s str,i,j uint) str: s[{range}]\nmain() uint: cut(\"abcd\",2,2).len\n");
        let (_, checked, _) = compile_src(&src).expect("compile slice");
        for release in [false, true] {
            let prog = lower_opts(&checked, release, false);
            let traps = prog.fns.iter().flat_map(|f| &f.blocks).flat_map(|b| &b.insts)
                .filter(|i| matches!(i, Inst::Trap { code: TRAP_BOUNDS })).count();
            assert_eq!(traps, checks, "{range}, release={release}");
        }
    }
}

#[test]
fn release_keeps_bounds_and_unchecked_disables() {
    for (tag, src) in [
        ("rel_oob", "main():\n a = [1, 2, 3]\n i = 3\n a[i]\n"),
        ("rel_neg", "main():\n a = [1, 2, 3]\n i: = -1\n a[i]\n"),
        ("rel_inv", "main():\n a = [1, 2, 3]\n s = a[0..3]\n lo = 3\n hi = 2\n t = s[lo..hi]\n t.len\n"),
        ("rel_hi", "main():\n a = [1, 2, 3]\n hi = 4\n t = a[0..hi]\n t.len\n"),
    ] {
        let src = src.replace("i: =", "i =");
        let (_, _, prog) = compile_src_opts(&src, CheckOpts::default(), true, false).expect(tag);
        assert!(has_trap(&prog, TRAP_BOUNDS), "{tag} missing TRAP_BOUNDS in --release");
        run_all_backends(tag, &prog, 0, Some(TRAP_BOUNDS));
    }

    // Valid empty tail slice s[n..n] passes, and --unchecked skips TRAP_BOUNDS / TRAP_DIV0.
    let ok_src = "main():\n a = [10, 20, 30]\n s = a[0..3]\n t = s[3..3]\n t.len + a[2]\n";
    let (_, _, ok_prog) = compile_src_opts(ok_src, CheckOpts::default(), true, false).expect("empty slice");
    run_all_backends("rel_empty_slice", &ok_prog, 30, None);

    let sub_src = "main():\n a = [10, 20, 30, 40]\n s = a[0..2]\n i = 2\n s[i]\n";
    let (_, _, rel_p) = compile_src_opts(sub_src, CheckOpts::default(), true, false).expect("rel");
    let (_, _, unc_p) = compile_src_opts(sub_src, CheckOpts::default(), true, true).expect("unc");
    assert!(has_trap(&rel_p, TRAP_BOUNDS));
    assert!(!has_trap(&unc_p, TRAP_BOUNDS));
    assert_eq!(interp::run(&rel_p, rel_p.main_fn.unwrap()).trapped, Some(TRAP_BOUNDS));
    assert_eq!(interp::run(&unc_p, unc_p.main_fn.unwrap()).value, 30);

    let div_src = "f(a, b): a / b\nmain(): f(10, 2)\n";
    let (_, _, dr) = compile_src_opts(div_src, CheckOpts::default(), true, false).expect("div rel");
    let (_, _, du) = compile_src_opts(div_src, CheckOpts::default(), true, true).expect("div unc");
    assert!(has_trap(&dr, TRAP_DIV0));
    assert!(!has_trap(&du, TRAP_DIV0));

    // Vec OOB still traps under --release.
    let dir = TempDir::with_std();
    let p =
        dir.write("m.qq", "import std/vec\nmain() uint uses alloc:\n v = vec.new<uint>()\n v.push(7)\n i = 1\n v[i]\n");
    let (_, chk, _) = load_and_check_opts_std(&[p], CheckOpts::default(), Some(&dir.0.join("std")))
        .unwrap_or_else(|(sm, d)| panic!("{}", d.render_json(&sm)));
    let mut vp = lower_opts(&chk, true, false);
    optimize(&mut vp);
    assert_eq!(interp::run(&vp, vp.main_fn.unwrap()).trapped, Some(TRAP_BOUNDS));
}

#[test]
fn strict_mem_capability_boundary() {
    let dir = TempDir::with_std();
    dir.accepts(
        "safe_ops",
        "\
import std/vec
const K word[2] = [1, 2]
inc(p *int): *p += 1
widen(p *int) const *int: p as const *int
ok(v *vec.Vec<uint>, i uint) uint:
 x = 1 as int
 inc(&x)
 _ = widen(&x)
 v[i] + K[0] as uint
",
    );
    let check_effect = |name: &str, body: &str, effect: &str| {
        let path = dir.write(name, body);
        let Err((sm, diags)) = load_and_check_opts_std(&[path], CheckOpts::default(), Some(&dir.0.join("std"))) else {
            panic!("{name} should require {effect}");
        };
        let [diag] = diags.items.as_slice() else { panic!("{name}: {}", diags.render_json(&sm)) };
        assert_eq!(diag.code, "E105", "{name}: {}", diag.msg);
        assert_eq!(diag.msg.rsplit_once(": ").map(|(_, effects)| effects), Some(effect), "{name}: {}", diag.msg);
    };
    for (name, body) in [
        ("null_cast.qq", "f(): _ = 0 as *int\n"),
        ("int_cast.qq", "f(): _ = 42 as *int\n"),
        ("ptr_cast.qq", "f(b *byte): _ = b as *uint\n"),
        ("drop_const.qq", "f(cp const *int): _ = cp as *int\n"),
        ("raw_idx.qq", "f(p *int) int: p[0]\n"),
        ("raw_slice.qq", "f(p *int) []int: p[0..1]\n"),
        ("ptr_add.qq", "f(p *int): _ = p + 1\n"),
        ("slice_ptr.qq", "f(s []byte): _ = s.ptr\n"),
        ("str_ptr.qq", "f(s str): _ = s.ptr\n"),
        ("const_arr_ptr.qq", "const K word[1] = [1]\nf(): _ = K.ptr\n"),
        ("std_vec_ptr.qq", "import std/vec\nf(v *vec.Vec<uint>): _ = v.ptr\n"),
        ("raw_alloc.qq", "f() uses alloc:\n p = alloc(8)\n free(p)\n"),
        ("raw_free.qq", "f(p *byte) uses alloc: free(p)\n"),
        ("raw_realloc.qq", "f(p *byte) uses alloc: _ = realloc(p, 16)\n"),
        ("ext_call.qq", "extern c_fn() uint\nf() uint: c_fn()\n"),
    ] {
        check_effect(name, body, "mem");
    }
    // Mutable globals require state even inside a trust block.
    for (name, body) in [
        ("mut_glob_read.qq", "mut G = 1\nf() uint: G\n"),
        ("mut_glob_write.qq", "mut G = 1\nf(): G = 2\n"),
        ("mut_glob_addr.qq", "mut G = 1\nf(): _ = &G\n"),
        ("mut_glob_trust.qq", "mut G = 1\nf() uint: trust { G }\n"),
    ] {
        check_effect(name, body, "state");
    }
    dir.accepts("uses_state_ok", "\
mut state uint = 0
const PURE = 42
struct Box: state uint
_priv_inc(): state += 1
bump(state uint) uint uses state:
 _priv_inc()
 p = &state
 b = Box{state = *p + PURE}
 b.state
");
    dir.write("std/par.qq", "struct Future<R>: dummy uint\ngo<A,R>(f fn(A) R,arg A) Future<R>!thread uses alloc sync: Future<R>{dummy=0}\nspawn<F>(task F) uint!thread uses alloc sync: 0\n");
    for (name, body) in [
        ("par_spawn_state.qq", "import std/par\nmut G = 0\nrun() uses alloc sync state: _ = par.spawn(move || { G += 1 }) !_: return\n"),
        ("par_go_state.qq", "import std/par\nmut G = 0\nw(x uint) uint uses state { G += x; G }\nrun() uses alloc sync state: _ = par.go(w, 1) !_: return\n"),
        ("par_go_indirect_state.qq", "import std/par\nmut G = 0\nw(x uint) uint uses state { G += x; G }\nrun() uses alloc sync state { cb = w; _ = par.go(cb, 1) !_: return }\n"),
    ] {
        dir.rejects(name, body, "E134");
    }
    dir.accepts("par_go_pure_ok", "import std/par\nmut G = 0\ns(x uint) uint uses state { G += x; G }\np(x uint) uint: x + 1\nrun() uses alloc sync state { _ = s; _ = par.go(p, 1) !_: return }\n");
}

#[test]
fn escape_and_uaf_and_affine_move() {
    let dir = TempDir::with_std();
    for (name, body) in [
        ("ret_local.qq", "f() *int:\n x = 1\n &x\n"),
        ("ret_slice.qq", "f() []byte:\n a byte[4]\n a[0..4]\n"),
        ("store_glob.qq", "mut G ?*int\nf() uses state:\n x = 1\n G = &x\n"),
        ("store_self.qq", "struct S: p *int\nS.set():\n x = 1\n p = &x\n"),
        ("store_out.qq", "f(out **int):\n x = 1\n *out = &x\n"),
        ("push_param.qq", "import std/vec\nf(v Vec<*int>) uses alloc:\n x = 1\n v.push(&x)\n"),
        ("push_ret.qq", "import std/vec\nf() Vec<*int> uses alloc:\n v = vec.new<*int>()\n x = 1\n v.push(&x)\n v\n"),
        (
            "put_fn.qq",
            "import std/vec\nput(v *vec.Vec<*int>, p *int) uses alloc: v.push(p)\nf(v *vec.Vec<*int>) uses alloc:\n x = 1 as int\n put(v, &x)\n",
        ),
        ("ret_pick.qq", "pick(a *int, b *int) *int: a\nf(o *int) *int:\n x = 1\n pick(&x, o)\n"),
    ] {
        dir.rejects(name, body, "E122");
    }

    for (name, body) in [
        ("dbl_close.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n v.close()\n v.close()\n"),
        ("uac.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n v.close()\n v.push(1)\n"),
        ("if_uac.qq", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n if c: v.close()\n v.push(1)\n"),
        ("if_dbl.qq", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n if c: v.close()\n v.close()\n"),
        ("loop_close.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for _..2: v.close()\n"),
        (
            "loop_if_close.qq",
            "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n for _..2:\n  if c: v.close()\n",
        ),
        ("move_assign.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n w = v\n v.push(1)\n w.close()\n"),
        (
            "move_struct.qq",
            "import std/vec\nstruct W: v Vec<uint>\nf() uses alloc:\n v = vec.new<uint>()\n w = W{v=v}\n v.push(1)\n _ = w.v.len\n",
        ),
        (
            "move_call.qq",
            "import std/vec\nconsume(v Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n consume(v)\n v.close()\n",
        ),
        ("move_idx.qq", "import std/vec\nf(vv *vec.Vec<vec.Vec<uint>>) uses alloc:\n w = vv[0]\n w.close()\n"),
        ("move_deref.qq", "import std/vec\nf(pv *vec.Vec<uint>) uses alloc:\n w = *pv\n w.close()\n"),
        ("realloc_stale.qq", "f() uses alloc mem:\n p = alloc(8)\n q = realloc(p, 16)\n _ = *p\n free(q)\n"),
        ("use_close.qq", "import std/vec\nf() uses alloc:\n use v = vec.new<uint>()\n v.close()\n"),
        ("defer_close.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer v.close()\n v.close()\n"),
    ] {
        dir.rejects(name, body, "E123");
    }

    dir.accepts(
        "non_move_and_revive",
        "\
import std/vec
borrow(v const *vec.Vec<uint>) uint: v.len
read_only(v *vec.Vec<*int>, p const *int) int: *p + (v.len as int)
f(c bool) uint uses alloc:
 v = vec.new<uint>()
 v.push(10)
 if c:
  v.close()
  v = vec.new<uint>()
  v.push(20)
 n = v.len + borrow(&v) + v[0]
 v.close()
 n
ok_nonstore(v *vec.Vec<*int>) int:
 x = 5 as int
 read_only(v, &x)
",
    );
}

#[test]
fn nll_borrows_aliasing_init_send_and_leaks() {
    let dir = TempDir::with_std();
    for (name, body, code) in [
        (
            "vec_inv.qq",
            "import std/vec\nf() uint uses alloc:\n v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n v.push(2)\n r = s[0]\n v.close()\n r\n",
            "E130",
        ),
        (
            "buf_inv.qq",
            "import std/str\nf() uint uses alloc:\n b = str.buf_new()\n b.push(\"a\")\n s = b.as_str()\n b.push(\"b\")\n r = s.len\n b.close()\n r\n",
            "E130",
        ),
        (
            "trim_inv.qq",
            "import std/str\nf() uint uses alloc:\n b = str.buf_new()\n b.push(\" a\")\n s = str.trim(b.as_str())\n b.push(\"b\")\n r = s.len\n b.close()\n r\n",
            "E130",
        ),
        (
            "if_inv.qq",
            "import std/vec\nf(c bool) uint uses alloc:\n v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n if c: v.push(2)\n r = s[0]\n v.close()\n r\n",
            "E130",
        ),
        (
            "for_inv.qq",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n v.push(1)\n for x in v.as_slice(): v.push(x)\n v.close()\n",
            "E130",
        ),
        ("alias_same.qq", "swap(a *int, b *int): _ = *a + *b\nf():\n x = 1\n swap(&x, &x)\n", "E132"),
        (
            "alias_dyn.qq",
            "swap(a *uint, b *uint): _ = *a + *b\nf(i, j):\n a = [1, 2, 3]\n swap(&a[i], &a[j])\n",
            "E132",
        ),
        ("alias_var.qq", "g(a *int, b const *int): _ = *a + *b\nf():\n x = 1\n p = &x\n g(&x, p)\n", "E132"),
        (
            "alias_self.qq",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n v.push(1)\n v.push_from(&v)\n v.close()\n",
            "E132",
        ),
        ("uninit_ptr.qq", "f():\n p *int\n _ = p\n", "E133"),
        ("uninit_fld.qq", "struct S: p *int\nf():\n s = S{}\n _ = s.p\n", "E133"),
        ("uninit_enum.qq", "enum E: b(p *int)\nf():\n e E\n _ = e\n", "E133"),
        ("uninit_iface.qq", "iface W:\n go() uint\nf():\n w W\n _ = w\n", "E133"),
        ("chan_ptr.qq", "import std/sync\nf() uses alloc sync:\n c = sync.chan<*int>(4)\n c.close()\n", "E134"),
        ("chan_str.qq", "import std/sync\nf() uses alloc sync:\n c = sync.chan<str>(4)\n c.close()\n", "E134"),
    ] {
        dir.rejects(name, body, code);
    }

    dir.accepts(
        "valid_safety",
        "\
import std/vec
import std/str
import std/sync

struct Pair:
 a uint
 b uint

enum E:
 empty
 ptr_v(p *int)

swap(a *uint, b *uint):
 t = *a
 *a = *b
 *b = t

rd(a const *int, b const *int) int: *a + *b

ok_all() uint uses alloc sync:
 v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 n = s.len + v.len
 v.push(2)
 p = &v[0]
 *p = 9
 n += *p
 v.close()
 x = 3 as int
 _ = rd(&x, &x)
 pr = Pair{a=1 b=2}
 swap(&pr.a, &pr.b)
 a = [1, 2]
 swap(&a[0], &a[1])
 opt ?*int
 _ = opt
 e E
 _ = e
 trust:
  raw *int
  _ = raw
 cu = sync.chan<uint>(2)
 cu.close()
 cv = sync.chan<Vec<uint>>(2)
 cv.close()
 cb = sync.chan<Buf>(2)
 cb.close()
 n

ok_mem() uses alloc mem sync:
 raw *int
 _ = raw
 cp = sync.chan<*int>(2)
 cp.close()
",
    );

    let leak_p = dir.write(
        "leak.qq",
        "\
import std/vec
implicit() uses alloc:
 v = vec.new<uint>()
 v.push(1)
clean_ret() Vec<uint> uses alloc:
 v = vec.new<uint>()
 v
clean_use() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
clean_defer() uses alloc:
 v = vec.new<uint>()
 defer v.close()
 v.push(1)
main() uses alloc:
 m = vec.new<uint>()
 m.push(1)
",
    );
    let (ok, json) = check_dir_json(&dir, &leak_p, CheckOpts { warn_leaks: true, ..Default::default() });
    assert!(ok, "warnings must not fail compilation: {json}");
    assert!(!json.contains("E131"), "implicit and explicit cleanup must suppress leak warnings: {json}");
}

#[test]
fn freestanding_mode_enforces_e135() {
    let dir = TempDir::new("freestanding");
    let fs_opts = CheckOpts { freestanding: true, ..Default::default() };
    let ok_p = dir.write(
        "ok.qq",
        "\
pure(a, b) uint: a + b
mem_ok(p *uint) uint uses mem: p[0]
mmio_ok() uses mmio: asm_u32(0xd503201f)
test \"basic\":
 assert(pure(2, 3) == 5)
",
    );
    let (ok, json) = check_dir_json(&dir, &ok_p, fs_opts);
    assert!(ok, "freestanding ok failed: {json}");

    for (name, body) in [
        ("bad_alloc.qq", "f() uses alloc: trust { _ = alloc(8) }\n"),
        ("bad_io.qq", "f() uses io: puts(\"hi\")\n"),
        ("bad_net.qq", "f() int uses net: tcp_listen(\"127.0.0.1\", 0)\n"),
        ("bad_sync.qq", "f() uses sync: sleep_ns(1)\n"),
        ("bad_decl.qq", "f() uses alloc io:\n x = 1\n _ = x\n"),
        ("bad_trust_io.qq", "f() uses io: trust { puts(\"x\") }\n"),
    ] {
        let p = dir.write(name, body);
        let (ok, json) = check_dir_json(&dir, &p, fs_opts);
        assert!(!ok, "{name} should fail under --freestanding");
        assert!(json.contains("\"code\":\"E135\""), "{name}: expected E135, got {json}");
    }
}

#[test]
fn human_diagnostics_escape_terminal_controls_and_keep_plain_text() {
    let mut sm = SourceMap::new();
    let src = "\x7f\u{0085}before\x1b[2J\u{202e}after\n";
    let primary = sm.add("main\x1b]0;forged\x07\u{202e}.qq", None, src.into());
    let related = sm.add("related\n\u{2066}.qq", None, "binding\n".into());
    let mut diags = DiagBag::default();
    diags.error_fix(
        "E001",
        Span::new(primary, 0, src.len() - 1),
        "unknown\nmodule \x1b[31mred\x1b[0m \u{009b}31m \u{061c}\u{200e}\u{200f}",
        Fix { line: 1, at: 0, old: "\x7f\u{0085}".into(), new: "\x08\u{202a}".into() },
    );
    diags.items[0].mutation = Some(Span::new(related, 0, 1));
    let rendered = diags.render_human(&sm);
    for needle in [
        "main\\x1b]0;forged\\x07\\u{202e}.qq",
        "unknown\\nmodule \\x1b[31mred\\x1b[0m \\x9b31m \\u{61c}\\u{200e}\\u{200f}",
        "before\\x1b[2J\\u{202e}after",
        "related\\n\\u{2066}.qq",
        "replace `\\x7f\\x85` with `\\x08\\u{202a}`",
    ] {
        assert!(rendered.contains(needle), "missing {needle:?} in {rendered:?}");
    }
    for ch in ['\x1b', '\x07', '\x7f', '\u{0085}', '\u{009b}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}'] {
        assert!(!rendered.contains(ch), "unescaped terminal control {ch:?} in {rendered:?}");
    }

    assert!(diags.render_json(&sm).contains("\"fix\":"));
    diags.items[0].fix.as_mut().unwrap().old = "stale".into();
    let stale = (diags.render_human(&sm), diags.render_json(&sm));
    diags.items[0].fix = None;
    assert_eq!(stale, (diags.render_human(&sm), diags.render_json(&sm)));

    // Decoded escape sequences in an import path must also be neutralized.
    let imp_src = "import \"missing\\x1b[2J\\x1b]0;owned\\x07\"\n";
    let (mut ism, mut idiags, mut arena) = (SourceMap::new(), DiagBag::default(), qq::ast::Arena::default());
    let ifile = ism.add("main.qq", None, imp_src.into());
    let toks = qq::lexer::lex(ifile, imp_src, &mut idiags);
    let module = qq::parser::parse_module("main".into(), ifile, &toks, &mut arena, &mut idiags);
    let _ = qq::check::check_with_opts(qq::ast::Program { arena, modules: vec![module] }, &ism, &mut idiags, CheckOpts::default());
    let irendered = idiags.render_human(&ism);
    assert!(irendered.contains("unknown module 'missing\\x1b[2J\\x1b]0;owned\\x07'"), "{irendered}");
    assert!(!irendered.contains('\x1b') && !irendered.contains('\x07'));

    // Plain human diagnostics remain byte-for-byte unchanged.
    let (mut psm, mut pdiags) = (SourceMap::new(), DiagBag::default());
    let pfile = psm.add("main.qq", None, "value\n".into());
    pdiags.error_fix("E001", Span::new(pfile, 0, 5), "ordinary message", Fix { line: 1, at: 0, old: "value".into(), new: "other".into() });
    assert_eq!(pdiags.render_human(&psm), "main.qq:1:1: error[E001]: ordinary message\n   1 | value\n     | ^^^^^\nfix (line 1, byte 0): replace `value` with `other`\n");
}
