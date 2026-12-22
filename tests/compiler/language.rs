use crate::common::{TempDir, compile_src, load_dir_main, run_all_backends};
use qq::backend::c11;
use qq::cli::load_and_check;
use qq::interp;
use qq::mir::{TRAP_ASSERT, TRAP_BOUNDS};
use qq::span::{DiagBag, Fix, SourceMap, Span};
use std::path::PathBuf;

#[test]
fn diag_autofix_missing_effect_and_error() {
    let src = "\
bad_io():
 puts(\"hi\")
bad_err()!a:
 fail b
";
    let err = compile_src(src).err().expect("expected diagnostics");
    assert!(err.contains("\"code\":\"E105\""), "missing E105: {err}");
    assert!(err.contains("uses io"), "missing effect fix: {err}");
    assert!(err.contains("\"code\":\"E104\""), "missing E104: {err}");
    assert!(err.contains("\"fix\":{"), "missing autofix: {err}");
}

#[test]
fn human_diagnostics_escape_terminal_controls() {
    let mut sm = SourceMap::new();
    let source = "before\x1b[2J\u{202e}after\n";
    let primary = sm.add("main\x1b]0;forged\x07\u{202e}.qq", None, source.into());
    let related = sm.add("related\n\u{2066}.qq", None, "binding\n".into());
    let mut diags = DiagBag::default();
    diags.error_fix(
        "E001",
        Span::new(primary, 0, source.len() - 1),
        "unknown\nmodule \x1b[31mred\x1b[0m \u{009b}31m \u{200f}",
        Fix { line: 1, at: 0, old: "\x7f\u{0085}".into(), new: "\x08\u{202a}".into() },
    );
    diags.items[0].mutation = Some(Span::new(related, 0, 1));

    let rendered = diags.render_human(&sm);
    assert!(rendered.contains("main\\x1b]0;forged\\x07\\u{202e}.qq"));
    assert!(rendered.contains("unknown\\nmodule \\x1b[31mred\\x1b[0m \\x9b31m \\u{200f}"));
    assert!(rendered.contains("before\\x1b[2J\\u{202e}after"));
    assert!(rendered.contains("related\\n\\u{2066}.qq"));
    assert!(rendered.contains("replace `\\x7f\\x85` with `\\x08\\u{202a}`"));
    for ch in ['\x1b', '\x07', '\x7f', '\u{0085}', '\u{009b}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}'] {
        assert!(!rendered.contains(ch), "unescaped terminal control {ch:?} in {rendered:?}");
    }
}

#[test]
fn human_import_diagnostic_escapes_decoded_controls() {
    let source = "import \"missing\\x1b[2J\\x1b]0;owned\\x07\"\n";
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = qq::ast::Arena::default();
    let file = sm.add("main.qq", None, source.into());
    let tokens = qq::lexer::lex(file, source, &mut diags);
    let module = qq::parser::parse_module("main".into(), file, &tokens, &mut arena, &mut diags);
    let _ = qq::check::check_with_opts(
        qq::ast::Program { arena, modules: vec![module] },
        &sm,
        &mut diags,
        qq::check::CheckOpts::default(),
    );

    let rendered = diags.render_human(&sm);
    assert!(rendered.contains("unknown module 'missing\\x1b[2J\\x1b]0;owned\\x07'"));
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\x07'));
}

#[test]
fn human_diagnostics_preserve_plain_text() {
    let mut sm = SourceMap::new();
    let file = sm.add("main.qq", None, "value\n".into());
    let mut diags = DiagBag::default();
    diags.error_fix(
        "E001",
        Span::new(file, 0, 5),
        "ordinary message",
        Fix { line: 1, at: 0, old: "value".into(), new: "other".into() },
    );

    assert_eq!(diags.render_human(&sm), "main.qq:1:1: error[E001]: ordinary message\n   1 | value\n     | ^^^^^\nfix (line 1, byte 0): replace `value` with `other`\n");
}

#[test]
fn sigs_smoke() {
    let src = "\
packed struct Hdr:
 magic word
 flags half
add(a,b): a+b
";
    let (_, checked, _) = compile_src(src).expect("compile");
    let sigs = checked.format_sigs_opts(&qq::check::SigsOpts { layout: true, ..Default::default() }, None);
    assert!(sigs.contains("packed struct Hdr(6/1)"), "sigs: {sigs}");
    assert!(sigs.contains("flags@4 half"), "sigs: {sigs}");
}

#[test]
fn sigs_preserve_types_across_groups() {
    let src = "struct Header: first uint, _pad byte, ok bool, width uint
struct Row<T>: pos uint, item T, size uint
pair(a,b uint,ok bool,width uint=3) bool: ok
pick<T>(pos uint,x T,size uint) T: x
route(cb Fn(str) bool uses io,mem uint) uint: mem
";
    let (_, checked, _) = compile_src(src).expect("compile");
    let opts = qq::check::SigsOpts { only_pub: true, ..Default::default() };
    let sigs = checked.format_sigs_opts(&opts, None);
    assert!(sigs.contains("struct Header {first uint, ok bool, width}"), "{sigs}");
    assert!(sigs.contains("struct Row<T> {pos uint, item T, size}"), "{sigs}");
    let pair = sigs.lines().find(|l| l.starts_with("pair(")).unwrap();
    let pick = sigs.lines().find(|l| l.starts_with("pick<")).unwrap();
    let route = sigs.lines().find(|l| l.starts_with("route(")).unwrap();
    let replay = format!("{pair}: ok\n{pick}: x\n{route}: mem\nmain(): assert(pair(2,3,pick(4,true,5)))\n");
    compile_src(&replay).expect("recheck printed signatures");
}

#[test]
fn interp_and_emitters_smoke() {
    let src = "\
fib(n):
 a=0
 b=1
 for _..n:
  t=a+b
  a=b
  b=t
 a
main(): fib(10)
";
    let (_, _, prog) = compile_src(src).expect("compile");
    let entry = prog.main_fn.expect("main");
    let r = interp::run(&prog, entry);
    assert_eq!((r.trapped, r.err_tag, r.value), (None, 0, 55));

    let c = c11::emit_c(&prog, Some(entry), false);
    assert!(c.contains("int main(void)"));
}

#[test]
fn const_arrays_all_backends() {
    let src = "\
const N = 4
const K word[N] = [1, 2, 1+2, 4]
const B byte[3] = [10, 20, 30]
const S i8[2] = [-128, 127]
const U uint[2] = [0x1122_3344_5566_7788, 9]
const F f32[2] = [1.5, -2.5]
const D f64[2] = [3.25, 0.75]
const FL bool[3] = [true, false, true]
const INF word[_] = [7, 8]
const KLEN = K.len

pure_sum(i uint) uint:
 s = 0
 for j..K.len:
  s += K[j] as uint
 s + K[i] as uint + KLEN

ptr_of_k() const *word:
 &K[0]

ptr_field() const *word uses mem:
 K.ptr

main() uint uses mem:
 p = ptr_of_k()
 q = ptr_field()
 assert(load(p) == 1)
 assert(load(q) == 1)
 assert(B[0] == 10 && B[2] == 30)
 assert(S[0] == -128 && S[1] == 127)
 assert(U[0] == 0x1122_3344_5566_7788 && U[1] == 9)
 assert(F[0] + F[1] == -1.0)
 assert(D[0] + D[1] == 4.0)
 assert(FL[0] && !FL[1] && FL[2])
 assert(INF.len == 2 && INF[0] + INF[1] == 15)
 loc = K
 loc[0] = 99
 assert(K[0] == 1 && loc[0] == 99)
 pure_sum(2)
";
    let (_, checked, prog) = compile_src(src).expect("compile const arrays");
    assert!(prog.init_fn.is_none(), "const arrays must not emit init_fn");
    let c = c11::emit_c(&prog, prog.main_fn, false);
    assert!(c.contains("static const _Alignas(16) uint8_t qq_rodata[]="), "c11 rodata: {}", &c[..c.len().min(600)]);
    let sigs = checked.format_sigs();
    assert!(sigs.contains("const K word[4]"), "sigs: {sigs}");
    run_all_backends("const_arr", &prog, 17, None);
}

#[test]
fn const_arrays_oob_and_errors() {
    let (_, _, oob) = compile_src("const K word[2] = [1, 2]\nmain():\n i=2\n K[i] as uint\n").expect("compile");
    run_all_backends("const_arr_oob", &oob, 0, Some(TRAP_BOUNDS));

    for (label, bad, code) in [
        ("assign_elem", "const K word[2] = [1, 2]\nmain():\n K[0] = 5\n", "E114"),
        ("inc_elem", "const K word[2] = [1, 2]\nmain():\n K[0]++\n", "E114"),
        ("assign_arr", "const K word[2] = [1, 2]\nmain():\n K = [3, 4]\n", "E114"),
        ("ptr_mut", "const K word[2] = [1, 2]\nmain() uses mem:\n store(K.ptr, 9)\n", "E114"),
        ("len_mismatch", "const K word[3] = [1, 2]\nmain(): 0\n", "E116"),
        ("non_const", "mut g = 1\nconst K uint[1] = [g]\nmain(): 0\n", "E124"),
        ("non_scalar", "struct P:\n x uint\nconst K P[1] = [P{x=1}]\nmain(): 0\n", "E116"),
        ("not_lit", "const K word[2] = 5\nmain(): 0\n", "E124"),
        ("range_u8", "const K byte[1] = [256]\nmain(): 0\n", "E116"),
        ("range_i8", "const K i8[1] = [-129]\nmain(): 0\n", "E116"),
        ("neg_u8", "const K byte[1] = [-1]\nmain(): 0\n", "E116"),
        ("no_ty", "const K = [1, 2]\nmain(): 0\n", "E124"),
    ] {
        let err = compile_src(bad).err().unwrap_or_else(|| panic!("{label} unexpectedly compiled"));
        assert!(err.contains(code), "{label}: expected {code}, got {err}");
    }
}

#[test]
fn vec_and_buf_direct_index() {
    let dir = TempDir::with_std();
    let main = dir.write(
        "main.qq",
        "\
import std/vec
import std/str

struct Pt:
 x uint
 y uint

Pt.sum() uint: x + y

pure_read(v *vec.Vec<uint>, i uint) uint:
 v[i]

main() uint uses alloc:
 v = vec.new<uint>()
 v.push(10)
 v.push(20)
 v.push(30)
 v[1] = 25
 v[2] += 5
 assert(pure_read(&v, 0) == 10 && pure_read(&v, 1) == 25 && v[2] == 35)
 p = &v
 p[0] = 11
 assert(v[0] == 11)
 assert((v?[1] ?? 0) == 25)
 assert((v?[9] ?? 99) == 99)
 ps = vec.new<Pt>()
 ps.push(Pt{x=3 y=4})
 ps[0].x = 6
 assert(ps[0].sum() == 10)
 ep = &ps[0]
 assert(ep.y == 4)
 b = str.buf_new()
 b.push(\"hi\")
 assert(b[0] == 'h' && b[1] == 'i')
 b[0] = 'H'
 assert(b[0] == 'H')
 assert((b?[5] ?? 77) == 77)
 v.close()
 ps.close()
 b.close()
 42
",
    );
    let (_, prog) = load_dir_main(&dir, &main).expect("load vec_buf");
    run_all_backends("vec_buf_ok", &prog, 42, None);

    let oob_file = dir.write(
        "oob.qq",
        "\
import std/vec
main() uint uses alloc:
 v = vec.new<uint>()
 v.push(1)
 i = 1
 v[i]
",
    );
    let (_, oob_prog) = load_dir_main(&dir, &oob_file).expect("load oob");
    run_all_backends("vec_buf_oob", &oob_prog, 0, Some(TRAP_BOUNDS));

    let buf_oob = dir.write(
        "buf_oob.qq",
        "\
import std/str
main() uint uses alloc:
 b = str.buf_new()
 b.push_byte('a')
 i = 1
 b[i] as uint
",
    );
    let (_, bo_prog) = load_dir_main(&dir, &buf_oob).expect("load buf_oob");
    run_all_backends("buf_oob", &bo_prog, 0, Some(TRAP_BOUNDS));

    let bad_const = dir.write(
        "bad_const.qq",
        "\
import std/vec
bad(cp const *vec.Vec<uint>):
 cp[0] = 1
",
    );
    let err = load_dir_main(&dir, &bad_const).err().expect("expected E114");
    assert!(err.contains("E114"), "expected E114, got {err}");

    let esc_vec = dir.write(
        "esc_vec.qq",
        "\
bad(v Vec<*uint>):
 x = 1
 v[0] = &x
",
    );
    let err = load_dir_main(&dir, &esc_vec).err().expect("expected E122");
    assert!(err.contains("E122"), "expected E122, got {err}");
}

#[test]
fn imports_selective_wildcard_and_prelude() {
    let dir = TempDir::with_std();
    dir.write(
        "peer_a.qq",
        "\
const TAG = 7
const TBL word[2] = [10, 20]
mut ACC uint = 1
type PeerErr = boom
struct Boxed<T>:
 val T
struct Pair:
 a uint
 b uint
enum Color: Red Green
_secret() uint: 99
add_a(x uint) uint: x + 1
clash() uint: 100
",
    );
    dir.write(
        "peer_b.qq",
        "\
const UNUSED = 5
clash() uint: 200
only_b() uint: 33
",
    );
    let main = dir.write(
        "main.qq",
        "\
import std/math: abs_i, clamp_u
import peer_a.*
import peer_b: only_b

local_fn() uint: 5
clash() uint: 77

arr_len_test(a uint[TAG]) uint: a.len
may_fail(flag bool) uint!PeerErr:
 if flag: fail boom
 3

main() uint uses alloc mem:
 assert(abs_i(-9) == 9)
 assert(clamp_u(50, 0, 10) == 10)
 assert(TAG == 7 && TBL[1] == 20 && only_b() == 33 && add_a(2) == 3)
 assert(clash() == 77)
 assert(peer_a.clash() == 100)
 assert(local_fn() == 5)
 ACC += 4
 assert(ACC == 5)
 p = Pair{a=2 b=3}
 bx = Boxed<uint>{val=8}
 c = Color.Green
 assert(p.a + p.b + bx.val == 13 && c == .Green)
 r = may_fail(false) catch {_: 0}
 assert(r == 3)
 k = 7
 m = match k:
  TAG: 11
  _: 0
 assert(m == 11)
 v Vec<uint>
 v.push(4)
 v.push(6)
 assert(v[0] + v[1] == 10)
 b Buf
 b.push_byte('Z')
 assert(b[0] == 'Z')
 v.close()
 b.close()
 123
",
    );
    let (_, prog) = load_dir_main(&dir, &main).expect("load imports");
    run_all_backends("imports_ok", &prog, 123, None);

    let math_wc = dir.write("math_wc.qq", "import std/math.*\nimport peer_a.*\nimport peer_b.*\nmain() uint:\n assert(min_u(4, 9) == 4 && only_b() == 33)\n 1\n");
    let (_, mp) = load_dir_main(&dir, &math_wc).expect("unused wildcard collision allowed");
    run_all_backends("math_wc", &mp, 1, None);

    let sel_over_wc =
        dir.write("sel_wc.qq", "import peer_a.*\nimport peer_b.*\nimport peer_b: clash\nmain() uint: clash()\n");
    let (_, sp) = load_dir_main(&dir, &sel_over_wc).expect("selective shadows wildcard");
    run_all_backends("sel_wc", &sp, 200, None);

    let shadow_buf = dir.write("shadow_buf.qq", "struct Buf:\n tag uint\nmain() uint:\n b = Buf{tag=55}\n b.tag\n");
    let (sb_chk, sb_prog) = load_dir_main(&dir, &shadow_buf).expect("shadow Buf");
    assert!(!sb_chk.mod_names.contains_key("str"), "should not load std/str when Buf shadowed");
    assert_eq!(interp::run(&sb_prog, sb_prog.main_fn.unwrap()).value, 55);

    for (file, body, needle) in [
        ("ambig.qq", "import peer_a.*\nimport peer_b.*\nmain(): clash()\n", "ambiguous symbol 'clash'"),
        ("ambig_sel.qq", "import peer_a: clash\nimport peer_b: clash\nmain(): clash()\n", "ambiguous symbol 'clash'"),
        ("priv_imp.qq", "import peer_a: _secret\nmain(): 0\n", "E113"),
        ("miss_imp.qq", "import peer_a: nope\nmain(): 0\n", "E108"),
        ("priv_wc.qq", "import peer_a.*\nmain(): _secret()\n", "E108"),
        ("mut_ca.qq", "import peer_a: TBL\nmain():\n TBL[0] = 1\n", "E114"),
        ("mut_qca.qq", "import peer_a\nmain():\n peer_a.TBL[0] = 1\n", "E114"),
    ] {
        let p = dir.write(file, body);
        let err = load_dir_main(&dir, &p).err().unwrap_or_else(|| panic!("{file} unexpectedly compiled"));
        assert!(err.contains(needle), "{file}: expected {needle}, got {err}");
    }
}

#[test]
fn hello_does_not_load_prelude() {
    let (_, checked, _) = load_and_check(&[PathBuf::from("examples/hello.qq")])
        .unwrap_or_else(|(sm, d)| panic!("{}", d.render_json(&sm)));
    assert!(!checked.mod_names.contains_key("vec"), "hello must not load std/vec");
    assert!(!checked.mod_names.contains_key("str"), "hello must not load std/str");
}

#[test]
fn optional_scalar_returns_snapshot_before_cleanup() {
    let src = r#"
pick(p *uint, mode uint) ?uint uses mem:
 defer { *p+=1 }
 if mode==0: return none
 if mode==1: return *p
 *p
relay(p *uint, mode uint) ?uint uses mem:
 defer { *p+=10 }
 pick(p,mode)?
route(x ?byte, mode uint, p *uint) ?uint uses mem:
 if mode==0: return none
 v=x?
 if mode==1: return none
 defer { *p+=1 }
 if mode==2: return none
 v as uint
clean(x ?uint, tag byte) bool uses mem:
 b=(&x) as const *byte
 if b[8]!=tag: return false
 if tag==0: for j..8 { if b[j]!=0: return false }
 for j..7 { if b[9+j]!=0: return false }
 true
main() uint uses mem panic:
 n=0
 zero=relay(&n,1); some=relay(&n,2); missing=relay(&n,0)
 assert((zero ?? 9)==0&&(some ?? 9)==11&&(missing ?? 9)==9)
 assert(clean(zero,1)&&clean(some,1)&&clean(missing,0))
 count=0
 assert(clean(route(1,0,&count),0)&&clean(route(none,3,&count),0))
 assert(clean(route(1,1,&count),0)&&count==0)
 assert(clean(route(1,2,&count),0)&&count==1)
 assert((route(0,3,&count) ?? 1)==0&&count==2)
 n
"#;
    let (_, _, prog) = compile_src(src).expect("compile optional returns");
    let pick = prog.fns.iter().find(|f| f.name == "test_pick").unwrap();
    assert_eq!(pick.frame_size, 0, "a scalar option needs no temporary return slot");
    let route = prog.fns.iter().find(|f| f.name == "test_route").unwrap();
    assert!(route.frame_size <= 16, "only the by-value parameter needs a slot");
    run_all_backends("optional_return", &prog, 33, None);
}

#[test]
fn aggregate_fallback_assertions() {
    let src = r#"
struct Item: n uint
enum Side: Left, Right
pick(s Side) Item:
 (match s { Side.Left: return Item{7}, Side.Right: return Item{8} })
pair(ok bool) ?(uint, uint): if ok: (1, 2) else: none
item(ok bool) Item!bad:
 if !ok: fail bad
 Item{4}
early(ok bool) uint:
 a,b=pair(ok) else { return 9 }
 x=item(false) !_ { return a+b }
 x.n
exercise(a_ok, b_ok bool) uint uses panic:
 a,b=pair(a_ok) else { assert(false) }
 x=item(b_ok) !_ { assert(false) }
 y=item(false) !_ { Item{5} }
 assert(early(true)==3 && early(false)==9)
 assert(pick(.Right).n==8)
 a+b+x.n+y.n
"#;
    for (pair_ok, item_ok, trap) in [
        (true, true, None),
        (false, true, Some(TRAP_ASSERT)),
        (true, false, Some(TRAP_ASSERT)),
    ] {
        let src = format!("{src}main() uint uses panic: exercise({pair_ok},{item_ok})\n");
        let (_, _, prog) = compile_src(&src).expect("compile aggregate fallback");
        run_all_backends("aggregate_fallback", &prog, 12, trap);
    }
}
