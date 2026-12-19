mod common;

use common::{TempDir, compile_mods_opts, compile_src, run_all_backends};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::mir;
use std::path::{Path, PathBuf};

fn real_std() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std")
}

fn compile_real_std(main: &Path, opts: CheckOpts) -> Result<(qq::check::Checked, mir::MirProgram, String), String> {
    let std_dir = real_std();
    match load_and_check_opts_std(&[main.to_path_buf()], opts, Some(&std_dir)) {
        Ok((sm, checked, diags)) => {
            let mut prog = mir::lower(&checked, false);
            mir::optimize(&mut prog);
            Ok((checked, prog, diags.render_json(&sm)))
        }
        Err((sm, diags)) => Err(diags.render_json(&sm)),
    }
}

#[test]
fn push_fstr_all_cases_and_zero_alloc_mir() {
    let dir = TempDir::new("wave5f_push_fstr");
    let main = dir.write(
        "main.qq",
        "\
import std/str

scalar_only(out *str.Buf, x uint, y int) uses alloc:
 out.push(f\"x={x} y={y} h={x:04x} c={65:c} b={true} f={3.5}\")

append_kv(out *str.Buf, k str, v uint) uses alloc:
 out.push(f\"k={k} v={v}\")

append_self_ptr(out *str.Buf, v uint) uses alloc:
 out.push(f\"[{out.as_str()}:{v}]\")

fmt_gen<T>(out *str.Buf, x T) uses alloc:
 out.push(f\"g={x}\")

fail_me(ok bool) uint!bad:
 ok else bad
 99

try_push_fstr(out *str.Buf, ok bool)!bad uses alloc:
 out.push(f\"a={fail_me(ok)?}\")

opt_push_fstr(out *str.Buf, v ?uint) ?uint uses alloc:
 out.push(f\"opt={v?}\")
 1

main() uint uses alloc:
 // 1. Scalar-only zero-alloc push + named arg `s=...` + empty f-string
 use b = str.buf_new()
 scalar_only(&b, 42, -7 as int)
 assert(b.as_str() == \"x=42 y=-7 h=002a c=A b=true f=3.5\")
 b.push(s=f\"|n={12}\")
 b.push(f\"\")
 assert(b.as_str() == \"x=42 y=-7 h=002a c=A b=true f=3.5|n=12\")

 // 2. `b.push(f\"len={b.len}\")` reads original len before mutation
 use b2 = str.buf_new()
 b2.push(\"abc\")
 b2.push(f\"len={b2.len} again={b2.len}\")
 assert(b2.as_str() == \"abclen=3 again=3\")

 // 3. Direct alias `b.push(f\"pre:{b.as_str()}\")` with tight capacity forcing realloc
 use b3 = str.buf_with_cap(3)
 b3.push(\"abc\")
 b3.push(f\"pre:{b3.as_str()}\")
 assert(b3.as_str() == \"abcpre:abc\")
 b3.push(f\"|2:{b3.as_str()}\")
 assert(b3.as_str() == \"abcpre:abc|2:abcpre:abc\")

 // 4. Indirect alias `s = b.as_str(); b.push(f\"pre:{s}\")`
 use b4 = str.buf_with_cap(4)
 b4.push(\"abcd\")
 s4 = b4.as_str()
 b4.push(f\"pre:{s4}\")
 assert(b4.as_str() == \"abcdpre:abcd\")

 // 5. Slice alias `s = b[1..3]; b.push(f\"m:{s}\")` and empty slice alias
 use b5 = str.buf_with_cap(4)
 b5.push(\"abcd\")
 s5 = b5[1..3]
 b5.push(f\"m:{s5}\")
 assert(b5.as_str() == \"abcdm:bc\")
 e5 = b5[1..1]
 b5.push(f\"e:{e5}\")
 assert(b5.as_str() == \"abcdm:bce:\")

 // 6. Self-Buf `b.push(f\"self:{b}\")` (both non-empty and initially empty!)
 use b6 = str.buf_new()
 b6.push(f\"empty:{b6}\")
 assert(b6.as_str() == \"empty:\")
 b6.push(f\"|self:{b6}\")
 assert(b6.as_str() == \"empty:|self:empty:\")
 p6 = &b6
 b6.push(f\"|ptr:{p6}\")
 assert(b6.as_str() == \"empty:|self:empty:|ptr:empty:|self:empty:\")

 // 7. Non-aliased other Buf + `*Buf` param `out.push(f\"k={k} v={v}\")`
 use b7 = str.buf_new()
 append_kv(&b7, \"foo\", 7)
 assert(b7.as_str() == \"k=foo v=7\")
 append_self_ptr(&b7, 8)
 assert(b7.as_str() == \"k=foo v=7[k=foo v=7:8]\")
 use other = str.buf_new()
 other.push(\"ZZ\")
 b7.push(f\"+{other}\")
 assert(b7.as_str() == \"k=foo v=7[k=foo v=7:8]+ZZ\")

 // 8. Early exit `b.push(f\"a={fallible()?}\")` and `b.push(f\"opt={v?}\")` leave `b` untouched!
 use b8 = str.buf_new()
 b8.push(\"orig\")
 failed = false
 try_push_fstr(&b8, false) !bad: failed = true
 assert(failed && b8.as_str() == \"orig\")
 try_push_fstr(&b8, true) !_: assert(false)
 assert(b8.as_str() == \"origa=99\")
 r_none = opt_push_fstr(&b8, none)
 assert((r_none ?? 0) == 0 && b8.as_str() == \"origa=99\")
 r_some = opt_push_fstr(&b8, 5)
 assert((r_some ?? 0) == 1 && b8.as_str() == \"origa=99opt=5\")

 // 9. Mixed aliased + scalar + bytes slice in one f-string + generic PushFStr
 use b9 = str.buf_with_cap(2)
 b9.push(\"hi\")
 raw byte[2] = ['!', '?']
 bs = raw[0..2]
 b9.push(f\"/{b9.as_str()}/{b9.len}/{bs}\")
 assert(b9.as_str() == \"hi/hi/2/!?\")
 fmt_gen(&b9, 123)
 fmt_gen(&b9, \"end\")
 assert(b9.as_str() == \"hi/hi/2/!?g=123g=end\")

 42
",
    );
    let (_, prog, diags) = compile_real_std(&main, CheckOpts { warn_leaks: true, ..Default::default() })
        .expect("compile push_fstr");
    assert!(!diags.contains("E131"), "unexpected leak warning E131: {diags}");

    // Verify MIR for `scalar_only` has ZERO temp Buf allocation (`buf_with_cap`, `push_buf`, `close`) and ZERO branches!
    let sc_fn = prog.fns.iter().find(|f| f.name == "main_scalar_only").expect("scalar_only in MIR");
    assert_eq!(sc_fn.blocks.len(), 1, "scalar_only must have zero branches in MIR");
    for bb in &sc_fn.blocks {
        for inst in &bb.insts {
            if let mir::Inst::Call { func, .. } = *inst {
                let cname = &prog.fns[func.0 as usize].name;
                assert!(
                    !cname.contains("buf_with_cap") && !cname.contains("push_buf") && !cname.contains("close"),
                    "scalar_only unexpectedly called '{cname}'"
                );
            }
        }
    }

    // Verify MIR for `append_kv` has ONE push loop (not duplicated across fast/slow paths)
    let kv_fn = prog.fns.iter().find(|f| f.name == "main_append_kv").expect("append_kv in MIR");
    let mut push_u64_calls = 0usize;
    for bb in &kv_fn.blocks {
        for inst in &bb.insts {
            if let mir::Inst::Call { func, .. } = *inst && prog.fns[func.0 as usize].name.ends_with("_push_u64") {
                push_u64_calls += 1;
            }
        }
    }
    assert_eq!(push_u64_calls, 1, "append_kv must emit ONE push loop");

    run_all_backends("wave5f_push_fstr", &prog, 42, None);
}

#[test]
fn fstr_cleanup_before_ownership() {
    // Count live buffers without allocating. The surrounding use only sees completed values.
    let st = r#"
mut live=0
mut trace=0
order() uint: trust { trace%100 }
count() uint: trust { live }
struct Buf: len,cap uint
buf_with_cap(n uint) Buf uses alloc { trust { live++; Buf{cap=n} } }
Buf.push(s str) uses alloc: len+=s.len
Buf.push_u64(n uint) uses alloc: len++
Buf.close() uses alloc { assert(cap!=0); cap=0; trust { trace=(trace%100)*10+len; live-- } }
Buf.consume(n uint) uint uses alloc { close(); n }
"#;
    let main = r#"
import std/str
get(ok bool) uint!bad { ok else bad; 7 }
attempt(ok bool) uint!bad uses alloc:
 use b=f"x={get(ok)?}"
 b.len
maybe(v ?uint) ?str.Buf uses alloc: f"v={v?}"
tiny(n uint) uint: n+1
outer(n uint,v ?uint) ?uint uses alloc:
 use b=f"{tiny(n)}={v?}"
 b.len
take(b str.Buf,n uint,bonus uint=1) uint uses alloc:
 defer b.close()
 b.len+n+bonus
pair(a,b str.Buf,n uint) uint uses alloc:
 defer a.close()
 defer b.close()
 a.len+2*b.len+n
taken(b str.Buf,n uint) uint!bad uses alloc:
 defer b.close()
 if n==7: fail bad
 n
ptr(b *str.Buf,n uint) uint uses alloc { b.close(); n }
borrow(b *str.Buf,n uint) uint: b.len+n
named(v ?uint) ?uint uses alloc: take(b=f"x",n=v?)
reverse(v ?uint) ?uint uses alloc: pair(b=f"abc",a=f"x",n=v?)
nested(v ?uint) ?uint uses alloc: take(f"x",take(f"abc",v?))
method(v ?uint) ?uint uses alloc: f"x".consume(v?)
pointer(v ?uint) ?uint uses alloc: ptr(&f"x",v?)
owner(b *str.Buf,v ?uint) ?uint: borrow(b,v?)
early(flag bool) uint uses alloc: take(f"z",if flag { return 11 } else: 7)
failed(ok bool) uint!bad uses alloc: taken(f"x",get(ok)?)?
main() uint uses alloc:
 assert((outer(3,none) ?? 0)==0 && (outer(3,7) ?? 0)==3)
 assert((named(none) ?? 0)==0 && (named(7) ?? 0)==9)
 assert((reverse(none) ?? 0)==0 && str.order()==13)
 assert((reverse(7) ?? 0)==14 && str.order()==31)
 assert((nested(none) ?? 0)==0 && (nested(7) ?? 0)==13)
 assert((method(none) ?? 0)==0 && (method(7) ?? 0)==7)
 assert((pointer(none) ?? 0)==0 && (pointer(7) ?? 0)==7)
 assert(early(true)==11 && early(false)==9)
 _=failed(false) !bad: assert(str.count()==0)
 _=failed(true) !bad: assert(str.count()==0)
 for i..3:
  n=take(f"z",if i==0 { continue } elif i==2 { break } else: i)
  assert(n==3)
 if true:
  use owned=f"hi"
  assert((owner(&owned,none) ?? 0)==0 && owned.cap!=0 && str.count()==1)
 assert((attempt(true) !_ { 0 })==3)
 _=attempt(false) !bad: assert(str.count()==0)
 if b=maybe(none): b.close()
 if b=maybe(7): b.close()
 for i..3:
  use b=f"x={(if i==0 { continue } elif i==2 { break } else: i)}"
  assert(b.len==3)
 str.count()
"#;
    let (_, _, prog) = compile_mods_opts(&[("std/str", st), ("main", main)], CheckOpts::default(), false, false).unwrap();
    run_all_backends("fstr_cleanup", &prog, 0, None);
}

#[test]
fn push_fstr_safety_diagnostics() {
    let dir = TempDir::new("wave5f_push_fstr_diag");
    let cases = [
        (
            "e130_after.qq",
            "import std/str\nf() uint uses alloc:\n use b = str.buf_new()\n b.push(\"ab\")\n s = b.as_str()\n b.push(f\"x={s}\")\n s.len\n",
            "E130",
        ),
        (
            "e130_before.qq",
            "import std/str\nf() uses alloc:\n use b = str.buf_new()\n b.push(\"ab\")\n s = b.as_str()\n b.push(\"c\")\n b.push(f\"x={s}\")\n",
            "E130",
        ),
        (
            "e130_via_param.qq",
            "import std/str\nadd_kv(out *str.Buf, v uint) uses alloc:\n out.push(f\"v={v}\")\nf() uint uses alloc:\n use b = str.buf_new()\n b.push(\"a\")\n s = b.as_str()\n add_kv(&b, 1)\n s.len\n",
            "E130",
        ),
        (
            "e114_const_recv.qq",
            "import std/str\nf(b const *str.Buf) uses alloc:\n b.push(f\"x={1}\")\n",
            "E114",
        ),
        (
            "e123_closed.qq",
            "import std/str\nf() uses alloc:\n b = str.buf_new()\n b.close()\n b.push(f\"x={1}\")\n",
            "E123",
        ),
        (
            "e105_no_alloc.qq",
            "import std/str\nf(b *str.Buf):\n b.push(f\"x={1}\")\n",
            "E105",
        ),
        (
            "e121_wrong_name.qq",
            "import std/str\nf(b *str.Buf) uses alloc:\n b.push(wrong=f\"x={1}\")\n",
            "E121",
        ),
    ];
    for (fname, src, want) in cases {
        let p = dir.write(fname, src);
        let err = compile_real_std(&p, CheckOpts::default())
            .err()
            .unwrap_or_else(|| panic!("{fname}: expected error {want}, but compiled cleanly"));
        assert!(err.contains(want), "{fname}: expected {want}, got {err}");
    }
}

#[test]
fn default_params_all_backends_and_sigs() {
    let lib_src = "\
const _PRIV = 40
const STEP = 5

enum Mode:
 Fast
 Slow

enum Tag:
 Empty
 Val(n uint)

add_priv(x uint, y uint = _PRIV) uint: x + y
";
    let main_src = "\
import lib

const BASE = 100
const NEG_BASE i32 = 15

add3(a uint, b uint = 10, c uint = 20) uint req c > 0: a + b + c
neg_const_def(x i32 = -NEG_BASE) i32: x
all_gen_def<T>(a uint = 1, b T = 0) T: b
all_def(a = 1, b = 2) uint: a + b
grouped(a, b uint = 5) uint: a * 10 + b
types_def(
 neg int = -7,
 flt f64 = 1.5,
 flag bool = !false,
 ch byte = 'A',
 msg str = \"ok\",
 opt ?int = none,
 opt2 ?int = 9,
 expr uint = BASE + lib.STEP * 2,
 m lib.Mode = lib.Mode.Slow,
 t lib.Tag = lib.Tag.Empty,
 c32 i32 = 12 as i32,
) uint:
 s = 0
 if neg == (-7 as int): s += 1
 if flt == 1.5: s += 2
 if flag: s += 4
 if ch == 'A': s += 8
 if msg == \"ok\": s += 16
 if (opt ?? (0 as int)) == (0 as int): s += 32
 if (opt2 ?? (0 as int)) == (9 as int): s += 64
 if expr == 110: s += 128
 if m == lib.Mode.Slow: s += 256
 match t:
  Empty: s += 512
  Val(_): s += 0
 if c32 == (12 as i32): s += 1024
 s

struct Pt:
 x int
 y int

Pt.shift(dx int = 1, dy int = 2) Pt:
 Pt{x=x+dx y=y+dy}

clamp<T>(x T, lo T = 0, hi T = 100) T:
 if x < lo: lo elif x > hi: hi else: x

pick<T>(x T, alt ?T = none) T:
 alt ?? x

struct Box<T>:
 val T

Box<T>.bump(by T = 1, bonus uint = 3) uint:
 (val + by) as uint + bonus

main() uint:
 // Positional defaults
 assert(add3(1) == 31)
 assert(add3(1, 2) == 23)
 assert(add3(1, 2, 3) == 6)
 assert(all_def() == 3 && all_def(10) == 12 && all_def(10, 20) == 30)
 assert(grouped(3) == 35 && grouped(3, 4) == 34)

 // Named + defaults (including skipped middle defaults & reordered args)
 assert(add3(1, c=200) == 211)
 assert(add3(c=300, a=2) == 312)
 assert(add3(a=4, b=5) == 29)
 assert(all_def(b=20) == 21)

 // All constant expression forms
 assert(types_def() == 2047)
 assert(types_def(msg=\"hi\", opt=5) == 2047 - 16 - 32)

 // Cross-module default referencing callee-private const & shadowed caller local
 _PRIV = 999
 assert(lib.add_priv(2) == 42)
 assert(lib.add_priv(2, 8) == 10)
 assert(_PRIV == 999)

 // Methods with defaults
 p = Pt{x=10 as int y=20 as int}
 p1 = p.shift()
 p2 = p.shift(dy=5 as int)
 assert(p1.x == (11 as int) && p1.y == (22 as int))
 assert(p2.x == (11 as int) && p2.y == (25 as int))

 // Generic fn & generic method defaults instantiated at multiple types!
 assert(clamp(150 as u64) == 100)
 assert(clamp(-5 as i32) == (0 as i32))
 assert(clamp(50 as i32, hi=40 as i32) == (40 as i32))
 assert(neg_const_def() == (-15 as i32))
 assert(all_gen_def<i32>() == (0 as i32))
 assert(all_gen_def(b=9 as i32) == (9 as i32))
 assert(pick(77 as uint) == 77 && pick(77 as uint, 88 as uint) == 88)
 assert(pick(\"a\") == \"a\" && pick(\"a\", \"b\") == \"b\")
 bx = Box<uint>{val=10}
 assert(bx.bump() == 14 && bx.bump(bonus=10) == 21 && bx.bump(5, 2) == 17)

 // Function pointer keeps full-arity ABI
 fp = add3
 assert(fp(1, 2, 3) == 6)
 42
";
    let (sm, checked, prog) = compile_mods_opts(
        &[("lib", lib_src), ("main", main_src)],
        CheckOpts::default(),
        false,
        false,
    )
    .expect("compile defaults");

    let sigs_txt = checked.format_sigs_opts(&qq::check::SigsOpts::default(), Some(&sm));
    assert!(sigs_txt.contains("add3(a, b = 10, c = 20) uint"), "sigs text: {sigs_txt}");
    assert!(sigs_txt.contains("clamp<T>(x T, lo T = 0, hi T = 100) T"), "generic sigs text: {sigs_txt}");
    let sigs_ast = checked.format_sigs();
    assert!(sigs_ast.contains("add3(a, b = 10, c = 20) uint"), "sigs ast: {sigs_ast}");
    assert!(sigs_ast.contains("msg str = \"ok\""), "sigs str default: {sigs_ast}");
    let sigs_json = checked.format_sigs_json();
    assert!(sigs_json.contains("\"name\":\"add3\""), "sigs json: {sigs_json}");
    assert!(sigs_json.contains("\"params\":[{\"name\":\"a\",\"ty\":\"uint\"},{\"name\":\"b\",\"ty\":\"uint\"},{\"name\":\"c\",\"ty\":\"uint\"}]"), "json schema compat: {sigs_json}");

    run_all_backends("wave5f_defaults", &prog, 42, None);
}

#[test]
fn default_params_diagnostics() {
    let cases = [
        ("non_trailing", "f(a uint = 1, b uint) uint: a + b\nmain(): f(1, 2)\n", "E108"),
        ("non_trailing_gen", "f<T>(a T = 0, b T) T: b\nmain(): 0\n", "E108"),
        ("non_const_call", "g() uint: 1\nf(x uint = g()) uint: x\nmain(): f()\n", "E108"),
        ("non_const_param", "f(a uint, b uint = a) uint: a + b\nmain(): f(1)\n", "E108"),
        ("non_const_global", "mut g = 5\nf(x uint = g) uint: x\nmain(): f()\n", "E108"),
        ("non_const_ptr_cast", "f(p *byte = 0 as *byte) uses mem:\n _ = p\nmain() uses mem: f()\n", "E108"),
        ("non_const_payload_enum", "enum E:\n A(v uint)\n B\nf(e E = E.A(1)) E: e\nmain(): _ = f()\n", "E108"),
        ("type_mismatch_def", "f(x uint = \"bad\") uint: x\nmain(): f()\n", "E116"),
        ("missing_req_pos", "f(a uint, b uint = 1) uint: a + b\nmain(): f()\n", "E111"),
        ("missing_req_grouped", "f(a, b uint = 1) uint: a + b\nmain(): f()\n", "E111"),
        ("missing_req_named", "f(a uint, b uint = 1) uint: a + b\nmain(): f(b=2)\n", "E111"),
        ("too_many_args", "f(a uint, b uint = 1) uint: a + b\nmain(): f(1, 2, 3)\n", "E111"),
        ("fn_ptr_arity", "f(a uint, b uint = 1) uint: a + b\nmain():\n fp = f\n fp(1)\n", "E111"),
        ("dup_named", "f(a uint, b uint = 1, c uint = 2) uint: a + b + c\nmain(): f(1, b=2, b=3)\n", "E121"),
        ("unknown_named", "f(a uint, b uint = 1) uint: a + b\nmain(): f(1, z=2)\n", "E121"),
        ("pos_collides_named", "f(a uint, b uint = 1) uint: a + b\nmain(): f(b=2, 1)\n", "E121"),
        ("extern_no_default", "extern cfn(x uint = 0) uint\nmain(): 0\n", "E014"),
        ("iface_no_default", "iface W:\n write(x uint = 0) uint\nmain(): 0\n", "E014"),
    ];
    for (name, src, code) in cases {
        let err = compile_src(src)
            .err()
            .unwrap_or_else(|| panic!("{name}: expected {code}, but compiled cleanly"));
        assert!(err.contains(code), "{name}: expected {code}, got {err}");
    }
}
