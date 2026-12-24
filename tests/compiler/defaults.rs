use crate::common::{compile_mods_opts, compile_src, run_all_backends};
use qq::check::CheckOpts;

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
    let (sm, checked, prog) =
        compile_mods_opts(&[("lib", lib_src), ("main", main_src)], CheckOpts::default(), false, false)
            .expect("compile defaults");

    let sigs_txt = checked.format_sigs_opts(&qq::check::SigsOpts::default(), Some(&sm));
    assert!(sigs_txt.contains("add3(a, b = 10, c = 20) uint"), "sigs text: {sigs_txt}");
    assert!(sigs_txt.contains("clamp<T>(x T, lo T = 0, hi T = 100) T"), "generic sigs text: {sigs_txt}");
    let sigs_ast = checked.format_sigs();
    assert!(sigs_ast.contains("add3(a, b = 10, c = 20) uint"), "sigs ast: {sigs_ast}");
    assert!(sigs_ast.contains("msg str = \"ok\""), "sigs str default: {sigs_ast}");
    let sigs_json = checked.format_sigs_json();
    assert!(sigs_json.contains(r#""variants":["Fast","Slow"]}"#));
    assert!(sigs_json.contains(r#""variants":["Empty","Val"],"payloads":[{"name":"Val","fields":[{"name":"n","ty":"uint"}]}]"#));
    assert!(sigs_json.contains("\"name\":\"add3\""), "sigs json: {sigs_json}");
    assert!(sigs_json.contains(r#""params":[{"name":"a","ty":"uint"},{"name":"b","ty":"uint","default":"10"},{"name":"c","ty":"uint","default":"20"}]"#), "default arguments: {sigs_json}");

    run_all_backends("defaults", &prog, 42, None);
}

#[test]
fn default_params_diagnostics() {
    let cases = [
        ("non_trailing", "f(a uint = 1, b uint) uint: a + b\nmain(): f(1, 2)\n", "E108"),
        ("non_trailing_gen", "f<T>(a T = 0, b T) T: b\nmain(): 0\n", "E108"),
        ("non_const_call", "g() uint: 1\nf(x uint = g()) uint: x\nmain(): f()\n", "E108"),
        ("non_const_param", "f(a uint, b uint = a) uint: a + b\nmain(): f(1)\n", "E108"),
        ("non_const_global", "mut g = 5\nf(x uint = g) uint: x\nmain(): f()\n", "E108"),
        ("non_const_ptr_cast", "f(p *byte = 42 as *byte) uses mem: _ = p\nmain() uses mem: f()\n", "E108"),
        ("pure_null_ptr_default", "f(p *int = 0 as *int) int: *p\nmain() int: f()\n", "E108"),
        ("null_default_caller_effect", "f(p *byte = 0 as *byte) uses mem: _ = p\nmain(): f()\n", "E105"),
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
        let err = compile_src(src).err().unwrap_or_else(|| panic!("{name}: expected {code}, but compiled cleanly"));
        assert!(err.contains(code), "{name}: expected {code}, got {err}");
    }
    let null_default = "f(p *byte = 0 as *byte) uses mem: _ = p\nmain() uses mem: f()\n";
    assert!(compile_src(null_default).is_ok(), "null pointer defaults are compile-time constants");
}
