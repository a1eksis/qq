use crate::common::{TempDir, compile_mods_opts, run_all_backends};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::mir;
use qq::span::Level;
use std::path::Path;

fn real_std() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/std"))
}

#[test]
fn push_fstr_all_cases_and_zero_alloc_mir() {
    let dir = TempDir::new("push_fstr");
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
    let opts = CheckOpts { warn_leaks: true, ..Default::default() };
    let (sm, checked, diags) = load_and_check_opts_std(&[main], opts, Some(real_std()))
        .unwrap_or_else(|(sm, d)| panic!("{}", d.render_json(&sm)));
    assert!(!diags.items.iter().any(|d| d.code == "E131"), "unexpected leak warning: {}", diags.render_json(&sm));
    let mut prog = mir::lower(&checked, false);
    mir::optimize(&mut prog);

    let function = |name: &str| {
        prog.fns.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("missing {name} in MIR"))
    };
    let calls = |name: &str| {
        function(name).blocks.iter().flat_map(|bb| &bb.insts).filter_map(|inst| {
            let mir::Inst::Call { func, .. } = inst else { return None };
            Some(prog.fns[func.0 as usize].name.as_str())
        })
    };
    // Scalars append directly. A possible alias still needs only one copy of the formatter.
    assert_eq!(function("main_scalar_only").blocks.len(), 1);
    for name in calls("main_scalar_only") {
        assert!(
            !name.contains("buf_with_cap") && !name.contains("push_buf") && !name.contains("close"),
            "scalar_only unexpectedly called '{name}'"
        );
    }
    assert_eq!(calls("main_append_kv").filter(|n| n.ends_with("_push_u64")).count(), 1);

    run_all_backends("push_fstr", &prog, 42, None);
}

#[test]
fn fstr_cleanup_before_ownership() {
    // Count live buffers without allocating. The surrounding use only sees completed values.
    let st = r#"
mut live=0
mut trace=0
order() uint uses state: trace%100
count() uint uses state: live
struct Buf: ptr *byte, len,cap uint
buf_with_cap(n uint) Buf uses alloc state { live++; Buf{cap=n} }
Buf.push(s str) uses alloc: len+=s.len
Buf.push_u64(n uint) uses alloc: len++
Buf.push_buf(other const *Buf) uses alloc { assert(other.cap!=0); len+=other.len }
Buf.close() uses alloc state { assert(cap!=0); cap=0; trace=(trace%100)*10+len; live-- }
Buf.consume(n uint) uint uses alloc state { close(); n }
"#;
    let main = r#"
import std/str
get(ok bool) uint!bad { ok else bad; 7 }
compose(ok bool) uint!bad uses alloc state:
 use b=f"{f"x"}{get(ok)?}"
 assert(str.count()==1)
 b.push(f"{f"ab"}")
 assert(str.count()==1)
 b.len
attempt(ok bool) uint!bad uses alloc state:
 use b=f"x={get(ok)?}"
 b.len
maybe(v ?uint) ?str.Buf uses alloc state: f"v={v?}"
tiny(n uint) uint: n+1
outer(n uint,v ?uint) ?uint uses alloc state:
 use b=f"{tiny(n)}={v?}"
 b.len
take(b str.Buf,n uint,bonus uint=1) uint uses alloc state:
 defer b.close()
 b.len+n+bonus
pair(a,b str.Buf,n uint) uint uses alloc state:
 defer a.close()
 defer b.close()
 a.len+2*b.len+n
taken(b str.Buf,n uint) uint!bad uses alloc state:
 defer b.close()
 if n==7: fail bad
 n
ptr(b *str.Buf,n uint) uint uses alloc state { b.close(); n }
borrow(b *str.Buf,n uint) uint: b.len+n
named(v ?uint) ?uint uses alloc state: take(b=f"x",n=v?)
reverse(v ?uint) ?uint uses alloc state: pair(b=f"abc",a=f"x",n=v?)
nested(v ?uint) ?uint uses alloc state: take(f"x",take(f"abc",v?))
method(v ?uint) ?uint uses alloc state: f"x".consume(v?)
pointer(v ?uint) ?uint uses alloc state: ptr(&f"x",v?)
owner(b *str.Buf,v ?uint) ?uint: borrow(b,v?)
early(flag bool) uint uses alloc state: take(f"z",if flag { return 11 } else: 7)
failed(ok bool) uint!bad uses alloc state: taken(f"x",get(ok)?)?
main() uint uses alloc state:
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
  f"a".push(f"{f"x"}{tiny(2)}")
  assert(str.count()==1 && str.order()==23)
  str.buf_with_cap(8).push(f"{f"xy"}")
  assert(str.count()==1 && str.order()%10==2)
  use copy=f"{owned}{&owned}"
  assert(copy.len==4 && owned.cap!=0 && str.count()==2)
 assert((compose(true) !_ { 0 })==4 && str.count()==0)
 _=compose(false) !bad: assert(str.count()==0)
 assert((attempt(true) !_ { 0 })==3)
 _=attempt(false) !bad: assert(str.count()==0)
 if b=maybe(none): b.close()
 if b=maybe(7): b.close()
 for i..3:
  use b=f"x={(if i==0 { continue } elif i==2 { break } else: i)}"
  assert(b.len==3)
 str.count()
"#;
    let (_, _, prog) =
        compile_mods_opts(&[("std/str", st), ("main", main)], CheckOpts::default(), false, false).unwrap();
    run_all_backends("fstr_cleanup", &prog, 0, None);
}

#[test]
fn push_fstr_safety_diagnostics() {
    let dir = TempDir::new("push_fstr_diag");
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
        ("e114_const_recv.qq", "import std/str\nf(b const *str.Buf) uses alloc:\n b.push(f\"x={1}\")\n", "E114"),
        (
            "e123_closed.qq",
            "import std/str\nf() uses alloc:\n b = str.buf_new()\n b.close()\n b.push(f\"x={1}\")\n",
            "E123",
        ),
        ("e105_no_alloc.qq", "import std/str\nf(b *str.Buf):\n b.push(f\"x={1}\")\n", "E105"),
        ("e121_wrong_name.qq", "import std/str\nf(b *str.Buf) uses alloc:\n b.push(wrong=f\"x={1}\")\n", "E121"),
    ];
    // Load the SDK once. Each root must report its own error, including the three E130 cases.
    let files = cases.map(|(name, src, _)| dir.write(name, src));
    let (sm, diags) = load_and_check_opts_std(&files, CheckOpts::default(), Some(real_std()))
        .err().expect("expected formatting errors");
    for ((name, _, want), file) in cases.into_iter().zip(files) {
        let found = diags.items.iter().any(|d| {
            d.level == Level::Error && d.code == want && sm.get(d.span.file).path.as_ref() == Some(&file)
        });
        assert!(found, "{name}: expected {want}, got {}", diags.render_json(&sm));
    }
}

#[test]
fn fstr_generalized_views_and_stack_promotion() {
    let dir = TempDir::new("fstr_views_stack");
    let main = dir.write(
        "main.qq",
        r#"
import std/str
import std/bytes
import std/collections
import std/json
import std/map
import std/mem
import std/ui

enum Mode:
 Fast
 Safe

Mode.tag_len(s str) uint:
 match self:
  .Fast: s.len + 1
  .Safe: s.len + 10

struct Acc: total uint
Acc.add_pair(a, b str, out *uint) uint!bad:
 if a.len == 0: fail bad
 total += a.len + b.len
 *out = total
 total

fail_if(ok bool) uint!bad { ok else bad; 7 }

take_mixed(owned str.Buf, view str, n uint) uint!bad uses alloc:
 defer owned.close()
 if n == 0: fail bad
 owned.len + view.len + n

mix_call(ok bool, x uint) uint!bad uses alloc:
 take_mixed(f"own={x}", f"view={x}", fail_if(ok)?)?

hot_view(i, v uint) uint uses alloc:
 m = Mode.Fast
 m.tag_len(f"item_{i}={v}")

check_bytes(s str, want_len uint, ch byte) uint:
 assert(s.len == want_len)
 if want_len > 0 { assert(s[0] == ch && s[want_len - 1] == ch) }
 s.len

main() uint uses alloc mem:
 // 1. Enum receiver + struct method with *uint + fallible ?
 assert(hot_view(3, 99) == 10)
 acc = Acc{}
 last = 0
 assert((acc.add_pair(f"a={1}", f"b={22}", &last) !_ { 0 }) == 7 && last == 7)
 bad_hit = false
 _=acc.add_pair(f"", f"x={1}", &last) !bad: bad_hit = true
 assert(bad_hit && last == 7)

 // 2. Mixed Bucket A (owning rvalue) + Bucket B (f"..." view) + fallible ?
 assert((mix_call(true, 42) !_ { 0 }) == 20)
 mix_err = false
 _=mix_call(false, 42) !bad: mix_err = true
 assert(mix_err)
 callee_err = false
 _=take_mixed(f"own={1}", f"v={2}", 0) !bad: callee_err = true
 assert(callee_err)

 // 3. Real std APIs: StrMap (get/has/remove), str (contains/parse_u64/split_once), Arena.dup, Ui
 use mp = map.str_new()
 mp.set("k_1", 10); mp.set("k_2", 20)
 assert((mp.get(f"k_{1}") ?? 0) == 10 && mp.has(f"k_{2}") && mp.remove(f"k_{1}") && !mp.has(f"k_{1}"))
 hay = "alpha=42=omega"
 assert(str.contains(hay, f"={42}="))
 assert(bytes.starts_with(f"prefix_{42}", f"prefix"))
 assert(bytes.ends_with(f"item_{42}", f"{42}"))
 assert((bytes.index_of(f"abc_{42}", f"{42}") ?? 99) == 4)
 use keys = collections.str_set()
 _=keys.add("x")
 assert(keys.has(f"x"))
 doc = "{\"x\":1}"
 assert((json.obj_get(doc, f"x") ?? "") == "1")
 assert((json.arr_len(f"[{42}]") ?? 0) == 1)
 assert((str.parse_u64(f"{12345}") !_ { 0 }) == 12345)
 if sp = str.split_once(hay, f"={42}="):
  assert(sp.0 == "alpha" && sp.1 == "omega")
 else: assert(false)
 use ar = mem.arena_new(256)
 if ds = ar.dup(f"arena_{7}"): assert(ds == "arena_7") else: assert(false)
 use u = ui.new()
 u.begin_frame(ui.input_new(), 400.0, 300.0)
 u.label(f"Count: {42}")
 u.label_kv(f"k={1}", f"v={2}")
 _=u.button(f"Btn {3}")
 fl = false; _=u.checkbox(f"Opt {4}", &fl)
 u.end_frame()
 assert(u.rect_count() > 0)

 // 4. Stack-buffer fast path (0..256 B) and seamless heap spill (257 B, 300 B, 4 KiB, 64 KiB)
 use s255 = str.repeat("a", 255); use s256 = str.repeat("b", 256)
 use s257 = str.repeat("c", 257); use s4k = str.repeat("d", 4096)
 use s64k = str.repeat("e", 65536)
 assert(check_bytes(f"", 0, 'x') == 0)
 assert(check_bytes(f"{s255.as_str()}", 255, 'a') == 255)
 assert(check_bytes(f"{s256.as_str()}", 256, 'b') == 256)
 assert(check_bytes(f"{s257.as_str()}", 257, 'c') == 257)
 assert(check_bytes(f"x{s256.as_str()}x", 258, 'x') == 258)
 assert(check_bytes(f"{s4k.as_str()}", 4096, 'd') == 4096)
 assert(check_bytes(f"{s64k.as_str()}", 65536, 'e') == 65536)
 42
"#,
    );
    let opts = CheckOpts { warn_leaks: true, ..Default::default() };
    let (sm, checked, diags) = load_and_check_opts_std(&[main], opts, Some(real_std()))
        .unwrap_or_else(|(sm, d)| panic!("{}", d.render_json(&sm)));
    assert!(!diags.items.iter().any(|d| d.code == "E131"), "unexpected leak warning: {}", diags.render_json(&sm));
    let mut prog = mir::lower(&checked, false);
    mir::optimize(&mut prog);
    let hot = prog.fns.iter().find(|f| f.name == "main_hot_view").expect("missing main_hot_view");
    for bb in &hot.blocks {
        for inst in &bb.insts {
            if let mir::Inst::Call { func, .. } = inst {
                let nm = prog.fns[func.0 as usize].name.as_str();
                assert!(!nm.contains("buf_with_cap"), "hot_view unexpectedly called '{nm}'");
            }
        }
    }
    run_all_backends("fstr_views_stack", &prog, 42, None);
}

#[test]
fn fstr_view_soundness_rejections() {
    let dir = TempDir::new("fstr_view_reject");
    let cases = [
        ("id_ret.qq", "import std/str\nid(s str) str: s\nf(n uint) str uses alloc: id(f\"x={n}\")\n", "E116"),
        ("opt_ret.qq", "import std/str\necho(s str) ?str: s\nf(n uint) ?str uses alloc: echo(f\"x={n}\")\n", "E116"),
        ("split_hay.qq", "import std/str\nf(n uint) ?(str,str) uses alloc: str.split_once(f\"a={n}\", \"=\")\n", "E116"),
        ("json_owned_input.qq", "import std/json\nf(n uint) ?str uses alloc: json.obj_get(f\"{n}\", \"x\")\n", "E116"),
        ("wrap_ret.qq", "import std/str\nstruct W: s str\nmk(s str) W: W{=s}\nf(n uint) W uses alloc: mk(f\"x={n}\")\n", "E116"),
        ("ui_frame_str.qq", "import std/ui\nf(u *ui.Ui, n uint) str uses alloc: u.frame_str(f\"x={n}\")\n", "E116"),
        ("repeat_owned.qq", "import std/str\nf(n uint) str.Buf uses alloc: str.repeat(f\"x={n}\", 2)\n", "E116"),
        ("strmap_set.qq", "import std/map\nf(m *map.StrMap, n uint) uses alloc mem: m.set(f\"k={n}\", 1)\n", "E122"),
        ("save_out.qq", "import std/str\nsave(out *str, s str) { *out = s }\nf(n uint) str uses alloc { o = \"\"; save(&o, f\"x={n}\"); o }\n", "E122"),
        ("label_put.qq", "import std/str\nstruct L: t str\nL.put(s str) { t = s }\nf(n uint) str uses alloc { l = L{t=\"\"}; l.put(f\"x={n}\"); l.t }\n", "E122"),
        ("trust_opaque.qq", "import std/str\nraw_keep(s str) uint: trust { s.len }\nf(n uint) uint uses alloc: raw_keep(f\"x={n}\")\n", "E122"),
        ("mem_callee.qq", "import std/str\npeek(s str) uint uses mem: s.len\nf(n uint) uint uses alloc mem: peek(f\"x={n}\")\n", "E122"),
        ("cb_forward.qq", "import std/str\napply(cb Fn(str) uint, s str) uint: cb(s)\nlen_of(s str) uint: s.len\nf(n uint) uint uses alloc: apply(|x| len_of(x), f\"x={n}\")\n", "E122"),
    ];
    let files = cases.map(|(name, src, _)| dir.write(name, src));
    let (sm, diags) = load_and_check_opts_std(&files, CheckOpts::default(), Some(real_std()))
        .err().expect("expected fstr view rejection errors");
    for ((name, _, want), file) in cases.into_iter().zip(files) {
        let found = diags.items.iter().any(|d| {
            d.level == Level::Error && d.code == want && sm.get(d.span.file).path.as_ref() == Some(&file)
        });
        assert!(found, "{name}: expected {want}, got {}", diags.render_json(&sm));
    }
}
