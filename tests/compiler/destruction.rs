use crate::common::{assert_error, check_src_json, compile_src, run_all_backends};
use qq::check::CheckOpts;

const LEAF: &str = "\
mut trace=0
struct Leaf: n uint
Leaf.close() uses state: trace=10*trace+n
has<T>() bool: T.has_close
";

#[test]
fn close_selection_and_order() {
    let src = format!("{LEAF}{}", "\
struct Auto<T>: value T
Auto<T>.close(x uint) uses state: trace=x
struct Manual<T>: value T
Manual<T>.close() uses state: trace=10*trace+9
enum Item<T>: Empty, Present(T)
struct Outer: a Auto<Leaf>, b Manual<Leaf>, c ?Item<Leaf>
main() uint uses state:
 assert(has<Outer>() && !has<Leaf[0]>() && !has<*Outer>())
 if true:
  use x=Outer{Auto<Leaf>{Leaf{1}} Manual<Leaf>{Leaf{2}} Item<Leaf>.Present(Leaf{3})}
  assert(trace==0)
 trace
");
    let (_, _, prog) = compile_src(&src).unwrap();
    run_all_backends("close_order", &prog, 391, None);
}

#[test]
fn invalid_hooks_do_not_fall_back_to_fields() {
    for hook in ["<T>(): _=T.size", "() uint: 1", "(): 1", "()!bad: fail bad"] {
        let src = format!("{LEAF}struct Bad: field Leaf\nBad.close{hook}\nstruct Box: item Bad\n");
        assert_error(&format!("{src}f(): x=Bad{{Leaf{{1}}}}\n"), "E116");
        assert_error(&format!("{src}f(): use x=Bad{{Leaf{{1}}}}\n"), "E116");
        assert_error(&format!("{src}f() {{ x Box; drop_val(&x) }}\n"), "E116");
    }
}

#[test]
fn array_cleanup_is_shared_and_bounded() {
    for n in [2, 65536] {
        let src = format!("\
mut count=0
struct Elem: n byte
Elem.close() uses state: count++
main() uint uses state:
 a Elem[{n}]
 b Elem[{n}]
 drop_val(&a)
 drop_val(&b)
 count
");
        let (_, checked, prog) = compile_src(&src).unwrap();
        assert_eq!(checked.fns.len(), 3, "one cleanup routine for both arrays");
        let size: usize = prog.fns.iter().flat_map(|f| &f.blocks).map(|b| b.insts.len()).sum();
        assert!(size < 100, "unexpected unrolling at length {n}");
        run_all_backends("close_array", &prog, 2*n, None);
    }
}

#[test]
fn cleanup_paths_count_toward_stack_limit() {
    let prefix = "\
struct Leaf: n uint
Leaf.close() { buf byte[2048]; _=buf[0] }
struct Outer: x Leaf
has<T>() bool: T.has_close
";
    let check = |body| {
        let src = format!("{prefix}main() {{ {body} }}\n");
        check_src_json(&src, CheckOpts { stack_limit: Some(128), ..Default::default() })
    };
    assert!(check("assert(has<Outer>())").is_empty());
    assert!(check("x=Outer{Leaf{1}}").contains("E136"));
    assert!(check("use x=Outer{Leaf{1}}").contains("E136"));
    assert!(check("x Outer; drop_val(&x)").contains("E136"));
}

#[test]
fn structural_cleanup_consumes_its_owner() {
    let src = format!("{LEAF}struct Outer: x Leaf\nwipe<T>(p *T): drop_val(p)\n");
    assert_error(&format!("{src}f() uses state {{ x Outer; wipe(&x); wipe(&x) }}\n"), "E123");
    assert_error(&format!("{src}f(p const *Outer) uses state: use x=p\n"), "E114");
}

#[test]
fn structural_owners_cannot_be_consumed_twice() {
    let prefix = format!("{LEAF}struct Wrap: item Leaf\n");
    for body in [
        "use x=Wrap{Leaf{1}}; x.item.close()",
        "use x=Wrap{Leaf{1}}; drop_val(&x.item)",
        "use x=Wrap{Leaf{1}}; defer x.item.close()",
        "use x=[Leaf{1},Leaf{2}]; x[1].close()",
        "x=Wrap{Leaf{1}}; x.item.close(); drop_val(&x)",
        "x=Wrap{Leaf{1}}; x.item.close(); use y=x",
        "x=Wrap{Leaf{1}}; x.item.close(); y=x; y.item.close()",
    ] {
        assert_error(&format!("{prefix}f() uses state {{ {body} }}\n"), "E123");
    }
    let src = format!("{prefix}{}", "\
main() uint uses state:
 if true:
  use x=Wrap{Leaf{1}}
  x.item.close()
  x.item=Leaf{2}
 trace
");
    let (_, _, prog) = compile_src(&src).unwrap();
    run_all_backends("replace_closed_child", &prog, 12, None);
}

#[test]
fn borrowed_sibling_is_not_an_inline_owner() {
    let src = format!("{LEAF}{}", "\
struct Mix: child Leaf, borrowed *Leaf
main() uint uses state:
 p=Leaf{3}
 if true:
  use x=Mix{Leaf{5}, &p}
  drop_val(x.borrowed)
 q=Leaf{4}
 y=Mix{Leaf{7}, &q}
 y.borrowed.close()
 drop_val(&y)
 trace
");
    let (_, _, prog) = compile_src(&src).unwrap();
    run_all_backends("borrowed_sibling", &prog, 3547, None);
    let reader = format!("{LEAF}{}", "\
struct Reader: p *Leaf
Reader.close() uses state: trace=p.n
struct Outer: child Reader
f() uses state:
 p=Leaf{1}
 use x=Outer{Reader{&p}}
 p.close()
");
    assert_error(&reader, "E130");
}

#[test]
fn empty_arrays_are_copyable_without_cleanup() {
    let src = format!("{LEAF}{}", "\
struct Empty: unused Leaf[0]
copy(x Empty) { y=x; _=x; _=y }
main():
 assert(!has<Empty>())
 x Empty
 drop_val(&x)
 drop_val(&x)
");
    let (_, _, prog) = compile_src(&src).unwrap();
    run_all_backends("zero_array", &prog, 0, None);
    assert_error("struct Recursive: next Recursive[0]\n", "E117");
}

#[test]
fn scalar_hook_still_requires_live_storage() {
    let prefix = format!("{LEAF}{}", "\
struct Wrap: item Leaf
struct Record: w Wrap
f() uses state:
 r=Record{Wrap{Leaf{1}}}
 q=&r
 b=r
");
    for close in ["q.w.item.close()", "drop_val(&q.w.item)", "drop_val(&q.w)"] {
        assert_error(&format!("{prefix} {close}\n"), "E130");
    }
}

#[test]
fn implicit_cleanup_follows_transfers() {
    let src = format!("{LEAF}{}", "\
enum E: A(Leaf), B(Leaf)
f(e E,b bool) uses state:
 x=Leaf{3}
 if b: use p=&x
 match e { A(e): defer e.close(), _: return }
main() uint uses state:
 f(E.A(Leaf{1}),true)
 f(E.B(Leaf{2}),false)
 trace
");
    let (_, _, prog) = compile_src(&src).unwrap();
    run_all_backends("implicit_cleanup", &prog, 3132, None);
}

#[test]
fn implicit_cleanup_effects_follow_moves_and_aliases() {
    let pure = format!("{LEAF}relay(x Leaf) Leaf: x\n");
    assert!(check_src_json(&pure, CheckOpts::default()).is_empty());
    assert_error(&format!("{pure}f(): y=relay(Leaf{{1}})\n"), "E105");
    let two = format!("{LEAF}f(x,y Leaf,c bool) uses state:\n p=if c: &x else: &y\n");
    assert_error(&format!("{two} p.close()\n"), "E123");
    let discard = format!("{LEAF}f() uses state:\n x=Leaf{{1}}\n _=Leaf{{2}}\n");
    let warnings = |src: &str| check_src_json(src, CheckOpts { warn_leaks: true, ..Default::default() });
    assert!(warnings(&discard).is_empty());
    let projected = discard.replace("_=Leaf{2}", "_=Leaf{2}.n");
    assert!(warnings(&projected).is_empty());
    let view = format!("{LEAF}{}", "struct View: l Leaf, text str\nf() uses state: _=View{Leaf{2},\"v\"}.text\n");
    assert_eq!(warnings(&view).matches("E131").count(), 1);
}

#[test]
fn discarded_results_close_once_before_the_next_statement() {
    let src = format!("{LEAF}{}", "\
make(ok bool) Leaf!bad { ok else bad; Leaf{1} }
take(ok bool)!bad uses state:
 x=Leaf{2}
 defer { trace=10*trace+3 }
 _=make(ok)?
 _=x
 trace=10*trace+4
main() uint uses state:
 take(false) !bad: trace=10*trace+5
 take(true) !bad: assert(false)
 trace
");
    let (_, _, prog) = compile_src(&src).unwrap();
    run_all_backends("discard_cleanup", &prog, 3251243, None);
}
