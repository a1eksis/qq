#!/usr/bin/env python3
"""Check invocation loans across sibling arguments, iteration and callback forwarding."""
import argparse
from dataclasses import replace
from pathlib import Path
import tempfile

from cases import build_cases
from safety_cfg_cutover import GateError, ROOT, invoke


def variant(case, name, edits, expected="pass"):
    code = case.code
    for old, new in edits:
        if code.count(old) != 1:
            raise ValueError(f"{case.name} needs one occurrence of {old!r}")
        code = code.replace(old, new)
    return replace(case, name=name, code=code, expected=expected)


def cases():
    fixtures = {c.name: c for c in build_cases()}
    nested = fixtures["closure_nested_mut_alias_err"]
    yield nested, ((7, 2), (7, 7), (7, 14))
    yield variant(nested, "nested_conditional", [
        ("f(9))", "if v.len>0: f(9) else: 1)"),
    ], "err:E132"), ((7, 2), (7, 7), (7, 26))
    yield variant(nested, "nested_disjoint", [
        (" v.push(1)", " v.push(1)\n use w=vec.new<uint>()"),
        ("v.push(x)", "w.push(x)"),
    ]), None
    yield variant(nested, "nested_read_only", [
        ("v.push(x); v.len", "v.len+x"),
    ]), None
    # A different call on the same line must retain the earlier mutation site.
    yield variant(nested, "nested_prior_mutation", [
        ("pair(v[..], f(9))", "s=v[..]; _=f(9); pair(s, 1)"),
    ], "err:E130"), ((7, 24), (7, 4), (7, 13))

    global_case = """mut count uint=0
mut other uint=0
write() uint uses state { count+=1; 0 }
sum(a *uint,b uint) uint: *a+b
main() uint uses state:
"""
    for name, body, expected, sites in (
        ("sibling", "sum(&count,write())", "err:E132", ((6, 2), (6, 6), (6, 13))),
        ("separate", "sum(&other,write())", "pass", None),
        ("prior", "p=&count; _=write(); sum(p,0)", "err:E130", ((6, 27), (6, 2), (6, 14))),
    ):
        yield replace(nested, name=f"global_{name}", code=global_case + " " + body + "\n", expected=expected), sites

    # A captured destination can receive another capture or a visible argument.
    for name, body, escapes in (
        ("nested_store", "w Fn() = || { *out=x }; w()", True),
        ("forward_store", "w Fn() = || { *out=x }; invoke(w)", True),
        ("callback_argument", "w Fn(*str) = |p| { *p=x }; w(out)", True),
        ("capture_copy", 'y=""; w Fn() = || { y=x }; w(); *out=y', True),
        ("shadow_dest", 'y=""; w Fn() = || { y=x }; for y..1 { w() }; *out=y', True),
        ("shadow_source", 'w Fn() = || { *out=x }; for x..1 { invoke(w) }', True),
        ("shadow_before", 'y=""; w Fn() = || { y=x }; z=y; for y..1 { w() }; *out=z', False),
        ("capture_field", 'y=View{""}; w Fn() = || { y.s=x }; w(); *out=y.s', True),
        ("capture_index", 'y=[""]; w Fn() = || { y[0]=x }; w(); *out=y[0]', True),
        ("copy_before", 'y=""; w Fn() = || { y=x }; z=y; w(); *out=z', False),
        ("unused_store", 'y=""; w Fn() = || { y=x }; _=w; *out=y', False),
        ("reader_store", 'w Fn() = || { *out="ok"; _=x.len }; w()', False),
    ):
        code = f"""struct View: s str
invoke(f Fn()): f()
sink(out *str,x str):
 {body}
run(out *str):
 buf byte[2]=[65,66]
 sink(out,buf as str)
"""
        yield replace(nested, name=name, code=code, expected="err:E122" if escapes else "pass"), (
            ((7, 2), (7, 11), (7, 2)) if escapes else None)

    # A helper can write a parameter before returning a view of its new contents.
    fresh = """struct Buffer: data uint[2]
struct Read: value const []uint
refill(b *Buffer) Read { b.data=[3,4]; Read{b.data[:]} }
named(x uint,b ?*Buffer=none) Read:
 if p=b:
  p.data=[x,4]
  return Read{p.data[:]}
 Read{}
f() uint:
 b Buffer
"""
    for name, body, sites in (
        ("direct", "v=refill(&b)\n v.value[0]", None),
        ("named", "v=named(3,b=&b)\n v.value[0]", None),
        ("later", "v=refill(&b)\n b.data=[5,6]\n v.value[0]", ((13, 2), (11, 4), (12, 2))),
        ("previous", "v=refill(&b)\n w=refill(&b)\n w.value[0]+v.value[0]", ((13, 13), (11, 4), (12, 4))),
    ):
        yield replace(nested, name=f"fresh_{name}", code=fresh + " " + body + "\n",
                      expected="err:E130" if sites else "pass"), sites

    # A field brought into scope by a parameter shares the qualified receiver's root.
    scoped = """import std/vec
struct R: names,others vec.Vec<str>, seen uint
R.put(s str): seen=s.len
f(use v *R,w *R,s str) uses alloc:
"""
    for name, body, expected, sites in (
        ("alias", "names.push(s)\n v.put(names[0])", "err:E132", ((6, 2), (6, 2), (6, 2))),
        ("other", "names.push(s)\n w.put(names[0])", "pass", None),
        ("stale", "z=v.names[..]\n names.push(s)\n _=z.len", "err:E130", ((7, 4), (5, 4), (6, 2))),
        ("sibling", "z=v.names[..]\n others.push(s)\n _=z.len", "pass", None),
    ):
        yield replace(nested, name=f"scoped_{name}", code=scoped + " " + body + "\n", expected=expected), sites
    # A named _ selects the first argument, even when the next _ has a default.
    named = """import std/vec
struct R: items vec.Vec<uint>
add(use _ *R, _ uint=0) uses alloc: items.push(1)
f(x *R) uses alloc:
 s=x.items[..]
 add(_=x)
 _=s.len
"""
    yield replace(nested, name="scoped_named_default", code=named, expected="err:E130"), ((7, 4), (5, 4), (6, 2))

    # Beyond the compact field tag, a second push must not invalidate its own receiver.
    padding = ",".join(f"p{i}" for i in range(31))
    wide = f"""import std/vec
struct B: name str
struct R: {padding} uint, items vec.Vec<B>, seen uint
R.line(n uint): seen=n
f(use v *R,s,t str) uses alloc:
 items.push(B{{s}})
 items.push(B{{t}})
 v.line(seen)
"""
    yield replace(nested, name="scoped_wide", code=wide, expected="pass"), None

    loop = fixtures["w65_clos_mut_iter_inval_e130_err"]
    yield loop, ((6, 2), (6, 2), (7, 3))
    yield variant(loop, "iter_deref", [
        (" for _x in v:", " p=&v\n for _x in *p:"),
    ], "err:E130"), ((7, 2), (7, 2), (8, 3))
    # The cursor snapshots v even when a local pointer is later redirected.
    for owner, expected, sites in (
        ("w", "pass", None),
        ("v", "err:E130", ((7, 2), (7, 2), (9, 3))),
    ):
        yield variant(loop, f"iter_redirect_write_{owner}", [
            (" c Fn() void uses alloc = || { v.push(99) }", " use w=vec.new<uint>()\n p=&v"),
            (" for _x in v:\n  c()", f" for x in *p:\n  p=&w\n  {owner}.push(x)"),
        ], expected), sites
    yield variant(loop, "iter_disjoint", [
        (" v.push(1)", " v.push(1)\n use w = vec.new<uint>()"),
        ("v.push(99)", "w.push(99)"),
    ]), None
    # The copied scalar is independent of the cursor, and break skips its next read.
    yield variant(loop, "iter_break_after_mutation", [
        ("  c()", "  c()\n  _ = _x\n  break"),
    ]), None

    yield variant(loop, "iter_nested_reset", [
        (" for _x in v:\n  c()", " for _i..3:\n  for _x in v:\n   c()\n   break"),
    ]), None
    yield variant(fixtures["w71_for_iter_ptr_struct_field_e130_err"], "iter_field_copy", [
        ("  h.v.push(x)", "  h.v.push(x)\n  _=x\n  break"),
    ]), None

    # A copied string survives vector growth, but still depends on its own buffer.
    header = """import std/vec
import std/str
f() uses alloc:
 use b=str.buf_from("ok")
 use v=vec.new<str>()
 v.push(b.as_str())
 for x in v:
"""
    for owner, expected, sites in (
        ("v", "pass", None),
        ("b", "err:E130", ((9, 5), (6, 9), (8, 3))),
    ):
        body = f'  {owner}.push("hi")\n  _=x.len\n  break\n'
        yield replace(loop, name=f"iter_view_write_{owner}", code=header + body, expected=expected), sites

    escape = fixtures["closure_2hop_local_escape_e122"]
    yield escape, ((5, 2), (5, 9), (5, 2))
    owner = ' use b = str.buf_from("hello")\n'
    yield variant(escape, "forward_caller_storage", [
        ("_outer(cb", "_outer(value str, cb"),
        (owner, ""),
        ("_inner(b.as_str(), cb)", "_inner(value, cb)"),
        (" _outer(|s|", owner + " _outer(b.as_str(), |s|"),
    ]), None
    yield variant(escape, "forward_static_storage", [
        (owner, ""),
        ("_inner(b.as_str(), cb)", '_inner("hello", cb)'),
    ]), None
    yield variant(escape, "forward_concrete_reader", [
        ("_outer(cb Fn(str) bool)", "_outer()"),
        (" _inner(b.as_str(), cb)", " _inner(b.as_str(), |s| s.len > 0)"),
        (' saved = ""\n _outer(|s| { saved = s; true })\n assert(saved.len == 5)', " _outer()"),
    ]), None


def inspect(binary, folder, case):
    rows, marker, _ = invoke(binary, case, case.src_rel, folder, ROOT, case.check_flags, 120,
                             require_solver_work=True)
    if not marker["frontend_ok"] or not marker["complete"]:
        raise GateError(f"incomplete frontend or analysis {marker}")
    # Imported diagnostics must neither satisfy an error case nor mask a local error.
    local = [r for r in rows if not r["file"].startswith("std/")]

    def pos(span):
        if isinstance(span, dict) and span.get("file") == case.src_rel:
            return span.get("line"), span.get("col")
        return None

    sites = [(r["code"], pos(r), pos(r.get("binding")), pos(r.get("mutation"))) for r in local]
    status = f"complete={marker['complete']} checked={marker['fns_checked']} imported={len(rows) - len(local)}"
    return sites, local, status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and selfhost must be distinct executables")
    selected = [(case, spans) for case, spans in cases() if args.filter in case.name]
    if not selected:
        parser.error("no matching cases")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="scfg_invocation_") as folder:
        for case, spans in selected:
            (Path(folder) / case.src_rel).write_text(case.code, encoding="utf-8")
            expected = [(case.expected.removeprefix("err:"), *spans)] if spans else []
            reports = []
            for binary in binaries:
                try:
                    sites, local, status = inspect(binary, folder, case)
                except GateError as error:
                    print(f"FAIL {case.name} {binary.name} {error}")
                    continue
                if sites == expected:
                    reports.append(local)
                    if args.verbose:
                        print(f"PASS {case.name} {binary.name} {sites} {status}")
                else:
                    print(f"FAIL {case.name} {binary.name} {sites} expected={expected} {status}")
            if len(reports) != 2:
                failed += 1
            elif reports[0] != reports[1]:
                print(f"FAIL {case.name} diagnostic mismatch {reports}")
                failed += 1
    print(f"Invocation loans passed for {len(selected) - failed}/{len(selected)} paired cases")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
