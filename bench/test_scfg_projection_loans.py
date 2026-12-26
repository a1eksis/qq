#!/usr/bin/env python3
"""Check retained pointer fields and explicit loans in both Safety CFG solvers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import ROOT, compare, run


def cases():
    from cases.slices import CASES

    saved = {case.name: case.code for case in CASES}
    for name in ("slice_parameter_rebind", "slice_stored_rebind"):
        yield name, False, saved[name]
    # Swapping descriptors keeps the backing loans. Taking a slot address still borrows it.
    slices = "f(a,b []uint,n uint) uint:\n"
    yield "slice_swap", False, slices + " for i..n { t=a; a=b; b=t }\n a.len+b.len\n"
    yield "slice_slot", True, slices + " p=&a\n if n>0: a=b\n (*p).len\n"
    yield "slice_backing", True, slices + " x uint[3]\n a=x[..]\n t=a; a=b; b=t\n x[0]=9\n b.len\n"
    for side in "ab":
        # A copied scalar pointer survives a pointee write. An explicit loan does not.
        for name, source in (("copy", "a"), ("borrow", "&*a")):
            for route, call in (("direct", "store"), ("branch", "if c: relay")):
                stale = name == "borrow" and side == "a"
                yield f"{route}_{name}_{side}", stale, f"""struct R: left,right *uint
store(p *R,a,b *uint): *p=R{{a,b}}
relay(p *R,a,b *uint): store(p,a,b)
f(p *R,a,b *uint,c bool) uint:
 {call}(p,{source},b)
 v=p.left
 *{side}=7
 *v
"""
        # A helper may return a pointer that lacks the direct address flag.
        yield f"rebound_{side}", side == "a", f"""struct R: left,right *uint
pass(p *R) *R: p
f(p *R,c bool,ext *uint) uint:
 a=1
 b=2
 r=R{{&a,ext}}
 if c: p=pass(&r)
 v=p.left
 {side}=7
 *v
"""
    # Matching the layout of a Buf does not make ptr a storage projection.
    for receiver in "bc":
        yield f"buffer_{receiver}", receiver == "b", f"""struct Buffer: ptr *byte, len,cap uint
Buffer.update(q *byte): ptr=q
f(b,c *Buffer,q *byte) byte:
 p=b.ptr
 {receiver}.update(q)
 *p
"""
    # Rebinding the pointer supplies a backing loan alongside the owner's lifetime.
    for module, ty, method, view in (("str", "str.Buf", "as_str", "str"),
                                     ("vec", "vec.Vec<byte>", "as_slice", "[]byte")):
        for kind, receiver, take, read in (
            ("alias", ty, "r=&a; v=r.ptr", "*v as uint"),
            ("slice", ty, "v=trust { a.ptr[..1] }", "v.len"),
            ("method", ty, f"v=a.{method}()", "v.len"),
            ("method_ref", "*" + ty, f"v=a.{method}()", "v.len"),
        ):
            for side in "ab":
                yield f"{module}_{kind}_{side}", side == "a", f"""import std/{module}
f(a,b {receiver},q *byte) uint uses alloc mem:
 a.ptr=q
 {take}
 {side}.reserve(9)
 {read}
"""
        yield f"{module}_copied_handle", False, f"""import std/{module}
f(a *{ty},q *byte) {view} uses mem:
 a.ptr=q
 r=a
 r.{method}()
"""
        yield f"{module}_fresh", False, f"""import std/{module}
f(a {ty},q *byte) uint uses alloc mem:
 a.ptr=q
 a.reserve(9)
 v=trust {{ a.ptr[..1] }}
 v.len
"""
        yield f"{module}_borrowed", False, f"""import std/{module}
f(a *{ty},q *byte) []byte uses mem:
 a.ptr=q
 trust {{ a.ptr[..a.len] }}
"""
    # A local owner can be the only source of the copied pointer's lifetime.
    for field in ("ptr", "data"):
        yield f"owner_{field}", True, f"""struct Owner: {field} *byte
Owner.close() uses alloc: trust {{ free({field}) }}
f() byte uses alloc:
 b=Owner{{trust {{ alloc(1) }}}}
 p=b.{field}
 b.close()
 *p
"""
    for field in ("left", "right"):
        # Copying the whole record preserves independent field paths.
        yield f"record_{field}", field == "left", f"""struct R: left []uint, right []uint
store(p,q *R): *p=*q
f(p,q *R) uint:
 store(p,q)
 v=p.left[..]
 q.{field}[0]=7
 v[0]
"""


def prefix_cases():
    # A handler can fall through without producing a result. Its writes still affect live loans.
    catch = """get(p *uint,i uint) *uint!bad:
 i!=0 else bad
 p
run():
 for i..2:
  a=0
  b=0
"""
    discard = "  _=get(&a,i) !bad: b=1\n"
    yield "discarded_catch", catch + discard, []
    yield "discarded_catch_write", catch + "  v=&b\n" + discard + "  _=*v\n", [
        ("E130", (10, 6), (8, 5), (9, 21))]
    for side, column in (("a", 9), ("b", 21)):
        yield "catch_result_" + side, catch + f"  v=get(&a,i) !bad: &b\n  {side}=1\n  _=*v\n", [
            ("E130", (10, 6), (8, column), (9, 3))]

    # Full array slices keep their fixed extent, including zero elements.
    copy = """copy(src const []byte,dst []byte):
 if src.len>0 && dst.len>0: dst[0]=src[0]
f():
"""
    overlap = [("E132", (5, 2), (5, 2), (5, 2))]
    for name, storage, args, expected in (
        ("zero", "b byte[0]", "b[..],b[..]", []),
        ("prefix", "b byte[2]", "b[..0],b[..]", []),
        ("suffix", "b byte[2]", "b[..],b[2..]", []),
        ("overlap", "b byte[2]", "b[..1],b[..]", overlap),
        ("named", "b byte[2]; x=b[..]", "x[..1],x[1..]", []),
    ):
        yield "array_" + name, copy + f" {storage}\n copy({args})\n", expected

    # A new array starts empty on each iteration. Views copied outside the array stay live.
    views = """put(msg str,out []str): out[0]=msg
read():
 src byte[1]
"""
    fill = "  put(src as str,a[..])\n"
    loop = views + " for i..2:\n  a str[1]\n" + fill
    read = "  _=a[0].len\n"
    write = "  src[0]=1\n"
    yield "empty_view_fresh", loop + read + write, []
    yield "empty_view_stale", loop + write + read, [("E130", (8, 5), (6, 7), (7, 3))]
    outer = views + " a str[1]\n" + fill[1:] + " for i..2:\n"
    yield "empty_view_outer", outer + read + write, [("E130", (7, 5), (5, 6), (8, 3))]
    saved = views + " v=\"\"\n for i..2:\n  a str[1]\n  if i>0: _=v.len\n"
    yield "empty_view_saved", saved + fill + "  v=a[0]\n" + write, [("E130", (7, 13), (8, 7), (10, 3))]

    # A pointer slot is local even when the record it addresses is allocated.
    job = """struct Job: result uint
struct Ticket: box *byte, result *uint
ticket(flag bool) Ticket uses alloc:
 j=trust { alloc(Job.size) as *Job }
 j.result=7
"""
    ticket = " Ticket{box=trust { j as *byte } result=&j.result}\n"
    yield "heap_field", job + ticket, []
    yield "heap_slot", job.replace("result *uint", "result **Job") + ticket.replace("&j.result", "&j"), [
        ("E122", (3, 1), (6, 41), (3, 1))]
    yield "heap_rebound", job + " tmp Job\n if flag: j=&tmp\n" + ticket, [
        ("E122", (3, 1), (7, 13), (3, 1))]
    yield "heap_mutated", job + " field=&j.result\n j.result=8\n" + ticket.replace("&j.result", "field"), [
        ("E130", (8, 41), (6, 8), (7, 2)), ("E130", (3, 1), (6, 8), (7, 2)), ("E122", (3, 1), (6, 8), (3, 1))]

    # The result slot can hold a pointer. Only the untouched slot has no payload.
    slot = """import std/mem
struct Job: result mem.Uninit<*uint>
struct Ticket: box *byte, result *mem.Uninit<*uint>
ticket() Ticket uses alloc:
 j=trust { alloc(Job.size) as *Job }
"""
    yield "heap_uninit", slot + ticket, []
    yield "heap_written", slot + " x=7\n j.result.write(&x)\n" + ticket, [
        ("E122", (4, 1), (8, 41), (4, 1))]

    header = """struct R: n uint
R.close(): _=n
struct Pair: left,right R
struct Holder: slot *R
"""
    yield "optional_pointer", """struct Box: data byte[1]
text(b *Box) []byte { b.data[0]='x'; b.data[..] }
f(p ?*Box) uint: if b=p: text(b).len else: 0
""", []

    # Taking a field address and reading a stored pointer must select the same owner.
    for field in ("left", "right"):
        expected = [("E123", (line, 4), None, (line - 1, 2)) for line in (9, 14)] if field == "left" else []
        yield "project_" + field, header + f"""project(o *Pair):
 q=o; p=&q
 h=Holder{{&(*p).left}}
 h.slot.close()
 _=o.{field}.n
read(o *Pair):
 h=Holder{{&o.left}}; q=&h; p=&q
 other=Holder{{(*p).slot}}
 other.slot.close()
 _=o.{field}.n
""", expected

    # A taken value keeps its own loan when the slot is reused with a different backing.
    uninit_payload = """import std/mem
struct Owner: p *byte
Owner.close() uses alloc: trust { free(p) }
Owner.view() const *byte: p
new() Owner uses alloc mem:
 p=trust { alloc(1) }
 *p=7
 Owner{p}
struct Payload: owner Owner, saved const *byte
Payload.close() uses alloc: owner.close()
"""
    for slot, record in (("slot", False), ("s.first", True)):
        source = uninit_payload + ("struct Slots: first,second mem.Uninit<Payload>\n" if record else "")
        source += "main() byte uses alloc mem:\n b=new()\n spare=new()\n"
        source += (" s=Slots{mem.uninit<Payload>(),mem.uninit<Payload>()}\n" if record
                   else " slot=mem.uninit<Payload>()\n")
        write = f" {slot}.write(Payload{{owner=new(), saved=b.view()}})\n"
        source += write + f" use out={slot}.take()\n"
        line = len(source.splitlines())
        case = "uninit_field" if record else "uninit_local"
        yield case + "_stale", source + " b.close()\n *out.saved\n", [
            ("E130", (line + 2, 3), (line - 1, write.index("b.view()") + 1), (line + 1, 2))]
        rewrite = write.replace("b.view()", "spare.view()") + f" use second={slot}.take()\n"
        yield case + "_rewrite", source + rewrite + " spare.close()\n *out.saved\n", []

    # Returned bytes follow each possible record, including a constructor with no field loans.
    row = """import std/str
struct Row: first,other str
Row.get() str: first
wrap(p *Row) str: p.get()
make(s str) Row: Row{first=s}
f(flag bool) uint uses alloc:
 a=str.buf_from("x")
 b=str.buf_from("y")
"""
    pair = "x=Row{first=a.as_str() other=b.as_str()}"
    choice = "x=Row{first=a.as_str()}; y=Row{first=b.as_str()}"
    for name, source, mutate, binding in (
        ("selected", pair, "a", 14), ("sibling", pair, "b", 0),
        ("literal", 'x=Row{first="x" other=b.as_str()}', "b", 0),
        ("constructor", "s=a.as_str(); x=make(s); x.other=s", "a", 4),
        ("either_a", choice, "a", 14), ("either_b", choice, "b", 39),
    ):
        choose = "; if flag: p=&y" if source == choice else ""
        expected = [("E130", (13, 2), (9, binding), (12, 2))] if binding else []
        yield "returned_string_" + name, row + f""" {source}
 p=&x{choose}
 v=wrap(p)
 {mutate}.clear()
 v.len
""", expected

    # The address refers to the pointer slot. Replacing it must leave the old pointee live.
    yield "replace_field", header + """run(o,m *Pair):
 h=Holder{&o.left}; q=&h; p=&q
 addr=&(*p).slot
 *addr=&m.right
 h.slot.close()
 _=o.left.n
 _=m.right.n
""", [("E123", (11, 4), None, (9, 2))]
    # Moving the payload does not borrow the slot if the payload is Send.
    uninit_pointer_take_result = """import std/mem
import std/str
struct Ticket<T>: slot *mem.Uninit<T>
Ticket.take(replacement *mem.Uninit<T>) T uses mem:
 out=slot.take()
 slot=replacement
 out
f(ticket *Ticket<{ty}>, replacement *mem.Uninit<{ty}>) {ty} uses mem: ticket.take(replacement)
"""
    for ty, sites in (("str.Buf", []), ("*byte", [
        ("E130", (7, 2), (5, 6), (6, 2)), ("E130", (4, 1), (5, 6), (6, 2))
    ])):
        name = "owned" if ty == "str.Buf" else "borrowed"
        yield "uninit_pointer_take_" + name, uninit_pointer_take_result.format(ty=ty), sites

    # Loading the pointer first makes the field address independent of a later slot rebind.
    yield "replace_prefix", header + """run(o,m *Pair):
 q=o; p=&q
 h=Holder{&(*p).left}
 q=m
 h.slot.close()
 _=m.left.n
 _=o.left.n
""", [("E123", (11, 4), None, (9, 2))]
    yield "stale_prefix", """struct P: a,b uint
run(o,m *P):
 q=o; p=&q
 q=m
 _=&(*p).a
""", [("E130", (5, 7), (3, 9), (4, 2))]

    for root in "om":
        for field in "ab":
            expected = [("E130", (7, 5), (5, 4), (6, 2))] if field == "a" else []
            yield "branch_" + root + field, f"""struct P: a,b uint
run(o,m *P,c bool):
 q=o; r=m; p=&q
 if c: p=&r
 h=&(*p).a
 {root}.{field}=7
 _=*h
""", expected

    # Entry writes preserve the table pointer. Loans of the entry and later table replacements still matter.
    for name, init, after, read, expected in (
        ("cast", "e=ents as *uint", "", "e[(i<<2)+3]=7", []),
        ("typed", "e=ents", "", "e[i].hash=7", []),
        ("entry", "e=ents as *uint; loan=&ents[i]", "", "_=e[0]; _=loan.key", [("E130", (6, 12), (4, 24), (5, 2))]),
        ("payload", "e=ents[i].key", "", "_=e.len", [("E130", (6, 4), (4, 4), (5, 2))]),
        ("join", "e=ents; if b: e=&ents[i]", "", "_=e.key", [("E130", (6, 4), (4, 18), (5, 2))]),
        ("replace", "e=ents as *uint", "; ents=other", "_=e[0]", [("E130", (6, 4), (4, 4), (5, 17))]),
    ):
        yield "indexed_" + name, f"""struct Slot: key str, value,hash uint
struct Table: ents *Slot
Table.fill(i uint,k str,other *Slot,b bool) uses mem:
 {init}
 ents[i].key=k{after}
 {read}
""", expected


def check_prefixes(binaries, directory):
    from cases import Case
    from safety_cfg_cutover import GateError
    from test_scfg_invocation_loans import inspect

    total = failures = 0
    for name, source, expected in prefix_cases():
        total += 1
        case = Case(name, "temporal", "check", "err:" + expected[0][0] if expected else "pass", source)
        (Path(directory) / case.src_rel).write_text(source)
        try:
            reports = [inspect(binary, directory, case) for binary in binaries]
            for sites, _, _ in reports:
                if sites != expected:
                    raise GateError(f"got {sites} expected {expected}")
            if reports[0][1] != reports[1][1]:
                raise GateError("paired diagnostic mismatch")
        except GateError as error:
            print("FAIL", name, error)
            failures += 1
    return total, failures


def shadow(binary, path, stale):
    result = subprocess.run([binary, "check", "--json", "--safety-cfg-shadow", path],
                            cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                            timeout=30, text=True, capture_output=True)
    assert result.returncode in (0, 1), (binary, result.stderr)
    data = json.loads(result.stdout)
    assert data["ok"] == (result.returncode == 0)
    assert data["ok"] or (stale and {d["code"] for d in data["errors"]} == {"E130"}), data
    report = data["safety_cfg_shadow"]
    assert report["fns_solved"] and not report["fns_widened"], report
    return report


def invalid_reads():
    # A second report on x can hide the real loan through q on the same line.
    for action, expr, expected in (
        ("consume(x)", "x.n", [("E123", 4, 0)]),
        ("x.close()", "x.n", [("E123", 4, 0)]),
        ("x.close()", "x.n+q.n", [("E123", 4, 0), ("E130", 8, 6)]),
        ("if b: consume(x)", "x.n+q.n", [("E123", 4, 0), ("E130", 8, 6)]),
        ("consume(x)", "x.child.n+q.child.n", [("E123", 4, 0), ("E130", 14, 6)]),
        ("trust { consume(x) }", "q.n+x.n", [("E130", 4, 6), ("E123", 8, 0)]),
    ):
        yield f"""struct Inner: n uint
struct Leaf: n uint, child Inner
Leaf.close(): _=n
consume(v Leaf): _=&v
f(x Leaf,b bool):
 q=&x
 {action}
 _={expr}
""", expected

    for body, expected in (
        ("x.close(); y.close()", [("E123", 2, 0), ("E123", 13, 0)]),
        ("_=x.n+y.n", [("E123", 4, 0), ("E123", 8, 0)]),
        ("_=q.n; x.close()", [("E130", 4, 6), ("E123", 9, 0)]),
        ("x.close(); _=q.n", [("E123", 2, 0), ("E130", 15, 6)]),
    ):
        yield f"""struct Inner: n uint
struct Leaf: n uint, child Inner
Leaf.close(): _=n
consume(v Leaf): _=&v
f(x,y Leaf):
 q=&x
 x.close(); y.close()
 {body}
""", expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_loans_", dir=ROOT / "target") as directory:
        total, failures = check_prefixes(binaries, directory)
        for name, stale, source in cases():
            total += 1
            path = Path(directory) / f"{name}.qq"
            path.write_text(source)
            try:
                reports = [shadow(binary, path.relative_to(ROOT), stale) for binary in binaries]
                compare(*reports)
                sites = [(f["code"], f["primary"]["line"], f["invalidation"]["line"])
                         for f in reports[0]["findings"]]
                line = len(source.splitlines())
                expected = [("E130", line, line - 1)] if stale else []
                assert sites == expected, (sites, expected)
            except AssertionError as error:
                print("FAIL", name, error)
                failures += 1
        path = Path(directory) / "read.qq"
        for source, expected in invalid_reads():
            total += 1
            path.write_text(source)
            try:
                reports = [run(binary, path.relative_to(ROOT), False)[0] for binary in binaries]
                compare(*reports)
                report = reports[0]
                assert report["fns_solved"] and not report["fns_widened"]
                sites = [(f["code"], f["primary"]["col"], f["origin"]["line"])
                         for f in report["findings"]]
                assert sites == expected, (sites, expected)
                assert all(f["primary"]["line"] == 8 and f["invalidation"]["line"] == 7
                           for f in report["findings"])
            except AssertionError as error:
                print("FAIL", source, error)
                failures += 1
    print(f"Projection loans {total - failures}/{total} paired cases passed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
