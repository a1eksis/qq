#!/usr/bin/env python3
"""Check scalar field writes, their selected loans and sibling reads in both Safety CFG modes."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_cutover import check_report, signature
from safety_cfg_parity import ROOT, compare


CONVERGENCE_ONLY = object()
OWNER = """struct Owner: n,spare uint
Owner.view() *uint: &n
Owner.peek() *uint: &spare
Owner.close(): n=0
"""


def cases():
    yield "comparison", """struct Buf: data byte[1]
fill(c byte,b *Buf) str:
 b.data[0]=c
 b.data[..] as str
run():
 b Buf
 assert(fill('a',&b)=="a"&&fill('b',&b)=="b")
""", None
    start = OWNER + "f() uint:\n o=Owner{7,1}\n v=o.view()\n"
    for name, target in (("direct", "o"), ("auto", "p"), ("explicit", "(*p)")):
        base = start + ("" if target == "o" else " p=&o\n")
        for action, value in (("set", "n=4"), ("add", "n+=1"), ("inc", "n++"),
                              ("sibling", "spare=4"), ("dec", "spare--")):
            yield f"{name}_{action}", base + f" {target}.{value}\n *v\n", "v=o.view()" if value.startswith("n") else None
    for name, base, target in (
        ("nested", OWNER + "struct Pair: inner Owner\nf() uint:\n r=Pair{Owner{7,1}}\n v=r.inner.view()\n", "r.inner"),
        ("double", start + " p=&o\n q=&p\n", "(*q)"),
        ("slot_chain", start.replace("f()", "struct Slot: entry *Owner\nf()") + " h=Slot{&o}\n q=&h\n", "q.entry"),
        ("incoming", OWNER + "f(o *Owner) uint:\n v=o.view()\n", "o"),
        ("rebound", start.replace("f()", "f(p *Owner)") + " p=&o\n", "(*p)"),
        ("receiver", OWNER + "Owner.run() uint:\n v=self.view()\n", "self"),
        ("joined", start.replace("f()", "f(b bool)") + " r=Owner{5,2}\n p=&r\n if b: p=&o\n", "p"),
    ):
        yield name, base + f" {target}.n++\n *v\n", "v="
        yield name + "_sibling", base + f" {target}.spare=4\n *v\n", None
    # A fresh pointer can cross a return or an out-parameter without its original address flag.
    head = """struct Inner: n,spare uint
struct Outer: a,b Inner
first(o *Outer) *Inner: &o.a
pass(x *Inner) *Inner: x
struct Box: p *Inner
set(x *Box,y *Inner): x.p=y
f(o Outer) uint:
"""
    for name, setup in (("pass", "p=pass(&o.a)"), ("return", "p=first(&o)"),
                        ("stored", "box=Box{&o.b}\n set(&box,&o.a)\n p=box.p")):
        for field in ("a.n", "a.spare", "b.n"):
            source = head + f" {setup}\n v=&p.n\n o.{field}++\n *v\n"
            yield f"{name}_{field}", source, "v=&p.n" if field == "a.n" else None
    # A receiver below a pointer field uses the remaining suffix of that field path.
    head = """struct Cell: n,spare uint
Cell.view() *uint: &n
Cell.bump(): n++
struct Inner: a,b Cell
struct Outer: x,y Inner
struct Box: p,q *Inner
f(o Outer) uint:
 box=Box{&o.x,&o.y}
"""
    for name, setup, key in (("field", "", "box.p.a"), ("alias", " z=&box\n", "z.p.a")):
        for field in ("x.a.n", "x.a.spare", "x.b.n", "y.a.n"):
            base = head + setup
            origin = "v=" if field == "x.a.n" else None
            yield f"{name}_view_{field}", base + f" v={key}.view()\n o.{field}++\n *v\n", origin
            yield f"{name}_call_{field}", base + f" v=&o.{field}\n {key}.bump()\n *v\n", origin
    # Both sides of a pointer join remain selectable, even beyond the exact field range.
    pad = ",".join(f"p{i}" for i in range(31))
    head = f"""struct Cell: n,spare uint
Cell.view() *uint: &n
Cell.bump(): n++
struct Wide: {pad} uint,cell Cell
"""
    for ty, path in (("Cell", ""), ("Wide", ".cell")):
        base = head + f"""f(a,b,d {ty},choose,write bool) uint:
 p=&a
 if choose: p=&b
 v=p{path}.view()
"""
        for owner in "abd":
            source = base + f" if write: {owner}{path}.bump()\n *v\n"
            yield f"choice_{ty}_{owner}", source, "v=" if owner != "d" else None
    # A stale path through the wide sink must reach a fixed point. Its overlap is conservative.
    yield "wide_loop", f"""struct Sink: text str
Sink.put(s str): text=s
struct R: input str,{pad} uint,sink Sink
f(r *R,n uint):
 for i..n:
  item=r.input
  r.sink.put(item)
""", CONVERGENCE_ONLY
    # The pointer for an indexed borrow is evaluated before the conditional index.
    for name, setup in (("value", "f(c Cell,b bool) uint:\n p=&c"),
                        ("local", "f(b bool) uint:\n c=Cell{}\n p=&c"),
                        ("param", "f(c *Cell,b bool) uint:\n p=c")):
        base = f"struct Cell: left,right uint[2]\n{setup}\n"
        for field in ("left", "right"):
            source = base + f" v=&p.left[if b: 0 else: 1]\n c.{field}=[3,4]\n *v\n"
            yield f"index_{name}_{field}", source, "v=" if field == "left" else None
    # Installing a pair of views cannot make one payload a destination for the other.
    head = """struct Pair: left []uint,right []uint
struct Holder: p Pair[1]
save(x *Holder,y Pair): x.p[0]=y
relay(x *Holder,y Pair): save(x,y)
f() uint:
 a=[1,2]
 b=[3,4]
 x Holder
"""
    for helper in ("save", "relay"):
        base = head + f" {helper}(&x,Pair{{a[:],b[:]}})\n b=[5,6]\n"
        yield helper + "_source", base + " a[0]\n", None
        yield helper + "_destination", base + " x.p[0].right[0]\n", "b[:]"
    # An explicit reborrow follows the current pointee. Replacing its slot later leaves it live.
    head = """struct Holder: p,q *uint
replace(h *Holder,p *uint): h.p=p
f(c bool) uint:
 a=1
 b=2
 d=3
 h=Holder{&a,&d}
"""
    for name, setup, ref, selected in (
        ("replaced", "replace(&h,&b)", "h.p", "b"),
        ("choice", "if c: h.p=&b", "h.p", "ab"),
        ("projected", "i=&h", "(*i).p", "a"),
        ("bound", "with &h", "p", "a"),
        ("chain", "i=&h.p", "*i", "a"),
    ):
        base = head + f" {setup}\n v=&*{ref}\n"
        for owner in "abd":
            yield f"reborrow_{name}_{owner}", base + f" {owner}++\n *v\n", "v=" if owner in selected else None
    yield "replace_after_loan", head + " v=&*h.p\n h.p=&b\n *v\n", None
    # A stale store on the old owner must not mask a fresh store through the replacement.
    base = """struct Item: data []uint
struct Slot: vals Item[1]
struct Holder: p *Slot
put(p *Slot,s []uint): p.vals[0].data=s
f() uint:
 old Slot
 fresh Slot
 h=Holder{&old}
 x=[1,2]
 y=[3,4]
 put(h.p,x[:])
 x=[5,6]
 h.p=&fresh
 q=&*h.p
 put(q,y[:])
"""
    read = " fresh.vals[0].data[0]\n"
    yield "fresh_store", base + read, None
    yield "fresh_invalidation", base + " y=[7,8]\n" + read, "y[:]"
    yield "implicit", OWNER + "Owner.run() uint:\n v=self.view()\n n++\n *v\n", "v="
    yield "bound", start + " with &o\n n++\n *v\n", "v="
    # Reading a pointer used for the write is valid. Other field loans still observe the change.
    base = start + " w=o.peek()\n p=&o.n\n"
    yield "slot", base + " *p+=1\n *v\n", "v="
    yield "slot_survives", base + " *p=4\n *p+*w\n", None
    yield "two_views", base + " o.n=4\n *w\n", None
    yield "address", start + " p=&o\n w=&o.n\n p.n++\n *w\n", "w="
    yield "read", start + " p=&o\n _=p.n\n *v\n", None
    yield "fresh", start + " o.n++\n v=o.view()\n *v\n", None
    yield "plain", start.replace("Owner.close(): n=0\n", "") + " p=&o\n p.n++\n *v\n", "v="


def run(binary, path, mode):
    proc = subprocess.run([binary, "check", "--json", f"--safety-cfg-{mode}", path.name],
                          cwd=path.parent, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                          capture_output=True, text=True, timeout=30)
    data = json.loads(proc.stdout)
    assert proc.returncode in (0, 1) and data["ok"] == (proc.returncode == 0), data
    return data, proc.returncode


def sites(path, rows, keys):
    result = []
    for row in rows:
        spans = [row if key is None else row[key] for key in keys]
        assert all((path.parent / s["file"]).resolve() == path for s in spans), spans
        result.append((row["code"], *((s["line"], s["col"]) for s in spans)))
    return sorted(result)


def inspect(binary, path):
    shadow, _ = run(binary, path, "shadow")
    # The ordinary checker may invalidate a sibling. All fixtures are import-free.
    assert all(e["code"] in ("E130", "E132") and (path.parent / e["file"]).resolve() == path
               for e in shadow.get("errors", ())), shadow
    report = shadow["safety_cfg_shadow"]
    assert report["fns_solved"] and not report["fns_widened"] and not report["globals_widened"], report
    data, status = run(binary, path, "cutover")
    rows = check_report(data, status, require_solver_work=True)
    marker = data["safety_cfg_cutover"]
    assert marker["frontend_ok"] and marker["fns_checked"], marker
    assert marker.get("globals_checked", 0) == report["globals_solved"] == 0, marker
    assert all(row["level"] == "error" for row in rows), rows
    actual = sites(path, report["findings"], ("primary", "origin", "invalidation"))
    cutover = sites(path, rows, (None, "binding", "mutation"))
    assert actual == cutover, (binary, actual, cutover)
    return report, signature(rows, path.parent), actual


def check_case(binaries, path, source, origin):
    path.write_text(source)
    left, right = (inspect(binary, path) for binary in binaries)
    compare(left[0], right[0])
    assert left[1] == right[1], (left[1], right[1])
    if origin is CONVERGENCE_ONLY:
        return
    last = len(source.splitlines())
    expected = []
    if origin:
        first = next(i for i, line in enumerate(source.splitlines(), 1) if origin in line)
        expected = [("E130", last, first, last - 1)]
    lines = [(code, primary[0], binding[0], mutation[0]) for code, primary, binding, mutation in left[2]]
    assert lines == expected, (lines, expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    total = failures = 0
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_scalar_", dir=ROOT / "target") as folder:
        for name, source, origin in cases():
            total += 1
            try:
                check_case(binaries, Path(folder) / f"{name}.qq", source, origin)
            except AssertionError as error:
                print("FAIL", name, error)
                failures += 1
    print(f"{total - failures}/{total} paired scalar field cases passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
