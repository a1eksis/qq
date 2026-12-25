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


OWNER = """struct Owner: n,spare uint
Owner.view() *uint: &n
Owner.peek() *uint: &spare
Owner.close(): n=0
"""


def cases():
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
    yield "implicit", OWNER + "Owner.run() uint:\n v=self.view()\n n++\n *v\n", "v="
    yield "bound", start + " with o\n n++\n *v\n", "v="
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
