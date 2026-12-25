#!/usr/bin/env python3
"""Check the exact global places retained by returned views in both Safety CFG solvers."""
import argparse
from pathlib import Path
import tempfile

from cases import Case
from safety_cfg_cutover import GateError, ROOT, invoke


def sample(name, prefix, write, owner=None, call="pass()", read="*q", setup=""):
    source = prefix + f"run() uses state:\n{setup} q={call}; {write}\n _={read}\n"
    line = source.count("\n")
    expected = [] if owner is None else [
        ("E130", (line, 4 + read.index("q")), (line - 1, 4), (line - 1, 6 + len(call)),
         f"use of 'q' invalidated by mutation of '{owner}'")
    ]
    return name, source, expected


def cases():
    roots = "mut g=0\nmut h=1\n"
    direct = "pass() *uint uses state: &g\n"
    for helper in (False, True):
        write = "write()" if helper else "g+=1"
        prefix = roots + direct + ("write() uses state: g+=1\n" if helper else "")
        # A second address in the caller must have no bearing on an indirect borrow.
        for setup in ("", " p=&g\n"):
            yield sample(f"scalar_{helper}_{bool(setup)}", prefix, write, "g", setup=setup)

    for name, body, retained in (
        ("copy", "p=&g\n p", "g"),
        ("replace", "p=&g\n p=&h\n p", "h"),
        ("branch", "p=&g\n if b: p=&h\n p", "gh"),
        ("early_return", "if b: return &g\n &h", "gh"),
        ("choice", "if b: &h else: &g", "gh"),
    ):
        prefix = roots + "mut t=2\npass(b bool) *uint uses state:\n " + body + "\n"
        for key in "ght":
            yield sample(f"{name}_{key}", prefix, key + "+=1", key if key in retained else None, "pass(true)")

    # A getter's own write invalidates prior calls, leaving its new result valid.
    change = roots + "pass() *uint uses state:\n g+=1\n &g\n"
    yield sample("fresh", change, "h+=1")
    yield "previous", change + "run() uses state:\n old=pass()\n q=pass(); _=*old\n _=*q\n", [
        ("E130", (8, 15), (7, 6), (8, 4), "use of 'old' invalidated by mutation of 'g'"),
    ]
    chain = roots + """pass() *uint uses state: relay(inner())
relay(x *uint) *uint: x
inner() *uint uses state: &g
"""
    yield sample("chain", chain, "g+=1", "g")
    yield sample("chain_other", chain, "h+=1")

    record = """struct Leaf: n,m uint
struct Pair: a,b Leaf
mut x=Pair{Leaf{0,1},Leaf{2,3}}
mut y=Pair{Leaf{4,5},Leaf{6,7}}
base() *Pair uses state: &x
leaf(p *Pair) *Leaf: &p.a
Pair.focus() *Leaf: &a
"""
    for name, expr in (("direct", "&x.a.n"), ("local", "p=&x\n &p.a.n"), ("helper", "&base().a.n"),
                       ("argument", "&leaf(&x).n"), ("receiver", "&x.focus().n")):
        prefix = record + "pass() *uint uses state:\n " + expr + "\n"
        for path in ("x.a.n", "x.a.m", "x.b.n", "y.a.n"):
            yield sample(name + "_" + path, prefix, path + "+=1", "x" if path == "x.a.n" else None)

    high = "".join(f"mut x{i}={i}\n" for i in range(65)) + roots + direct
    yield sample("high", high, "g+=1", "g")
    yield sample("high_other", high, "h+=1")
    yield sample("high_writer", high + "write() uses state: g+=1\n", "write()", "g")
    yield sample("scalar_copy", roots + "pass() uint uses state: g\n", "g+=1", read="q")
    yield sample("slice", "mut g=[1,2]\npass() []uint uses state: g[..]\n", "g[0]=7", "g", read="q[0]")

    # Summarizing a recursive walk must stop extending a path when its field tag overflows.
    yield "recursive", """struct Link: next *Link, n uint
mut x=Link{trust {0 as *Link},1}
walk(n uint) *Link uses state:
 if n==0: return &x
 walk(n-1).next
""", []

    # Unrelated string reads must not become retained edges at every invocation.
    strings = "".join(f'mut s{i}="a"\n' for i in range(68)) + "pass() str uses state:\n"
    strings += "".join(f" _=s{i}.len\n" for i in range(68)) + " s65\n"
    yield sample("string", strings, 's65="b"', "s65", read="q.len")
    yield sample("other_string", strings, 's66="b"', read="q.len",
                 setup="".join(f" v{i}=pass()\n" for i in range(64)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    pair = args.stage0.resolve(), args.selfhost.resolve()
    if pair[0].samefile(pair[1]):
        parser.error("Stage 0 and selfhost must be distinct executables")

    def site(span):
        if span and span["file"] == "main.qq":
            return span["line"], span["col"]
        return None

    total = failures = 0
    with tempfile.TemporaryDirectory(prefix="scfg_return_globals_") as folder:
        for name, source, expected in cases():
            total += 1
            case = Case(name, "temporal", "check", "err:E130" if expected else "pass", source)
            (Path(folder) / case.src_rel).write_text(source, encoding="utf-8")
            try:
                reports = [invoke(b, case, case.src_rel, folder, ROOT, (), 120, require_solver_work=True) for b in pair]
                for binary, (rows, marker, status) in zip(pair, reports):
                    actual = [(r["code"], site(r), site(r.get("binding")), site(r.get("mutation")), r["msg"]) for r in rows]
                    if not marker["frontend_ok"] or status != int(bool(expected)) or actual != expected:
                        raise GateError(f"{binary.name} got {actual} expected {expected}")
            except GateError as error:
                print("FAIL", name, error)
                failures += 1
    print(f"Returned global views passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
