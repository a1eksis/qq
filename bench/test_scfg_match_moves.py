#!/usr/bin/env python3
"""Compare enum payload moves, arm cleanup and projected reads in both SCFG solvers."""
import argparse
import os
from pathlib import Path
import tempfile

from safety_cfg_parity import ROOT, compare, run

ENUM = """struct Leaf: n uint
Leaf.close(): _=n
enum E: One(Leaf), Both(Leaf,Leaf), Mix(uint,Leaf), Empty
"""


def cases():
    for name, pat, body, takes in (
        ("owner", "One(x)", "_=x.n", True),
        ("shadow", "One(e)", "_=e.n", True),
        ("later", "Mix(e,x)", "_=x.n", True),
        ("multiple", "Both(x,y)", "_=x.n+y.n", True),
        ("ignored_left", "Both(_,x)", "_=x.n", True),
        ("ignored_right", "Both(x,_)", "_=x.n", True),
        ("alternative", "One(x) | Both(_,x)", "_=x.n", True),
        ("ignored_only", "One(_)", "_=1", False),
        ("copy", "Mix(x,_)", "_=x", False),
        ("empty", "Empty", "_=0", False),
    ):
        arm = f"match e {{ {pat}: {body}, _: return }}"
        yield name, ENUM + f"f(e E):\n {arm}\n _=e\n", [("E123", 6, 0, 5)] if takes else []
        if takes and name in ("owner", "multiple", "alternative"):
            yield "borrow_" + name, ENUM + f"f(e *E):\n {arm}\n _=e\n", []

    yield "move_only", """import std/cell
enum E: One(cell.Cell<uint>), Empty
f(e E):
 match e { One(x): _=x, _: return }
 _=e
""", [("E123", 5, 0, 4)]
    yield "expression", ENUM + """f(e E):
 n=match e { One(x): x.n, _: 0 }
 _=n
 _=e
""", [("E123", 7, 0, 5)]
    yield "returned_arm", ENUM + """f(e E):
 match e { One(x): return, _: {} }
 _=e
""", []
    yield "replaced", ENUM + """f(e E):
 match e { One(x): _=x.n, _: return }
 e=E.Empty
 _=e
""", []
    yield "conditional_replace", ENUM + """f(e E,c bool):
 match e { One(x): _=x.n, _: return }
 if c: e=E.Empty
 _=e
""", [("E123", 7, 0, 5)]

    # Inspecting a variant leaves the enclosing owner intact. Extracting a move payload fails at the projection.
    for name, params, source in (("projected", "b Box", "b.e"), ("index", "b []E", "b[0]"),
                                 ("deref", "b *E", "*b"), ("cast", "b Box", "(b.e as E) as E")):
        for mode, pat in (("taken", "One(x)"), ("ignored", "One(_)"), ("copy", "Mix(x,_)")):
            yield f"{name}_{mode}", ENUM + f"""struct Box: e E, n uint
f({params}):
 match {source} {{ {pat}: _=1, _: return }}
 match {source} {{ Empty: return, _: return }}
""", [("E123", 6, 6, 6)] if mode == "taken" else []
    yield "cast_local", ENUM + """f(e E):
 match e as E { Empty: return, One(x): _=x.n, _: return }
 _=e
""", [("E123", 6, 0, 5)]
    yield "nested_borrow", ENUM + """enum Outer: Wrap(E), Empty
f(o const *Outer):
 match o { Wrap(e): match e { One(_): _=1, _: return }, _: return }
""", []
    # A partial match may bypass every arm. Exhaustive dispatch always reaches a body.
    for name, expr, live in (
        ("reinit", "match b { true: x=Leaf{1}, false: x=Leaf{2} }", True),
        ("partial", "match b { true: x=Leaf{1} }", False),
        ("variants", "match e { One(_) | Both(_,_): return, Mix(_,_): return, Empty: return }", True),
        ("optional", "match b { true: return, false: v=o else return }", False),
        ("result", "n=match b { true: { x=Leaf{1}; 1 }, false: { x=Leaf{2}; 2 } }", True),
        ("catch", "n=maybe(b) !bad: { x=Leaf{2}; 0 }", False),
    ):
        yield "dispatch_" + name, ENUM + f"""eat(x Leaf): _=x.n
maybe(ok bool) uint!bad {{ ok else bad; 3 }}
f(e E,b bool,o ?uint,x Leaf):
 eat(x)
 {expr}
 _=x
""", [] if live else [("E123", 9, 0, 7)]
    yield "temporary", ENUM + """make() E: E.Both(Leaf{1},Leaf{2})
f():
 match make():
  One(x) | Both(_,x): _=x.n
  _: return
""", []

    for name, pat, expr in (("one", "One(x)", "x.as_str()"),
                            ("multiple", "Both(x,y)", "y.as_str()"),
                            ("alternative", "One(x) | Both(_,x)", "x.as_str()"),
                            ("literal", "Both(_,x)", '"ok"')):
        yield "scope_" + name, f"""import std/str
enum E: One(str.Buf), Both(str.Buf,str.Buf), Empty
f(e E) byte uses alloc:
 s="abc"
 match e {{ {pat}: s={expr}, _: return 0 }}
 s[0]
""", [] if name == "literal" else [("E130", 6, 5, 5)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    failures = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_match_", dir=ROOT / "target") as folder:
        for name, code, expected in cases():
            total += 1
            path = Path(folder) / f"{name}.qq"
            path.write_text(code)
            try:
                reports = [run(b, path.relative_to(ROOT), not expected)[0] for b in binaries]
                compare(*reports)
                report = reports[0]
                assert report["fns_solved"] and not report["fns_widened"]
                sites = [(d["code"], d["primary"]["line"], d["origin"]["line"],
                          d["invalidation"]["line"]) for d in report["findings"]]
                assert sites == expected, (sites, expected)
            except AssertionError as error:
                print("FAIL", name, error)
                failures += 1
    print(f"Match moves passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
