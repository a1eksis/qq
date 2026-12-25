#!/usr/bin/env python3
"""Check by-value iteration and owner lifetimes across repeated loop entries."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from cases import build_cases
from safety_cfg_cutover import check_report
from safety_cfg_parity import ROOT, compare, run

ITEM = """struct Item: n uint
Item.close(): _=n
"""
MESSAGE = ("cannot move owning element out of iterator in 'for' "
           "(use '.iter_ref()' to borrow, '.into_iter()' to consume, or index with '&')")


def by_value():
    for name, ty, body, sites in (
        ("repeat", "Item[2]", "for x in a: _=x.n", [(4, 2)]),
        ("first", "[]Item", "for x in a: return", [(4, 2)]),
        ("ignored", "const []Item", "for _ in a: break", [(4, 2)]),
        ("filtered", "Item[2]", "for i,x in a if i>0: break", [(4, 2)]),
        ("trusted", "Item[2]", "trust { for x in a: break }", [(4, 10)]),
        ("successive", "Item[2]", "for x in a: break\n for x in a: return", [(4, 2), (5, 2)]),
        ("unreachable", "Item[2]", "return\n for x in a: break", []),
        ("copy", "uint[2]", "for x in a: _=x", []),
    ):
        yield name, ITEM + f"f(a {ty}):\n {body}\n", sites
    vector = "import std/vec\n" + ITEM + "f(v *vec.Vec<Item>) uses alloc:\n"
    yield "pointer", vector + " for x in v: break\n", [(5, 2)]
    yield "borrowed", vector + " for x in v.iter_ref(): _=x.n\n", []


def cases():
    for name, source, sites in by_value():
        yield name, source, [("E123", line, col, MESSAGE) for line, col in sites]
    owner = next(c for c in build_cases() if c.name == "iteration_indexed_owner")
    yield owner.name, owner.code, []
    alias = ITEM + """f():
 owner=Item{1}
 p=&owner
 for i..2:
  q Item
  _=p.n
  p=&q
"""
    yield "prior_open", alias, []
    yield "prior_close", alias + "  q.close()\n", [("E130", 8, 5, "use of view invalidated by owner mutation")]


def check(binary, path, expected):
    report, _ = run(binary, path.relative_to(ROOT), not expected)
    assert report["fns_solved"] and not report["fns_widened"]
    shadow = [(d["code"], d["primary"]["line"], d["primary"]["col"], d["msg"])
              for d in report["findings"]]
    assert sorted(shadow) == expected, (shadow, expected)
    proc = subprocess.run([binary, "check", "--json", "--safety-cfg-cutover", path],
                          cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                          capture_output=True, text=True, timeout=60)
    rows = check_report(json.loads(proc.stdout), proc.returncode, require_solver_work=True)
    # The full mode includes imported modules. Check every finding in the fixture.
    local = [(r["code"], r["line"], r["col"], r["msg"]) for r in rows if Path(r["file"]).name == path.name]
    assert sorted(local) == expected, (local, expected)
    return report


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
    with tempfile.TemporaryDirectory(prefix="scfg_iter_", dir=ROOT / "target") as folder:
        for name, source, expected in cases():
            total += 1
            path = Path(folder) / (name + ".qq")
            path.write_text(source)
            try:
                compare(*(check(binary, path, expected) for binary in binaries))
            except AssertionError as error:
                print("FAIL", name, error)
                failures += 1
    print(f"Iterator moves passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
