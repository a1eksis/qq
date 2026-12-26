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
VIEW_MESSAGE = "use of view invalidated by owner mutation"
ITERATION_MESSAGE = "iteration uses a view invalidated by owner mutation"
# Each row gives the read, view origin, mutation and whether the read advances the cursor.
ITERATION_SITES = {
    "slice_iter_table": [((1, 17), (1, 26), (1, 29), True)],
    "w127_iter_continue": [((6, 2), (6, 2), (6, 22), True)],
    "iteration_reserve_backing": [
        ((7, 2), (6, 9), (8, 3), True),
        ((9, 5), (6, 9), (8, 3), False),
    ],
}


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
    fixtures = {c.name: c for c in build_cases()}
    owner = fixtures["iteration_indexed_owner"]
    yield owner.name, owner.code, []
    for name, sites in ITERATION_SITES.items():
        yield name, fixtures[name].code, [("E130", *primary, VIEW_MESSAGE) for primary, _, _, _ in sites]
    alias = ITEM + """f():
 owner=Item{1}
 p=&owner
 for i..2:
  q Item
  _=p.n
  p=&q
"""
    yield "prior_open", alias, []
    yield "prior_close", alias + "  q.close()\n", [("E130", 8, 5, VIEW_MESSAGE)]


def position(row):
    return row["line"], row["col"]


def check(binary, path, expected):
    report, _ = run(binary, path.relative_to(ROOT), not expected)
    assert report["fns_solved"] and not report["fns_widened"]
    shadow = [(d["code"], d["primary"]["line"], d["primary"]["col"], d["msg"])
              for d in report["findings"]]
    assert sorted(shadow) == expected, (shadow, expected)
    sites = ITERATION_SITES.get(path.stem, [])
    locations = [entry[:3] for entry in sites]
    if sites:
        actual = [tuple(position(d[k]) for k in ("primary", "origin", "invalidation")) for d in report["findings"]]
        assert actual == locations, (actual, locations)
    proc = subprocess.run([binary, "check", "--json", "--safety-cfg-cutover", path],
                          cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                          capture_output=True, text=True, timeout=60)
    rows = check_report(json.loads(proc.stdout), proc.returncode, require_solver_work=True)
    # The full mode includes imported modules. Check every finding in the fixture.
    local_rows = [r for r in rows if Path(r["file"]).name == path.name]
    if sites:
        actual = [(position(r), position(r["binding"]), position(r["mutation"])) for r in local_rows]
        assert actual == locations, (actual, locations)
        iterations = {primary for primary, _, _, advances in sites if advances}
        expected = [(code, line, col, ITERATION_MESSAGE if (line, col) in iterations else message)
                    for code, line, col, message in expected]
    local = [(r["code"], *position(r), r["msg"]) for r in local_rows]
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
