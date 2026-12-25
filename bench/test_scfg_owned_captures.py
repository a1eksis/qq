#!/usr/bin/env python3
"""Verify owned closure capture types at construction, before any erasure."""
import argparse
from collections import Counter
from pathlib import Path
import re
import tempfile

from cases import Case
from cases.owned_fn import CASES as MATRIX
from safety_cfg_cutover import invoke
from safety_cfg_parity import ROOT, compare, run

CAPTURE = ("E122", "owned closure cannot capture borrowed or arena-backed value")
OWNER = 'struct Owner: s str\nOwner.close(): s=""\nbad(o Owner):\n'
NESTED = "enum E: S(%s), Empty\nstruct H: e ?E[2]\ncheck(v H):\n f=move || { _=&v }\n"


def cases():
    for case in MATRIX:
        if case.name in ("owned_fn_capture_view", "owned_fn_capture_uninit"):
            yield case.name, case.code, CAPTURE
    yield "scoped", "bad(g Fn() uint):\n f=move || { g() }\n", CAPTURE
    yield "slice", "bad(p []uint):\n f=move || { p.len }\n", CAPTURE
    yield "inline", ("bad(s str) uint uses alloc: take(move || { s.len })\n"
                     "take(f OwnedFn() uint) uint uses alloc: f()\n"), CAPTURE
    yield "several_fields", ("bad(x,y str) uses alloc:\n"
                             " z=0\n f OwnedFn() uint=move || { z+x.len+y.len }\n"), CAPTURE
    yield "two_sites", "bad(s,x str):\n f=move || { s.len }; g=move || { x.len }\n", CAPTURE
    yield "trusted", "bad(s str) uses mem:\n trust:\n  f=move || { s.len }\n", CAPTURE
    yield "nested_view", NESTED % "str", CAPTURE
    yield "nested_value", NESTED % "uint", None
    yield "user_vec", "struct Vec<T>: ptr *T, len uint\nbad(v Vec<uint>):\n f=move || { v.len }\n", CAPTURE
    yield "owner_view", OWNER + " f=move || { o.s.len }\n", CAPTURE
    yield "owner_moved", OWNER + " w=o\n f=move || { o.s.len }\n", ("E123", "use of moved owning value 'o'")
    yield "owner_closed", OWNER + " o.close()\n f=move || { o.s.len }\n", ("E123", "use of closed/freed variable 'o'")
    yield "stale", "bad(x uint):\n p=&x\n x+=1\n f=move || { *p }\n", (
        "E130", "use of view invalidated by owner mutation")
    yield "function", "add(x uint) uint: x+1\nok():\n g=add\n f=move || { g(1) }\n _=f()\n", None
    yield "concrete", "wrap(x uint) (OwnedFn() uint) uses alloc:\n f=move || { x }\n move || { f() }\n", None
    yield "erased", ("struct Wrapper: job OwnedFn() uses state\n"
                     "wrap(w Wrapper) (OwnedFn() uses alloc state) uses alloc:\n move || { w.job() }\n"), None
    yield "ordinary_record", "struct View: s str\nok(s str) View: View{s}\n", None


def check(binaries, folder, name, source, error):
    (folder / "main.qq").write_text(source)
    expected = Counter((*error, "main.qq", line, match.start() + 1)
                       for line, text in enumerate(source.splitlines(), 1)
                       for match in re.finditer(r"\bmove \|\|", text)) if error else Counter()
    case = Case(name, "temporal", "check", "err:" + error[0] if error else "pass", source)
    reports, markers = [], []
    for binary in binaries:
        report, _ = run(binary, "main.qq", error is None, cwd=folder)
        rows = report["findings"]
        actual = Counter((d["code"], d["msg"], d["primary"]["file"], d["primary"]["line"],
                          d["primary"]["col"]) for d in rows)
        assert actual == expected, (name, binary, actual, expected)
        if error == CAPTURE:
            assert all(d["fn_id"] != 0xffff_ffff and d["primary"] == d["origin"] == d["invalidation"]
                       for d in rows), (name, rows)
        rows, marker, rc = invoke(binary, case, "main.qq", folder, ROOT, (), 120, require_solver_work=True)
        direct = Counter((d["code"], d["msg"], d["file"], d["line"], d["col"]) for d in rows)
        assert marker["frontend_ok"] and rc == int(bool(error)) and direct == expected, (name, binary, rows, marker)
        reports.append(report)
        markers.append(marker)
    compare(*reports)
    assert markers[0] == markers[1], (name, markers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    selected = [case for case in cases() if args.filter in case[0]]
    if not selected:
        parser.error("no matching cases")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_owned_", dir=ROOT / "target") as folder:
        for case in selected:
            check(binaries, Path(folder), *case)
    print(f"Owned closure captures passed for {len(selected)} paired cases")


if __name__ == "__main__":
    main()
