#!/usr/bin/env python3
"""Check the storage reserved by an owned callback while evaluating its arguments."""
import argparse
from pathlib import Path
import tempfile

from cases import Case
from cases.owned_fn import CASES as MATRIX
from safety_cfg_cutover import check_expectation, invoke
from safety_cfg_parity import ROOT, run

MATRIX_SRC = {case.name: case.code for case in MATRIX}
HEAD = ("take(f OwnedFn(uint) uint) uint uses alloc: 1\n"
        "bad(b bool) uses alloc:\n f OwnedFn(uint) uint=move |x| { x }\n")
OTHER = " g OwnedFn(uint) uint=move |x| { x }\n"
JOB = "struct Job: f OwnedFn(uint) uint\neat(j Job) uint uses alloc: 1\n" + HEAD + " j=Job{f}\n p=&j\n"
PAIR = "struct Pair: left,right *OwnedFn(uint) uint\n" + HEAD + OTHER + " pair=Pair{&f,&g}\n"
ARRAY = ("take(a: [1]OwnedFn(uint) uint) uint uses alloc: 1\nbad() uses alloc:\n"
         " f OwnedFn(uint) uint=move |x| { x }\n a=[f]\n _=a[0](take(a))\n")
RETURNED = "ptr(a,b *OwnedFn(uint) uint) *OwnedFn(uint) uint: a\n" + HEAD + OTHER
CHOICE = ("ptr(b bool,x,y *OwnedFn(uint) uint) *OwnedFn(uint) uint: if b: x else: y\n" + HEAD + OTHER)
MESSAGE = "needed for a closure call"

# The location is the consuming operand, even when only one branch consumes the receiver.
CASES = (
    ("reserve_alias", MATRIX_SRC["owned_fn_reserve_alias"], ("E132", 5, 16)),
    ("reserve_index", MATRIX_SRC["owned_fn_reserve_index"], ("E132", 6, 17)),
    ("array", ARRAY, ("E132", 5, 14)),
    ("direct", HEAD + " _=f(take(f))\n", ("E132", 4, 11)),
    ("true_arm", HEAD + OTHER + " _=f(if b: take(f) else: take(g))\n", ("E132", 5, 17)),
    ("false_arm", HEAD + OTHER + " _=f(if b: take(g) else: take(f))\n", ("E132", 5, 31)),
    ("record_owner", JOB + " _=p.f(eat(j))\n", ("E132", 8, 12)),
    ("other_owner", JOB + OTHER + " _=p.f(take(g))\n", None),
    ("deep", HEAD.replace("uses alloc:\n", "uses alloc mem:\n") +
     " p=&f\n pp=&p\n ppp=&pp\n _=(*(*(*ppp)))(take(f))\n", ("E132", 7, 22)),
    ("returned", RETURNED + " _=(*ptr(&f,&g))(take(f))\n", ("E132", 6, 23)),
    ("returned_other", RETURNED + " _=(*ptr(&f,&g))(take(g))\n", None),
    ("choice_left", CHOICE + " _=(*ptr(b,&f,&g))(take(f))\n", ("E132", 6, 25)),
    ("choice_right", CHOICE + " _=(*ptr(b,&f,&g))(take(g))\n", ("E132", 6, 25)),
    ("branch", HEAD + OTHER + " _=(*(if b: &f else: &g))(take(g))\n", ("E132", 5, 32)),
    ("selected", PAIR + " _=(*pair.left)(take(f))\n", ("E132", 7, 22)),
    ("sibling", PAIR + " _=(*pair.left)(take(g))\n", None),
    ("alias_other", HEAD + OTHER + " p=&f\n _=(*p)(take(g))\n", None),
    ("two_sites", HEAD + OTHER + " _=f(take(f)); _=g(take(g))\n", [("E132", 5, 11), ("E132", 5, 25)]),
    ("prior_move", HEAD + " _=take(f)\n _=f(1)\n", ("E123", 5, 4)),
    ("prior_alias_move", HEAD + " p=&f\n _=take(f)\n _=(*p)(1)\n", ("E130", 6, 6)),
    ("zero_arguments", MATRIX_SRC["owned_fn_scalar_move"], ("E123", 5, 4)),
)


def check_case(binaries, folder, name, source, expected):
    (folder / "main.qq").write_text(source)
    sites = expected if isinstance(expected, list) else [expected] if expected else []
    code = sites[0][0] if sites else None
    detail = (MESSAGE,) if code == "E132" else ()
    case = Case(name, "temporal", "check", "err:" + code if code else "pass",
                source, must_contain=detail)
    reports, markers = [], []
    for binary in binaries:
        # The ordinary checker conservatively combines pointer fields in the same record.
        report, _ = run(binary, "main.qq", expected is None and name != "sibling", cwd=folder)
        actual = [(d["code"], d["primary"]["line"], d["primary"]["col"]) for d in report["findings"]]
        assert actual == sites, (name, binary, actual, expected)
        # Generated adapters can occupy different function slots. Match the three source locations.
        findings = [(d["code"], d["msg"], d["primary"], d["origin"], d["invalidation"])
                    for d in report["findings"]]
        if detail:
            assert all(MESSAGE in row[1] and row[2] == row[4] for row in findings), (name, findings)
        reports.append(findings)
        # The matrix gate checks the entire std dependency set for the vector fixture.
        if name == "reserve_index":
            continue
        rows, marker, rc = invoke(binary, case, "main.qq", folder, ROOT, (), 120, require_solver_work=True)
        check_expectation(case, rows, rc)
        assert marker["frontend_ok"], (name, binary, marker)
        direct = [(d["code"], d["line"], d["col"]) for d in rows]
        assert direct == actual, (name, binary, direct, actual)
        markers.append(marker)
    assert reports[0] == reports[1], (name, reports)
    assert not markers or markers[0] == markers[1], (name, markers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    selected = [case for case in CASES if args.filter in case[0]]
    if not selected:
        parser.error("no matching cases")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_erased_calls_", dir=ROOT / "target") as tmp:
        for case in selected:
            check_case(binaries, Path(tmp), *case)
    print(f"Owned callback reservations passed for {len(selected)} paired cases")


if __name__ == "__main__":
    main()
