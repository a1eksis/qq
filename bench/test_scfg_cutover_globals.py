#!/usr/bin/env python3
"""Verify both cutover drivers visit global bodies and promote their diagnostics."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .safety_cfg_cutover import ROOT, GateError, check_report, global_coverage, signature
else:
    from safety_cfg_cutover import ROOT, GateError, check_report, global_coverage, signature


@dataclass(frozen=True)
class Probe:
    name: str
    source: str
    globals: int
    # Each finding records the primary, binding and mutation lines.
    errors: tuple[tuple[str, int, int | None, int | None], ...] = ()
    functions: int = 0
    imported: str = ""
    imported_globals: int = 0
    frontend_ok: bool = True


def cases():
    yield Probe("stack_slice", """mut G const []byte=if true {
 a byte[3]=[1,2,3]
 a[..]
} else {b byte[2]=[4,5]; b[..]}
""", 1, (("E122", 1, 3, 1),))
    pointer = "mut G ?const *Box=if true {b=Box{7}; &b} else {none}\n"
    yield Probe("imported_pointer", "import storage\nmut N uint\n", 2, (("E122", 2, 2, 2),),
                imported="struct Box: v uint\n" + pointer, imported_globals=1)
    yield Probe("import_only", "import storage\n", 1, imported="mut N uint\n", imported_globals=1)
    yield Probe("global_storage", "A byte[2]=[1,2]\nmut G const []byte=A\nmut N uint\n", 2)

    for target in ("a", "b"):
        source = """change(p *uint[2]): (*p)[0]=3
mut G=if true {
 a uint[2]=[1,2]; b uint[2]=[3,4]
 v=a[..]
 change(&TARGET)
 v[0]
} else {0}
"""
        errors = (("E130", 6, 4, 5),) if target == "a" else ()
        yield Probe("mutation_" + target, source.replace("TARGET", target), 1, errors, functions=1)

    # The thunk inherits both aliases from a global initializer.
    scoped = """struct R: n uint
R.close(): _=n
R.view() *uint: &n
R.change(): n=0
mut G=if true {
 x=R{1}
 y=R{2}
 p=&x
 q=&p
 v=OWNER.view()
 f=|| { (*q).change(); *v }
 f()
} else {0}
"""
    for owner in ("x", "y"):
        errors = (("E130", 11, 10, 11),) if owner == "x" else ()
        yield Probe("closure_" + owner, scoped.replace("OWNER", owner), 1, errors, functions=4)

    yield Probe("mixed", """struct R: n uint
R.close(): _=n
f() uint { r=R{1}; r.close(); r.n }
mut X=if true {r=R{1}; r.close(); r.n} else {0}
mut Y=if true {r=R{1}; r} else {R{2}}
""", 2, (("E123", 3, None, 3), ("E123", 4, None, 4)), functions=2)
    yield Probe("frontend", "mut G=missing\n", 0, (("E108", 1, None, None),), frontend_ok=False)

    # Alternate declaration order to require successive propagation sweeps.
    n = 150
    order = [i if i % 2 == 0 else 2 * n - i for i in range(n)]
    edges = dict(zip(order, order[1:]))
    calls = [f"f{i}(x *uint): " + (f"f{edges[i]}(x)" if i in edges else "*x=1") for i in sorted(order)]
    calls.append("mut G=if true {x=2; f0(&x); x} else {0}")
    yield Probe("summary_chain", "\n".join(calls) + "\n", 1, functions=n)

    # The shadow report samples at most 1024 findings. Cutover must emit every one.
    count = 1025
    source = "".join(f"mut G{i} ?*uint=if true {{x=1; &x}} else {{none}}\n" for i in range(count))
    yield Probe("uncapped", source, count, tuple(("E122", i, i, i) for i in range(1, count + 1)))


def run(binary, entry, mode):
    result = subprocess.run([binary, "check", "--json", mode, entry],
                            cwd=entry.parent, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                            capture_output=True, text=True, timeout=45)
    return result.returncode, json.loads(result.stdout)


def check(binary, entry, case):
    if case.name == "uncapped":
        status, shadow = run(binary, entry, "--safety-cfg-shadow")
        sample = shadow["safety_cfg_shadow"]
        legacy_codes = [row["code"] for row in shadow.get("errors", [])]
        if (status != 1 or shadow["ok"] or legacy_codes != ["E122"] * case.globals or sample["ok"]
                or not sample["findings_truncated"] or sample["findings_count"] != 1024
                or [row["code"] for row in sample["findings"]] != ["E122"] * 1024):
            raise GateError(f"unexpected shadow sample or frontend errors {shadow.get('errors', [])[:2]}")
    status, data = run(binary, entry, "--safety-cfg-cutover")
    report = data["safety_cfg_cutover"]
    if case.name == "summary_chain" and report.get("summaries_converged") is False:
        # A budget limit may reject this program, but must never certify it.
        errors = [(e["code"], e["msg"]) for e in data.get("errors", [])]
        if (status != 1 or data["ok"] or report["complete"] or report["legacy_safety_runs"]
                or errors != [("E122", "Safety CFG summaries did not converge")]):
            raise GateError(f"unexpected summary failure {report}")
        return report, errors
    rows = check_report(data, status)
    if report["frontend_ok"] != case.frontend_ok:
        raise GateError(f"unexpected frontend status {rows[:2]}")
    for group, count in (("fns", case.functions), ("globals", case.globals)):
        if report[f"{group}_eligible"] != count:
            raise GateError(f"expected {count} eligible {group}, got {report}")

    files = global_coverage(report, entry, entry.parent)
    expected_files = {entry.resolve(): case.globals - case.imported_globals} if case.frontend_ok else {}
    if case.imported:
        expected_files[entry.with_name("storage.qq").resolve()] = case.imported_globals
    if files != expected_files:
        raise GateError(f"expected global coverage {expected_files}, got {files}")

    source = "storage.qq" if case.imported else entry.name
    for row in rows:
        for site in (row, row.get("binding"), row.get("mutation")):
            if site and Path(site["file"]).name != source:
                raise GateError(f"expected location in {source}, got {site}")
    expected = Counter(case.errors)
    actual = Counter((row["code"], row["line"], row.get("binding", {}).get("line"),
                      row.get("mutation", {}).get("line")) for row in rows)
    if actual != expected:
        raise GateError(f"missing {list((expected - actual).items())[:2]}, extra {list((actual - expected).items())[:2]}")
    return report, signature(rows, entry.parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = (args.stage0.resolve(), args.selfhost.resolve())
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    failures = []
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_cutover_globals_", dir=ROOT / "target") as folder:
        for case in cases():
            directory = Path(folder) / case.name
            directory.mkdir()
            if case.imported:
                (directory / "storage.qq").write_text(case.imported)
            entry = directory / "main.qq"
            entry.write_text(case.source)
            try:
                first, second = (check(binary, entry, case) for binary in binaries)
                if first != second:
                    raise GateError("cutover reports or diagnostics differ between stages")
            except (GateError, OSError, ValueError, subprocess.TimeoutExpired) as error:
                failures.append(case.name)
                print("FAIL", case.name, error)
            else:
                print("PASS", case.name)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
