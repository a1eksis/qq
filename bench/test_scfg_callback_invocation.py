#!/usr/bin/env python3
"""Check indirect callback invocation effects in both SCFG implementations."""
from collections import Counter
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_cutover import ROOT, check_report


CASES = {
    "callback_stack_escape": ("""_run_cb(p *byte, f Fn(*byte)):
 f(p)

_make_ptr(out **byte):
 arr byte[64]
 arr[0] = 65
 _run_cb(&arr[0], |q| { *out = q })

main() uses io:
 dummy byte = 0
 p *byte = &dummy
 _make_ptr(&p)
 print_u(*p as uint)
""", [("E122", 7)]),
    "shared_lock_mutate_capture": ("""import std/par

main() uses alloc io sync:
 sl = par.shared_lock(77 as uint)
 dummy uint = 0
 escaped *uint = &dummy
 sl.mutate(|p| { escaped = p })
 sl.close()
 *escaped = 99
 print_u(*escaped)
""", [("E130", 7), ("E130", 9), ("E130", 10)]),
    "shared_lock_with_mut_capture": ("""import std/par

main() uses alloc io sync:
 sl = par.shared_lock(77 as uint)
 dummy uint = 0
 escaped *uint = &dummy
 _ = sl.with_mut(|p| { escaped = p; 0 as uint })
 sl.close()
 *escaped = 99
 print_u(*escaped)
""", [("E130", 7), ("E130", 9), ("E130", 10)]),
    "shared_lock_with_view_return": ("""import std/par
import std/str

main() uses alloc io sync:
 b=str.buf_from("x")
 sl=par.shared_lock(b)
 view=sl.with(|p| p.as_str())
 print_u(view.len)
""", [("E122", 7), ("E134", 7)]),
    "shared_lock_with_pointer_return": ("""import std/par

main() uses alloc io sync:
 sl=par.shared_lock(77 as uint)
 p=sl.with(|x| x)
 print_u(*p)
""", [("E122", 5), ("E134", 5)]),
    "shared_lock_with_mut_pointer_return": ("""import std/par

main() uses alloc io sync:
 sl=par.shared_lock(77 as uint)
 p=sl.with_mut(|x| x)
 print_u(*p)
""", [("E122", 5), ("E134", 5)]),
    "shared_lock_with_external_view_return": ("""import std/par
import std/str

main() uses alloc io sync:
 b=str.buf_from("outside")
 sl=par.shared_lock(77 as uint)
 view=sl.with(|p| b.as_str())
 print_u(view.len)
""", [("E134", 7)]),
    "shared_lock_with_scalar_return": ("""import std/par

main() uses alloc io sync:
 sl=par.shared_lock(77 as uint)
 value=sl.with(|x| *x)
 print_u(value)
""", []),
}


def check(binary: Path, path: Path) -> Counter:
    relative = path.relative_to(ROOT)
    process = subprocess.run(
        [str(binary), "check", "--json", "--safety-cfg-cutover", str(relative)],
        cwd=ROOT,
        env=dict(os.environ, QQ_STD=str(ROOT / "std")),
        capture_output=True,
        text=True,
        timeout=120,
    )
    data = json.loads(process.stdout)
    rows = check_report(data, process.returncode, require_solver_work=True)
    return Counter((row["code"], row["line"]) for row in rows if row["file"] == str(relative))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    failures = 0
    with tempfile.TemporaryDirectory(prefix="scfg_callback_", dir=ROOT / "target") as folder:
        for name, (source, expected) in CASES.items():
            path = Path(folder) / f"{name}.qq"
            path.write_text(source, encoding="utf-8")
            reports = [check(binary, path) for binary in binaries]
            matched = all(report == Counter(expected) for report in reports)
            matched &= reports[0] == reports[1]
            if not matched:
                failures += 1
                print("FAIL", name, "expected", sorted(expected), "got", [sorted(r.items()) for r in reports])
            else:
                print("PASS", name, "local", sorted(reports[0].items()))
    print(f"Callback invocation cutover passed {len(CASES) - failures}/{len(CASES)} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
