#!/usr/bin/env python3
"""Check E105 callback limits, effect origins and declaration fixes in both compilers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# The caller and the helper both permit sync. Only the callback excludes it.
LIMIT = """import std/par
run(f Fn() bool uses alloc) bool uses alloc sync: f()
probe(o *par.OneShot<uint>) bool uses alloc sync:
 run(|| o.send(1))
"""
WIDE = LIMIT.replace("uses alloc)", "uses alloc sync)")
# Cleanup adds io after the callback has flowed to two different bounds.
SHARED = """struct Receipt: n uint
Receipt.close() uses io: print_u(n)
left(f Fn() uint uses alloc sync) uint uses alloc sync: f()
right(f Fn() uint uses alloc state) uint uses alloc state: f()
probe(n uint) uint uses alloc io sync state:
 cb=|| {
  r=Receipt{n}
  n
 }
 left(cb)+right(cb)
"""


def run(driver, folder):
    def check(source, expected=None):
        (folder / "main.qq").write_text(source, encoding="utf-8")
        result = subprocess.run([driver, "check", "--json", "main.qq"], cwd=folder, text=True,
                                env={"QQ_STD": str(ROOT / "std"), "QQ_NO_CACHE": "1"},
                                capture_output=True, timeout=30)
        row = json.loads(result.stdout)
        errors = row.get("errors", [])
        assert result.returncode == len(errors) == int(expected is not None), (driver, row)
        assert row["ok"] == (expected is None), (driver, row)
        if expected is None:
            return
        error, = errors
        origin = error["origin"]
        detail = (error["line"], error["col"], error["msg"], origin["line"], origin["col"], origin["reason"])
        assert error["code"] == "E105" and detail == expected, (driver, error)
        assert error["file"] == origin["file"] == "main.qq", (driver, error)
        assert ("fix" in error) == error["msg"].startswith("function "), (driver, error)

    check(LIMIT, (4, 6, "closure performs undeclared effect(s): sync (callback permits only alloc)",
                  4, 9, "calling 'par.OneShot.send' requires sync"))
    check(WIDE)
    check(WIDE.replace(" sync:\n run", ":\n run"),
          (3, 1, "function 'probe' performs undeclared effect(s): sync", 4, 2, "calling 'run' requires sync"))
    check(SHARED, (6, 5, "closure performs undeclared effect(s): io (callback permits only alloc)",
                   7, 3, "implicit cleanup calling 'Receipt.close' requires io"))
    check(SHARED.replace("uses alloc state)", "uses state)"),
          (6, 5, "closure performs undeclared effect(s): io (callback permits no enforced effects)",
           7, 3, "implicit cleanup calling 'Receipt.close' requires io"))


def check_effect_fix_payload(stage0, selfhost, folder):
    source = 'say() uses io: puts("hi")\nplain(): _ = say\nmore() uses alloc: _ = say\nwide(\n x uint\n):\n _ = say\n'
    path = folder / "main.qq"
    path.write_text(source, encoding="utf-8")

    def fixes(driver):
        result = subprocess.run([driver, "check", "--json", "main.qq"], cwd=folder, text=True,
                                env={"QQ_STD": str(ROOT / "std"), "QQ_NO_CACHE": "1"},
                                capture_output=True, timeout=30)
        row = json.loads(result.stdout)
        errors = row.get("errors", [])
        assert result.returncode == 1 and len(errors) == 3, (driver, row)
        return [error["fix"] for error in errors]

    stage0_fixes = fixes(stage0)
    selfhost_fixes = fixes(selfhost)
    assert stage0_fixes == selfhost_fixes, (stage0_fixes, selfhost_fixes)
    assert [fix["new"] for fix in selfhost_fixes] == [" uses io", " io", " uses io"], selfhost_fixes
    assert [fix["line"] for fix in selfhost_fixes] == [2, 3, 6], selfhost_fixes
    assert all(fix["old"] == "" and fix["p"][0] == fix["p"][1] for fix in selfhost_fixes), selfhost_fixes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-callback-effects-") as td:
        for driver in (args.qqc, args.qq):
            run(driver.resolve(), Path(td))
        check_effect_fix_payload(args.qqc.resolve(), args.qq.resolve(), Path(td))
    print("PASS callback effect limits, origins and fix payloads in both compilers")


if __name__ == "__main__":
    main()
