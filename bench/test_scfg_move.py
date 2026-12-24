#!/usr/bin/env python3
"""Check SCFG move semantics for values without implicit destructors."""
import argparse
import os
from pathlib import Path
import tempfile

from safety_cfg_parity import ROOT, compare, run


def cases():
    cell = "cell.Cell<uint>"
    sync = "cell.SyncCell<uint>"
    for name, ty, moved in (
        ("cell", cell, True),
        ("sync", sync, True),
        ("slot", f"mem.Uninit<{cell}>", True),
        ("owner_slot", "mem.Uninit<str.Buf>", True),
        ("optional", f"?{cell}", True),
        ("record", "Wrap", True),
        ("array", "Wrap[2]", True),
        ("plain_slot", "mem.Uninit<uint>", False),
        ("indirect", "*Wrap", False),
        ("empty", "Wrap[0]", False),
    ):
        prefix = f"""import std/cell
import std/mem
import std/str
struct Wrap: value {sync}
struct Record: item {ty}
consume(x {ty}): _=x
check(x {ty}):
"""
        yield name, prefix + " consume(x)\n consume(x)\n", moved
        if name == "cell":
            for tag, expr in (("assign", "y=x"), ("decl", f"y {ty}=x"),
                              ("field", "y=Record{x}"), ("element", "y=[x]"),
                              ("borrow", "y=&x")):
                yield tag, prefix + f" {expr}\n _=y\n consume(x)\n", tag != "borrow"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_move_", dir=ROOT / "target") as folder:
        total = 0
        for name, source, moved in cases():
            path = Path(folder) / (name + ".qq")
            path.write_text(source)
            reports = [run(binary, path.relative_to(ROOT), not moved)[0] for binary in binaries]
            compare(*reports)
            report = reports[0]
            assert report["fns_solved"] and not report["fns_widened"], (name, report)
            actual = [(d["code"], d["primary"]["line"], d["invalidation"]["line"])
                      for d in report["findings"]]
            lines = source.splitlines()
            first_use = next(i + 2 for i, line in enumerate(lines) if line.startswith("check("))
            expected = [("E123", len(lines), first_use)] if moved else []
            assert actual == expected, (name, actual, expected)
            total += 1
    print(f"Move-only values passed {total}/{total} paired cases")


if __name__ == "__main__":
    main()
