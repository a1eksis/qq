#!/usr/bin/env python3
"""Check that typed stores move owning values into the destination slot."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .safety_cfg_cutover import ROOT, check_report
else:
    from safety_cfg_cutover import ROOT, check_report

OWNER = """struct Owner: n uint
Owner.close() uses io: print_u(n)
"""

# Store installs the value into caller-provided storage without a live owner.
CASES = (
    ("named_owner", OWNER + "put(dst *Owner, value Owner) uses mem: store(dst,value)\n", ()),
    ("fresh_owner", OWNER + "put(dst *Owner) uses mem: store(dst,Owner{1})\n", ()),
    ("conditional_owner", OWNER + "put(dst *Owner, value Owner, b bool) uses mem:\n"
     " if b: store(dst,value)\n", ("E105",)),
    ("scalar", "put(dst *uint, value uint) uint uses mem { store(dst,value); value }\n", ()),
)


def check(binary, entry, expected):
    result = subprocess.run(
        [binary, "check", "--no-cache", "--json", "--safety-cfg-cutover", entry],
        cwd=entry.parent, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
        capture_output=True, text=True, timeout=30,
    )
    data = json.loads(result.stdout)
    check_report(data, result.returncode, require_solver_work=not expected)
    marker = data["safety_cfg_cutover"]
    errors = data.get("errors", [])
    assert marker["frontend_ok"] == (not expected), (binary, entry.name, marker, errors)
    assert tuple(error["code"] for error in errors) == expected, (binary, entry.name, errors)
    if expected:
        origin = errors[0].get("origin", {})
        assert "implicit cleanup calling 'Owner.close' requires io" in origin.get("reason", ""), (binary, errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    with tempfile.TemporaryDirectory(prefix="qq_scfg_typed_store_") as tmp:
        for name, source, expected in CASES:
            entry = Path(tmp) / f"{name}.qq"
            entry.write_text(source)
            for binary in binaries:
                check(binary, entry, expected)
    print(f"{len(CASES)} typed store cases passed in both compilers")


if __name__ == "__main__":
    main()
