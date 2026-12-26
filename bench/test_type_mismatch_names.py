#!/usr/bin/env python3
"""Check that type mismatch diagnostics distinguish same-named declarations."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

PEER = """struct Code: value uint
enum Kind: One
struct Holder<T>: item T
struct Other: value uint
"""

CASES = (
    ("struct Code: value uint\nforward(x peer.Code) Code: x", "main.Code", "peer.Code"),
    ("enum Kind: One\nforward(x peer.Kind) Kind: x", "main.Kind", "peer.Kind"),
    ("struct Holder<T>: item T\nforward(x peer.Holder<uint>) Holder<uint>: x", "main.Holder<uint>", "peer.Holder<uint>"),
    ("""struct Code: value uint
struct Holder<T>: item T
forward(x Holder<peer.Code>) Holder<Code>: x""",
     "main.Holder<main.Code>", "main.Holder<peer.Code>"),
    ("""struct Code: value uint
receive(f Fn(Code) uint): _=f
forward(f Fn(peer.Code) uint): receive(f)""",
     "Fn(main.Code) uint", "Fn(peer.Code) uint"),
    ("struct Code: value uint\nforward(x peer.Other) Code: x", "Code", "Other"),
)


def diagnostics(compiler, source):
    result = subprocess.run([str(compiler), "check", "--json", source.name], cwd=source.parent,
                            capture_output=True, text=True, timeout=20, check=False)
    assert result.returncode == 1, (compiler, source.read_text(), result)
    row = json.loads(result.stdout)
    assert not row["ok"], (compiler, row)
    return [(d["code"], d["line"], d["col"], d["msg"]) for d in row["errors"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    compilers = (args.qqc.resolve(), args.qq.resolve())
    with tempfile.TemporaryDirectory(prefix="qq-type-mismatch-") as tmp:
        path = Path(tmp)
        source = path / "main.qq"
        (path / "peer.qq").write_text(PEER, encoding="utf-8")
        for program, expected, actual in CASES:
            source.write_text("import peer\n" + program + "\n", encoding="utf-8")
            results = [diagnostics(compiler, source) for compiler in compilers]
            assert results[0] == results[1], (program, results)
            errors = results[0]
            assert len(errors) == 1 and errors[0][0] == "E116", (program, errors)
            assert f"'{expected}', got '{actual}'" in errors[0][3], (program, errors)
    print(f"Type mismatch names agree in {len(CASES)} cases")


if __name__ == "__main__":
    main()
