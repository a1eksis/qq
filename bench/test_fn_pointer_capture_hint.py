#!/usr/bin/env python3
"""Check capture guidance for plain function-pointer callbacks."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APPLY = "apply(f fn(uint) uint) uint: f(7)\n"
CAPTURE = "main() int:\n n uint=5\n int(apply(|x| x+n))\n"
CALL = "add(x uint) uint: x+5\nmain() int:\n f fn(uint) uint=add\n int(apply(|x| f(x)))\n"
RECEIVER = """struct Offset: n uint
Offset.read() uint: apply(|x| x+self.n)
main() int:
 v=Offset{5}
 int(v.read())
"""
LOCAL = "main() int:\n n uint=5\n f fn(uint) uint=|x| x+n\n int(f(7))\n"
NESTED = "outer(f Fn() uint) uint: f()\nmain() int:\n n uint=5\n int(outer(|| n+apply(|x| x+n)))\n"
ENUM = """enum Tone:
 Light
 Dark
read(f fn() Tone) Tone: f()
main():
 Light=Tone.Dark
 _=read(|| Light)
"""
HINT = "A 'fn' value cannot capture this binding. Use 'Fn' for a scoped closure"


def run(compiler, source, *args):
    return subprocess.run([str(compiler), *args, source.name], cwd=source.parent,
                          capture_output=True, text=True, timeout=20, check=False)


def diagnostics(compiler, source):
    result = run(compiler, source, "check", "--json")
    assert result.returncode == 1, (compiler, source.read_text(), result)
    return [(e["code"], e["line"], e["col"], e["msg"]) for e in json.loads(result.stdout)["errors"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    compilers = (args.qqc.resolve(), args.qq.resolve())
    cases = (
        (CAPTURE, "undefined identifier 'n'", True),
        (CALL, "undefined function 'f'", True),
        (RECEIVER, "undefined identifier 'self'", True),
        (LOCAL, "undefined identifier 'n'", True),
        (NESTED, "undefined identifier 'n'", True),
        (ENUM, "undefined identifier 'Light'", True),
        (CAPTURE.replace("n uint", "null uint").replace("x+n", "x+null"), "undefined identifier 'null'", True),
        (CAPTURE.replace("x+n", "x+nn"), "undefined identifier 'nn'", False),
        ("main() int:\n r=apply(|x| x+n)\n n uint=5\n int(r+n)\n", "undefined identifier 'n'", False),
    )
    with tempfile.TemporaryDirectory(prefix="qq-fn-pointer-hint-") as directory:
        source = Path(directory) / "main.qq"
        for body, expected, hint in cases:
            source.write_text(APPLY + body, encoding="utf-8")
            results = [diagnostics(compiler, source) for compiler in compilers]
            assert results[0] == results[1] and len(results[0]) == 1, (body, results)
            code, _, _, message = results[0][0]
            assert code == "E108" and message.startswith(expected) and (HINT in message) == hint, (body, results)
        source.write_text(APPLY + CAPTURE.replace("main()", "first()")
                          + "main() int: int(apply(|x| x+n))\n", encoding="utf-8")
        results = [diagnostics(compiler, source) for compiler in compilers]
        assert results[0] == results[1] and len(results[0]) == 2, results
        assert [(code, line, HINT in msg) for code, line, _, msg in results[0]] == [
            ("E108", 4, True), ("E108", 5, False)
        ], results
        for program, status in ((APPLY.replace(" fn(", " Fn(") + CAPTURE, 12),
                                (LOCAL.replace(" fn(", " Fn("), 12),
                                ("const n uint=19\n" + APPLY + CAPTURE, 26),
                                (APPLY + "main() int: int(apply(|x| x+5))\n", 12)):
            source.write_text(program, encoding="utf-8")
            for compiler in compilers:
                result = run(compiler, source, "run", "-t", "interp")
                assert result.returncode == status, (compiler, program, result)
    print("Plain fn callback guidance and resolution agree in fourteen cases")


if __name__ == "__main__":
    main()
