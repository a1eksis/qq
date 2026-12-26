#!/usr/bin/env python3
"""Exercise return expressions that terminate through exit or trap."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = (
    ("record", """struct Record: a, b, c uint
read(stop bool) Record uses io:
 if stop: return exit(19)
 .{3, 4, 5}
main() uint uses io:
 row = read(false)
 if row.a+row.b+row.c==12: _=read(true)
 99
""", 19),
    ("fallible", """import std/io

stop() uint!bad uses io:
 defer io.println("unexpected cleanup")
 return exit(29)
main() uint uses io: stop() !bad: 91
""", 29),
    ("optional", """struct Pair: a, b uint
read(stop bool) ?Pair uses panic:
 if stop: return trap()
 Pair{3, 4}
main() uint uses panic:
 if row=read(false): return row.a+row.b
 99
""", 7),
    ("structured-if", """struct Record: a, b, c uint
read(a, b bool) Record uses io panic:
 return if a: exit(31) elif b: trap() else: exit(32)
value(stop bool) uint uses io: return if stop: exit(33) else: 11
main() uint uses io panic:
 if value(false)==11: _=read(false, false)
 99
""", 32),
    ("structured-trust", """finish(stop bool) uint uses io panic:
 return trust {
  if stop: trap()
  else: exit(35)
  print_u(99)
 }
main() uint uses io panic: finish(false)
""", 35),
)
DIAGNOSTICS = (
    ("returning", "wait(): return\nf() uint: return wait()\n", "E116", "got 'void'"),
    ("shadowed", "trap() {}\nf() uint: return trap()\n", "E116", "got 'void'"),
    ("local", "f() uint:\n exit = || {}\n return exit()\n", "E116", "got 'void'"),
    ("assertion", "f() uint uses panic: return assert(false)\n", "E116", "got 'void'"),
    ("effect", "f() uint: return exit(17)\n", "E105", "undeclared effect(s): io"),
    ("argument", 'f() uint uses io: return exit("bad")\n', "E116", "argument 1 of 'exit'"),
    ("if-shadowed", "f(b bool) uint uses panic: return if b { trap = || {}; trap() } else { trap() }\n", "E116", "got 'void'"),
    ("if-incomplete", "f(b, c bool) uint uses panic: return if b: trap() elif c: trap()\n", "E116", "got 'void'"),
    ("if-void-arm", "wait() {}\nf(b, c bool) uint uses panic: return if b: trap() elif c: wait() else: trap()\n", "E116", "got 'void'"),
    ("if-effect", "f(b bool) uint: return if b: trap() else: exit(6)\n", "E105", "undeclared effect(s): io panic"),
    ("trust-defer", "f() uint uses panic: return trust { defer: trap() }\n", "E116", "got 'void'"),
)
TRAP_RETURN = """struct Pair: a, b uint
read(stop bool) ?Pair uses panic:
 if stop: return trap()
 Pair{3, 4}
main() uint uses panic:
 _=read(true)
 99
"""


def run(exe: Path, source: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [exe, *args, source.name], cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True, text=True, timeout=25, check=False,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    compilers = (args.qqc.resolve(), args.qq.resolve())
    with tempfile.TemporaryDirectory(prefix="qq-diverging-return-") as directory:
        root = Path(directory)
        for name, text, code in RUNTIME:
            source = root / f"{name}.qq"
            source.write_text(text, encoding="utf-8")
            for exe in compilers:
                targets = ("interp", "native", "c11") if exe == args.qqc.resolve() else ("interp", "native")
                for target in targets:
                    result = run(exe, source, "run", "-t", target)
                    assert (result.returncode, result.stdout, result.stderr) == (code, "", ""), (exe, name, target, result)
        source = root / "trap-return.qq"
        source.write_text(TRAP_RETURN, encoding="utf-8")
        for exe in compilers:
            targets = ("interp", "native", "c11") if exe == args.qqc.resolve() else ("interp", "native")
            for target in targets:
                result = run(exe, source, "run", "-t", target)
                trapped = result.stderr.startswith("qq trap ") or (result.stderr.startswith("qqc [") and "]: trapped with code 0x" in result.stderr)
                assert result.returncode == 1 and result.stdout == "" and trapped, (exe, target, result)
        for name, text, code, message in DIAGNOSTICS:
            source = root / f"{name}.qq"
            source.write_text(text, encoding="utf-8")
            for exe in compilers:
                result = run(exe, source, "check", "--json")
                row = json.loads(result.stdout)
                assert result.returncode == 1 and not row["ok"], (exe, name, result)
                assert [(err["code"], message in err["msg"]) for err in row["errors"]] == [(code, True)], (exe, name, row)
    print("PASS direct and structured exit or trap returns in both compilers")


if __name__ == "__main__":
    main()
