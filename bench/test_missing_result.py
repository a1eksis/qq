#!/usr/bin/env python3
"""Check missing results, their fallthrough sites and suggested repairs."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VALUE = "add a final value or return one explicitly"
ELSE = "add an 'else' result or return a value after the 'if'"
MATCH = "add a result for the remaining match cases"
WORK = "work(): _=1\n"
LEAF = "struct Leaf: n uint\nLeaf.close() uses mem: n+=1\n"

# Each repair follows the hint and is accepted by both compilers.
CASES = (
    ("f", "f(c bool) uint:\n if c: return 1\n", (2, 2), 1, ELSE,
     " if c: return 1\n", " if c: return 1\n else: return 2\n"),
    ("f", WORK + "f() uint:\n work()\n", (3, 2), 2, VALUE,
     "\n work()", "\n work()\n 3"),
    ("f", WORK + "f(c bool) uint:\n if c:\n  return 1\n else:\n  work()\n", (6, 3), 2, VALUE,
     "\n  work()", "\n  work()\n  return 2"),
    ("f", WORK + "f(a,b bool) uint:\n if a:\n  return 1\n elif b:\n  trust:\n   work()\n else:\n  return 2\n",
     (7, 4), 2, VALUE, "\n   work()", "\n   work()\n   return 3"),
    ("f", "f(a,b bool) uint:\n if a:\n  if b: return 1\n else:\n  return 2\n", (3, 3), 1, ELSE,
     "\n  if b: return 1", "\n  if b: return 1\n  else: return 3"),
    ("f", LEAF + "f(c bool): match c { true: Leaf{1} }\n", (3, 12), 3, MATCH,
     "true: Leaf{1} }", "true: Leaf{1} false: Leaf{2} }"),
    ("f", WORK + "f(c bool) uint:\n match c:\n  true: return 1\n  false: work()\n", (5, 10), 2, VALUE,
     "false: work()", "false: return 2"),
    ("f", WORK + "risky() !oops: fail oops\nf() uint:\n risky() !oops: work()\n", (4, 2), 3, VALUE,
     "\n risky() !oops: work()", "\n risky() !oops: work()\n 3"),
    ("f", "f(c bool) uint:\n while c:\n  return 8\n", (2, 2), 1, VALUE,
     "\n  return 8", "\n  return 8\n 0"),
    ("Counter.f", "struct Counter: n uint\nCounter.f(c bool) uint:\n if c: return n\n", (3, 2), 2, ELSE,
     "\n if c: return n", "\n if c: return n\n 0"),
)

OWNED = (
    (LEAF + "f(c bool) uint uses mem:\n x=match c { true: Leaf{3} }\n x.n\n", (4, 4),
     "true: Leaf{3} }", "true: Leaf{3} false: Leaf{4} }"),
    (LEAF + "take(x Leaf) uint uses mem: x.n\nf(n uint) uint uses mem: take(match n { 1: Leaf{3} })\n",
     (4, 31), "1: Leaf{3} }", "1: Leaf{3} _: Leaf{4} }"),
)

ACCEPTED = """partial_zero(c bool) uint: match c { true: 1 }
unreachable() uint:
 return 3
 _=2
infinite() uint:
 while true: _=3
stops() uint uses panic: trap()
"""

ENUM = """enum E: left, right
f(e E) uint:
 match e:
  E.left: return 1
"""


def check(binary, tmp, settings):
    def run(source, *args):
        (tmp / "main.qq").write_text(source, encoding="utf-8")
        return subprocess.run([binary, "check", "--no-cache", *args, "main.qq"],
                              cwd=tmp, env=settings, capture_output=True, text=True, timeout=30)

    def reject(source, line, col, msg, signature_line=None):
        report = run(source, "--json")
        assert report.returncode == 1, (source, report)
        data = json.loads(report.stdout)
        assert data["ok"] is False and len(data["errors"]) == 1, (source, data)
        expected = {"code": "E116", "file": "main.qq", "line": line, "col": col, "msg": msg}
        brief = f"main.qq:{line}:{col} E116 {msg}"
        reason = "result required by this function"
        if signature_line is not None:
            expected["origin"] = {"file": "main.qq", "line": signature_line, "col": 1, "reason": reason, "chain": []}
            brief += f" (origin at {signature_line}:1)"
        error = data["errors"][0]
        error.pop("level", None)
        assert error == expected, (source, error)

        plain = run(source)
        assert plain.returncode == 1, (source, plain)
        plain_output = plain.stdout + plain.stderr
        assert f"main.qq:{line}:{col}: error[E116]: {msg}" in plain_output, plain_output
        if signature_line is not None:
            assert f"main.qq:{signature_line}:1: note: {reason}" in plain_output, plain_output
        compact = run(source, "--compact")
        assert compact.returncode == 1, (source, compact)
        assert (compact.stdout + compact.stderr).strip() == brief, compact

    def accept(source):
        report = run(source, "--json")
        assert report.returncode == 0 and json.loads(report.stdout) == {"ok": True}, (source, report)

    for name, source, (line, col), signature_line, hint, old, new in CASES:
        msg = f"function '{name}' must return a value on all paths ({hint})"
        reject(source, line, col, msg, signature_line)
        assert source.count(old) == 1, source
        accept(source.replace(old, new))

    for source, (line, col), old, new in OWNED:
        reject(source, line, col, f"owning expression must yield a value on all paths ({MATCH})")
        assert source.count(old) == 1, source
        accept(source.replace(old, new))

    accept(ACCEPTED)
    enum = run(ENUM, "--json")
    assert enum.returncode == 1, enum
    errors = json.loads(enum.stdout)["errors"]
    assert [(e["code"], e["line"], e["col"], e["msg"]) for e in errors] == [
        ("E116", 3, 8, "non-exhaustive match on enum 'E' (cover all variants or add '_')"),
    ], errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-missing-result-") as d:
        tmp = Path(d)
        settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE_DIR=str(tmp / "cache"))
        for binary in (args.qqc, args.qq):
            check(binary.resolve(), tmp, settings)
    print(f"{len(CASES) + len(OWNED)} missing result diagnostics and repairs passed on both compilers")


if __name__ == "__main__":
    main()
