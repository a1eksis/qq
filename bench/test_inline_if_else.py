"""Check recovery from a missing inline branch delimiter in both compilers."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


BROKEN = (
    ("clip(rem uint) uint:\n chunk = if rem > 255: 255 else rem\n chunk\n", 2),
    ("clip(rem uint) uint!other:\n chunk = if rem > 255: 255 else rem\n chunk\n", 2),
    ("clip(rem uint) uint:\n chunk = if rem > 255: 255 else 0\n chunk\n", 2),
    ("clip(rem uint, c bool) uint:\n chunk = if c: if rem > 255: 255 else rem else: 0\n chunk\n", 2),
    ("sum(a, b uint) uint: a+b\nclip(rem uint, c bool) uint: sum(if c: 255 else (rem+1), 7)\n", 2),
    ("choose(c bool) int: if c: -2 else -1\n", 1),
    ("choose(c bool) f64: if c: 1.5 else 2.0\n", 1),
    ("write(c bool, dst *uint) uses mem:\n if c: 255 else dst[0] = 7\n", 2),
)

CONTROL = """clip(rem uint) uint: if rem > 255: 255 else: rem
braced(rem uint) uint: if rem > 255: 255 else { rem }
nested(rem uint, yes bool) uint: if yes: if rem > 255: 255 else: rem else: 3
sum(a, b uint) uint: a+b
argument(c bool, rem uint) uint: sum(if c: 255 else: (rem+1), 7)
negative(c bool) int: if c: -2 else: -1
optional(opt ?uint, yes bool)!missing:
 _ = if yes: opt else missing
optional_else(opt ?uint, yes bool) uint!missing: return if yes: opt else missing else: 19
optional_return(opt ?uint, yes bool) uint: return if yes: opt else return 5 else: 19
outer_guard(opt ?uint, yes bool) uint!missing:
 chunk = (if yes: opt else: none) else missing
 chunk
statement_guard(ready, yes bool) uint:
 if yes: ready else return 5
 19
comparison(rem uint, yes bool) uint:
 if yes: 255 < rem else return 5
 19
cast(yes bool) uint!missing: return if yes: 255 as ?uint else missing else: 19
"""


def check(compiler: Path, source: Path) -> tuple[int, dict]:
    process = subprocess.run([str(compiler), "check", "--json", str(source)],
                             capture_output=True, text=True, timeout=20, check=False)
    return process.returncode, json.loads(process.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, required=True)
    parser.add_argument("--qq", type=Path, required=True)
    args = parser.parse_args()
    compilers = [args.qqc.resolve(), args.qq.resolve()]
    with tempfile.TemporaryDirectory(prefix="qq-inline-else-") as temporary:
        source = Path(temporary) / "main.qq"
        source.write_text(CONTROL, encoding="utf-8")
        for compiler in compilers:
            status, report = check(compiler, source)
            assert status == 0 and report["ok"], (compiler, report)
        for program, line in BROKEN:
            source.write_text(program, encoding="utf-8")
            col = program.splitlines()[line - 1].index("else ") + 1
            messages = []
            for compiler in compilers:
                status, report = check(compiler, source)
                errors = report["errors"]
                assert status == 1 and not report["ok"] and len(errors) == 1, (compiler, program, report)
                error = errors[0]
                assert (error["code"], error["line"], error["col"]) == ("E010", line, col), (program, report)
                assert "else:" in error["msg"] and "else {" in error["msg"], (program, report)
                messages.append(error["msg"])
            assert messages[0] == messages[1], (program, messages)
    print(f"Both compilers recover {len(BROKEN)} missing delimiters and accept the optional guard controls")


if __name__ == "__main__":
    main()
