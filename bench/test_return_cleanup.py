#!/usr/bin/env python3
"""A rejected field move must not implicate an unrelated or implicit cleanup."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/str
import std/vec
struct Inner {items vec.Vec<str.Buf>, total uint}
struct Outer {entries vec.Vec<str.Buf>, total uint}
build() Outer uses alloc:
 st=Inner{items=vec.new<str.Buf>() total=1}
 st.items.push(str.buf_from("a"))
 @cleanup
 Outer{entries=st.items@take total=st.total}
test "transfer": assert(build().entries.len==1)
"""
GUARD = """import std/str
get() str.Buf uses alloc:
 b=str.buf_from("hello")
 defer b.close()
 b
"""


def check(compiler, work, src, command):
    path = work / "main.qq"
    path.write_text(src, encoding="utf-8")
    return subprocess.run([compiler, *command, path], cwd=work, text=True, capture_output=True,
                          timeout=45, env=dict(os.environ, QQ_STD=str(ROOT / "std")))


def exercise(compiler, work):
    for cleanup in ("", 'use other=str.buf_from("b")', 'other=str.buf_from("b")\n defer other.close()'):
        src = SOURCE.replace("@cleanup", cleanup)
        bad = check(compiler, work, src.replace("@take", ""), ["check", "--json"])
        errors = json.loads(bad.stdout)["errors"]
        assert bad.returncode == 1 and len(errors) == 1, (compiler, errors)
        e = errors[0]
        assert e["code"] == "E123" and e["col"] == 16, e
        assert ".take()" in e["msg"] and "defer" not in e["msg"] and ";" not in e["msg"], e
        good = check(compiler, work, src.replace("@take", ".take()"), ["test", "-t", "interp"])
        assert good.returncode == 0 and "1 passed" in good.stdout, (good.stdout, good.stderr)
    blocked = check(compiler, work, GUARD, ["check", "--json"])
    report = json.loads(blocked.stdout)
    assert blocked.returncode == 1 and report["ok"] is False, blocked
    errors = report["errors"]
    assert [(e["code"], e["file"], e["line"], e["col"], e["msg"]) for e in errors] == [
        ("E123", str(work / "main.qq"), 5, 2,
         "cannot move 'b' while a 'defer' needs it (borrow it or let the new owner handle cleanup)"),
        ("E123", str(work / "main.qq"), 4, 8, "use of moved owning value 'b'"),
    ], (compiler, errors)
    assert errors[0]["origin"] == {
        "file": str(work / "main.qq"), "line": 4, "col": 2, "reason": "cleanup scheduled here", "chain": [],
    }, (compiler, errors)
    assert "origin" not in errors[1], (compiler, errors)
    print(f"PASS {compiler.name} field transfers and managed return")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-return-") as tmp:
        for binary in (args.qqc, args.qq):
            exercise(binary.resolve(), Path(tmp))
