#!/usr/bin/env python3
"""Check typed use recovery and the recommended initializer in both compilers."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MESSAGE = "'use name = value' infers its type. For a record, write 'use name = Type{field=value}'"
HEADER = """import api
struct Guard: count *uint
Guard.close(): *count+=1
"""
INVALID = """first(count *uint):
 use guard Guard={count=count}
second():
 if true {
  use boxed api.Box<api.Box<uint>>=
   .{value=.{2}}
 }
"""
VALID = """use(n uint) uint: n
main():
 count=0
 if true {
  use guard=Guard{count=&count}
  use boxed=api.Box<api.Box<uint>>{value=.{2}}
  assert(use(boxed.value.value)==2)
 }
 assert(count==1)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")

    with tempfile.TemporaryDirectory(prefix="qq-use-binding-") as tmp:
        cwd = Path(tmp)
        (cwd / "api.qq").write_text("struct Box<T>: value T\n", encoding="utf-8")
        (cwd / "invalid.qq").write_text(HEADER + INVALID, encoding="utf-8")
        (cwd / "valid.qq").write_text(HEADER + VALID, encoding="utf-8")
        deep = "main():\n use x " + "* " * 510 + "= 2\n"
        (cwd / "deep.qq").write_text(deep, encoding="utf-8")
        for compiler in (args.qqc.resolve(), args.qq.resolve()):
            def run(*command):
                return subprocess.run([compiler, *command], cwd=cwd, env=env,
                                      capture_output=True, text=True, timeout=20)

            good = run("run", "-t", "interp", "valid.qq")
            assert good.returncode == 0, (compiler, good.stdout, good.stderr)
            bad = run("check", "--json", "invalid.qq")
            row = json.loads(bad.stdout)
            assert bad.returncode == 1 and row["ok"] is False, (compiler, bad)
            errors = [(e["code"], e["file"], e["line"], e["col"], e["msg"]) for e in row["errors"]]
            assert errors == [("E010", "invalid.qq", 5, 12, MESSAGE),
                              ("E010", "invalid.qq", 8, 13, MESSAGE)], (compiler, errors)
            nested = run("check", "--json", "deep.qq")
            codes = [e["code"] for e in json.loads(nested.stdout)["errors"]]
            assert nested.returncode == 1 and codes == ["E010", "E020"], (compiler, nested)
            assert MESSAGE not in nested.stdout, (compiler, nested)
    print("Typed use diagnostics, record initializers and cleanup agree")


if __name__ == "__main__":
    main()
