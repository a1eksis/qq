#!/usr/bin/env python3
"""Check that Node environment reads keep working after guest memory grows."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/os
import std/str

main() uses alloc io mem:
 first=os.env("QQ_TEST_WASM_ENV_FIRST") ?? ""
 assert(first=="AΩ🦊")
 use room=str.buf_with_cap(4*1024*1024)
 room.push_byte(42)
 assert(room.as_str()=="*")
 assert((os.env("QQ_TEST_WASM_ENV_FIRST") ?? "")==first)
 assert((os.env("QQ_TEST_WASM_ENV_SECOND") ?? "")=="Second Ω")
 assert((os.env("QQ_TEST_WASM_ENV_EMPTY") ?? "missing")=="")
 assert(os.env("QQ_TEST_WASM_ENV_MISSING")==none)
 puts("ok")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    fixtures = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_TEST_WASM_ENV_FIRST="AΩ🦊",
                    QQ_TEST_WASM_ENV_SECOND="Second Ω", QQ_TEST_WASM_ENV_EMPTY="")
    for key in ("QQ_TEST_WASM_ENV_MISSING", "QQ_WEB_TRACE", "QQ_WEB_EVENTS"):
        fixtures.pop(key, None)
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "env_growth.qq"
        source.write_text(SOURCE, encoding="utf-8")
        for target in ("wasm32", "web"):
            proc = subprocess.run([str(args.qq.resolve()), "run", "-t", target,
                                   "--release", "--strict-borrows", str(source)],
                                  cwd=ROOT, env=fixtures, capture_output=True, timeout=60)
            assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"ok\n", b""), (target, proc)
            print(f"PASS {target} Node environment reads across memory growth")


if __name__ == "__main__":
    main()
