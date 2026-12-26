#!/usr/bin/env python3
"""Check Node environment allocation when the guest memory is nearly full."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from test_wasm_node_env import ROOT, SOURCE

LONG_VALUE = "界" * 21845 + "Z"
if len(LONG_VALUE.encode("utf-8")) != 65536:
    raise ValueError("large environment fixture must encode to 65536 bytes")
NEEDLE = ' assert(room.as_str()=="*")\n'
INSERT = (
    NEEDLE
    + ' large=os.env("QQ_TEST_WASM_ENV_LARGE") ?? ""\n'
    + ' assert(large.len==65536&&large[..3]=="界"&&large[65535..]=="Z")\n'
)
if SOURCE.count(NEEDLE) != 1:
    raise ValueError("expected exactly one allocation boundary insertion point")
EXTENDED_SOURCE = SOURCE.replace(NEEDLE, INSERT)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    fixtures = dict(
        os.environ,
        QQ_STD=str(ROOT / "std"),
        QQ_TEST_WASM_ENV_FIRST="AΩ🦊",
        QQ_TEST_WASM_ENV_SECOND="Second Ω",
        QQ_TEST_WASM_ENV_EMPTY="",
        QQ_TEST_WASM_ENV_LARGE=LONG_VALUE,
        PYTHONOPTIMIZE="0",
    )
    for key in ("QQ_TEST_WASM_ENV_MISSING", "QQ_WEB_TRACE", "QQ_WEB_EVENTS"):
        fixtures.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="qq-wasm-env-grow-") as directory:
        source = Path(directory) / "env_alloc_growth.qq"
        source.write_text(EXTENDED_SOURCE, encoding="utf-8")
        for target in ("wasm32", "web"):
            proc = subprocess.run(
                [str(args.qq.resolve()), "run", "-t", target, "--release",
                 "--strict-borrows", str(source)],
                cwd=ROOT,
                env=fixtures,
                capture_output=True,
                timeout=60,
            )
            if (proc.returncode, proc.stdout, proc.stderr) != (0, b"ok\n", b""):
                raise ValueError((target, proc.returncode, proc.stdout, proc.stderr))
            print(f"PASS {target} environment allocation across guest memory growth", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
