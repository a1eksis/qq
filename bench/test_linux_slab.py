#!/usr/bin/env python3
"""Check slab reclamation and nested worker handoff on direct Linux targets."""

import argparse
import subprocess
import tempfile
from pathlib import Path

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "tests/qq/linux_slab.qq"


def limit_heap():
    import resource
    cap = 40 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def check(qq, target, out):
    built = subprocess.run(
        [qq, "build", "--release", "--verify-output", "-t", target, "-o", out, CASE],
        cwd=ROOT, capture_output=True, timeout=30,
    )
    assert built.returncode == 0, built.stderr
    runner = direct_runner(target, ROOT)
    if runner is None:
        print(f"{target} compiled, no runner")
        return
    # The host address limit applies to a native process. QEMU also maps its
    # executable, translation cache and guest address space into that limit.
    result = subprocess.run(
        [*runner, out], cwd=ROOT, capture_output=True, timeout=30,
        preexec_fn=limit_heap if not runner else None,
    )
    assert result.returncode == 0 and result.stdout == b"ok\n", (target, result)
    print(f"{target} passed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=ROOT / "bin/qq", type=Path)
    qq = ap.parse_args().qq.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        for target in ("x86_64-linux", "aarch64-linux"):
            check(qq, target, Path(tmp) / target)


if __name__ == "__main__":
    main()
