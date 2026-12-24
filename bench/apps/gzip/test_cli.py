#!/usr/bin/env python3
"""Check qq-gzip preserves input files when output paths alias them."""

from __future__ import annotations

import argparse
import gzip
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
APP = pathlib.Path(__file__).with_name("main.qq")


def run(binary: pathlib.Path, source: pathlib.Path, output: pathlib.Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(binary), str(source), str(output)], capture_output=True, text=True, env=env)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq-bin", default=str(ROOT / "bin" / "qq"))
    args = parser.parse_args()
    qq = pathlib.Path(args.qq_bin)
    if not qq.is_file():
        parser.error(f"qq compiler not found at {qq}")
    child_env = {"PATH": os.environ.get("PATH", os.defpath), "QQ_STD": str(ROOT / "std")}
    if os.environ.get("CARGO_TARGET_DIR"):
        child_env["CARGO_TARGET_DIR"] = os.environ["CARGO_TARGET_DIR"]
    with tempfile.TemporaryDirectory(prefix="qq-gzip-cli-") as tmp:
        root = pathlib.Path(tmp)
        binary = root / "qq-gzip"
        build = subprocess.run([str(qq), "build", "--release", "-O3", "-t", "native", "-o", str(binary), str(APP)], capture_output=True, text=True, env=child_env)
        if build.returncode:
            raise RuntimeError(build.stderr or build.stdout)
        source = root / "input.bin"
        original = b"qq-gzip alias protection regression\n" * 32
        source.write_bytes(original)
        for label, alias in (("same path", source), ("hard link", root / "hard-link.bin"), ("symlink", root / "symbolic-link.bin")):
            if label == "hard link":
                os.link(source, alias)
            elif label == "symlink":
                os.symlink(source, alias)
            result = run(binary, source, alias, child_env)
            if label == "hard link":
                if result.returncode or source.read_bytes() != original or gzip.decompress(alias.read_bytes()) != original or os.path.samefile(source, alias):
                    raise AssertionError(f"hard-link output did not preserve input safely: {result.stderr}")
            elif result.returncode == 0 or source.read_bytes() != original or alias.read_bytes() != original:
                raise AssertionError(f"{label} alias was not rejected safely: {result.stderr}")
            if alias != source:
                alias.unlink()
        output = root / "output.gz"
        result = run(binary, source, output, child_env)
        if result.returncode or gzip.decompress(output.read_bytes()) != original:
            raise AssertionError(f"distinct output path failed: {result.stderr}")
    print("qq-gzip same-path, hard-link, symlink, and distinct-output checks PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
