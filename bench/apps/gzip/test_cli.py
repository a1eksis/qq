#!/usr/bin/env python3
"""Check alias handling, streaming compression and multi-member verification."""

from __future__ import annotations

import argparse
import gzip
import os
import pathlib
import subprocess
import tempfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
APP = pathlib.Path(__file__).with_name("main.qq")


def run(binary: pathlib.Path, source: pathlib.Path, output: pathlib.Path, env: dict[str, str], level: str | None = None) -> subprocess.CompletedProcess[str]:
    command = [str(binary), str(source), str(output)]
    if level is not None:
        command.append(level)
    return subprocess.run(command, capture_output=True, text=True, env=env)


def decode_single_member(data: bytes) -> bytes:
    decoder = zlib.decompressobj(31)
    decoded = decoder.decompress(data) + decoder.flush()
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise AssertionError("qq-gzip output was not exactly one complete member")
    return decoded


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
        original = b"qq-gzip alias protection regression\n" * 5000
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
        for level in ("1", "6", "9"):
            output = root / f"output-{level}.gz"
            result = run(binary, source, output, child_env, level)
            encoded = output.read_bytes()
            if result.returncode or decode_single_member(encoded) != original:
                raise AssertionError(f"level {level} output failed: {result.stderr}")
            if (encoded[10] & 0x06) != 0x04:
                raise AssertionError(f"level {level} did not start with a dynamic DEFLATE block")
        joined = root / "joined.gz"
        first = (root / "output-6.gz").read_bytes()
        last = gzip.compress(original, mtime=0)
        joined.write_bytes(first + gzip.compress(b"", mtime=0) + last)
        total = 2 * len(original)

        def test_members(status, *args, data=None):
            source = joined if data is None else "-"
            done = subprocess.run([binary, "-t", source, *args], input=data, capture_output=True, env=child_env)
            if done.returncode != status or done.stdout or bool(done.stderr) != bool(status):
                raise AssertionError(f"expected status {status} and diagnostics only on failure, got {done}")

        test_members(0)
        test_members(0, str(total))
        test_members(1, str(total - 1))
        test_members(0, str(total), data=joined.read_bytes())
        test_members(1, str(total - 1), data=joined.read_bytes())
        test_members(2, "18446744073709551616")
        damaged = bytearray(joined.read_bytes())
        damaged[-8] ^= 1
        joined.write_bytes(damaged)
        test_members(1)
        if joined.read_bytes() != damaged:
            raise AssertionError("verification changed its input")
        bad = run(binary, source, root / "bad-level.gz", child_env, "2")
        if bad.returncode == 0:
            raise AssertionError("unsupported compression level was accepted")
    print("qq-gzip alias, compression and streaming verification checks PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
