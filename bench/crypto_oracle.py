#!/usr/bin/env python3
"""Independent SHA-2, SHA-3 and SHAKE oracle with backend differential shrinking.

The reference is Python hashlib. The generated `.qq` program uses only std/sha3,
std/sha512, std/crypto, and std/str. Each message produces five digests per backend.
The runner reduces failing output comparisons to a smaller set of message lengths.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from direct_host import direct_runner
from torture_output import std_path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QQ = ROOT / "bin" / "qq"
DEFAULT_QQC = ROOT / "target" / "release" / "qqc"

DEFAULT_LENGTHS = (
    0, 1, 2, 7, 8, 31, 32, 55, 56, 63, 64, 65, 71, 72, 73,
    127, 128, 129, 135, 136, 137, 167, 168, 169, 200, 255, 511,
    1023, 1024, 2047, 4095,
)

SUPPORTED_TARGETS = (
    "interp-sh", "interp-s0", "c11", "native", "x86_64-linux",
    "aarch64-linux", "riscv64-linux", "wasm32", "wasm32-wasi",
)


def validate_targets(targets: Iterable[str]) -> tuple[str, ...]:
    values = tuple(targets)
    if not values or not all(values):
        raise ValueError("empty target name")
    if len(set(values)) != len(values):
        raise ValueError("duplicate target name")
    unknown = sorted(set(values).difference(SUPPORTED_TARGETS))
    if unknown:
        raise ValueError(f"unsupported target(s): {', '.join(unknown)}")
    return values


def corpus_byte(i: int) -> int:
    return (i * 73 + (i // 7) * 19 + 11) & 0xFF


def corpus(length: int) -> bytes:
    return bytes(corpus_byte(i) for i in range(length))


def digests(msg: bytes) -> tuple[str, ...]:
    return (
        hashlib.sha256(msg).hexdigest(), hashlib.sha3_256(msg).hexdigest(),
        hashlib.sha3_512(msg).hexdigest(), hashlib.sha512(msg).hexdigest(),
        hashlib.shake_128(msg).hexdigest(64),
    )


def expected(lengths: Iterable[int]) -> list[str]:
    return [digest for n in lengths for digest in digests(corpus(n))]


def qq_source(lengths: Iterable[int]) -> str:
    vals = tuple(lengths)
    rows = ",".join(str(x) for x in vals)
    return "\n".join([
        "import std/sha3",
        "import std/sha512",
        "import std/crypto",
        "import std/str",
        "",
        f"const LENS uint[{len(vals)}] = [{rows}]",
        "",
        "emit_sha256(data []byte) uses io alloc:",
        " use h = crypto.sha256_hex_buf(data as str)",
        " puts(h.as_str())",
        "",
        "emit_sha3(data []byte) uses io alloc mem:",
        " d = sha3.sha3_256(data)",
        " use h = crypto.hex_encode_str(d[..] as str)",
        " puts(h.as_str())",
        "",
        "emit_sha3_512(data []byte) uses io alloc mem:",
        " d = sha3.sha3_512(data)",
        " use h = crypto.hex_encode_str(d[..] as str)",
        " puts(h.as_str())",
        "",
        "emit_sha512(data []byte) uses io alloc mem:",
        " d byte[64]",
        " sha512.sha512(data,d[..]) !_: return",
        " use h = crypto.hex_encode_str(d[..] as str)",
        " puts(h.as_str())",
        "",
        "emit_shake(data []byte) uses io alloc mem:",
        " d byte[64]",
        " sha3.shake128(data,d[..])",
        " use h = crypto.hex_encode_str(d[..] as str)",
        " puts(h.as_str())",
        "",
        # Keep the source mutably borrowed while each hash reads it through a view.
        "fill_and_hash(data []byte) uses io alloc mem:",
        " for i..data.len: data[i] = ((i*73 + (i/7)*19 + 11) & 255) as byte",
        " for n in LENS:",
        "  msg = data[..n]",
        "  emit_sha256(msg)",
        "  emit_sha3(msg)",
        "  emit_sha3_512(msg)",
        "  emit_sha512(msg)",
        "  emit_shake(msg)",
        "",
        "main() uses io alloc mem:",
        " data byte[4095]",
        " fill_and_hash(data[..])",
    ]) + "\n"


def run_one(cmd: list[str], source: Path, cwd: Path, timeout: float) -> tuple[int, str, str]:
    return run_process(cmd + [str(source)], cwd, timeout)


def run_process(cmd: list[str], cwd: Path, timeout: float) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return -999, "", f"timeout after {timeout}s"
    return p.returncode, p.stdout, p.stderr


def target_commands(qq: Path, qqc: Path, targets: Iterable[str]) -> dict[str, list[str]]:
    commands: dict[str, list[str]] = {}
    for target in targets:
        if target == "interp-sh":
            commands[target] = [str(qq), "run", "-t", "interp", "--strict-borrows"]
        elif target == "interp-s0":
            commands[target] = [str(qqc), "run", "-t", "interp"]
        elif target == "wasm32":
            commands[target] = [str(qq), "run", "-t", "wasm32"]
    return commands


def resolve_runner(name: str) -> tuple[str, ...] | None:
    if name in ("x86_64-linux", "aarch64-linux"):
        return direct_runner(name, ROOT)
    if name == "riscv64-linux":
        runner = shutil.which("qemu-riscv64") or shutil.which("qemu-riscv64-static")
        return (runner,) if runner else None
    if name == "wasm32-wasi":
        runner = shutil.which("wasmtime")
        return (runner, "run") if runner else None
    if name == "native":
        return ()
    return None


def run_targets(source: Path, targets: Iterable[str], qq: Path, qqc: Path,
                timeout: float) -> dict[str, dict[str, object]]:
    targets = validate_targets(targets)
    result: dict[str, dict[str, object]] = {}
    direct = target_commands(qq, qqc, targets)
    with tempfile.TemporaryDirectory(prefix="qq_crypto_build_") as td:
        build = Path(td)
        for name in targets:
            if name == "c11" and not shutil.which("clang"):
                result[name] = {"rc": -2, "stdout": "", "stderr": "unavailable: clang", "unavailable": True}
                continue
            if name == "wasm32" and not shutil.which("node"):
                result[name] = {"rc": -2, "stdout": "", "stderr": "unavailable: node", "unavailable": True}
                continue
            if name in direct:
                rc, out, err = run_one(direct[name], source, ROOT, timeout)
            elif name == "c11":
                c_src = build / "oracle.c"
                artifact = build / "oracle-c11"
                rc, out, err = run_process([str(qq), "build", "-t", "c11", "-o", str(c_src), str(source)], ROOT, timeout)
                if rc == 0:
                    rc, out, err = run_process(["clang", "-O3", str(c_src), "-o", str(artifact)], ROOT, timeout)
                if rc == 0:
                    rc, out, err = run_process([str(artifact)], ROOT, timeout)
            else:
                runner = resolve_runner(name)
                if runner is None:
                    result[name] = {"rc": -2, "stdout": "", "stderr": f"unavailable: {name}", "unavailable": True}
                    continue
                artifact = build / (name + ".wasm" if name == "wasm32-wasi" else name)
                rc, out, err = run_process([str(qq), "build", "-t", name, "-o", str(artifact), str(source)], ROOT, timeout)
                if rc == 0:
                    rc, out, err = run_process([*runner, str(artifact)], ROOT, timeout)
            result[name] = {"rc": rc, "stdout": out, "stderr": err}
    return result


def first_difference(want: list[str], got: list[str]) -> int | None:
    for i, (a, b) in enumerate(zip(want, got)):
        if a != b:
            return i
    return len(want) if len(want) != len(got) else None


def shrink_lengths(lengths: tuple[int, ...], predicate) -> tuple[int, ...]:
    """Greedy delta debugging over complete digest cases.

    Removing a length removes all of its digest outputs together.
    This preserves the output-line mapping while finding a small reproducer.
    """
    current = list(lengths)
    changed = True
    while changed and len(current) > 1:
        changed = False
        chunk = max(1, len(current) // 2)
        while chunk:
            i = 0
            while i + chunk <= len(current):
                trial = tuple(current[:i] + current[i + chunk:])
                if trial and predicate(trial):
                    current = list(trial)
                    changed = True
                else:
                    i += chunk
            chunk //= 2
    return tuple(current)


def verify_python(lengths: tuple[int, ...]) -> None:
    known = {
        b"": (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
        ),
        b"abc": (
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378",
        ),
    }
    for msg, want in known.items():
        if digests(msg) != want:
            raise ValueError(f"hashlib known-vector mismatch for {msg!r}")
    for n in lengths:
        msg = corpus(n)
        if len(msg) != n or (n and (msg[0] != 11 or msg[-1] != corpus_byte(n - 1))):
            raise ValueError(f"invalid corpus for length {n}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=DEFAULT_QQ)
    parser.add_argument("--qqc", type=Path, default=DEFAULT_QQC)
    parser.add_argument("--targets", help="comma-separated required targets, default all available")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    try:
        if args.targets is not None:
            args.targets = validate_targets(args.targets.split(","))
    except ValueError as exc:
        parser.error(str(exc))
    return args


def main() -> int:
    args = parse_args()
    lengths = tuple(DEFAULT_LENGTHS)
    targets = args.targets or SUPPORTED_TARGETS
    verify_python(lengths)
    with tempfile.TemporaryDirectory(prefix="qq_crypto_oracle_") as tmp:
        source = Path(tmp) / "crypto_oracle.qq"
        source.write_text(qq_source(lengths), encoding="utf-8")
        os.environ["QQ_STD"] = std_path()
        got = run_targets(source, targets, args.qq.resolve(), args.qqc.resolve(), args.timeout)
        executed_targets = [name for name, run in got.items() if not run.get("unavailable")]
        unavailable_targets = [name for name, run in got.items() if run.get("unavailable")]
        want_lines = expected(lengths)
        mismatches: list[dict[str, object]] = []
        for name, run in got.items():
            if run.get("unavailable"):
                if args.targets is not None:
                    mismatches.append({"target": name, "line": None, "rc": run["rc"], "stderr": run["stderr"]})
                continue
            lines = str(run["stdout"]).splitlines()
            index = first_difference(want_lines, lines)
            if int(run["rc"]) != 0 or index is not None:
                mismatches.append({"target": name, "line": index,
                                   "rc": run["rc"], "stderr": run["stderr"]})
        if not executed_targets and not mismatches:
            mismatches.append({"target": "<none>", "line": None, "rc": -2,
                               "stderr": "no requested target was available"})

        reduced = lengths
        failing = [m["target"] for m in mismatches if m["rc"] == 0]
        if failing:
            def still_fails(trial: tuple[int, ...]) -> bool:
                source.write_text(qq_source(trial), encoding="utf-8")
                want = expected(trial)
                trial_runs = run_targets(source, failing, args.qq.resolve(), args.qqc.resolve(), args.timeout)
                return any(r["rc"] == 0 and first_difference(want, str(r["stdout"]).splitlines()) is not None
                           for r in trial_runs.values())
            reduced = shrink_lengths(lengths, still_fails)

        report = {"lengths": list(lengths), "reduced_lengths": list(reduced),
                  "targets": list(targets), "executed_targets": executed_targets,
                  "unavailable_targets": unavailable_targets, "mismatches": mismatches,
                  "cases": len(lengths), "hashes_per_case": len(want_lines) // len(lengths)}
        if args.json_out:
            args.json_out.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, sort_keys=True))
        return int(bool(mismatches))


if __name__ == "__main__":
    raise SystemExit(main())
