#!/usr/bin/env python3
"""Independent SHA3 and SHA512 oracle with backend differential shrinking.

The reference is Python hashlib. The generated `.qq` program uses only std/sha3,
std/sha512, std/crypto, and std/str. Every backend prints one digest per case.
A mismatch is reduced to the smallest prefix lengths that preserve the first
failing output line.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from direct_host import direct_runner

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QQ = ROOT / "bin" / "qq"
DEFAULT_QQC = ROOT / "target" / "release" / "qqc"

DEFAULT_LENGTHS = (
    0, 1, 2, 7, 8, 31, 32, 55, 56, 63, 64, 65, 71, 72, 73,
    127, 128, 129, 135, 136, 137, 167, 168, 169, 200, 255, 511,
    1023, 1024, 2047, 4095,
)

SUPPORTED_TARGETS = frozenset({
    "interp-sh", "interp-s0", "c11", "native", "x86_64-linux",
    "aarch64-linux", "riscv64-linux", "wasm32",
})


def validate_targets(targets: Iterable[str]) -> tuple[str, ...]:
    values = tuple(targets)
    unknown = sorted(set(values) - SUPPORTED_TARGETS)
    if unknown:
        raise ValueError(f"unsupported target(s): {', '.join(unknown)}")
    return values


def corpus_byte(i: int) -> int:
    return (i * 73 + (i // 7) * 19 + 11) & 0xFF


def corpus(length: int) -> bytes:
    return bytes(corpus_byte(i) for i in range(length))


def expected(lengths: Iterable[int]) -> list[str]:
    out: list[str] = []
    for n in lengths:
        msg = corpus(n)
        out.append(hashlib.sha3_256(msg).hexdigest())
        out.append(hashlib.sha3_512(msg).hexdigest())
        out.append(hashlib.sha512(msg).hexdigest())
        out.append(hashlib.shake_128(msg).hexdigest(64))
    return out


def qq_source(lengths: Iterable[int]) -> str:
    vals = tuple(lengths)
    rows = ",".join(str(x) for x in vals)
    calls: list[str] = []
    for i in range(len(vals)):
        calls.extend([
            f" emit_sha3(data[..LENS[{i}]])",
            f" emit_sha3_512(data[..LENS[{i}]])",
            f" emit_sha512(data[..LENS[{i}]])",
            f" emit_shake(data[..LENS[{i}]])",
        ])
    return "\n".join([
        "import std/sha3",
        "import std/sha512",
        "import std/crypto",
        "import std/str",
        "",
        f"const LENS uint[{len(vals)}] = [{rows}]",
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
        "main() uses io alloc mem:",
        " data byte[4095]",
        " for i..4095: data[i] = ((i*73 + (i/7)*19 + 11) & 255) as byte",
        *calls,
    ]) + "\n"


def run_one(cmd: list[str], source: Path, cwd: Path, timeout: float) -> tuple[int, str, str]:
    return run_process(cmd + [str(source)], cwd, timeout)


def run_process(cmd: list[str], cwd: Path, timeout: float) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return -999, exc.stdout or "", f"timeout after {timeout}s"
    return p.returncode, p.stdout, p.stderr


def target_commands(qq: Path, qqc: Path, targets: Iterable[str]) -> dict[str, list[str]]:
    commands: dict[str, list[str]] = {}
    for target in targets:
        if target == "interp-sh":
            commands[target] = [str(qq), "run", "-t", "interp"]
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
            elif name in ("native", "x86_64-linux", "aarch64-linux", "riscv64-linux"):
                runner = resolve_runner(name)
                if runner is None:
                    result[name] = {"rc": -2, "stdout": "", "stderr": f"unavailable: {name}", "unavailable": True}
                    continue
                artifact = build / name
                rc, out, err = run_process([str(qq), "build", "-t", name, "-o", str(artifact), str(source)], ROOT, timeout)
                if rc == 0:
                    rc, out, err = run_process([*runner, str(artifact)], ROOT, timeout)
            else:
                result[name] = {"rc": -2, "stdout": "", "stderr": "target unavailable", "unavailable": True}
                continue
            result[name] = {"rc": rc, "stdout": out, "stderr": err}
    return result


def first_difference(want: list[str], got: list[str]) -> int | None:
    for i, (a, b) in enumerate(zip(want, got)):
        if a != b:
            return i
    return len(want) if len(want) != len(got) else None


def shrink_lengths(lengths: tuple[int, ...], predicate) -> tuple[int, ...]:
    """Greedy delta debugging over complete digest cases.

    Removing any length removes its SHA3, SHA512, and SHAKE outputs together.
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
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
        ),
        b"abc": (
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378",
        ),
    }
    for msg, want in known.items():
        got = (hashlib.sha3_256(msg).hexdigest(), hashlib.sha3_512(msg).hexdigest(), hashlib.sha512(msg).hexdigest(), hashlib.shake_128(msg).hexdigest(64))
        assert got == want, f"hashlib known-vector mismatch for {msg!r}"
    for n in lengths:
        msg = corpus(n)
        assert len(msg) == n
        if n:
            assert msg[0] == 11 and msg[-1] == corpus_byte(n - 1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=DEFAULT_QQ)
    parser.add_argument("--qqc", type=Path, default=DEFAULT_QQC)
    parser.add_argument("--targets", default="interp-sh,interp-s0,c11,native,x86_64-linux,aarch64-linux,riscv64-linux,wasm32")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    try:
        validate_targets(x for x in args.targets.split(",") if x)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def main() -> int:
    args = parse_args()
    lengths = tuple(DEFAULT_LENGTHS)
    targets = tuple(x for x in args.targets.split(",") if x)
    verify_python(lengths)
    with tempfile.TemporaryDirectory(prefix="qq_crypto_oracle_") as tmp:
        source = Path(tmp) / "crypto_oracle.qq"
        source.write_text(qq_source(lengths), encoding="utf-8")
        got = run_targets(source, targets, args.qq.resolve(), args.qqc.resolve(), args.timeout)
        executed_targets = [name for name, run in got.items() if not run.get("unavailable")]
        unavailable_targets = [name for name, run in got.items() if run.get("unavailable")]
        want_lines = expected(lengths)
        mismatches: list[dict[str, object]] = []
        for name, run in got.items():
            if run.get("unavailable"):
                continue
            lines = str(run["stdout"]).splitlines()
            index = first_difference(want_lines, lines)
            if int(run["rc"]) != 0 or index is not None:
                mismatches.append({"target": name, "line": index,
                                   "rc": run["rc"], "stderr": run["stderr"]})
        if not executed_targets:
            mismatches.append({"target": "<none>", "line": None, "rc": -2,
                               "stderr": "no requested target was available"})

        reduced = lengths
        if mismatches:
            def still_fails(trial: tuple[int, ...]) -> bool:
                source.write_text(qq_source(trial), encoding="utf-8")
                want = expected(trial)
                trial_runs = run_targets(source, targets, args.qq.resolve(), args.qqc.resolve(), args.timeout)
                return any(not r.get("unavailable") and (int(r["rc"]) != 0 or first_difference(want, str(r["stdout"]).splitlines()) is not None)
                           for r in trial_runs.values())
            reduced = shrink_lengths(lengths, still_fails)

        report = {"lengths": list(lengths), "reduced_lengths": list(reduced),
                  "targets": list(targets), "executed_targets": executed_targets,
                  "unavailable_targets": unavailable_targets, "mismatches": mismatches,
                  "cases": len(lengths), "hashes_per_case": 4}
        if args.json_out:
            args.json_out.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, sort_keys=True))
        return 1 if (mismatches or not executed_targets) else 0


if __name__ == "__main__":
    raise SystemExit(main())
