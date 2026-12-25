#!/usr/bin/env python3
"""Check negative-zero truthiness across interpreter and compiled targets."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from emu_smoke import HAS_UNICORN, run_raw_rv32_kernel

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = [
    # Negative zero, then positive one for f32 and f64 operators.
    "1", "1", "0", "0", "0", "0", "0", "0", "0", "0",
    "0", "0", "1", "1", "1", "1", "1", "1", "1", "1",
    # true && x on negative zero and one.
    "0", "0", "1", "1",
    # Positive zero.
    "1", "1", "0", "0",
    # NaN.
    "0", "0", "1", "1", "1", "1", "1", "1",
    # Subnormal.
    "0", "0", "1", "1", "1", "1", "1", "1",
    # if statement, ternary expression, and while loop on zero and one.
    "1", "1", "0", "0", "1", "1", "0", "0", "1", "1", "0", "0",
    # Branch forms on NaN and subnormal.
    "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
]
PROGRAM = """nan64() f64: 0.0 / 0.0
nan32() f32: (0.0 / 0.0) as f32
tiny64() f64: 1e-320
tiny32() f32: 1e-40

f_not64(x f64) bool: !x
f_not32(x f32) bool: !x
f_and64(x f64) bool: x && true
f_or64(x f64) bool: x || false
f_or64_rhs(x f64) bool: false || x
f_and32(x f32) bool: x && true
f_or32(x f32) bool: x || false
f_or32_rhs(x f32) bool: false || x
f_and64_rhs(x f64) bool: true && x
f_and32_rhs(x f32) bool: true && x
f_cast64(x f64) bool: x as bool
f_cast32(x f32) bool: x as bool
f_if64(x f64) uint:
 if !x: return 1
 0
f_if32(x f32) uint:
 if !x: return 1
 0
f_ternary64(x f64) uint: if !x: 1 else: 0
f_ternary32(x f32) uint: if !x: 1 else: 0
f_loop64(x f64) uint:
 n=0
 while !x && n==0: n+=1
 n
f_loop32(x f32) uint:
 n=0
 while !x && n==0: n+=1
 n

main() uses io:
 z64 f64 = -0.0
 z32 f32 = -0.0
 p64 f64 = 0.0
 p32 f32 = 0.0
 n64 f64 = nan64()
 n32 f32 = nan32()
 t64 f64 = tiny64()
 t32 f32 = tiny32()
 print_u(f_not64(z64) as uint); puts("")
 print_u(f_not32(z32) as uint); puts("")
 print_u(f_and64(z64) as uint); puts("")
 print_u(f_or64(z64) as uint); puts("")
 print_u(f_or64_rhs(z64) as uint); puts("")
 print_u(f_and32(z32) as uint); puts("")
 print_u(f_or32(z32) as uint); puts("")
 print_u(f_or32_rhs(z32) as uint); puts("")
 print_u(f_cast64(z64) as uint); puts("")
 print_u(f_cast32(z32) as uint); puts("")
 print_u(f_not64(1.0) as uint); puts("")
 print_u(f_not32(1.0) as uint); puts("")
 print_u(f_and64(1.0) as uint); puts("")
 print_u(f_or64(1.0) as uint); puts("")
 print_u(f_or64_rhs(1.0) as uint); puts("")
 print_u(f_and32(1.0) as uint); puts("")
 print_u(f_or32(1.0) as uint); puts("")
 print_u(f_or32_rhs(1.0) as uint); puts("")
 print_u(f_cast64(1.0) as uint); puts("")
 print_u(f_cast32(1.0) as uint); puts("")
 print_u(f_and64_rhs(z64) as uint); puts("")
 print_u(f_and32_rhs(z32) as uint); puts("")
 print_u(f_and64_rhs(1.0) as uint); puts("")
 print_u(f_and32_rhs(1.0) as uint); puts("")
 print_u(f_not64(p64) as uint); puts("")
 print_u(f_not32(p32) as uint); puts("")
 print_u(f_cast64(p64) as uint); puts("")
 print_u(f_cast32(p32) as uint); puts("")
 print_u(f_not64(n64) as uint); puts("")
 print_u(f_not32(n32) as uint); puts("")
 print_u(f_cast64(n64) as uint); puts("")
 print_u(f_cast32(n32) as uint); puts("")
 print_u(f_and64_rhs(n64) as uint); puts("")
 print_u(f_and32_rhs(n32) as uint); puts("")
 print_u(f_or64(n64) as uint); puts("")
 print_u(f_or32(n32) as uint); puts("")
 print_u(f_not64(t64) as uint); puts("")
 print_u(f_not32(t32) as uint); puts("")
 print_u(f_cast64(t64) as uint); puts("")
 print_u(f_cast32(t32) as uint); puts("")
 print_u(f_and64_rhs(t64) as uint); puts("")
 print_u(f_and32_rhs(t32) as uint); puts("")
 print_u(f_or64(t64) as uint); puts("")
 print_u(f_or32(t32) as uint); puts("")
 print_u(f_if64(z64)); puts("")
 print_u(f_if32(z32)); puts("")
 print_u(f_if64(1.0)); puts("")
 print_u(f_if32(1.0)); puts("")
 print_u(f_ternary64(z64)); puts("")
 print_u(f_ternary32(z32)); puts("")
 print_u(f_ternary64(1.0)); puts("")
 print_u(f_ternary32(1.0)); puts("")
 print_u(f_loop64(z64)); puts("")
 print_u(f_loop32(z32)); puts("")
 print_u(f_loop64(1.0)); puts("")
 print_u(f_loop32(1.0)); puts("")
 print_u(f_if64(n64)); puts("")
 print_u(f_if32(n32)); puts("")
 print_u(f_ternary64(n64)); puts("")
 print_u(f_ternary32(n32)); puts("")
 print_u(f_loop64(n64)); puts("")
 print_u(f_loop32(n32)); puts("")
 print_u(f_if64(t64)); puts("")
 print_u(f_if32(t32)); puts("")
 print_u(f_ternary64(t64)); puts("")
 print_u(f_ternary32(t32)); puts("")
 print_u(f_loop64(t64)); puts("")
 print_u(f_loop32(t32)); puts("")
"""
RV32_PROGRAM = """low() uint: (256 || false) as uint
high() uint: (0x1_0000_0000 || false) as uint
main() uint: (low() << 1) | high()
"""


def run(command: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=60)


def check_output(label: str, result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0, (label, result.stdout, result.stderr)
    actual = [line for line in result.stdout.splitlines() if line]
    assert actual == EXPECTED, (label, actual, result.stderr)


def check_interpreter(compiler: Path, source: Path, env: dict[str, str]) -> None:
    result = run([str(compiler), "run", "--release", "-t", "interp", str(source)], ROOT, env)
    check_output(f"{compiler.name} interpreter", result)


def check_c11(compiler: Path, cc: str, source: Path, temp: Path, env: dict[str, str]) -> None:
    generated = temp / f"{compiler.name}_neg_zero.c"
    binary = temp / f"{compiler.name}_neg_zero_c11"
    built = run(
        [str(compiler), "build", "--release", "-t", "c11", "-o", str(generated), str(source)],
        ROOT,
        env,
    )
    assert built.returncode == 0, (compiler, built.stdout, built.stderr)
    linked = run([cc, "-std=c11", "-O2", "-pthread", str(generated), "-o", str(binary)], ROOT, env)
    assert linked.returncode == 0, (cc, linked.stdout, linked.stderr)
    check_output(f"{compiler.name} C11", run([str(binary)], ROOT, env))


def check_direct(compiler: Path, target: str, source: Path, temp: Path, env: dict[str, str]) -> bool:
    runner = direct_runner(target, ROOT)
    if runner is None:
        print(f"SKIP {compiler.name} {target}: no direct runner")
        return False
    binary = temp / f"{compiler.name}_neg_zero_{target}"
    built = run(
        [str(compiler), "build", "--release", "--verify-output", "-t", target,
         "-o", str(binary), str(source)],
        ROOT,
        env,
    )
    assert built.returncode == 0, (compiler, target, built.stdout, built.stderr)
    check_output(f"{compiler.name} {target}", run([*runner, str(binary)], ROOT, env))
    return True


def check_wasi(compiler: Path, source: Path, temp: Path, env: dict[str, str]) -> bool:
    wasmtime = shutil.which("wasmtime")
    node = shutil.which("node")
    if wasmtime is None and node is None:
        print(f"SKIP {compiler.name} wasm32-wasi: wasmtime and node unavailable")
        return False
    binary = temp / f"{compiler.name}_neg_zero_wasi.wasm"
    built = run(
        [str(compiler), "build", "--release", "--verify-output", "-t", "wasm32-wasi",
         "-o", str(binary), str(source)],
        ROOT,
        env,
    )
    assert built.returncode == 0, (compiler, "wasm32-wasi", built.stdout, built.stderr)
    if wasmtime is not None:
        result = run([wasmtime, "run", str(binary)], ROOT, env)
    else:
        runner = temp / "neg_zero_wasi_runner.cjs"
        runner.write_text(
            "const fs = require('node:fs');\n"
            "const { WASI } = require('node:wasi');\n"
            "const wasmPath = process.argv[2];\n"
            "const wasi = new WASI({version: 'preview1', args: [wasmPath], env: process.env, returnOnExit: true});\n"
            "WebAssembly.instantiate(fs.readFileSync(wasmPath), {wasi_snapshot_preview1: wasi.wasiImport})\n"
            ".then(({instance}) => { process.exitCode = wasi.start(instance); })\n"
            ".catch((error) => { console.error(error); process.exitCode = 1; });\n",
            encoding="utf-8",
        )
        result = run([node, "--no-warnings", str(runner), str(binary)], temp, env)
    check_output(f"{compiler.name} wasm32-wasi", result)
    return True


def check_rv32_logical(compiler: Path, temp: Path, env: dict[str, str]) -> bool:
    if not HAS_UNICORN:
        print(f"SKIP {compiler.name} riscv32-raw logical: Unicorn unavailable")
        return False
    source = temp / "rv32_logical_truthiness.qq"
    binary = temp / f"{compiler.name}_rv32_logical_truthiness.bin"
    source.write_text(RV32_PROGRAM, encoding="utf-8")
    built = run(
        [str(compiler), "build", "--release", "--freestanding", "--stack-limit", "4096",
         "-t", "riscv32-raw", "-o", str(binary), str(source)],
        ROOT,
        env,
    )
    assert built.returncode == 0, (compiler, "riscv32-raw", built.stdout, built.stderr)
    uart, result = run_raw_rv32_kernel(binary)
    assert (uart, result) == (b"", 3), (compiler.name, uart, result)
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--require-rv32", action="store_true")
    parser.add_argument("--targets", nargs="*", default=["x86_64-linux", "aarch64-linux", "riscv64-linux"])
    args = parser.parse_args()
    if args.require_rv32 and not HAS_UNICORN:
        parser.error("--require-rv32 needs Unicorn")
    compilers = tuple(dict.fromkeys((args.qq.resolve(), args.qqc.resolve())))
    env = {**os.environ, "QQ_STD": os.environ.get("QQ_STD", str(ROOT / "std"))}
    with tempfile.TemporaryDirectory(prefix="qq_neg_zero_") as directory:
        temp = Path(directory)
        source = temp / "neg_zero_truthiness.qq"
        source.write_text(PROGRAM, encoding="utf-8")
        for compiler in compilers:
            check_interpreter(compiler, source, env)
            check_c11(compiler, args.cc, source, temp, env)
        checked_targets = [
            target for target in args.targets
            if check_direct(args.qq.resolve(), target, source, temp, env)
        ]
        wasi = check_wasi(args.qq.resolve(), source, temp, env)
        rv32 = check_rv32_logical(args.qq.resolve(), temp, env)
    coverage = ["interp", "C11"]
    if checked_targets:
        coverage.append(f"direct {', '.join(checked_targets)}")
    if wasi:
        coverage.append("wasm32-wasi")
    if rv32:
        coverage.append("riscv32-raw logical")
    print(f"PASS negative-zero truthiness: {', '.join(coverage)}")


if __name__ == "__main__":
    main()
