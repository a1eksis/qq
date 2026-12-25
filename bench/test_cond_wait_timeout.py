#!/usr/bin/env python3
"""Exercise timed condition waits for timeout, wakeup, and null handles."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]

PROGRAM = """struct State: mu,cv,ready,woke uint

_waiter(raw uint) uses mem sync:
 s=raw as *State
 mutex_lock(s.mu)
 atomic_store(&s.ready,1)
 if cond_wait_timeout(s.cv,s.mu,0xffffffffffffffff): atomic_store(&s.woke,1) else: atomic_store(&s.woke,2)
 mutex_unlock(s.mu)

main() int uses alloc mem sync:
 mu=mutex_new()
 cv=cond_new()
 mutex_lock(mu)
 timed=true
 attempts=0
 while timed&&attempts<100:
  timed=cond_wait_timeout(cv,mu,1)
  attempts+=1
 null_cv=cond_wait_timeout(0,mu,1)
 mutex_unlock(mu)
 null_mu=cond_wait_timeout(cv,0,1)
 if timed||null_cv||null_mu: return 1
 s=State{mu=mu cv=cv ready=0 woke=0}
 h=thread_spawn(_waiter,(&s) as uint)
 if h==0: return 2
 while atomic_load(&s.ready)==0: _=0
 mutex_lock(mu)
 cond_signal(cv)
 mutex_unlock(mu)
 if thread_join(h)!=0: return 3
 if atomic_load(&s.woke)!=1: return 4+atomic_load(&s.woke)
 cond_free(cv)
 mutex_free(mu)
 0
"""

TRAP_GATE_PROGRAM = """main() int uses mem sync:
 if cond_wait_timeout(0,0,1): return 1
 return 0
"""

UNTIMED_PROGRAM = """main() int uses mem sync:
 cond_wait(0,0)
 return 0
"""

WASI_PROGRAM = """main() int uses mem sync:
 if cond_wait_timeout(0,0,1): return 1
 return 0
"""

def run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=60)


def build_c11(compiler: Path, cc: str, temp: Path) -> Path:
    source = temp / f"cond_wait_timeout_{compiler.stem}.qq"
    generated = source.with_suffix(".c")
    binary = source.with_suffix("")
    source.write_text(PROGRAM, encoding="utf-8")
    env = {**os.environ, "QQ_STD": str(ROOT / "std")}
    built = subprocess.run(
        [str(compiler), "build", "--release", "-t", "c11", "-o", str(generated), str(source)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert built.returncode == 0, (compiler, built.stdout, built.stderr)
    linked = run([cc, "-std=c11", "-O2", "-pthread", str(generated), "-o", str(binary)], ROOT)
    assert linked.returncode == 0, (compiler, linked.stdout, linked.stderr)
    result = run([str(binary)], ROOT)
    assert result.returncode == 0, (compiler, result.stdout, result.stderr)
    gate_source = temp / f"cond_wait_timeout_trap_gate_{compiler.stem}.qq"
    gate_c = gate_source.with_suffix(".c")
    gate_binary = gate_source.with_suffix("")
    gate_source.write_text(TRAP_GATE_PROGRAM, encoding="utf-8")
    gate_build = subprocess.run(
        [str(compiler), "build", "--release", "-t", "c11", "-o", str(gate_c), str(gate_source)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert gate_build.returncode == 0, (compiler, gate_build.stdout, gate_build.stderr)
    gate_link = run([cc, "-std=c11", "-O2", "-pthread", str(gate_c), "-o", str(gate_binary)], ROOT)
    assert gate_link.returncode == 0, (compiler, gate_link.stdout, gate_link.stderr)
    gate_result = run([str(gate_binary)], ROOT)
    assert gate_result.returncode == 0, (compiler, gate_result.stdout, gate_result.stderr)
    untimed_source = temp / f"cond_wait_untimed_{compiler.stem}.qq"
    untimed_c = untimed_source.with_suffix(".c")
    untimed_binary = untimed_source.with_suffix("")
    untimed_source.write_text(UNTIMED_PROGRAM, encoding="utf-8")
    untimed_build = subprocess.run(
        [str(compiler), "build", "--release", "-t", "c11", "-o", str(untimed_c), str(untimed_source)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert untimed_build.returncode == 0, (compiler, untimed_build.stdout, untimed_build.stderr)
    untimed_link = run([cc, "-std=c11", "-O2", "-pthread", str(untimed_c), "-o", str(untimed_binary)], ROOT)
    assert untimed_link.returncode == 0, (compiler, untimed_link.stdout, untimed_link.stderr)
    untimed_result = run([str(untimed_binary)], ROOT)
    assert untimed_result.returncode == 0, (compiler, untimed_result.stdout, untimed_result.stderr)
    return binary


def build_direct(compiler: Path, target: str, runner: tuple[str, ...], temp: Path) -> Path:
    source = temp / f"cond_wait_timeout_{compiler.stem}_{target}.qq"
    binary = source.with_suffix("")
    source.write_text(PROGRAM, encoding="utf-8")
    env = {**os.environ, "QQ_STD": str(ROOT / "std")}
    built = subprocess.run(
        [str(compiler), "build", "--release", "--verify-output", "-t", target,
         "-o", str(binary), str(source)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert built.returncode == 0, (compiler, target, built.stdout, built.stderr)
    result = run([*runner, str(binary)], ROOT)
    assert result.returncode == 0, (compiler, target, result.returncode, result.stdout, result.stderr)
    return binary


def assert_wasi_rejects_timeout(compiler: Path, temp: Path) -> None:
    source = temp / f"cond_wait_timeout_{compiler.stem}_wasi.qq"
    output = source.with_suffix(".wasm")
    source.write_text(WASI_PROGRAM, encoding="utf-8")
    env = {**os.environ, "QQ_STD": str(ROOT / "std")}
    result = subprocess.run(
        [str(compiler), "build", "--release", "-t", "wasm32-wasi", "-o", str(output), str(source)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode != 0, (compiler, result.stdout, result.stderr)
    assert "wasm32-wasi" in result.stdout + result.stderr, (compiler, result.stdout, result.stderr)


def assert_raw_rejects_timeout(compiler: Path, temp: Path) -> None:
    source = temp / f"cond_wait_timeout_{compiler.stem}_raw.qq"
    output = source.with_suffix("")
    source.write_text(WASI_PROGRAM, encoding="utf-8")
    env = {**os.environ, "QQ_STD": str(ROOT / "std")}
    result = subprocess.run(
        [str(compiler), "build", "--release", "-t", "x86_64-raw", "-o", str(output), str(source)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode != 0, (compiler, result.stdout, result.stderr)
    assert "unsupported builtin cond_wait_timeout" in result.stdout + result.stderr, (compiler, result.stdout, result.stderr)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--targets", nargs="*", default=["x86_64-linux", "aarch64-linux", "riscv64-linux"])
    args = parser.parse_args()
    compilers = tuple(dict.fromkeys((args.qq.resolve(), args.qqc.resolve())))
    with tempfile.TemporaryDirectory(prefix="qq_cond_timeout_") as directory:
        temp = Path(directory)
        for compiler in compilers:
            build_c11(compiler, args.cc, temp)
            if compiler == args.qq.resolve():
                assert_wasi_rejects_timeout(compiler, temp)
                assert_raw_rejects_timeout(compiler, temp)
                for target in args.targets:
                    runner = direct_runner(target, ROOT)
                    if runner is None:
                        print(f"SKIP {compiler.name} {target}: no direct runner")
                        continue
                    build_direct(compiler, target, runner, temp)
            targets = ", ".join(args.targets) or "none" if compiler == args.qq.resolve() else "SDK C11 only"
            print(f"PASS {compiler.name}: C11, direct targets {targets}")


if __name__ == "__main__":
    main()
