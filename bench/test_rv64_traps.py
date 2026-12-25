#!/usr/bin/env python3
"""Check Linux RV64 direct trap diagnostics and release output parity."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import subprocess

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("riscv64-linux",)
MAX_U64 = 18_446_744_073_709_551_615

BOUNDS = """leaf(xs const []uint, i uint) uint:
 if i == 3:
  return xs[i]
 xs[i]
outer(xs const []uint, i uint) uint:
 leaf(xs, i) + 1
main() uses io:
 xs = [7, 11, 13]
 n = args_len()
 if n == 1: print_u(outer(xs, 18_446_744_073_709_551_615))
 else:
  if n == 2: print_u(outer(xs, 3))
  else: print_u(outer(xs, 2))
"""

RECURSIVE = """boom(n uint) uint:
 if n == 0: assert(false)
 boom(n - 1) + 1
main() uint: boom(80)
"""

CALLBACK = """inc(x uint) uint: x + 1
bad(x uint) uint:
 if x == 0: assert(false)
 x + 1
dispatch(f fn(uint) uint, x uint) uint: f(x)
main() uses io:
 n = args_len()
 if n == 1: print_u(dispatch(inc, 0))
 else: print_u(dispatch(bad, 0))
"""

CLEANUP = """struct Item: a uint
Item.close():
 assert(a == 99)
consume(n uint) uint:
 m = Item{n}
 m.a + 7
main() uses io:
 print_u(consume(args_len()))
"""

CONTRACT = """safe_div(a, b uint) uint req b > 0:
 a / b
main() uses io:
 print_u(safe_div(9, 0))
"""

SLICE = """main() uses io:
 a = [1, 2, 3]
 b = a[2..1]
 print_u(b.len)
"""


def run(cmd: list[str | Path], *, cwd: Path = ROOT, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    return subprocess.run([str(arg) for arg in cmd], cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=timeout)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_bounds(stderr: str, basename: str, line: int, call_line: int, index: int) -> None:
    expected = (
        "qq trap 0x05 (bounds)\n"
        f"  index {index} >= len 3\n"
        f"  in leaf ({basename}:{line})\n"
        f"  in outer ({basename}:6)\n"
        f"  in main ({basename}:{call_line})\n"
    )
    assert stderr == expected, f"expected:\n{expected}actual:\n{stderr}"


def build_pair(qq: Path, source: Path, target: str, out_dir: Path) -> tuple[Path, Path, Path, Path, Path]:
    plain = out_dir / f"{source.stem}-{target}-release"
    debug = out_dir / f"{source.stem}-{target}-g"
    verified = out_dir / f"{source.stem}-{target}-debug-verified"
    release_debug = out_dir / f"{source.stem}-{target}-release-g"
    release_verified = out_dir / f"{source.stem}-{target}-release-debug-verified"
    base = [qq, "build", "-t", target, "-o"]
    for dest, flags in ((plain, ["--release"]), (debug, ["-g"]),
                        (verified, ["--debug", "--verify-output"]),
                        (release_debug, ["--release", "-g"]),
                        (release_verified, ["--release", "--debug", "--verify-output"])):
        result = run([*base, dest, *flags, source])
        assert result.returncode == 0, f"{target} build {flags} failed\n{result.stderr}"
    assert sha256(debug) == sha256(verified), f"{target} -g and --debug --verify-output differ"
    assert sha256(release_debug) == sha256(release_verified), f"{target} release debug and verified output differ"
    assert str(source.parent).encode() not in debug.read_bytes(), "source directory leaked into RV64 debug binary"
    return plain, debug, verified, release_debug, release_verified


def required_runner(target: str) -> tuple[str, ...]:
    runner = direct_runner(target, ROOT)
    assert runner is not None, f"no native or QEMU-user runner available for {target}"
    return runner


def run_binary(runner: tuple[str, ...], binary: Path, args: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
    return run([*runner, binary, *args])


def check_bounds_fixture(qq: Path, proof_dir: Path, runners: dict[str, tuple[str, ...]]) -> None:
    source = proof_dir / "rv64_bounds.qq"
    source.write_text(BOUNDS)
    builds = {target: build_pair(qq, source, target, proof_dir) for target in TARGETS}
    names = source.name
    debug_results = {}
    for target in TARGETS:
        runner = runners[target]
        plain, debug, _verified, release_debug, _release_verified = builds[target]
        for args, index, trap_line, call_line in (
            ((), MAX_U64, 4, 10),
            (("one",), 3, 3, 12),
        ):
            compact = run_binary(runner, plain, args)
            assert compact.returncode == 1 and compact.stderr == "qq trap 0x05\n", compact
            detailed = run_binary(runner, debug, args)
            assert detailed.returncode == 1, detailed
            check_bounds(detailed.stderr, names, trap_line, call_line, index)
            release_detailed = run_binary(runner, release_debug, args)
            assert release_detailed.returncode == 1, release_detailed
            check_bounds(release_detailed.stderr, names, trap_line, call_line, index)
            debug_results[(target, args)] = detailed.stderr
        safe = run_binary(runner, plain, ("one", "two"))
        assert safe.returncode == 0 and safe.stdout == "14\n" and safe.stderr == "", safe


def check_recursive_fixture(qq: Path, proof_dir: Path, runners: dict[str, tuple[str, ...]]) -> None:
    source = proof_dir / "rv64_recursive.qq"
    source.write_text(RECURSIVE)
    builds = {target: build_pair(qq, source, target, proof_dir) for target in TARGETS}
    outputs = {}
    for target in TARGETS:
        runner = runners[target]
        plain, debug, _verified, release_debug, _release_verified = builds[target]
        compact = run_binary(runner, plain)
        assert compact.returncode == 1 and compact.stderr == "qq trap 0x01\n", compact
        detailed = run_binary(runner, debug)
        assert detailed.returncode == 1, detailed
        frames = [line for line in detailed.stderr.splitlines() if line.startswith("  in ")]
        assert len(frames) == 64, f"{target} emitted {len(frames)} frames\n{detailed.stderr}"
        expected = (
            "qq trap 0x01 (assert)\n"
            "  in boom (rv64_recursive.qq:2)\n"
            + "  in boom (rv64_recursive.qq:3)\n" * 63
            + "  ... (stack truncated)\n"
        )
        assert detailed.stderr == expected, f"expected:\n{expected}actual:\n{detailed.stderr}"
        outputs[target] = detailed.stderr



def check_callback_fixture(qq: Path, proof_dir: Path, runner: tuple[str, ...]) -> None:
    source = proof_dir / "rv64_callback.qq"
    source.write_text(CALLBACK)
    _plain, debug, _verified, release_debug, _release_verified = build_pair(qq, source, TARGETS[0], proof_dir)
    safe = run_binary(runner, debug)
    assert safe.returncode == 0 and safe.stdout == "1\n" and safe.stderr == "", safe
    trapped = run_binary(runner, debug, ("x",))
    expected = (
        "qq trap 0x01 (assert)\n"
        "  in bad (rv64_callback.qq:3)\n"
        "  in dispatch (rv64_callback.qq:5)\n"
        "  in main (rv64_callback.qq:9)\n"
    )
    assert trapped.returncode == 1 and trapped.stderr == expected, trapped
    release = run_binary(runner, release_debug, ("x",))
    assert release.returncode == 1 and release.stderr == expected, release


def check_cleanup_fixture(qq: Path, proof_dir: Path, runner: tuple[str, ...]) -> None:
    source = proof_dir / "rv64_cleanup.qq"
    source.write_text(CLEANUP)
    _plain, debug, _verified, release_debug, _release_verified = build_pair(qq, source, TARGETS[0], proof_dir)
    trapped = run_binary(runner, debug)
    expected = (
        "qq trap 0x01 (assert)\n"
        "  in Item.close (rv64_cleanup.qq:3)\n"
        "  in consume (rv64_cleanup.qq:6)\n"
        "  in main (rv64_cleanup.qq:8)\n"
    )
    assert trapped.returncode == 1 and trapped.stderr == expected, trapped
    release = run_binary(runner, release_debug)
    assert release.returncode == 1 and release.stderr == expected, release


def check_contract_fixture(qq: Path, proof_dir: Path, runner: tuple[str, ...]) -> None:
    source = proof_dir / "rv64_contract.qq"
    source.write_text(CONTRACT)
    _plain, debug, _verified, release_debug, _release_verified = build_pair(qq, source, TARGETS[0], proof_dir)
    trapped = run_binary(runner, debug)
    expected = (
        "qq trap 0x02 (req)\n"
        "  in safe_div (rv64_contract.qq:1)\n"
        "  in main (rv64_contract.qq:4)\n"
    )
    assert trapped.returncode == 1 and trapped.stderr == expected, trapped
    release = run_binary(runner, release_debug)
    assert release.returncode == 1 and release.stderr == expected, release


def check_slice_fixture(qq: Path, proof_dir: Path, runner: tuple[str, ...]) -> None:
    source = proof_dir / "rv64_slice.qq"
    source.write_text(SLICE)
    _plain, debug, _verified, release_debug, _release_verified = build_pair(qq, source, TARGETS[0], proof_dir)
    trapped = run_binary(runner, debug)
    expected = (
        "qq trap 0x05 (bounds)\n"
        "  lo 2 > hi 1\n"
        "  in main (rv64_slice.qq:3)\n"
    )
    assert trapped.returncode == 1 and trapped.stderr == expected, trapped
    release = run_binary(runner, release_debug)
    assert release.returncode == 1 and release.stderr == expected, release


def check_old_compiler(old_qq: Path, proof_dir: Path, runner: tuple[str, ...]) -> None:
    source = proof_dir / "rv64_bounds.qq"
    old_bin = proof_dir / "rv64_bounds-old-riscv64-linux-debug"
    result = run([old_qq, "build", "-t", "riscv64-linux", "-g", "-o", old_bin, source])
    assert result.returncode == 0, f"old compiler build failed\n{result.stderr}"
    old = run_binary(runner, old_bin)
    assert old.returncode == 1, old
    assert old.stderr == "qq trap 0x05\n", (
        "baseline compiler unexpectedly emitted detailed RV64 diagnostics\n" + old.stderr
    )
    new_bin = proof_dir / "rv64_bounds-riscv64-linux-g"
    new = run_binary(runner, new_bin)
    assert new.returncode == 1 and "rv64_bounds.qq:4" in new.stderr, new
    print("PASS old compiler compact-trap failure, new compiler source-location success")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--old-qq", type=Path,
                        help="optional baseline compiler used to demonstrate the missing RV64 diagnostics")
    parser.add_argument("--proof-dir", type=Path, default=ROOT / ".proof" / "rv64_traps")
    args = parser.parse_args()
    qq = args.qq.resolve()
    proof_dir = args.proof_dir.resolve()
    proof_dir.mkdir(parents=True, exist_ok=True)
    runners = {target: required_runner(target) for target in TARGETS}
    check_bounds_fixture(qq, proof_dir, runners)
    print("PASS RV64 bounds values, source sites, release output, and debug-build hash")
    check_recursive_fixture(qq, proof_dir, runners)
    print("PASS RV64 recursive trap output, 64-frame limit, and exact truncation marker")
    runner = runners[TARGETS[0]]
    check_callback_fixture(qq, proof_dir, runner)
    print("PASS RV64 indirect-call target preservation, caller sites, and debug return path")
    check_cleanup_fixture(qq, proof_dir, runner)
    print("PASS RV64 implicit cleanup call source locations")
    check_contract_fixture(qq, proof_dir, runner)
    print("PASS RV64 contract expression source location")
    check_slice_fixture(qq, proof_dir, runner)
    print("PASS RV64 slice bounds operand detail and source location")
    if args.old_qq:
        check_old_compiler(args.old_qq.resolve(), proof_dir, runners["riscv64-linux"])


if __name__ == "__main__":
    main()
