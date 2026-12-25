#!/usr/bin/env python3
"""Check direct x86-64 wide pair filtering in str.find."""

import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE0 = ROOT / "target" / "release" / "qqc"
NEEDLE = "b123456789abcdef"


def fixture() -> tuple[str, list[str]]:
    cases = []
    for length in range(97):
        cases.append("a" * length)
        if length >= len(NEEDLE):
            cases.append("a" * (length - len(NEEDLE)) + NEEDLE)
    for pos in range(81):
        cases.append("a" * pos + NEEDLE + "a" * (80 - pos))
    cases.append("a" * 31 + NEEDLE + "a" * 16 + NEEDLE)
    # Match the first and last byte exactly, then force the next probe to change.
    false_pair = NEEDLE[0] + "x" * (len(NEEDLE) - 2) + NEEDLE[-1]
    for pos in (0, 8, 23, 24, 26, 39, 40):
        cases.append("a" * pos + false_pair + "a" * 24 + NEEDLE + "a" * 8)
    lines = [
        "import std/io",
        "import std/str",
        "probe(hay str) uses io alloc:",
        f' if str.find(hay,"{NEEDLE}") as i: io.println(f"{{i}}")',
        ' else: io.println("-1")',
        "main() uses io alloc:",
    ]
    lines.extend(f' probe("{hay}")' for hay in cases)
    expected = [str(hay.encode().find(NEEDLE.encode())) for hay in cases]
    return "\n".join(lines) + "\n", expected


def run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def build_and_check(compiler: Path, exe: Path, source: Path, expected: list[str],
                    env: dict[str, str], *flags: str) -> str:
    run([str(compiler), "build", "--release", *flags, "-o", str(exe), str(source)], env)
    actual = run([str(exe)], env).stdout.splitlines()
    if len(actual) != len(expected):
        raise AssertionError(f"{exe.name}: got {len(actual)} results, expected {len(expected)}")
    for case, (got, want) in enumerate(zip(actual, expected), 1):
        if got != want:
            raise AssertionError(f"{exe.name} case {case}: got {got}, expected {want}")
    return str(exe)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage0", type=Path, default=STAGE0)
    parser.add_argument("--candidate-compiler", type=Path)
    args = parser.parse_args()
    stage0 = args.stage0.resolve()
    if not stage0.is_file():
        raise SystemExit(f"Stage 0 compiler not found: {stage0}")
    if shutil.which("objdump") is None:
        raise SystemExit("objdump is required for the x86-64 code-shape check")
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))

    with tempfile.TemporaryDirectory(prefix="qq-x64-find-") as temp:
        td = Path(temp)
        source = td / "find_boundaries.qq"
        fixture_text, expected = fixture()
        source.write_text(fixture_text, encoding="utf-8")
        if args.candidate_compiler is None:
            candidate = td / "qq-candidate"
            run([str(stage0), "build", "--release", "-t", "x86_64-linux",
                 "--verify-output", "-o", str(candidate), str(ROOT / "selfhost/src/main.qq")], env)
        else:
            candidate = args.candidate_compiler.resolve()
            if not candidate.is_file():
                raise SystemExit(f"Candidate compiler not found: {candidate}")

        # Direct targets and --verify-output delegate to the installed selfhost.
        # Use Stage 0's C11 backend to exercise a separate implementation.
        build_and_check(stage0, td / "stage0-fixture", source, expected, env)
        candidate_exe = build_and_check(candidate, td / "candidate-fixture", source, expected, env,
                                        "-g", "-t", "x86_64-linux", "--verify-output")
        candidate_asm = run(["objdump", "-d", "--disassemble=str.find", candidate_exe], env).stdout
        pair_matches = list(re.finditer(r"\bpand\s+%xmm\d+,%xmm\d+", candidate_asm))
        if len(pair_matches) != 2:
            raise AssertionError("candidate did not retain exactly two vector pair reductions")
        if any(
            not re.search(r"\bpmovmskb\b", candidate_asm[pair.end():pair.end() + 256])
            for pair in pair_matches
        ):
            raise AssertionError("candidate did not convert both vector pairs into candidate masks")
        first_step = re.search(
            r"\badd\s+\$0x10,(%r[a-z0-9]+)",
            candidate_asm[pair_matches[0].end():pair_matches[1].start()],
        )
        loop_tail = candidate_asm[pair_matches[1].end():]
        second_step = re.search(r"\badd\s+\$0x10,(%r[a-z0-9]+)", loop_tail)
        loop_cmp = re.search(r"\bcmp\s+\$0x20,%rdx", loop_tail)
        loop_back = re.search(
            r"(?m)^\s*([0-9a-f]+):[^\n]*\bjae\s+(?:0x)?([0-9a-f]+)",
            loop_tail[loop_cmp.end():] if loop_cmp else "",
        )
        if not first_step or not second_step or first_step.group(1) != second_step.group(1):
            raise AssertionError("candidate does not advance the same index register by 16 per vector")
        if not re.search(r"\bsub\s+\$0x20,%rdx", loop_tail) or not loop_cmp:
            raise AssertionError("candidate does not subtract and retest 32 remaining candidates")
        if not loop_back or int(loop_back.group(2), 16) >= int(loop_back.group(1), 16):
            raise AssertionError("candidate does not branch back over both vector probes")
        print(f"PASS Stage 0 C11 and verified x86-64: {len(expected)} boundary, false-probe, and ordering cases")
        print("PASS str.find code shape: two 16-byte probes, 32-byte decrement, and backward loop")


if __name__ == "__main__":
    main()
