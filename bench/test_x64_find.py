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


def fixture() -> tuple[str, int]:
    lines = ["import std/str", "", "main() int:", f' needle="{NEEDLE}"']
    code = 1
    for length in range(97):
        lines.append(f' if str.find("{"a" * length}",needle)!=none: return {code}')
        code += 1
        if length >= len(NEEDLE):
            start = length - len(NEEDLE)
            hay = "a" * start + NEEDLE
            lines.append(f' if (str.find("{hay}",needle)??999)!={start}: return {code}')
            code += 1
    for pos in range(81):
        hay = "a" * pos + NEEDLE + "a" * (80 - pos)
        lines.append(f' if (str.find("{hay}",needle)??999)!={pos}: return {code}')
        code += 1
    first = "a" * 31 + NEEDLE + "a" * 16 + NEEDLE
    lines.append(f' if (str.find("{first}",needle)??999)!=31: return {code}')
    code += 1
    false_pair = "b" + "x" + "a" * 14 + "f"
    false_then_match = false_pair + "a" * 23 + NEEDLE + "a" * 8
    lines.append(
        f' if (str.find("{false_then_match}",needle)??999)!=40: return {code}'
    )
    code += 1
    vector_false_then_match = "a" * 26 + false_pair + "a" * 9 + NEEDLE + "a" * 8
    lines.append(
        f' if (str.find("{vector_false_then_match}",needle)??999)!=52: return {code}'
    )
    code += 1
    lines.append(" 0")
    return "\n".join(lines) + "\n", code


def run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def build_and_check(compiler: Path, label: str, source: Path, expected: str,
                    env: dict[str, str], td: Path) -> str:
    exe = td / label
    run([str(compiler), "build", "--release", "-g", "-t", "x86_64-linux",
         "--verify-output", "-o", str(exe), str(source)], env)
    actual = run([str(exe)], env).stdout
    if actual != expected:
        raise AssertionError(f"{label} output mismatch: got {actual!r}, expected {expected!r}")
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
        fixture_text, expected_sum = fixture()
        source.write_text(fixture_text, encoding="utf-8")
        expected = ""
        if args.candidate_compiler is None:
            candidate = td / "qq-candidate"
            run([str(stage0), "build", "--release", "-t", "x86_64-linux",
                 "--verify-output", "-o", str(candidate), str(ROOT / "selfhost/src/main.qq")], env)
        else:
            candidate = args.candidate_compiler.resolve()
            if not candidate.is_file():
                raise SystemExit(f"Candidate compiler not found: {candidate}")

        baseline_exe = build_and_check(stage0, "stage0-fixture", source, expected, env, td)
        candidate_exe = build_and_check(candidate, "candidate-fixture", source, expected, env, td)
        baseline_asm = run(["objdump", "-d", "--disassemble=str.find", baseline_exe], env).stdout
        candidate_asm = run(["objdump", "-d", "--disassemble=str.find", candidate_exe], env).stdout
        baseline_pairs = len(re.findall(r"\bpand\s+%", baseline_asm))
        candidate_pairs = len(re.findall(r"\bpand\s+%", candidate_asm))
        wide_checks = len(re.findall(r"\bcmp\s+\$0x20,%rdx", candidate_asm))
        if baseline_pairs != 1 or re.search(r"\bcmp\s+\$0x20,%rdx", baseline_asm):
            raise AssertionError("Stage 0 baseline did not retain the 16-candidate filter")
        if candidate_pairs != 2 or wide_checks < 1:
            raise AssertionError("candidate did not emit the two-vector 32-candidate filter")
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
        print(f"PASS Stage 0 and candidate: --verify-output, {expected_sum} boundary, false-probe, and ordering cases")
        print("PASS str.find code shape: two 16-byte probes, 32-byte decrement, and backward loop")


if __name__ == "__main__":
    main()
