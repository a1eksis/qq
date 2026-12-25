#!/usr/bin/env python3
"""Check direct x86-64 last-byte search at vector and slice boundaries."""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE0 = ROOT / "target" / "release" / "qqc"
SLICES = (
    (0, 0),
    (0, 1),
    (0, 7),
    (0, 8),
    (0, 15),
    (0, 16),
    (0, 17),
    (0, 31),
    (0, 32),
    (0, 33),
    (0, 63),
    (0, 64),
    (0, 65),
    (1, 65),
    (8, 64),
    (32, 64),
    (32, 63),
)
LARGE_MARKERS = (0, 7, 15, 31, 63, 64, 127, 128, 191, 192, 255, 256)
LARGE_SLICES = (
    (0, 0),
    (0, 1),
    (0, 15),
    (0, 16),
    (0, 17),
    (0, 63),
    (0, 64),
    (0, 65),
    (0, 127),
    (0, 128),
    (0, 129),
    (0, 191),
    (0, 192),
    (0, 193),
    (0, 255),
    (0, 256),
    (0, 257),
    (1, 257),
    (64, 257),
    (128, 257),
    (192, 257),
    (193, 255),
)
NO_HIT_SCORE = 65536


def checked_rows(data: bytearray, slices: tuple[tuple[int, int], ...]) -> tuple[int, list[tuple[int, int, int | None]]]:
    score = 0
    rows = []
    for lo, hi in slices:
        found = data[lo:hi].rfind(b"\n")
        result = found if found >= 0 else None
        rows.append((lo, hi, result))
        if result is not None:
            score += result + 1
        elif lo < hi:
            score += NO_HIT_SCORE
        else:
            score += 1
    return score, rows


def oracle() -> tuple[int, list[tuple[int, int, int | None]], list[tuple[int, int, int | None]], list[tuple[int, int, int | None]], list[tuple[int, int, int | None]]]:
    data = bytearray(b"a" * 65)
    for at in (0, 7, 15, 31, 63, 64):
        data[at] = ord("\n")
    score, rows = checked_rows(data, SLICES)
    large = bytearray(b"b" * 257)
    for at in LARGE_MARKERS:
        large[at] = ord("\n")
    large_score, large_rows = checked_rows(large, LARGE_SLICES)
    tail_only = bytearray(b"c" * 257)
    tail_only[7] = ord("\n")
    tail_score, tail_rows = checked_rows(tail_only, ((0, 257),))
    no_hit = bytearray(b"d" * 257)
    miss_score, miss_rows = checked_rows(no_hit, ((0, 257),))
    dynamic = data[:8].rfind(b"a")
    if dynamic != 6:
        raise AssertionError(f"dynamic-byte oracle expected 6, got {dynamic}")
    constant_a = data[:65].rfind(b"a")
    if constant_a != 62:
        raise AssertionError(f"constant-byte oracle expected 62, got {constant_a}")
    return score + large_score + tail_score + miss_score + dynamic + constant_a + 11, rows, large_rows, tail_rows, miss_rows


def fixture() -> str:
    expected_sum, rows, large_rows, tail_rows, miss_rows = oracle()
    lines = [
        "import std/io",
        "import std/str",
        "",
        "check_branch(s str, present bool, want uint) bool:",
        " if got=str.last_index_of_byte(s,'\\n'): present&&got==want else: !present",
        "",
        "check_value(s str, present bool, want uint) bool:",
        " found=str.last_index_of_byte(s,'\\n')",
        " if got=found: present&&got==want else: !present",
        "",
        "check_dynamic(s str, ch byte, want uint) bool:",
        " if got=str.last_index_of_byte(s,ch): got==want else: false",
        "",
        "check_constant_a(s str, want uint) bool:",
        " if got=str.last_index_of_byte(s,'a'): got==want else: false",
        "",
        "check_rsplit_unpack(s str, left, right str) bool:",
        " part_left,part_right=str.rsplit_once(s,\"/\") ?? (\"\",\"\")",
        " part_left==left&&part_right==right",
        "",
        "check_split_unpack(s str, left, right str) bool:",
        " part_left,part_right=str.split_once(s,\"/\") else { return false }",
        " part_left==left&&part_right==right",
        "",
        "main() int uses alloc io:",
        " data byte[65]",
        " for i..65: data[i]='a'",
        " data[0]='\\n'",
        " data[7]='\\n'",
        " data[15]='\\n'",
        " data[31]='\\n'",
        " data[63]='\\n'",
        " data[64]='\\n'",
        " sum=0",
    ]
    for lo, hi, found in rows:
        present = "true" if found is not None else "false"
        want = found if found is not None else 0
        expr = f"data[{lo}..{hi}] as str"
        lines.extend(
            (
                f" if !check_branch({expr},{present},{want})||!check_value({expr},{present},{want}): return 1",
                f" sum+={NO_HIT_SCORE if found is None and lo < hi else (found + 1 if found is not None else 1)}",
            )
        )
    lines.extend((" reverse_tail byte[257]", " for i..257: reverse_tail[i]='e'", " reverse_tail[7]='/'", " reverse_none byte[257]", " for i..257: reverse_none[i]='f'"))
    lines.extend((" large byte[257]", " for i..257: large[i]='b'"))
    for at in LARGE_MARKERS:
        lines.append(f" large[{at}]='\\n'")
    lines.extend((" tail_only byte[257]", " for i..257: tail_only[i]='c'", " tail_only[7]='\\n'", " no_hit byte[257]", " for i..257: no_hit[i]='d'"))
    for lo, hi, found in large_rows:
        present = "true" if found is not None else "false"
        want = found if found is not None else 0
        expr = f"large[{lo}..{hi}] as str"
        contribution = NO_HIT_SCORE if found is None and lo < hi else (found + 1 if found is not None else 1)
        lines.extend(
            (
                f" if !check_branch({expr},{present},{want})||!check_value({expr},{present},{want}): return 1",
                f" sum+={contribution}",
            )
        )
    for name, rows_to_check in (("tail_only", tail_rows), ("no_hit", miss_rows)):
        for lo, hi, found in rows_to_check:
            present = "true" if found is not None else "false"
            want = found if found is not None else 0
            expr = f"{name}[{lo}..{hi}] as str"
            contribution = NO_HIT_SCORE if found is None and lo < hi else (found + 1 if found is not None else 1)
            lines.extend(
                (
                    f" if !check_branch({expr},{present},{want})||!check_value({expr},{present},{want}): return 1",
                    f" sum+={contribution}",
                )
            )
    lines.extend(
        (
            " if !check_dynamic(data[..8] as str,'a',6): return 1",
            " sum+=7",
            " if !check_constant_a(data[..65] as str,62): return 1",
            " sum+=63",
            " if !check_rsplit_unpack(\"a/b/c/d\",\"a/b/c\",\"d\"): return 1",
            " if !check_rsplit_unpack(\"a/b\",\"a\",\"b\"): return 1",
            " if !check_rsplit_unpack(\"/a\",\"\",\"a\"): return 1",
            " if !check_rsplit_unpack(\"a/b/\",\"a/b\",\"\"): return 1",
            " if !check_rsplit_unpack(\"abc\",\"\",\"\"): return 1",
            " if !check_rsplit_unpack(reverse_tail[..] as str,reverse_tail[..7] as str,reverse_tail[8..257] as str): return 1",
            " if !check_rsplit_unpack(reverse_none[..] as str,\"\",\"\"): return 1",
            " sum+=7",
            " if !check_split_unpack(\"a/b/c\",\"a\",\"b/c\"): return 1",
            " if check_split_unpack(\"abc\",\"\",\"\"): return 1",
            " sum+=2",
            " out=str.buf_new()",
            " out.push_u64(sum)",
            " out.push_byte('\\n')",
            " if !io.write_all_fd(1,out.as_str()): return 1",
            " 0",
        )
    )
    if expected_sum <= 0:
        raise AssertionError("oracle checksum must be positive")
    return "\n".join(lines) + "\n"


def run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def build_and_check(compiler: Path, label: str, source: Path, expected: str, env: dict[str, str], td: Path) -> None:
    exe = td / label
    run(
        [
            str(compiler),
            "build",
            "--release",
            "-g",
            "-t",
            "x86_64-linux",
            "--verify-output",
            "-o",
            str(exe),
            str(source),
        ],
        env,
    )
    actual = run([str(exe)], env).stdout
    if actual != expected:
        raise AssertionError(f"{label} output mismatch: got {actual!r}, expected {expected!r}")
    assembly = run(["objdump", "-d", "--disassemble=check_branch", str(exe)], env).stdout
    packed = "pcmpeqb" in assembly
    called_helper = "last_index_of_byte" in assembly
    split_assembly = run(["objdump", "-d", "--disassemble=check_split_unpack", str(exe)], env).stdout
    split_packed = "pcmpeqb" in split_assembly
    split_called = "str.split_once" in split_assembly
    reverse_assembly = run(["objdump", "-d", "--disassemble=check_rsplit_unpack", str(exe)], env).stdout
    reverse_called = "str.rsplit_once" in reverse_assembly
    reverse_packed = "pcmpeqb" in reverse_assembly
    if label == "stage0-fixture":
        if not called_helper or packed:
            raise AssertionError("Stage 0 baseline did not retain the scalar last-byte helper")
        if not reverse_called or reverse_packed:
            raise AssertionError("Stage 0 baseline did not retain generic last-match splitting")
    else:
        if called_helper or not packed:
            raise AssertionError("candidate did not inline the reverse-byte search")
        if reverse_called or not reverse_packed:
            raise AssertionError("candidate did not inline a last-match reverse unpack")
    if not split_packed or split_called:
        raise AssertionError(f"{label} did not preserve the inline forward split path")
    print(f"PASS {label}: --verify-output, Python oracle, and forward/reverse code shape")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage0", type=Path, default=STAGE0)
    parser.add_argument("--candidate-compiler", type=Path)
    args = parser.parse_args()
    stage0 = args.stage0.resolve()
    if not stage0.is_file():
        raise SystemExit(f"Stage 0 compiler not found: {stage0}")
    expected_sum, *_ = oracle()
    expected = f"{expected_sum}\n"
    env = os.environ.copy()
    env["QQ_STD"] = str(ROOT / "std")

    with tempfile.TemporaryDirectory(prefix="qq-x64-last-byte-") as temp:
        td = Path(temp)
        source = td / "last_byte_boundary.qq"
        source.write_text(fixture())
        if args.candidate_compiler is None:
            candidate = td / "qq-candidate"
            run(
                [
                    str(stage0),
                    "build",
                    "--release",
                    "-t",
                    "x86_64-linux",
                    "--verify-output",
                    "-o",
                    str(candidate),
                    str(ROOT / "selfhost/src/main.qq"),
                ],
                env,
            )
        else:
            candidate = args.candidate_compiler.resolve()
            if not candidate.is_file():
                raise SystemExit(f"Candidate compiler not found: {candidate}")
        build_and_check(stage0, "stage0-fixture", source, expected, env, td)
        build_and_check(candidate, "candidate-fixture", source, expected, env, td)


if __name__ == "__main__":
    main()
