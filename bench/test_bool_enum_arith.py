#!/usr/bin/env python3
"""Verify bool and enum arithmetic rejection across Stage 0 and Selfhost."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NUM_MSG = "arithmetic and bitwise operators require numeric operands"
SHIFT_MSG = "shift count must be an integer"


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    msg_substr: str = ""
    old_passed: bool = False


CASES = (
    # Runtime bool binary arithmetic and shifts
    Case("rt_bool_add", "f(a bool, b bool) bool: a + b\nmain(): _ = f(true, false)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_sub", "f(a bool, b bool) bool: a - b\nmain(): _ = f(true, false)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_mul", "f(a bool, b bool) bool: a * b\nmain(): _ = f(true, false)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_div", "f(a bool, b bool) bool uses div: a / b\nmain() uses div: _ = f(true, true)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_rem", "f(a bool, b bool) bool uses div: a % b\nmain() uses div: _ = f(true, true)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_shl", "f(a bool) bool: a << 1\nmain(): _ = f(true)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_shr", "f(a bool) bool: a >> 1\nmain(): _ = f(true)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_shift_rhs_bool", "f(x uint, b bool) uint: x << b\nmain(): _ = f(1, true)\n", ("E116",), SHIFT_MSG),
    Case("rt_bool_mixed_uint_add", "f(x uint, b bool) uint: x + b\nmain(): _ = f(1, true)\n", ("E116",), NUM_MSG, old_passed=True),
    # Runtime bool unary and inc/dec
    Case("rt_bool_neg", "f(b bool) bool: -b\nmain(): _ = f(true)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_bitnot", "f(b bool) bool: ~b\nmain(): _ = f(true)\n", ("E116",), NUM_MSG, old_passed=True),
    Case("rt_bool_incdec", "main():\n    b = false\n    b++\n    b--\n", ("E116", "E116"), NUM_MSG, old_passed=True),
    # Runtime bool compound assignments
    Case(
        "rt_bool_compound_arith",
        "main() uses div:\n"
        "    b = true\n"
        "    b += false\n"
        "    b -= false\n"
        "    b *= true\n"
        "    b /= true\n"
        "    b %= true\n"
        "    b <<= 1\n"
        "    b >>= 1\n",
        ("E116",) * 7,
        NUM_MSG,
        old_passed=True,
    ),
    # Runtime enum binary arithmetic, bitwise, shifts, unary, compound assign, inc/dec
    Case(
        "rt_enum_binary_ops",
        "enum E: A, B, C\n"
        "f(x E, y E) uses div:\n"
        "    _ = x + y\n"
        "    _ = x - y\n"
        "    _ = x * y\n"
        "    _ = x / y\n"
        "    _ = x % y\n"
        "    _ = x & y\n"
        "    _ = x | y\n"
        "    _ = x ^ y\n"
        "    _ = x << 1\n"
        "    _ = x >> 1\n"
        "main() uses div: f(E.A, E.B)\n",
        ("E116",) * 10,
        NUM_MSG,
        old_passed=True,
    ),
    Case(
        "rt_shift_rhs_enum",
        "enum E: A, B\n"
        "f(x uint, e E) uint: x << e\n"
        "g(x uint, e E) uint: x >> e\n"
        "main():\n"
        "    _ = f(1, E.B)\n"
        "    _ = g(4, E.B)\n",
        ("E116", "E116"),
        SHIFT_MSG,
    ),
    Case(
        "rt_enum_unary_and_incdec",
        "enum E: A, B\n"
        "main():\n"
        "    e = E.A\n"
        "    _ = -e\n"
        "    _ = ~e\n"
        "    e++\n"
        "    e--\n",
        ("E116",) * 4,
        NUM_MSG,
        old_passed=True,
    ),
    Case(
        "rt_enum_compound_ops",
        "enum E: A, B\n"
        "main() uses div:\n"
        "    e = E.B\n"
        "    e += E.A\n"
        "    e -= E.A\n"
        "    e *= E.B\n"
        "    e /= E.B\n"
        "    e %= E.B\n"
        "    e &= E.B\n"
        "    e |= E.A\n"
        "    e ^= E.B\n"
        "    e <<= 1\n"
        "    e >>= 1\n",
        ("E116",) * 10,
        NUM_MSG,
        old_passed=True,
    ),
    Case(
        "rt_shift_assign_rhs_bool_enum",
        "enum E: A, B\n"
        "main():\n"
        "    x = 4\n"
        "    x <<= true\n"
        "    x >>= E.B\n",
        ("E116", "E116"),
        SHIFT_MSG,
    ),
    # Const-eval bool and enum rejection
    Case("const_bool_add", "const C = true + false\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_enum_add", "enum E: A, B\nconst C = E.A + E.B\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_bool_neg", "const C = -true\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_bool_bitnot", "const C = ~true\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_enum_neg", "enum E: A, B\nconst C = -E.A\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_enum_bitnot", "enum E: A, B\nconst C = ~E.A\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_bool_mul", "const C = true * true\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_bool_shl", "const C = true << 1\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case("const_shift_rhs_bool", "const C = 1 << true\nmain(): _ = 0\n", ("E116",), SHIFT_MSG),
    Case("const_shift_rhs_enum", "enum E: A, B\nconst C = 1 << E.B\nmain(): _ = 0\n", ("E116",), SHIFT_MSG),
    Case("const_enum_bitor", "enum E: A, B\nconst C = E.A | E.B\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    Case(
        "const_enum_bitand_bitxor",
        "enum E: A, B\nconst C1 = E.A & E.B\nconst C2 = E.A ^ E.B\nmain(): _ = 0\n",
        ("E116", "E116"),
        NUM_MSG,
        old_passed=True,
    ),
    Case(
        "const_bool_div_rem",
        "const C1 = true / true\nconst C2 = true % true\nmain(): _ = 0\n",
        ("E116", "E116"),
        NUM_MSG,
        old_passed=True,
    ),
    Case("const_bool_mixed_int", "const C = true + 1\nmain(): _ = 0\n", ("E116",), NUM_MSG, old_passed=True),
    # Positive controls: bool bitwise, logical, equality, explicit casts, and remainder parity
    Case(
        "positive_controls",
        "enum E: A, B, C\n"
        "const CB_AND = true & false\n"
        "const CB_OR = true | false\n"
        "const CB_XOR = true ^ true\n"
        "const CL_NOT = !true\n"
        "const CL_AND = true && false\n"
        "const CL_OR = false || true\n"
        "const CE_EQ = E.A == E.A\n"
        "const CE_NE = E.A != E.B\n"
        "const CB_EQ = true == true\n"
        "const CB_NE = true != false\n"
        "const CAST_B = (true as uint) + 1\n"
        "const CAST_E = (E.B as uint) + 1\n"
        "const REM_U = 17 % 5\n"
        "const REM_TYPED uint = (17 as uint) % (5 as uint)\n"
        "const REM_S int = (-17 as int) % (5 as int)\n"
        "rt_rem_u(a uint, b uint) uint uses div: a % b\n"
        "rt_rem_i(a int, b int) int uses div: a % b\n"
        "main() uses div:\n"
        "    assert(!CB_AND && CB_OR && !CB_XOR)\n"
        "    assert(!CL_NOT && !CL_AND && CL_OR)\n"
        "    assert(CE_EQ && CE_NE && CB_EQ && CB_NE)\n"
        "    assert(CAST_B == 2 && CAST_E == 2)\n"
        "    assert(REM_U == 2 && REM_TYPED == 2 && REM_S == -2)\n"
        "    assert(rt_rem_u(17, 5) == 2 && rt_rem_i(-17, 5) == -2)\n"
        "    a = true\n"
        "    b = false\n"
        "    assert((a & b) == false && (a | b) == true && (a ^ a) == false)\n"
        "    assert(!b && (a && !b) && (b || a))\n"
        "    a &= true\n"
        "    assert(a)\n"
        "    a ^= true\n"
        "    assert(!a)\n"
        "    a |= true\n"
        "    assert(a)\n"
        "    e = E.B\n"
        "    assert(e == E.B && e != E.A)\n"
        "    assert((a as uint) + 1 == 2 && (e as uint) + 1 == 2)\n",
        (),
        "",
    ),
)


def run_check(compiler: Path, std_dir: Path, path: Path) -> tuple[int, list[str], list[str]]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report = json.loads(res.stdout)
    errors = report.get("errors", [])
    codes = [diag["code"] for diag in errors]
    msgs = [diag.get("msg", "") for diag in errors]
    return res.returncode, codes, msgs


def verify_positive_runtime(
    compiler: Path, std_dir: Path, src: Path, work: Path, tag: str, run_interp: bool = True
) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    if run_interp:
        interp_res = subprocess.run(
            [str(compiler), "run", "-t", "interp", "--strict-borrows", str(src)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert interp_res.returncode == 0, (tag, "interp", interp_res.returncode, interp_res.stdout, interp_res.stderr)

    clang = shutil.which("clang")
    if not clang:
        return
    c_file = work / f"positive_{tag}.c"
    exe = work / f"positive_{tag}.asan"
    subprocess.run(
        [str(compiler), "build", "-t", "c11", str(src), "-o", str(c_file)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    subprocess.run(
        [
            clang,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            str(c_file),
            "-lm",
            "-lpthread",
            "-o",
            str(exe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    run_res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
    assert run_res.returncode == 0, (tag, "asan", run_res.returncode, run_res.stdout, run_res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    parser.add_argument("--old-stage0", type=Path, default=None)
    parser.add_argument("--old-selfhost", type=Path, default=None)
    parser.add_argument("--old-std", type=Path, default=None)
    args = parser.parse_args()

    stage0 = args.stage0.resolve()
    selfhost = args.selfhost.resolve()
    std_dir = args.std.resolve()
    old_checked = 0

    with tempfile.TemporaryDirectory(prefix="qq-bool-enum-arith-") as tmp:
        work = Path(tmp)
        positive_path: Path | None = None
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes, s0_msgs = run_check(stage0, std_dir, path)
            sh_rc, sh_codes, sh_msgs = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 and Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes, s0_msgs)} selfhost={(sh_rc, sh_codes, sh_msgs)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {(s0_codes, s0_msgs)}, want {case.codes}"
            )
            if case.codes:
                assert s0_rc != 0 and sh_rc != 0, f"Expected non-zero exit on {case.name}"
                if case.msg_substr:
                    assert any(case.msg_substr in m for m in s0_msgs), (case.name, "s0", s0_msgs)
                    assert any(case.msg_substr in m for m in sh_msgs), (case.name, "sh", sh_msgs)
            else:
                assert s0_rc == 0 and sh_rc == 0, f"Expected zero exit on {case.name}"
                positive_path = path

            if case.old_passed and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, old_s0_codes, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0 and not old_s0_codes, (
                    f"Expected old stage0 to accept {case.name}, got {(old_s0_rc, old_s0_codes)}"
                )
                old_checked += 1
            if case.old_passed and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, old_sh_codes, _ = run_check(args.old_selfhost.resolve(), old_std, path)
                assert old_sh_rc == 0 and not old_sh_codes, (
                    f"Expected old selfhost to accept {case.name}, got {(old_sh_rc, old_sh_codes)}"
                )
                old_checked += 1
            print(f"PASS {case.name}")

        assert positive_path is not None
        verify_positive_runtime(stage0, std_dir, positive_path, work, "s0", run_interp=False)
        verify_positive_runtime(selfhost, std_dir, positive_path, work, "sh", run_interp=True)
        print("PASS positive_controls_runtime")

    print(json.dumps({"ok": True, "cases": len(CASES), "old_repros_verified": old_checked}))


if __name__ == "__main__":
    main()
