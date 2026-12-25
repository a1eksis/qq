#!/usr/bin/env python3
"""Verify array-to-slice coercion escape analysis parity and runtime safety."""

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


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CASES = (
    # Coalesce return and explicit return escapes
    Case(
        "coalesce_ret_arr",
        "maybe() ?[]int: none\n"
        "bad(x int) []int: maybe() ?? [x, x + 1, x + 2]\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_explicit_ret_arr",
        "maybe() ?[]int: none\n"
        "bad(x int) []int:\n"
        "    return maybe() ?? [x, x + 1, x + 2]\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_local_then_ret",
        "maybe() ?[]int: none\n"
        "bad(x int) []int:\n"
        "    s = maybe() ?? [x, x + 1, x + 2]\n"
        "    s\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_outparam",
        "maybe() ?[]int: none\n"
        "bad(out *[]int, x int):\n"
        "    *out = maybe() ?? [x, x + 1, x + 2]\n"
        "main():\n"
        "    s []int = []\n"
        "    bad(&s, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_assign_outparam",
        "bad(out *?[]int, x int):\n"
        "    *out ??= [x, x + 1, x + 2]\n"
        "main():\n"
        "    o ?[]int = none\n"
        "    bad(&o, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_assign_local_ret",
        "bad(x int) []int:\n"
        "    o ?[]int = none\n"
        "    o ??= [x, x + 1, x + 2]\n"
        "    o ?? []\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_assign_local_outparam",
        "bad(out *[]int, x int):\n"
        "    o ?[]int = none\n"
        "    o ??= [x, x + 1, x + 2]\n"
        "    *out = o ?? []\n"
        "main():\n"
        "    s []int = []\n"
        "    bad(&s, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_struct_ret",
        "struct Holder:\n"
        "    s []int\n"
        "maybe() ?[]int: none\n"
        "bad(x int) Holder:\n"
        "    Holder{s = maybe() ?? [x, x + 1, x + 2]}\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_tuple_ret",
        "maybe() ?[]int: none\n"
        "bad(x int) ([]int, int):\n"
        "    (maybe() ?? [x, x + 1, x + 2], 1)\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "coalesce_enum_ret",
        "enum Opt:\n"
        "    Empty\n"
        "    Full([]int)\n"
        "maybe() ?[]int: none\n"
        "bad(x int) Opt:\n"
        "    Opt.Full(maybe() ?? [x, x + 1, x + 2])\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    # If, match, catch and nested control-flow escapes
    Case(
        "if_outparam_arr",
        "bad(out *[]int, c bool, x int, g []int):\n"
        "    *out = if c: [x, x + 1, x + 2] else: g\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    s []int = []\n"
        "    bad(&s, true, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "if_block_outparam_arr",
        "bad(out *[]int, c bool, x int, g []int):\n"
        "    *out = if c:\n"
        "        y = x + 1\n"
        "        [x, y, y + 1]\n"
        "    else:\n"
        "        g\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    s []int = []\n"
        "    bad(&s, true, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "if_local_then_ret",
        "bad(c bool, x int, g []int) []int:\n"
        "    s = if c: [x, x + 1, x + 2] else: g\n"
        "    s\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    _ = bad(true, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "if_ret_arr",
        "bad(c bool, x int, g []int) []int:\n"
        "    if c: [x, x + 1, x + 2] else: g\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    _ = bad(true, 10, g)\n",
        ("E122",),
    ),
    Case(
        "match_outparam_arr",
        "bad(out *[]int, k int, x int, g []int):\n"
        "    *out = match k:\n"
        "        0: [x, x + 1, x + 2]\n"
        "        _: g\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    s []int = []\n"
        "    bad(&s, 0, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "match_local_then_ret",
        "bad(k int, x int, g []int) []int:\n"
        "    s = match k:\n"
        "        0: [x, x + 1, x + 2]\n"
        "        _: g\n"
        "    s\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    _ = bad(0, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "catch_outparam_arr",
        "maybe() []int!e: fail e\n"
        "bad(out *[]int, x int):\n"
        "    *out = maybe() catch [x, x + 1, x + 2]\n"
        "main():\n"
        "    s []int = []\n"
        "    bad(&s, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "catch_arm_outparam_arr",
        "maybe() []int!e: fail e\n"
        "bad(out *[]int, x int):\n"
        "    *out = maybe() catch { e: [x, x + 1, x + 2] }\n"
        "main():\n"
        "    s []int = []\n"
        "    bad(&s, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "catch_local_then_ret",
        "maybe() []int!e: fail e\n"
        "bad(x int) []int:\n"
        "    s = maybe() catch [x, x + 1, x + 2]\n"
        "    s\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "catch_struct_ret",
        "struct Holder:\n"
        "    s []int\n"
        "maybe() []int!e: fail e\n"
        "bad(x int) Holder:\n"
        "    Holder{s = maybe() catch [x, x + 1, x + 2]}\n"
        "main(): _ = bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "nested_if_coalesce_outparam",
        "maybe() ?[]int: none\n"
        "bad(out *[]int, c bool, x int, g []int):\n"
        "    *out = if c: (maybe() ?? [x, x + 1]) else: g\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    s []int = []\n"
        "    bad(&s, true, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "nested_match_coalesce_outparam",
        "maybe() ?[]int: none\n"
        "bad(out *[]int, k int, x int, g []int):\n"
        "    *out = match k:\n"
        "        0: maybe() ?? [x, x + 1]\n"
        "        _: g\n"
        "main():\n"
        "    g int[1] = [1]\n"
        "    s []int = []\n"
        "    bad(&s, 0, 10, g)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "nested_catch_coalesce_outparam",
        "maybe() []int!e: fail e\n"
        "opt() ?[]int: none\n"
        "bad(out *[]int, x int):\n"
        "    *out = maybe() catch (opt() ?? [x, x + 1])\n"
        "main():\n"
        "    s []int = []\n"
        "    bad(&s, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    # Field, slice element, global, direct, slice-of-array, cast and bytes
    Case(
        "struct_field_qq_arr",
        "struct Box:\n"
        "    s ?[]int\n"
        "bad(b *Box, x int):\n"
        "    b.s ??= [x, x + 1, x + 2]\n"
        "main():\n"
        "    b = Box{s = none}\n"
        "    bad(&b, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "slice_elem_field_qq_arr",
        "struct Slot:\n"
        "    s ?[]int\n"
        "bad(arr []Slot, x int):\n"
        "    arr[0].s ??= [x, x + 1, x + 2]\n"
        "main():\n"
        "    a Slot[1] = [Slot{s = none}]\n"
        "    bad(a, 10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "global_coalesce_set",
        "mut G ?[]int = none\n"
        "maybe() ?[]int: none\n"
        "bad(x int) uses state:\n"
        "    G = maybe() ?? [x, x + 1, x + 2]\n"
        "main() uses state: bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "global_coalesce_assign",
        "mut G ?[]int = none\n"
        "bad(x int) uses state:\n"
        "    G ??= [x, x + 1, x + 2]\n"
        "main() uses state: bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "global_catch_set",
        "mut G ?[]int = none\n"
        "maybe() []int!e: fail e\n"
        "bad(x int) uses state:\n"
        "    G = maybe() catch [x, x + 1, x + 2]\n"
        "main() uses state: bad(10)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "direct_outparam_arr",
        "bad(out *[]int, x int):\n"
        "    *out = [x, x + 1, x + 2]\n"
        "main():\n"
        "    s []int = []\n"
        "    bad(&s, 10)\n",
        ("E122",),
    ),
    Case(
        "slice_op_ret_arr",
        "bad(x int) []int:\n"
        "    [x, x + 1, x + 2][..]\n"
        "main(): _ = bad(10)\n",
        ("E122",),
    ),
    Case(
        "cast_as_slice_ret_arr",
        "bad(x int) []int:\n"
        "    [x, x + 1, x + 2] as []int\n"
        "main(): _ = bad(10)\n",
        ("E122",),
    ),
    Case(
        "bytes_coalesce_outparam",
        "maybe() ?[]u8: none\n"
        "bad(out *[]u8, x u8):\n"
        "    *out = maybe() ?? [x, 65 as u8, 66 as u8]\n"
        "main():\n"
        "    s []u8 = []\n"
        "    bad(&s, 64 as u8)\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "buf_temp_coalesce_ret",
        "import str\n"
        "maybe() ?str: none\n"
        "bad() str uses alloc:\n"
        "    maybe() ?? str.buf_from(\"hello\").as_str()\n"
        "main() uses alloc: _ = bad()\n",
        ("E122", "E122"),
    ),
    # Positive controls that must remain accepted
    Case(
        "ok_local_coalesce_use",
        "maybe() ?[]int: none\n"
        "ok(x int) int:\n"
        "    s = maybe() ?? [x, x + 1, x + 2]\n"
        "    s[0]\n"
        "main(): assert(ok(10) == 10)\n",
        (),
    ),
    Case(
        "ok_call_arg_coalesce",
        "maybe() ?[]int: none\n"
        "sum(s []int) int:\n"
        "    total int = 0\n"
        "    for v in s: total += v\n"
        "    total\n"
        "ok(x int) int: sum(maybe() ?? [x, x + 1, x + 2])\n"
        "main(): assert(ok(10) == 33)\n",
        (),
    ),
    Case(
        "ok_call_arg_if_and_catch",
        "maybe() []int!e: fail e\n"
        "sum(s []int) int:\n"
        "    total int = 0\n"
        "    for v in s: total += v\n"
        "    total\n"
        "ok(c bool, x int, g []int) int:\n"
        "    a = sum(if c: [x, x + 1] else: g)\n"
        "    b = sum(maybe() catch [x, x + 1])\n"
        "    a + b\n"
        "main():\n"
        "    g int[2] = [1, 2]\n"
        "    assert(ok(true, 10, g) == 42)\n",
        (),
    ),
    Case(
        "ok_fixed_array_by_value_ret",
        "maybe_arr() ?int[3]: none\n"
        "ok(x int) int[3]: maybe_arr() ?? [x, x + 1, x + 2]\n"
        "main():\n"
        "    a = ok(10)\n"
        "    assert(a[0] == 10 && a[2] == 12)\n",
        (),
    ),
    Case(
        "ok_local_qq_non_escaping",
        "ok(x int) uint:\n"
        "    o ?[]int = none\n"
        "    o ??= [x, x + 1]\n"
        "    (o ?? [x]).len\n"
        "main(): assert(ok(10) == 2)\n",
        (),
    ),
    Case(
        "ok_param_qq_outparam",
        "ok(out *?[]int, p []int):\n"
        "    *out ??= p\n"
        "main():\n"
        "    a int[2] = [10, 20]\n"
        "    o ?[]int = none\n"
        "    ok(&o, a)\n"
        "    s = o ?? [0]\n"
        "    assert(s[0] == 10)\n",
        (),
    ),
    Case(
        "ok_buf_temp_call_arg_coalesce",
        "import str\n"
        "maybe() ?str: none\n"
        "measure(s str) uint: s.len\n"
        "ok() uint uses alloc:\n"
        "    measure(maybe() ?? str.buf_from(\"hello\").as_str())\n"
        "main() uses alloc: assert(ok() == 5)\n",
        (),
    ),
)

RUNTIME_POSITIVE = """import str
maybe() ?[]int: none
maybe_arr() ?int[3]: none
maybe_err() []int!e: fail e
maybe_str() ?str: none
sum(s []int) int:
    total int = 0
    for v in s:
        total += v
    total
measure(s str) uint: s.len
ok_local_coalesce(x int) int:
    s = maybe() ?? [x, x + 1, x + 2]
    s[0] + s[1] + s[2]
ok_arg_coalesce(x int) int:
    sum(maybe() ?? [x, x + 1, x + 2])
ok_arg_if(c bool, x int, g []int) int:
    sum(if c: [x, x + 1, x + 2] else: g)
ok_arg_catch(x int) int:
    sum(maybe_err() catch [x, x + 1, x + 2])
ok_arg_catch_arm(x int) int:
    sum(maybe_err() catch { e: [x, x + 1, x + 2] })
ok_local_qq(x int) int:
    o ?[]int = none
    o ??= [x, x + 1, x + 2]
    s = o ?? [0]
    s[0] + s[1] + s[2]
ok_fixed_arr(x int) int[3]:
    maybe_arr() ?? [x, x + 1, x + 2]
ok_param_qq(out *?[]int, p []int):
    *out ??= p
ok_buf_arg() uint uses alloc:
    b = str.buf_from("hello")
    defer b.close()
    measure(maybe_str() ?? b.as_str())
main() uses alloc:
    g int[3] = [1, 2, 3]
    assert(ok_local_coalesce(10) == 33)
    assert(ok_arg_coalesce(10) == 33)
    assert(ok_arg_if(true, 10, g) == 33)
    assert(ok_arg_if(false, 10, g) == 6)
    assert(ok_arg_catch(10) == 33)
    assert(ok_arg_catch_arm(10) == 33)
    assert(ok_local_qq(10) == 33)
    a = ok_fixed_arr(10)
    assert(a[0] == 10 && a[1] == 11 && a[2] == 12)
    o ?[]int = none
    ok_param_qq(&o, g)
    s = o ?? [0]
    assert(s[0] == 1 && s[2] == 3)
    assert(ok_buf_arg() == 5)
"""


def run_check(compiler: Path, std_dir: Path, path: Path) -> tuple[int, list[str]]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report = json.loads(res.stdout)
    codes = [diag["code"] for diag in report.get("errors", [])]
    return res.returncode, codes


def verify_runtime_sanitizers(compiler: Path, std_dir: Path, work: Path, tag: str) -> None:
    clang = shutil.which("clang")
    if not clang:
        return
    src = work / f"runtime_positive_{tag}.qq"
    c_file = work / f"runtime_positive_{tag}.c"
    exe = work / f"runtime_positive_{tag}.asan"
    src.write_text(RUNTIME_POSITIVE, encoding="utf-8")
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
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
    asan_env = dict(
        os.environ,
        ASAN_OPTIONS="detect_stack_use_after_return=1:detect_leaks=1",
    )
    res = subprocess.run(
        [str(exe)],
        env=asan_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, (tag, res.returncode, res.stdout, res.stderr)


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

    with tempfile.TemporaryDirectory(prefix="qq-array-slice-escape-") as tmp:
        work = Path(tmp)
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes = run_check(stage0, std_dir, path)
            sh_rc, sh_codes = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 / Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes)} selfhost={(sh_rc, sh_codes)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {s0_codes}, want {case.codes}"
            )
            if case.old_passed and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0, f"Expected old stage0 to accept {case.name}"
            if case.old_passed and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, _ = run_check(args.old_selfhost.resolve(), old_std, path)
                assert old_sh_rc == 0, f"Expected old selfhost to accept {case.name}"
            print(f"PASS {case.name}")

        verify_runtime_sanitizers(stage0, std_dir, work, "s0")
        verify_runtime_sanitizers(selfhost, std_dir, work, "sh")
        print("PASS runtime_asan_ubsan_lsan")

    print(json.dumps({"ok": True, "cases": len(CASES), "runtime_sanitizers": True}))


if __name__ == "__main__":
    main()
