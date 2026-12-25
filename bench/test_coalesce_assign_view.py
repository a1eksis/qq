#!/usr/bin/env python3
"""Verify coalesce-assign (??=) view invalidation, aliasing, and escape parity."""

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
class CheckCase:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CHECK_CASES = (
    CheckCase(
        "local_qq_view_mutated_owner",
        """import std/str
f() uint uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if s as v: return v[0] as uint
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "local_qq_implicit_view_mutated_owner",
        """import std/str
f() uint uses alloc:
    b = str.buf_from("hello")
    s ?str = none
    s ??= b
    for i in 0..64: b.push("aaaaaaaa")
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "merge_qq_keeps_first_owner",
        """import std/str
f() uint uses alloc:
    a = str.buf_from("hello")
    b = str.buf_from("world")
    s ?str = a.as_str()
    s ??= b.as_str()
    for i in 0..64: a.push("aaaaaaaa")
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
    ),
    CheckCase(
        "merge_qq_adds_second_owner",
        """import std/str
f() uint uses alloc:
    a = str.buf_from("hello")
    b = str.buf_from("world")
    s ?str = a.as_str()
    s ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "already_invalidated_stays_invalid_after_qq",
        """import std/str
f() uint uses alloc:
    a = str.buf_from("hello")
    b = str.buf_from("world")
    s ?str = a.as_str()
    for i in 0..64: a.push("aaaaaaaa")
    s ??= b.as_str()
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130", "E130"),
    ),
    CheckCase(
        "return_escape_qq_local_view",
        """import std/str
f() ?str uses alloc:
    b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    s
main() uses alloc: _ = f()
""",
        ("E122",),
    ),
    CheckCase(
        "return_escape_qq_implicit_local_view",
        """import std/str
f() ?str uses alloc:
    b = str.buf_from("hello")
    s ?str = none
    s ??= b
    s
main() uses alloc: _ = f()
""",
        ("E122",),
    ),
    CheckCase(
        "return_escape_qq_local_ptr",
        """f() ?*int:
    x = 1 as int
    p ?*int = none
    p ??= &x
    p
main(): _ = f()
""",
        ("E122",),
    ),
    CheckCase(
        "return_escape_qq_local_array_slice",
        """f() ?[]int:
    a = [1 as int, 2 as int, 3 as int]
    s ?[]int = none
    s ??= a[..]
    s
main(): _ = f()
""",
        ("E122",),
    ),
    CheckCase(
        "local_qq_array_slice_mutated_owner",
        """f() int:
    a = [1 as int, 2 as int, 3 as int]
    s ?[]int = none
    s ??= a[..]
    a[0] = 9
    if s as v: return v[0]
    0
main(): _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "local_qq_implicit_array_const_slice_mutated",
        """f() int:
    a = [1 as int, 2 as int, 3 as int]
    s ?const []int = none
    s ??= a
    a[0] = 9
    if s as v: return v[0]
    0
main(): _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "field_qq_view_mutated_owner",
        """import std/str
struct Holder:
    s ?str
f() uint uses alloc:
    b = str.buf_from("hello")
    h = Holder{s = none}
    h.s ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if h.s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "field_qq_return_escape",
        """import std/str
struct Holder:
    s ?str
f() Holder uses alloc:
    b = str.buf_from("hello")
    h = Holder{s = none}
    h.s ??= b.as_str()
    h
main() uses alloc: _ = f()
""",
        ("E122",),
    ),
    CheckCase(
        "deref_out_param_qq_escape",
        """import std/str
set_view(out *?str) uses alloc:
    b = str.buf_from("hello")
    *out ??= b.as_str()
main() uses alloc:
    s ?str = none
    set_view(&s)
""",
        ("E122",),
    ),
    CheckCase(
        "deref_local_ptr_qq_mutated_owner",
        """import std/str
f() uint uses alloc:
    b = str.buf_from("hello")
    s ?str = none
    ps = &s
    *ps ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "index_array_qq_mutated_owner",
        """import std/str
struct Slot:
    s ?str
f() uint uses alloc:
    b = str.buf_from("hello")
    arr = [Slot{s = none}, Slot{s = none}]
    arr[0].s ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if arr[0].s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "index_slice_elem_qq_mutated_owner",
        """import std/str
f() uint uses alloc:
    b = str.buf_from("hello")
    n0 ?str = none
    n1 ?str = none
    arr = [n0, n1]
    sl = arr[..]
    sl[0] ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if arr[0] as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "global_qq_local_view_escape",
        """import std/str
mut G ?str = none
f() uses alloc state:
    b = str.buf_from("hello")
    G ??= b.as_str()
main() uses alloc state: f()
""",
        ("E122",),
    ),
    CheckCase(
        "global_qq_global_buf_view_escape",
        """import std/str
mut GB = str.Buf{}
mut GS ?str = none
f() uses alloc state:
    GB.push("hello")
    GS ??= GB.as_str()
main() uses alloc state: f()
""",
        ("E122",),
        old_passed=True,
    ),
    CheckCase(
        "local_qq_global_buf_mutated",
        """import std/str
mut GB = str.Buf{}
f() uint uses alloc state:
    GB.push("hello")
    s ?str = none
    s ??= GB.as_str()
    for i in 0..64: GB.push("aaaaaaaa")
    if s as v: return v.len
    0
main() uses alloc state: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "view_to_view_qq_mutated_owner",
        """import std/str
f() uint uses alloc:
    b = str.buf_from("hello")
    v = b.as_str()
    s ?str = none
    s ??= v
    for i in 0..64: b.push("aaaaaaaa")
    if s as t: return t.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "temp_owner_view_qq_rejected",
        """import std/str
f() uint uses alloc:
    s ?str = none
    s ??= str.repeat("a", 32).as_str()
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E122",),
    ),
    CheckCase(
        "close_owner_after_qq_view",
        """import std/str
f() uint uses alloc:
    b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    b.close()
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "intra_aggregate_qq_self_borrow",
        """import std/str
struct SelfRef:
    b str.Buf
    v ?str
f() uint uses alloc:
    x = SelfRef{b = str.buf_from("hello"), v = none}
    x.v ??= x.b.as_str()
    for i in 0..64: x.b.push("aaaaaaaa")
    if x.v as s: return s.len
    0
main() uses alloc: _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "const_ptr_qq_mutated_owner",
        """f() int:
    x = 1 as int
    p ?const *int = none
    p ??= &x
    x = 9
    if p as q: return *q
    0
main(): _ = f()
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "loop_branch_qq_mutated_owner",
        """import std/str
f(cond bool) uint uses alloc:
    b = str.buf_from("hello")
    s ?str = none
    if cond: s ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if s as v: return v.len
    0
main() uses alloc: _ = f(true)
""",
        ("E130",),
        old_passed=True,
    ),
    CheckCase(
        "valid_qq_view_no_mutation",
        """import std/str
f() uint uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
    ),
    CheckCase(
        "valid_qq_view_mutate_after_last_use",
        """import std/str
f() uint uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    n = if s as v: v.len else: 0
    for i in 0..64: b.push("aaaaaaaa")
    n + b.len
main() uses alloc: _ = f()
""",
    ),
    CheckCase(
        "valid_qq_view_mutate_before_qq",
        """import std/str
f() uint uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    for i in 0..64: b.push("aaaaaaaa")
    s ??= b.as_str()
    if s as v: return v.len
    0
main() uses alloc: _ = f()
""",
    ),
    CheckCase(
        "valid_qq_param_view_return",
        """f(a str, b str, init_some bool) ?str:
    s ?str = if init_some: a else: none
    s ??= b
    s
main():
    _ = f("first", "second", true)
    _ = f("first", "second", false)
""",
    ),
)

OLD_REPRO_PROGRAM = """import std/str
main() uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    for i in 0..64: b.push("aaaaaaaa")
    if s as v: assert(v[0] == 104)
"""

RUNTIME_PROGRAM = """import std/str

struct Holder:
    s ?str

pick_view(a str, b str, init_some bool) ?str:
    s ?str = if init_some: a else: none
    s ??= b
    s

test_local_view() uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    if s as v:
        assert(v.len == 5)
        assert(v[0] == 104)
    else:
        assert(false)

test_mutate_after_last_use() uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    s ??= b.as_str()
    n = if s as v: v.len else: 0
    for i in 0..64: b.push("aaaaaaaa")
    assert(n == 5)
    assert(b.len == 517)

test_mutate_before_qq() uses alloc:
    use b = str.buf_from("hello")
    s ?str = none
    for i in 0..16: b.push("abcd")
    s ??= b.as_str()
    if s as v:
        assert(v.len == 69)
        assert(v[0] == 104)
    else:
        assert(false)

test_existing_some_preserved() uses alloc:
    use a = str.buf_from("alpha")
    use b = str.buf_from("beta-long")
    s ?str = a.as_str()
    s ??= b.as_str()
    if s as v:
        assert(v.len == 5)
        assert(v[0] == 97)
    else:
        assert(false)

test_field_and_slice() uses alloc:
    use b = str.buf_from("field-view")
    h = Holder{s = none}
    h.s ??= b.as_str()
    n = if h.s as v: v.len else: 0
    for i in 0..32: b.push("zzzz")
    assert(n == 10)
    assert(b.len == 138)

    arr = [10 as int, 20 as int, 30 as int]
    sl ?const []int = none
    sl ??= arr[..]
    total = if sl as v: v[0] + v[1] + v[2] else: 0
    arr[0] = 99
    assert(total == 60)
    assert(arr[0] == 99)

test_param_view() :
    if pick_view("first", "second", true) as v:
        assert(v.len == 5)
    else:
        assert(false)
    if pick_view("first", "second", false) as v:
        assert(v.len == 6)
    else:
        assert(false)

main() uses alloc:
    test_local_view()
    test_mutate_after_last_use()
    test_mutate_before_qq()
    test_existing_some_preserved()
    test_field_and_slice()
    test_param_view()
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


def run_interp(compiler: Path, std_dir: Path, src: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    return subprocess.run(
        [str(compiler), "run", "-t", "interp", "--strict-borrows", str(src)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def run_asan(compiler: Path, std_dir: Path, src: Path, work: Path, tag: str) -> int:
    clang = shutil.which("clang")
    assert clang, "clang not found in PATH"
    c_file = work / f"runtime_{tag}.c"
    exe = work / f"runtime_{tag}.asan"
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    subprocess.run(
        [str(compiler), "build", "-t", "c11", str(src), "-o", str(c_file)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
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
        timeout=60,
    )
    asan_env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1")
    res = subprocess.run(
        [str(exe)],
        env=asan_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return res.returncode


def verify_native_x64(compiler: Path, std_dir: Path, src: Path, work: Path, tag: str) -> None:
    exe = work / f"runtime_{tag}.x64"
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    subprocess.run(
        [str(compiler), "build", "-t", "x86_64-linux", "--release", str(src), "-o", str(exe)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, (tag, "x86_64-linux", res.returncode, res.stdout, res.stderr)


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

    with tempfile.TemporaryDirectory(prefix="qq-coalesce-assign-view-") as tmp:
        work = Path(tmp)
        for case in CHECK_CASES:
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

        rt_src = work / "runtime_coalesce_assign_view.qq"
        rt_src.write_text(RUNTIME_PROGRAM, encoding="utf-8")

        interp_res = run_interp(selfhost, std_dir, rt_src)
        assert interp_res.returncode == 0, (
            "interp",
            interp_res.returncode,
            interp_res.stdout,
            interp_res.stderr,
        )
        print("PASS runtime_interp_strict_borrows")

        rc_s0 = run_asan(stage0, std_dir, rt_src, work, "s0")
        assert rc_s0 == 0, f"Stage 0 ASan+UBSan+LSan failed with rc={rc_s0}"
        rc_sh = run_asan(selfhost, std_dir, rt_src, work, "sh")
        assert rc_sh == 0, f"Selfhost ASan+UBSan+LSan failed with rc={rc_sh}"
        print("PASS runtime_asan_ubsan_lsan")

        if os.uname().sysname == "Linux" and os.uname().machine == "x86_64":
            verify_native_x64(selfhost, std_dir, rt_src, work, "sh")
            print("PASS runtime_native_x64")

        repro_src = work / "old_repro_dangling_view.qq"
        repro_src.write_text(OLD_REPRO_PROGRAM, encoding="utf-8")
        if args.old_stage0 is not None:
            old_std = (args.old_std or std_dir).resolve()
            old_rc_s0 = run_asan(args.old_stage0.resolve(), old_std, repro_src, work, "old_s0")
            assert old_rc_s0 != 0, "Expected old stage0 ASan run to fail on dangling view"
            print(f"PASS old_stage0_repro_failed rc={old_rc_s0}")
        if args.old_selfhost is not None:
            old_std = (args.old_std or std_dir).resolve()
            old_interp = run_interp(args.old_selfhost.resolve(), old_std, repro_src)
            assert old_interp.returncode != 0, "Expected old selfhost strict-borrows interp to trap"
            old_rc_sh = run_asan(args.old_selfhost.resolve(), old_std, repro_src, work, "old_sh")
            assert old_rc_sh != 0, "Expected old selfhost ASan run to fail on dangling view"
            print(
                f"PASS old_selfhost_repro_failed interp_rc={old_interp.returncode} asan_rc={old_rc_sh}"
            )

    print(json.dumps({"ok": True, "check_cases": len(CHECK_CASES), "runtime": True}))


if __name__ == "__main__":
    main()
