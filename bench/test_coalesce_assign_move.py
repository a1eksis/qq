#!/usr/bin/env python3
"""Verify coalesce-assign (??=) move, drop-flag, and memory safety parity."""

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
        "use_after_local_qq_move",
        """import std/str
f() uint uses alloc:
    b ?str.Buf = none
    x = str.buf_from("hello")
    b ??= x
    x.len
main() uses alloc: _ = f()
""",
        ("E123",),
        old_passed=True,
    ),
    CheckCase(
        "use_after_field_qq_move",
        """import std/str
struct Box:
    b ?str.Buf
f() uint uses alloc:
    bx = Box{b = none}
    x = str.buf_from("hello")
    bx.b ??= x
    x.len
main() uses alloc: _ = f()
""",
        ("E123",),
        old_passed=True,
    ),
    CheckCase(
        "use_after_deref_qq_move",
        """import std/str
set_opt(p *?str.Buf) uint uses alloc:
    x = str.buf_from("hello")
    *p ??= x
    x.len
main() uses alloc:
    b ?str.Buf = none
    _ = set_opt(&b)
""",
        ("E123",),
        old_passed=True,
    ),
    CheckCase(
        "use_after_index_qq_move",
        """import std/str
struct Slot:
    b ?str.Buf
f() uint uses alloc:
    arr = [Slot{b = none}, Slot{b = none}]
    x = str.buf_from("hello")
    arr[0].b ??= x
    x.len
main() uses alloc: _ = f()
""",
        ("E123",),
    ),
    CheckCase(
        "use_after_qq_some_still_rejected",
        """import std/str
f() uint uses alloc:
    b ?str.Buf = str.buf_from("present")
    x = str.buf_from("fallback")
    b ??= x
    x.len
main() uses alloc: _ = f()
""",
        ("E123",),
        old_passed=True,
    ),
    CheckCase(
        "use_after_qq_struct_lit_move",
        """import std/str
struct Wrap:
    v str.Buf
f() uint uses alloc:
    w ?Wrap = none
    x = str.buf_from("hello")
    w ??= Wrap{v = x}
    x.len
main() uses alloc: _ = f()
""",
        ("E123",),
    ),
    CheckCase(
        "use_after_qq_call_move",
        """import std/str
id(s str.Buf) str.Buf: s
f() uint uses alloc:
    b ?str.Buf = none
    x = str.buf_from("hello")
    b ??= id(x)
    x.len
main() uses alloc: _ = f()
""",
        ("E123",),
    ),
    CheckCase(
        "close_after_qq_move_rejected",
        """import std/str
f() uses alloc:
    b ?str.Buf = none
    x = str.buf_from("hello")
    b ??= x
    x.close()
main() uses alloc: f()
""",
        ("E123",),
        old_passed=True,
    ),
    CheckCase(
        "must_close_not_satisfied_by_qq",
        """mut closes = 0
struct Res:
    id uint
Res.close() uses state:
    closes += 1
maybe_close(p *Res) uint uses state:
    p.close()
    1
put_local(p *Res) uses state:
    v ?uint = 1
    v ??= maybe_close(p)
f() uses state:
    r = Res{id = 1}
    put_local(&r)
main() uses state: f()
""",
        ("E123",),
    ),
    CheckCase(
        "valid_local_qq_move",
        """import std/str
f(init_some bool) uint uses alloc:
    b ?str.Buf = if init_some: str.buf_from("init") else: none
    x = str.buf_from("fallback")
    b ??= x
    if b as v: return v.len
    0
main() uses alloc: _ = f(false) + f(true)
""",
    ),
    CheckCase(
        "valid_view_borrow_qq",
        """import std/str
f() uint uses alloc:
    s ?str = none
    x = str.buf_from("hello")
    s ??= x
    x.len + (if s as t: t.len else: 0)
main() uses alloc: _ = f()
""",
    ),
    CheckCase(
        "temp_owner_view_qq_rejected",
        """import std/str
f() uint uses alloc:
    s ?str = none
    s ??= str.repeat("a", 32)
    if s as t: return t.len
    0
main() uses alloc: _ = f()
""",
        ("E122",),
    ),
)

RUNTIME_PROGRAM = """import std/str

struct Box:
    b ?str.Buf

struct Wrap:
    v str.Buf

mut close_trace uint = 0
mut close_count uint = 0

struct Track:
    id uint

Track.close() uses state:
    close_trace = close_trace * 10 + id
    close_count += 1

struct TrackBox:
    t ?Track

set_deref_buf(p *?str.Buf, tag str) uses alloc:
    x = str.buf_from(tag)
    *p ??= x

set_deref_track(p *?Track, id uint) uses state:
    x = Track{id = id}
    *p ??= x

set_deref_pod(p *?uint, val uint):
    *p ??= val

make_buf(flag *bool, s str) str.Buf uses alloc:
    *flag = true
    str.buf_from(s)

check_opt_len(p const *?str.Buf, want uint):
    if *p as v: assert(v.len == want) else: assert(false)

test_local_buf() uses alloc:
    b1 ?str.Buf = none
    x1 = str.buf_from("local-none-payload-0123456789")
    b1 ??= x1
    check_opt_len(&b1, 29)

    b2 ?str.Buf = str.buf_from("local-some-payload")
    x2 = str.buf_from("unused-fallback-payload-012345")
    b2 ??= x2
    check_opt_len(&b2, 18)

test_field_buf() uses alloc:
    bx1 = Box{b = none}
    x1 = str.buf_from("field-none-payload-0123456789")
    bx1.b ??= x1
    check_opt_len(&bx1.b, 29)

    bx2 = Box{b = str.buf_from("field-some")}
    x2 = str.buf_from("field-unused-fallback-01234567")
    bx2.b ??= x2
    check_opt_len(&bx2.b, 10)

test_deref_buf() uses alloc:
    b1 ?str.Buf = none
    set_deref_buf(&b1, "deref-none-payload-0123456789")
    check_opt_len(&b1, 29)

    b2 ?str.Buf = str.buf_from("deref-some")
    set_deref_buf(&b2, "deref-unused-fallback-01234567")
    check_opt_len(&b2, 10)

test_index_buf() uses alloc:
    arr = [Box{b = none}, Box{b = str.buf_from("idx-some")}]
    x0 = str.buf_from("idx-none-payload-0123456789")
    arr[0].b ??= x0
    x1 = str.buf_from("idx-unused-fallback-0123456789")
    arr[1].b ??= x1
    check_opt_len(&arr[0].b, 27)
    check_opt_len(&arr[1].b, 8)

test_wrap_and_rvalue() uses alloc:
    w1 ?Wrap = none
    x1 = str.buf_from("wrap-none-payload-0123456789")
    w1 ??= Wrap{v = x1}
    if w = w1: assert(w.v.len == 28) else: assert(false)

    w2 ?Wrap = Wrap{v = str.buf_from("wrap-some")}
    x2 = str.buf_from("wrap-unused-payload-0123456789")
    w2 ??= Wrap{v = x2}
    if w = w2: assert(w.v.len == 9) else: assert(false)

    called1 = false
    r1 ?str.Buf = none
    r1 ??= make_buf(&called1, "rvalue-none-payload-0123456789")
    assert(called1)
    if v = r1: assert(v.len == 30) else: assert(false)

    called2 = false
    r2 ?str.Buf = str.buf_from("rvalue-some")
    r2 ??= make_buf(&called2, "rvalue-unused-payload-01234567")
    assert(!called2)
    if v = r2: assert(v.len == 11) else: assert(false)

test_view_and_pod() uses alloc:
    s ?str = none
    owner = str.buf_from("view-borrow")
    s ??= owner
    assert(owner.len == 11)
    if t = s: assert(t.len == 11) else: assert(false)

    n1 ?uint = none
    n1 ??= 42
    assert((n1 ?? 0) == 42)
    n1 ??= 99
    assert((n1 ?? 0) == 42)

    n2 ?uint = none
    set_deref_pod(&n2, 7)
    set_deref_pod(&n2, 8)
    assert((n2 ?? 0) == 7)

reset_track() uses state:
    close_trace = 0
    close_count = 0

test_exact_drops() uses state:
    reset_track()
    if true:
        b ?Track = none
        x = Track{id = 1}
        b ??= x
    assert(close_count == 1 && close_trace == 1)

    reset_track()
    if true:
        b ?Track = Track{id = 2}
        x = Track{id = 3}
        b ??= x
    assert(close_count == 2 && close_trace == 32)

    reset_track()
    if true:
        bx = TrackBox{t = none}
        x = Track{id = 4}
        bx.t ??= x
    assert(close_count == 1 && close_trace == 4)

    reset_track()
    if true:
        bx = TrackBox{t = Track{id = 5}}
        x = Track{id = 6}
        bx.t ??= x
    assert(close_count == 2 && close_trace == 65)

    reset_track()
    if true:
        b ?Track = none
        set_deref_track(&b, 7)
        assert(close_count == 0)
    assert(close_count == 1 && close_trace == 7)

    reset_track()
    if true:
        b ?Track = Track{id = 8}
        set_deref_track(&b, 9)
        assert(close_count == 1 && close_trace == 9)
    assert(close_count == 2 && close_trace == 98)

    reset_track()
    if true:
        arr = [TrackBox{t = none}, TrackBox{t = Track{id = 1}}]
        x0 = Track{id = 2}
        arr[0].t ??= x0
        x1 = Track{id = 3}
        arr[1].t ??= x1
    assert(close_count == 3 && close_trace == 312)

mk_buf_fallible(ok bool) str.Buf!bad uses alloc:
    ok else bad
    str.buf_from("fallible-payload-0123456789")

test_uninit_and_branches() uses alloc:
    b_uninit ?str.Buf
    xu = str.buf_from("uninit-payload-0123456789")
    b_uninit ??= xu
    check_opt_len(&b_uninit, 25)

    b_alias ?str.Buf = none
    xa = str.buf_from("alias-payload-0123456789")
    p = &b_alias
    *p ??= xa
    check_opt_len(&b_alias, 24)

    test_branch_both(true, false)
    test_branch_both(true, true)
    test_branch_both(false, false)
    test_branch_both(false, true)
    test_try_rhs(false) !bad: {}
    test_try_rhs(true) !bad: {}

test_branch_both(c bool, init_some bool) uses alloc:
    b ?str.Buf = if init_some: str.buf_from("init") else: none
    x = str.buf_from("branch-payload-0123456789")
    if c:
        b ??= x
    else:
        b = x

test_try_rhs(ok bool) !bad uses alloc:
    b ?str.Buf = none
    x = str.buf_from("try-payload-0123456789")
    b ??= if ok: x else: mk_buf_fallible(false)?

main() uses alloc state:
    test_local_buf()
    test_field_buf()
    test_deref_buf()
    test_index_buf()
    test_wrap_and_rvalue()
    test_view_and_pod()
    test_exact_drops()
    test_uninit_and_branches()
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


def verify_interp(compiler: Path, std_dir: Path, src: Path, tag: str) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "run", "-t", "interp", "--strict-borrows", str(src)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, (tag, "interp", res.returncode, res.stdout, res.stderr)


def verify_asan(compiler: Path, std_dir: Path, src: Path, work: Path, tag: str) -> int:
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

    with tempfile.TemporaryDirectory(prefix="qq-coalesce-assign-move-") as tmp:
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

        rt_src = work / "runtime_coalesce_assign.qq"
        rt_src.write_text(RUNTIME_PROGRAM, encoding="utf-8")

        verify_interp(selfhost, std_dir, rt_src, "sh")
        print("PASS runtime_interp_strict_borrows")

        rc_s0 = verify_asan(stage0, std_dir, rt_src, work, "s0")
        assert rc_s0 == 0, f"Stage 0 ASan+UBSan+LSan failed with rc={rc_s0}"
        rc_sh = verify_asan(selfhost, std_dir, rt_src, work, "sh")
        assert rc_sh == 0, f"Selfhost ASan+UBSan+LSan failed with rc={rc_sh}"
        print("PASS runtime_asan_ubsan_lsan")

        if os.uname().sysname == "Linux" and os.uname().machine == "x86_64":
            verify_native_x64(selfhost, std_dir, rt_src, work, "sh")
            print("PASS runtime_native_x64")

        if args.old_stage0 is not None:
            old_std = (args.old_std or std_dir).resolve()
            old_rc_s0 = verify_asan(args.old_stage0.resolve(), old_std, rt_src, work, "old_s0")
            assert old_rc_s0 != 0, "Expected old stage0 ASan run to crash on double-free"
            print(f"PASS old_stage0_repro_failed rc={old_rc_s0}")
        if args.old_selfhost is not None:
            old_std = (args.old_std or std_dir).resolve()
            old_rc_sh = verify_asan(args.old_selfhost.resolve(), old_std, rt_src, work, "old_sh")
            assert old_rc_sh != 0, "Expected old selfhost ASan run to crash on double-free"
            print(f"PASS old_selfhost_repro_failed rc={old_rc_sh}")

    print(json.dumps({"ok": True, "check_cases": len(CHECK_CASES), "runtime": True}))


if __name__ == "__main__":
    main()
