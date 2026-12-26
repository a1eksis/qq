#!/usr/bin/env python3
"""Zero-dependency cross-compilation & multi-OS native verification harness for qq CI.

Modes:
  --build --qq <path> --out <dir>
      Cross-compiles hello, ui_demo, sqrt_check, sync_threads, trap_oob and
      backend_interactions into win-x64, linux-x64 and linux-a64 directories.
      The sync_threads program exercises native OS threads, mutexes, condvars,
      channels and std/par.
      Validates non-empty outputs and runs bench/validate_bins.py when objdump+file exist.

  --verify-windows --dir <dir>
      Executes win-x64 PE32+ binaries on real Windows (x64 or ARM64 via Prism).

  --verify-windows-selfhost <qq.exe>
      Runs the Windows Selfhost compiler and checks its direct and native output.

  --verify-windows-package <bundle>
      Uses an extracted Windows x64 SDK to check test and offline updater JSON, capture
      a child process, and link DLL and static C11 consumers.

  --verify-linux --arch x64|arm64 --dir <dir>
      Executes linux-x64 / linux-a64 ELF64 binaries on real Linux.

  --verify-so --qq <path>
      Builds examples/dylib_math.qq with `-t so --release --emit-header` and verifies
      both Python ctypes.CDLL and a strict `-std=c11 -Wall -Wextra -Werror` C11 consumer.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from bundled_c_fixture import check_bundled_c_library
from test_kv_recovery import MODE_PROG as KV_RECOVERY_SOURCE, check_windows_binary
from test_win_read_eof import PROGRAM as WIN_READ_EOF_SOURCE, check_windows_eof

ROOT = Path(__file__).resolve().parent.parent
STD_DIR = ROOT / "std"

EXPECTED_SQRT_BITS = [
    "4609047870845172685",  # math.sqrt(2.0)           -> 0x3ff6a09e667f3bcd
    "9221120237041090560",  # math.sqrt(-1.0)          -> 0x7ff8000000000000 (canonical +qNaN)
    "9223372036854775808",  # math.sqrt(-0.0)          -> 0x8000000000000000 (-0.0 preserved)
    "4609047870736171008",  # f64(math.sqrt_f32(2.0))  -> 0x3ff6a09e60000000
    "9221120237041090560",  # f64(math.sqrt_f32(-1.0)) -> 0x7ff8000000000000 (canonical +qNaN)
]

SQRT_CHECK_SRC = """\
import std/math

const F64_CASES uint[3] = [
 0x4000_0000_0000_0000,
 0xbff0_0000_0000_0000,
 0x8000_0000_0000_0000,
]

const F32_CASES word[2] = [
 0x4000_0000,
 0xbf80_0000,
]

f32_from_bits(u word) f32 { x f32 = 0.0; trust { memcpy(&x, &u, 4) }; x }

main() uses io:
 for i..3:
  print_u(math.f64_bits(math.sqrt(math.f64_from_bits(F64_CASES[i]))))
 for i..2:
  print_u(math.f64_bits(math.sqrt_f32(f32_from_bits(F32_CASES[i])) as f64))
"""

SYNC_THREADS_SRC = """\
import std/par
import std/sync

struct CondCtx:
 mu sync.Mutex
 cv sync.Cond
 ready sync.Atomic
 woken sync.Atomic
 phase uint

struct BarCtx:
 bar *sync.Barrier
 wg *sync.WaitGroup
 hits *sync.Atomic

struct ChanCtx:
 ch *sync.Chan<uint>
 n uint
 sum *sync.Atomic

_cond_waiter(raw uint) uses mem sync:
 c = raw as *CondCtx
 c.mu.lock()
 _ = c.ready.inc()
 while c.phase < 1:
  if !c.cv.wait_timeout(&c.mu, 10_000) { c.mu.unlock(); return }
 _ = c.woken.inc()
 c.mu.unlock()

_cond_bcast_waiter(raw uint) uses mem sync:
 c = raw as *CondCtx
 c.mu.lock()
 _ = c.ready.inc()
 while c.phase < 2: c.cv.wait(&c.mu)
 _ = c.woken.inc()
 c.mu.unlock()

_bar_worker(raw uint) uses mem sync:
 b = raw as *BarCtx
 for _..2:
  _ = b.hits.inc()
  b.bar.wait()
 b.wg.done()

_chan_prod(raw uint) uses mem sync:
 c = raw as *ChanCtx
 for i..c.n:
  _ = c.ch.send(i + 1)
 c.ch.shutdown()

_chan_cons(raw uint) uses mem sync:
 c = raw as *ChanCtx
 acc = 0
 while c.ch.recv() as v:
  acc += v
 _ = c.sum.add(acc)

_square(x uint) uint: x * x

main() uses alloc io mem sync panic:
 assert(cpu_count() >= 1)

 // 1. Mutex + Cond wait/signal/broadcast across spawned OS threads
 cc = CondCtx{mu=sync.mutex() cv=sync.cond() ready=sync.atomic(0) woken=sync.atomic(0) phase=0}
 if true:
  t0 = trust { sync.spawn(_cond_waiter, (&cc) as uint) !_ { trap() } }
  while cc.ready.load() < 1: _ = 0
  cc.mu.lock(); cc.phase = 1; cc.cv.signal(); cc.mu.unlock()
  assert(t0.join() == 0)
 assert(cc.woken.load() == 1)

 if true:
  t1 = trust { sync.spawn(_cond_bcast_waiter, (&cc) as uint) !_ { trap() } }
  t2 = trust { sync.spawn(_cond_bcast_waiter, (&cc) as uint) !_ { trap() } }
  while cc.ready.load() < 3: _ = 0
  cc.mu.lock(); cc.phase = 2; cc.cv.broadcast(); cc.mu.unlock()
  assert(t1.join() == 0 && t2.join() == 0)
 assert(cc.woken.load() == 3)

 // 2. Barrier(3) + WaitGroup across 2 spawned OS threads + main thread
 bar = sync.barrier(3)
 wg = sync.waitgroup()
 wg.add(2)
 hits = sync.atomic(0)
 bc = BarCtx{bar=&bar wg=&wg hits=&hits}
 if true:
  tb1 = trust { sync.spawn(_bar_worker, (&bc) as uint) !_ { trap() } }
  tb2 = trust { sync.spawn(_bar_worker, (&bc) as uint) !_ { trap() } }
  for _..2:
   _ = hits.inc()
   bar.wait()
  wg.wait()
  assert(tb1.join() == 0 && tb2.join() == 0)
 assert(hits.load() == 6)

 // 3. Bounded Chan<uint>(2) producer/consumer across spawned OS threads
 ch = sync.chan<uint>(2)
 csum = sync.atomic(0)
 chc = ChanCtx{ch=&ch n=64 sum=&csum}
 if true:
  tc = trust { sync.spawn(_chan_cons, (&chc) as uint) !_ { trap() } }
  tp = trust { sync.spawn(_chan_prod, (&chc) as uint) !_ { trap() } }
  assert(tp.join() == 0 && tc.join() == 0)
 assert(csum.load() == 2080 && ch.is_closed())

 // 4. sync.Pool(2) + par.map
 p = sync.pool_new(2) !_ { trap() }
 assert(p.size() == 2)
 src uint[32]
 dst uint[32]
 for i..32: src[i] = i + 1
 par.map(&p, src[..], dst[..], _square)
 tot = 0
 for i..32: tot += dst[i]
 assert(dst[0] == 1 && dst[15] == 256 && dst[31] == 1024 && tot == 11440)

 puts("SYNC_THREADS_OK")
"""

TRAP_OOB_SRC = """\
id_u(x uint) uint: x

main() uses io:
 a uint[4] = [1, 2, 3, 4]
 sl = a[..]
 print_u(sl[id_u(7)])
"""

DYLIB_MATH_C_CONSUMER = r"""
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "libdylib_math.h"

int main(void) {
    Vec2 a = { 1.5, -2.0 };
    Vec2 b = { 4.5, 2.0 };
    Vec2 s = vec2_add(a, b);
    assert(fabs(s.x - 6.0) < 1e-12 && fabs(s.y) < 1e-12);
    assert(fabs(vec2_dist(a, b) - 5.0) < 1e-12);

    const Vec2 pts[3] = { { -1.0, 2.0 }, { 4.0, -3.0 }, { 2.0, 5.0 } };
    BBox box = bbox_from_points((qq_cslice_Vec2){ pts, 3 });
    assert(fabs(bbox_area(box) - 40.0) < 1e-12);

    double u[3] = { 3.0, 4.0, 0.0 };
    const double v[3] = { 2.0, -1.0, 5.0 };
    assert(fabs(dot_product((qq_cslice_f64){ u, 3 }, (qq_cslice_f64){ v, 3 }) - 2.0) < 1e-12);
    assert(fabs(l2_norm((qq_cslice_f64){ u, 3 }) - 5.0) < 1e-12);
    scale_all((qq_slice_f64){ u, 3 }, 2.0);
    axpy((qq_slice_f64){ u, 3 }, (qq_cslice_f64){ v, 3 }, -1.0);
    assert(fabs(u[0] - 4.0) < 1e-12 && fabs(u[1] - 9.0) < 1e-12 && fabs(u[2] + 5.0) < 1e-12);

    const char *fb = "foobar";
    assert(ascii_checksum((qq_str){ (const uint8_t *)fb, strlen(fb) }) == 0x85944171f73967e8ULL);
    printf("DYLIB_MATH_C_OK\n");
    return 0;
}
"""


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
    executable: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        executable=executable,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _ensure_exec(path: Path) -> None:
    if os.name != "nt":
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def cmd_build(qq_path: Path, out_dir: Path) -> int:
    qq = qq_path.resolve()
    if not qq.is_file():
        print(f"error: qq binary not found: {qq}", file=sys.stderr)
        return 2

    env = dict(os.environ)
    env.setdefault("QQ_STD", str(STD_DIR))

    out_dir = out_dir.resolve()
    win_dir = out_dir / "win-x64"
    lx64_dir = out_dir / "linux-x64"
    la64_dir = out_dir / "linux-a64"
    for d in (win_dir, lx64_dir, la64_dir):
        d.mkdir(parents=True, exist_ok=True)

    pe_bins: list[Path] = []
    elf_x64_bins: list[Path] = []
    elf_a64_bins: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="qq_ci_cross_src_") as td:
        tmp = Path(td)
        sqrt_src = tmp / "sqrt_check.qq"
        sync_src = tmp / "sync_threads.qq"
        trap_src = tmp / "trap_oob.qq"
        kv_src = tmp / "kv_recovery.qq"
        read_eof_src = tmp / "read_eof.qq"
        sqrt_src.write_text(SQRT_CHECK_SRC, encoding="utf-8")
        sync_src.write_text(SYNC_THREADS_SRC, encoding="utf-8")
        trap_src.write_text(TRAP_OOB_SRC, encoding="utf-8")
        kv_src.write_text(KV_RECOVERY_SOURCE, encoding="utf-8")
        read_eof_src.write_text(WIN_READ_EOF_SOURCE, encoding="utf-8")

        hello_src = ROOT / "examples" / "hello.qq"
        ui_src = ROOT / "examples" / "ui_demo.qq"

        specs = [
            ("x86_64-windows", win_dir, ".exe", pe_bins),
            ("x86_64-linux", lx64_dir, "", elf_x64_bins),
            ("aarch64-linux", la64_dir, "", elf_a64_bins),
        ]

        programs = [
            ("hello", hello_src),
            ("ui_demo", ui_src),
            ("sqrt_check", sqrt_src),
            ("sync_threads", sync_src),
            ("trap_oob", trap_src),
            ("backend_interactions", ROOT / "tests/qq/backend_interactions.qq"),
        ]

        build_jobs: list[tuple[str, str, Path, list[str], Path, list[Path]]] = []
        for target, subdir, ext, collector in specs:
            target_programs = programs
            if target == "x86_64-windows":
                # The Linux differential job cannot exercise Windows separators.
                target_programs = [
                    *programs,
                    ("fs_mkdir_all_paths", ROOT / "tests/qq/fs_mkdir_all_paths.qq"),
                    ("kv_recovery", kv_src),
                    ("read_eof", read_eof_src),
                ]
            for name, src in target_programs:
                out_bin = subdir / f"{name}{ext}"
                cmd = [str(qq), "build", "-t", target, "--release", "--verify-output", str(src), "-o", str(out_bin)]
                build_jobs.append((target, name, out_bin, cmd, src, collector))

        def _do_build(item: tuple[str, str, Path, list[str], Path, list[Path]]):
            target, name, out_bin, cmd, _, collector = item
            r = _run(cmd, cwd=ROOT, env=env, timeout=60.0)
            return target, name, out_bin, collector, r

        workers = max(1, min(os.cpu_count() or 1, 4))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_do_build, item) for item in build_jobs]
            dll_src = ROOT / "examples" / "dylib_math.qq"
            dll_fut = None
            dll_dir = win_dir / "dll"
            dll_c = dll_dir / "dylib_math.c"
            if dll_src.is_file():
                dll_dir.mkdir(parents=True, exist_ok=True)
                dll_fut = pool.submit(
                    _run,
                    [str(qq), "build", "-t", "dll", "--release", "--emit-header", str(dll_src), "-o", str(dll_c)],
                    cwd=ROOT,
                    env=env,
                    timeout=60.0,
                )
            for fut in futs:
                target, name, out_bin, collector, r = fut.result()
                if r.returncode != 0:
                    print(
                        f"FAIL build {target}/{name}: rc={r.returncode}\n"
                        f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}",
                        file=sys.stderr,
                    )
                    return 1
                sz = out_bin.stat().st_size if out_bin.is_file() else 0
                if sz == 0:
                    print(f"FAIL build {target}/{name}: empty output {out_bin}", file=sys.stderr)
                    return 1
                collector.append(out_bin)
                print(f"  BUILT {target:<14} {out_bin.name:<18} ({sz:,} B)")

            if dll_fut is not None:
                dr = dll_fut.result()
                if dr.returncode != 0:
                    print(f"FAIL build -t dll:\n{dr.stdout}\n{dr.stderr}", file=sys.stderr)
                    return 1
                for ext_name in ("dylib_math.c", "dylib_math.h", "dylib_math.def"):
                    p = dll_dir / ext_name
                    if not p.is_file() or p.stat().st_size == 0:
                        print(f"FAIL build -t dll: missing {p}", file=sys.stderr)
                        return 1
                print(
                    f"  BUILT x86_64-windows dylib_math.{{c,h,def}} "
                    f"({dll_c.stat().st_size:,} B)"
                )

    validate_py = ROOT / "bench" / "validate_bins.py"
    has_objdump = any(
        shutil.which(t)
        for t in ("llvm-objdump", "llvm-objdump-20", "llvm-objdump-19", "llvm-objdump-18", "llvm-objdump-17", "objdump")
    )
    if validate_py.is_file() and has_objdump and shutil.which("file"):
        vcmd = [sys.executable, str(validate_py)]
        for p in pe_bins:
            vcmd.extend(["--pe-x64", str(p)])
        for p in elf_x64_bins:
            vcmd.extend(["--elf-x64", str(p)])
        for p in elf_a64_bins:
            vcmd.extend(["--elf-a64", str(p)])
        vr = _run(vcmd, cwd=ROOT, timeout=60.0)
        if vr.returncode != 0:
            print(f"FAIL validate_bins.py:\n{vr.stdout}\n{vr.stderr}", file=sys.stderr)
            return 1
        print(vr.stdout.rstrip())
    else:
        print("  NOTE  skipped validate_bins.py (objdump or file not found in PATH)")

    total = len(pe_bins) + len(elf_x64_bins) + len(elf_a64_bins)
    print(f"OK: cross-compiled & validated {total} direct native binaries into {out_dir}")
    return 0


def _verify_native_dir(bin_dir: Path, *, ext: str, label: str) -> int:
    bin_dir = bin_dir.resolve()
    if not bin_dir.is_dir():
        print(f"error: binary directory not found: {bin_dir}", file=sys.stderr)
        return 2

    def exec_bin(name: str, *, expect_zero: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        p = bin_dir / f"{name}{ext}"
        if not p.is_file():
            raise AssertionError(f"{label}: missing binary {p}")
        _ensure_exec(p)
        r = _run([str(p)], cwd=bin_dir, timeout=timeout)
        if expect_zero and r.returncode != 0:
            raise AssertionError(
                f"{label}/{name}: expected rc=0, got rc={r.returncode}\n"
                f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
            )
        return r

    def check_stdout(name: str, expected: str, timeout: float = 30.0) -> None:
        got = exec_bin(name, timeout=timeout).stdout
        if got != expected:
            raise AssertionError(f"{label}/{name}: got stdout={got!r}, expected {expected!r}")
        print(f"  PASS  {label}/{name}: {got.strip()!r}")

    check_stdout("hello", "hello from qq\n")
    # The UI timings vary. Check the complete CRC field.
    ui = exec_bin("ui_demo", timeout=45.0).stdout
    if "crc=0x4ca56efd" not in ui.split():
        raise AssertionError(f"{label}/ui_demo: missing crc=0x4ca56efd in {ui!r}")
    print(f"  PASS  {label}/ui_demo: {ui.strip()}")
    check_stdout("sqrt_check", "\n".join(EXPECTED_SQRT_BITS) + "\n")
    check_stdout("sync_threads", "SYNC_THREADS_OK\n", timeout=45.0)

    trap = exec_bin("trap_oob", expect_zero=False, timeout=15.0)
    combined = (trap.stderr + "\n" + trap.stdout).strip()
    if trap.returncode <= 0 or not re.fullmatch(r"qq trap (?:0x)?0*5", combined, re.IGNORECASE):
        raise AssertionError(f"{label}/trap_oob: expected bounds trap 5, got rc={trap.returncode} {combined!r}")
    print(f"  PASS  {label}/trap_oob: {combined}")
    check_stdout("backend_interactions", "backend-interactions:ok\n")
    if ext == ".exe":
        check_stdout("fs_mkdir_all_paths", "")

    print(f"OK: all {label} native execution checks passed!")
    return 0


def _verify_windows_dll(bin_dir: Path) -> int:
    dll_dir = bin_dir.resolve() / "dll"
    dll_c = dll_dir / "dylib_math.c"
    dll_h = dll_dir / "dylib_math.h"
    dll_def = dll_dir / "dylib_math.def"
    if not dll_c.is_file():
        print("  NOTE  win-dll: no dll/dylib_math.c bundle present; skipping")
        return 0
    assert dll_h.is_file() and dll_def.is_file(), f"win-dll: incomplete bundle in {dll_dir}"
    def_txt = dll_def.read_text(encoding="utf-8")
    for sym in ("dot_product", "l2_norm", "ascii_checksum"):
        assert sym in def_txt, f"win-dll: missing {sym} in {dll_def}"
    cc = shutil.which("clang")
    if not cc:
        print("  NOTE  win-dll: clang not found in PATH; verified .c/.h/.def bundle only")
        return 0
    with tempfile.TemporaryDirectory(prefix="qq_ci_win_dll_") as td:
        tmp = Path(td)
        shutil.copy2(dll_c, tmp / "dylib_math.c")
        shutil.copy2(dll_h, tmp / "dylib_math.h")
        dll_path = tmp / "dylib_math.dll"
        lib_path = tmp / "dylib_math.lib"
        r = _run(
            [cc, "-shared", "-O2", str(tmp / "dylib_math.c"), "-o", str(dll_path), f"-Wl,/IMPLIB:{lib_path}"],
            cwd=tmp,
            timeout=60.0,
        )
        if r.returncode != 0:
            # GNU/MinGW clang fallback without MSVC /IMPLIB flag
            r = _run([cc, "-shared", "-O2", str(tmp / "dylib_math.c"), "-o", str(dll_path)], cwd=tmp, timeout=60.0)
        if r.returncode != 0:
            print(f"FAIL win-dll compile ({cc}):\n{r.stdout}\n{r.stderr}", file=sys.stderr)
            return 1
        assert dll_path.is_file() and dll_path.stat().st_size > 0, f"missing {dll_path}"
        print(f"  PASS  win-dll: built {dll_path.name} ({dll_path.stat().st_size:,} B)")

        # Windows locks a loaded DLL. Let the child exit before TemporaryDirectory cleans up.
        probe = _run(
            [sys.executable, str(Path(__file__).resolve()), "--check-dll-ctypes", str(dll_path)],
            cwd=tmp,
            timeout=30.0,
        )
        if probe.returncode != 0:
            print(f"FAIL win-dll ctypes: rc={probe.returncode}\n{probe.stdout}\n{probe.stderr}", file=sys.stderr)
            return 1
        print(probe.stdout, end="")

        if lib_path.is_file():
            return _windows_consumer(cc, lib_path)
    return 0


def _windows_consumer(cc: str, lib: Path, env: dict[str, str] | None = None) -> int:
    tmp = lib.parent
    src, exe = tmp / "consumer.c", tmp / "consumer.exe"
    src.write_text(DYLIB_MATH_C_CONSUMER.replace("libdylib_math.h", lib.with_suffix(".h").name), encoding="utf-8")
    build = _run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes",
                  f"-I{tmp}", str(src), str(lib), "-o", str(exe)], cwd=tmp, env=env)
    if build.returncode:
        print(f"FAIL C11 link with {lib}:\n{build.stdout}\n{build.stderr}", file=sys.stderr)
        return 1
    run = _run([str(exe)], cwd=tmp, env=env, timeout=30.0)
    if run.returncode or "DYLIB_MATH_C_OK" not in run.stdout:
        print(f"FAIL C11 consumer of {lib}: rc={run.returncode}\n{run.stdout}\n{run.stderr}", file=sys.stderr)
        return 1
    print(f"  PASS  C11 consumer of {lib}: DYLIB_MATH_C_OK")
    return 0


def _verify_test_json(qq: Path, tmp: Path, env: dict[str, str]) -> int:
    # Exercise the default test driver and a child launched inside the interpreter.
    (tmp / "stream test.qq").write_text('test "logs":\n puts("QQ_CHILD_OUT")\n eputs("QQ_CHILD_ERR")\n')
    (tmp / "nested test.qq").write_text(
        'import std/os\ntest "exec": assert(os.exec([os.env_or("QQ_TEST_EXE", ""), "--version"]) == 0)\n')
    version = _run([str(qq), "--version"], cwd=tmp, env=env).stdout.strip()
    logs = ("QQ_CHILD_OUT", "QQ_CHILD_ERR")
    for args, markers in (
        (["test", "--json", "stream test.qq"], logs),
        (["t", "--json", "stream test.qq"], logs),
        (["d", "--json", "stream test.qq"], logs),
        (["test", "--json", "-t", "interp", "nested test.qq"], (version,)),
    ):
        result = _run([str(qq), *args], cwd=tmp, env={**env, "QQ_TEST_EXE": str(qq)})
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            report = None
        counts = [report.get(k) for k in ("total", "passed", "failed")] if isinstance(report, dict) else []
        if result.returncode or counts != [1, 1, 0] or not all(m and m in result.stderr.splitlines() for m in markers):
            print(f"FAIL installed qq {args!r} rc={result.returncode}:\n{result.stdout}\n{result.stderr}", file=sys.stderr)
            return 1
    print("  PASS  installed qq test and d keep child logs on stderr with --json")
    return 0


def _verify_update_json(qq: Path, tmp: Path, env: dict[str, str]) -> int:
    # Exercise the packaged binary without calling the installed updater or the network.
    bin_dir = tmp / ".sdk-test" / "bin"
    bin_dir.mkdir(parents=True)
    compiler = bin_dir / "qq.exe"
    shutil.copyfile(qq, compiler)
    (bin_dir.parent / ".qq-installed").touch()
    response = '{"ok":true,"source":"offline-updater"}'
    (bin_dir / "qqup.ps1").write_text(
        "param([switch]$Check, [switch]$Json)\n"
        "if (!$Check -or !$Json -or $args.Count) { exit 2 }\n"
        f"Write-Output '{response}'\n", encoding="utf-8")
    env = dict(env, PATH=str(bin_dir) + os.pathsep + env["PATH"])
    # Resolve via PATH independently so the bare spelling reaches argv[0] intact.
    exe = shutil.which("qq", path=env["PATH"])
    if not exe or Path(exe) != compiler:
        print(f"FAIL expected {compiler}, found {exe}", file=sys.stderr)
        return 1
    for name in (str(compiler), "qq"):
        result = _run([name, "update", "--check", "--json"], executable=exe, cwd=tmp, env=env)
        if result.returncode or result.stdout != response + "\n":
            print(f"FAIL {name} update --check --json rc={result.returncode}:\n"
                  f"{result.stdout}\n{result.stderr}", file=sys.stderr)
            return 1
    print("  PASS  installed qq update --check --json preserves updater stdout")
    return 0


def _verify_windows_capture(qq: Path, tmp: Path, env: dict[str, str]) -> int:
    src = tmp / "capture fixture.qq"
    exe = src.with_suffix(".exe")
    shutil.copyfile(ROOT / "bench" / "windows_capture_fixture.qq", src)
    result = _run(
        [str(qq), "build", "-t", "x86_64-windows", "--release", "--strict-borrows",
         "--verify-output", str(src), "-o", str(exe)],
        cwd=tmp,
        env=env,
    )
    if result.returncode:
        print(f"FAIL installed qq build for Windows capture: rc={result.returncode}\n"
              f"{result.stdout}\n{result.stderr}", file=sys.stderr)
        return 1
    result = _run([str(exe), "parent", str(exe)], cwd=tmp, env=env, timeout=30.0)
    expected = "capture argc and streams agree"
    if result.returncode or result.stdout != expected + "\n" or result.stderr:
        print(f"FAIL installed qq Windows capture: rc={result.returncode}\n"
              f"stdout={result.stdout!r}\nstderr={result.stderr!r}", file=sys.stderr)
        return 1
    print("  PASS  Windows capture preserves arguments, streams and exit code")
    return 0


def cmd_verify_windows_selfhost(qq: Path) -> int:
    if os.name != "nt":
        print("error: --verify-windows-selfhost requires Windows", file=sys.stderr)
        return 2
    qq = qq.resolve()
    if not qq.is_file():
        raise AssertionError(f"Windows Selfhost: missing compiler {qq}")
    if not shutil.which("clang.exe"):
        raise AssertionError("Windows Selfhost native checks require clang.exe on PATH")
    with tempfile.TemporaryDirectory(prefix="qq Windows CI ") as td:
        tmp = Path(td).resolve()
        env = dict(os.environ, QQ_STD=str(STD_DIR), QQ_CACHE=str(tmp / "cache"))
        env.update(TMPDIR=str(tmp), TEMP=str(tmp), TMP=str(tmp))
        src = tmp / "backend interactions.qq"
        shutil.copyfile(ROOT / "tests" / "qq" / "backend_interactions.qq", src)
        for target in ("x86_64-windows", "native"):
            exe = tmp / f"backend interactions {target}.exe"
            verify = ["--verify-output"] if target == "x86_64-windows" else []
            result = _run([str(qq), "build", "-t", target, "--release", *verify, str(src), "-o", str(exe)],
                          cwd=tmp, env=env)
            if result.returncode or not exe.is_file():
                raise AssertionError(f"Windows Selfhost build -t {target}: rc={result.returncode}\n"
                                     f"{result.stdout}\n{result.stderr}")
            result = _run([str(exe)], cwd=tmp, env=env, timeout=30.0)
            if result.returncode or result.stdout != "backend-interactions:ok\n" or result.stderr:
                raise AssertionError(f"Windows Selfhost run -t {target}: rc={result.returncode}\n"
                                     f"stdout={result.stdout!r}\nstderr={result.stderr!r}")
            print(f"  PASS  Windows Selfhost -t {target}: backend interactions")
        return _verify_windows_capture(qq, tmp, env)


def cmd_verify_windows_package(bundle: Path) -> int:
    if os.name != "nt" or os.environ.get("OS") != "Windows_NT":
        print("error: --verify-windows-package requires Windows with OS=Windows_NT", file=sys.stderr)
        return 2
    bundle = bundle.resolve()
    qq = bundle / "bin" / "qq.exe"
    fixture = ROOT / "examples" / "dylib_math.qq"
    for path in (qq, bundle / "std" / "math.qq", fixture):
        if not path.is_file():
            print(f"error: missing {path}", file=sys.stderr)
            return 2
    cc = shutil.which("clang.exe")
    if not cc:
        print("error: Windows package C11 checks require clang.exe on PATH", file=sys.stderr)
        return 2

    # The checkout supplies only the fixture. Resolve std/math from the installed SDK.
    with tempfile.TemporaryDirectory(prefix="qq Windows SDK ") as td:
        tmp = Path(td).resolve()
        env = os.environ.copy()
        env.pop("QQ_STD", None)
        env.pop("TMPDIR", None)
        env.update(QQ_CACHE=str(tmp / "cache"), TEMP=str(tmp), TMP=str(tmp))
        profile = {k: v for k, v in env.items() if k not in ("HOME", "QQ_CACHE")}
        profile["USERPROFILE"] = str(tmp)
        result = _run([str(qq), "cache", "dir"], cwd=tmp, env=profile)
        if result.returncode or Path(result.stdout.strip()) != tmp / ".qq" / "pkg":
            print(f"FAIL Windows user cache: {result.stdout!r} {result.stderr}", file=sys.stderr)
            return 1
        if _verify_test_json(qq, tmp, env) or _verify_update_json(qq, tmp, env):
            return 1
        if _verify_windows_capture(qq, tmp, env):
            return 1
        src = tmp / "src" / fixture.name
        src.parent.mkdir()
        shutil.copyfile(fixture, src)
        # Resolve a sibling outside cwd, but keep the exact mixed-separator argument in JSON.
        src.with_name("client.qq").write_text("import dylib_math\nmain(): _ = dylib_math.bbox_area(dylib_math.BBox{})\n")
        entry = str(tmp) + r"/./src\client.qq"
        # Let PowerShell find the installed compiler by name, as it would from a user's prompt.
        shell_env = dict(env, PATH=str(qq.parent) + os.pathsep + env["PATH"], QQ_TEST_ENTRY=entry)
        result = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                       "qq.exe cost --json $env:QQ_TEST_ENTRY; exit $LASTEXITCODE"], cwd=tmp, env=shell_env)
        rows = [] if result.returncode else json.loads(result.stdout)["functions"]
        if [(r["file"], r["name"]) for r in rows] != [(entry, "client.main")]:
            print(f"FAIL installed qq cost {entry}:\n{result.stdout}\n{result.stderr}", file=sys.stderr)
            return 1
        # Isolate import and static libraries so neither link can use the other output.
        for target, suffix in (("dll", ".dll"), ("staticlib", ".lib")):
            work = tmp / target
            work.mkdir()
            out = work / ("dylib_math" + suffix)
            result = _run([str(qq), "build", "-t", target, "--release", "--emit-header",
                           str(src), "-o", str(out)], cwd=work, env=env)
            if result.returncode:
                print(f"FAIL installed qq build -t {target}:\n{result.stdout}\n{result.stderr}", file=sys.stderr)
                return 1
            lib = out.with_suffix(".lib")
            required = [lib, out.with_suffix(".h")]
            if target == "dll":
                required.extend([out, out.with_suffix(".def")])
            for path in required:
                if not path.is_file() or not path.stat().st_size:
                    print(f"FAIL installed qq: missing or empty {path}", file=sys.stderr)
                    return 1
            if _windows_consumer(cc, lib, env):
                return 1
        check_bundled_c_library(qq, cc, tmp / "bundled_static", env)
    return 0


class _QqCSliceF64(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(ctypes.c_double)), ("len", ctypes.c_uint64)]


class _QqStr(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(ctypes.c_uint8)), ("len", ctypes.c_uint64)]


def _check_library_ctypes(lib_path: Path) -> None:
    lib = ctypes.CDLL(str(lib_path))
    lib.dot_product.argtypes = [_QqCSliceF64, _QqCSliceF64]
    lib.dot_product.restype = ctypes.c_double
    lib.l2_norm.argtypes = [_QqCSliceF64]
    lib.l2_norm.restype = ctypes.c_double
    lib.ascii_checksum.argtypes = [_QqStr]
    lib.ascii_checksum.restype = ctypes.c_uint64

    u_arr = (ctypes.c_double * 3)(3.0, 4.0, 0.0)
    v_arr = (ctypes.c_double * 3)(2.0, -1.0, 5.0)
    dot = lib.dot_product(_QqCSliceF64(u_arr, 3), _QqCSliceF64(v_arr, 3))
    norm = lib.l2_norm(_QqCSliceF64(u_arr, 3))
    assert math.isclose(dot, 2.0, rel_tol=0.0, abs_tol=1e-12), f"dot_product={dot} != 2.0"
    assert math.isclose(norm, 5.0, rel_tol=0.0, abs_tol=1e-12), f"l2_norm={norm} != 5.0"

    for payload, want in ((b"", 0xCBF29CE484222325), (b"foobar", 0x85944171F73967E8)):
        buf = (ctypes.c_uint8 * len(payload))(*payload)
        got = lib.ascii_checksum(_QqStr(buf, len(payload)))
        assert got == want, f"ascii_checksum({payload!r})={got:#x} != {want:#x}"
    print("  PASS  ctypes.CDLL: dot_product, l2_norm, ascii_checksum")


def cmd_verify_so(qq_path: Path) -> int:
    qq = qq_path.resolve()
    if not qq.is_file():
        print(f"error: qq binary not found: {qq}", file=sys.stderr)
        return 2

    env = dict(os.environ)
    env.setdefault("QQ_STD", str(STD_DIR))
    src = ROOT / "examples" / "dylib_math.qq"
    if not src.is_file():
        print(f"error: missing {src}", file=sys.stderr)
        return 2

    cc = shutil.which("cc") or shutil.which("clang") or "cc"

    with tempfile.TemporaryDirectory(prefix="qq_ci_so_") as td:
        tmp = Path(td)
        so_path = tmp / "libdylib_math.so"
        hdr_path = tmp / "libdylib_math.h"

        b = _run(
            [str(qq), "build", "-t", "so", "--release", "--emit-header", str(src), "-o", str(so_path)],
            cwd=ROOT,
            env=env,
            timeout=60.0,
        )
        if b.returncode != 0:
            print(f"FAIL build -t so:\n{b.stdout}\n{b.stderr}", file=sys.stderr)
            return 1
        assert so_path.is_file() and so_path.stat().st_size > 0, f"missing {so_path}"
        assert hdr_path.is_file() and hdr_path.stat().st_size > 0, f"missing {hdr_path}"
        hdr_txt = hdr_path.read_text(encoding="utf-8")
        for sym in ("dot_product(", "l2_norm(", "ascii_checksum(", "Vec2", "BBox"):
            assert sym in hdr_txt, f"missing {sym!r} in generated header {hdr_path}"
        print(f"  PASS  built {so_path.name} ({so_path.stat().st_size:,} B) + {hdr_path.name}")

        # 1. Python ctypes.CDLL verification
        _check_library_ctypes(so_path)

        # 2. Strict C11 consumer compiled with cc -std=c11 -Wall -Wextra -Werror
        c_src = tmp / "consumer.c"
        c_bin = tmp / "consumer"
        c_src.write_text(DYLIB_MATH_C_CONSUMER, encoding="utf-8")
        cr = _run(
            [
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wstrict-prototypes",
                f"-I{tmp}",
                str(c_src),
                str(so_path),
                f"-Wl,-rpath,{tmp}",
                "-lm",
                "-o",
                str(c_bin),
            ],
            cwd=tmp,
            timeout=60.0,
        )
        if cr.returncode != 0:
            print(f"FAIL C11 consumer compile ({cc}):\n{cr.stdout}\n{cr.stderr}", file=sys.stderr)
            return 1
        rr = _run([str(c_bin)], cwd=tmp, timeout=30.0)
        if rr.returncode != 0 or "DYLIB_MATH_C_OK" not in rr.stdout:
            print(
                f"FAIL C11 consumer run: rc={rr.returncode}\nSTDOUT:\n{rr.stdout}\nSTDERR:\n{rr.stderr}",
                file=sys.stderr,
            )
            return 1
        print(f"  PASS  C11 consumer ({cc} -std=c11 -Wall -Wextra -Werror): DYLIB_MATH_C_OK")

        # 3. Static library (-t staticlib --release --emit-header) + strict C11 link
        a_path = tmp / "libdylib_math.a"
        a_hdr = tmp / "libdylib_math_static.h"
        sb = _run(
            [str(qq), "build", "-t", "staticlib", "--release", f"--emit-header={a_hdr}", str(src), "-o", str(a_path)],
            cwd=ROOT,
            env=env,
            timeout=60.0,
        )
        if sb.returncode != 0:
            print(f"FAIL build -t staticlib:\n{sb.stdout}\n{sb.stderr}", file=sys.stderr)
            return 1
        assert a_path.is_file() and a_path.stat().st_size > 0, f"missing {a_path}"
        assert a_hdr.is_file() and a_hdr.stat().st_size > 0, f"missing {a_hdr}"
        s_src = tmp / "consumer_static.c"
        s_bin = tmp / "consumer_static"
        s_src.write_text(DYLIB_MATH_C_CONSUMER.replace("libdylib_math.h", a_hdr.name), encoding="utf-8")
        scr = _run(
            [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{tmp}", str(s_src), str(a_path), "-lm", "-o", str(s_bin)],
            cwd=tmp,
            timeout=60.0,
        )
        if scr.returncode != 0:
            print(f"FAIL staticlib C11 consumer compile:\n{scr.stdout}\n{scr.stderr}", file=sys.stderr)
            return 1
        srr = _run([str(s_bin)], cwd=tmp, timeout=30.0)
        if srr.returncode != 0 or "DYLIB_MATH_C_OK" not in srr.stdout:
            print(f"FAIL staticlib C11 consumer run: rc={srr.returncode}\n{srr.stdout}\n{srr.stderr}", file=sys.stderr)
            return 1
        print(f"  PASS  staticlib (-t staticlib {a_path.stat().st_size:,} B) + C11 consumer: DYLIB_MATH_C_OK")

    print("OK: shared library (-t so) + staticlib (-t staticlib) ctypes + C11 checks passed!")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Cross-compilation & multi-OS native verification harness for qq CI")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true", help="Cross-compile win-x64, linux-x64, and linux-a64 binaries")
    mode.add_argument("--verify-windows", action="store_true", help="Execute & verify win-x64 PE32+ binaries on Windows")
    mode.add_argument("--verify-windows-selfhost", type=Path, metavar="QQ.EXE",
                      help="Run Windows Selfhost and its direct and native output")
    mode.add_argument("--verify-windows-package", type=Path, metavar="BUNDLE",
                      help="Build Windows DLL and static libraries with BUNDLE/bin/qq.exe and run C11 consumers")
    mode.add_argument("--check-dll-ctypes", type=Path, help=argparse.SUPPRESS)
    mode.add_argument("--verify-linux", action="store_true", help="Execute & verify linux ELF64 binaries on Linux")
    mode.add_argument("--verify-so", action="store_true", help="Build & verify -t so --emit-header with ctypes + C11")

    ap.add_argument("--qq", default=str(ROOT / "bin" / "qq"), help="Path to qq binary (for --build and --verify-so)")
    ap.add_argument("--out", default="", help="Output directory (for --build)")
    ap.add_argument("--dir", default="", help="Input binary directory (for --verify-windows and --verify-linux)")
    ap.add_argument("--arch", choices=("x64", "arm64"), default="", help="Linux arch (for --verify-linux)")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if args.verify_windows_selfhost is not None:
            return cmd_verify_windows_selfhost(args.verify_windows_selfhost)
        if args.build:
            if not args.out:
                print("error: --build requires --out <dir>", file=sys.stderr)
                return 2
            return cmd_build(Path(args.qq), Path(args.out))
        if args.check_dll_ctypes is not None:
            _check_library_ctypes(args.check_dll_ctypes)
            return 0
        if args.verify_windows_package is not None:
            return cmd_verify_windows_package(args.verify_windows_package)
        if args.verify_windows:
            if not args.dir:
                print("error: --verify-windows requires --dir <dir>", file=sys.stderr)
                return 2
            rc = _verify_native_dir(Path(args.dir), ext=".exe", label="win-x64")
            if rc != 0:
                return rc
            kv_binary = Path(args.dir).resolve() / "kv_recovery.exe"
            if not kv_binary.is_file():
                raise AssertionError(f"win-x64: missing binary {kv_binary}")
            with tempfile.TemporaryDirectory(prefix="qq_win_kv_") as td:
                check_windows_binary(kv_binary, Path(td), dict(os.environ))
            print("  PASS  win-x64/kv_recovery: recovery, compaction and append")
            with tempfile.TemporaryDirectory(prefix="qq_win_pipe_") as td:
                check_windows_eof(Path(args.dir).resolve() / "read_eof.exe", Path(td))
            print("  PASS  win-x64/read_eof: stream EOF, whole-file EOF and invalid handle")
            return _verify_windows_dll(Path(args.dir))
        if args.verify_linux:
            if not args.dir or not args.arch:
                print("error: --verify-linux requires --arch x64|arm64 and --dir <dir>", file=sys.stderr)
                return 2
            return _verify_native_dir(Path(args.dir), ext="", label=f"linux-{args.arch}")
        if args.verify_so:
            return cmd_verify_so(Path(args.qq))
    except AssertionError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as exc:
        print(f"FAIL: subprocess timed out after {exc.timeout}s: {exc.cmd}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
