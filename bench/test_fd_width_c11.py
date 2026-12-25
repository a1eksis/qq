#!/usr/bin/env python3
"""Verify C11 runtime descriptor width checks and null sync handle guards."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FD_WIDTH_SRC = """import std/io
import std/log
import std/net

main() int uses io mem alloc sync net:
 tmp_path = "/tmp/qq_fd_width_c11_test.dat"
 if args_len() > 1: tmp_path = arg(1)
 wide_out = 0x1_0000_0001 as uint
 wide_zero = 0x1_0000_0000 as uint
 buf byte[8]
 st uint[3]

 // Safe stdlib wrappers must reject wide descriptors without writing to stdout.
 if io.write_all_fd(wide_out as int, "LEAK_IO\\n"): return 1
 ev = log.event("info", "LEAK_LOG")
 ev.emit_fd(wide_out as int)

 trust:
  // Zero-byte and non-zero writes on wide descriptors must fail without output.
  if write_fd(wide_out, "LEAK_RAW\\n".ptr, 9) != -1: return 2
  if write_fd(wide_out, "".ptr, 0) != -1: return 3
  if read_fd(wide_zero, &buf[0], 4) != -1: return 4
  if read_fd(wide_zero, &buf[0], 0) != -1: return 5
  if close_fd(wide_out) != -1: return 6

  // Open a regular file and verify all descriptor builtins reject 0x1_0000_0000 | fd.
  fd = open_fd(tmp_path, 1, 420)
  if fd < 0: return 7
  ufd = fd as uint
  wfd = 0x1_0000_0000 + ufd

  if write_fd(ufd, "abcdef".ptr, 6) != 6: return 8
  if write_fd(wfd, "ZZZZ".ptr, 4) != -1: return 9
  if write_fd(wfd, "".ptr, 0) != -1: return 10
  if pwrite_fd(wfd, "ZZZZ".ptr, 4, 0) != -1: return 11
  if pwrite_fd(wfd, "".ptr, 0, 0) != -1: return 12
  if pread_fd(wfd, &buf[0], 4, 0) != -1: return 13
  if pread_fd(wfd, &buf[0], 0, 0) != -1: return 14
  if file_size(wfd) != -1: return 15
  if file_sync(wfd, false) != -1: return 16
  if file_sync(wfd, true) != -1: return 17
  if seek_fd(wfd, 0, 0) != -1: return 18
  if file_stat(wfd, &st) != -1: return 19
  if fd_set_nonblock(wfd as int, true) != -1: return 20
  if close_fd(wfd) != -1: return 21

  // Valid descriptor operations must still succeed after all rejected wide calls.
  if file_size(ufd) != 6: return 22
  if file_sync(ufd, false) != 0: return 23
  if seek_fd(ufd, 0, 0) != 0: return 24
  if file_stat(ufd, &st) != 0 || st[0] != 6: return 25
  if close_fd(ufd) != 0: return 26

  rfd = open_fd(tmp_path, 0, 0)
  if rfd < 0: return 27
  rufd = rfd as uint
  rwfd = 0x1_0000_0000 + rufd
  if read_fd(rwfd, &buf[0], 4) != -1: return 28
  if pread_fd(rufd, &buf[0], 6, 0) != 6: return 29
  if buf[0] != 'a' || buf[5] != 'f': return 30
  if read_fd(rufd, &buf[0], 6) != 6: return 31
  if buf[0] != 'a' || buf[5] != 'f': return 32
  if close_fd(rufd) != 0: return 33

  // TCP listener descriptor checks: plain tcp_local_port, tcp_accept, fd_set_nonblock.
  lfd = tcp_listen("127.0.0.1", 0)
  if lfd < 0: return 34
  lufd = lfd as uint
  lwfd = 0x1_0000_0000 + lufd
  port = tcp_local_port(lfd)
  if port <= 0: return 35
  cfd = tcp_connect("127.0.0.1", port as uint)
  if cfd < 0: return 46
  if tcp_local_port(lwfd as int) != -1: return 36
  if fd_set_nonblock(lwfd as int, true) != -1: return 37
  if tcp_accept(lwfd as int) != -1: return 38
  if close_fd(lwfd) != -1: return 39
  // Listener must remain open and accept the queued connection on the real fd.
  if tcp_local_port(lfd) != port: return 40
  afd = tcp_accept(lfd)
  if afd < 0: return 47
  if close_fd(afd as uint) != 0: return 48
  if close_fd(cfd as uint) != 0: return 49
  if fd_set_nonblock(lfd, true) != 0: return 41
  if fd_set_nonblock(lfd, false) != 0: return 42
  if close_fd(lufd) != 0: return 43

  // Boundary check: 0x8000_0000 must be rejected too.
  if close_fd(0x8000_0000) != -1: return 44
  if write_fd(0x8000_0000, "x".ptr, 1) != -1: return 45
 _ = remove_file(tmp_path)
 0
"""

SIGNAL_ACCEPT_SRC = """import std/signal

main() int uses io mem sync net:
 if !signal.install(): return 1
 trust:
  lfd = tcp_listen("127.0.0.1", 0)
  if lfd < 0: return 2
  port = tcp_local_port(lfd)
  if port <= 0: return 3
  cfd = tcp_connect("127.0.0.1", port as uint)
  if cfd < 0: return 4
  lufd = lfd as uint
  lwfd = 0x1_0000_0000 + lufd
  if tcp_accept(lwfd as int) != -1: return 5
  if tcp_accept(0x8000_0000 as int) != -1: return 6
  afd = tcp_accept(lfd)
  if afd < 0: return 7
  if close_fd(afd as uint) != 0: return 8
  if close_fd(cfd as uint) != 0: return 9
  if close_fd(lufd) != 0: return 10
 0
"""

NULL_SYNC_SRC = """main() int uses mem sync:
 cond_signal(0)
 cond_broadcast(0)
 if thread_join(0) != -1: return 1
 h = thread_spawn(0, 0)
 if h != 0 { _ = thread_join(h); return 2 }
 0
"""


def compile_and_run_c11(
    compiler: Path,
    label: str,
    name: str,
    src_text: str,
    temp: Path,
    cc: str,
    extra_args: list[str] | None = None,
    sanitize: bool = False,
) -> None:
    qq_file = temp / f"{label}_{name}.qq"
    c_file = temp / f"{label}_{name}.c"
    bin_file = temp / f"{label}_{name}{'_san' if sanitize else ''}"
    qq_file.write_text(src_text, encoding="utf-8")

    env = {**os.environ, "QQ_STD": str(ROOT / "std")}
    emit = subprocess.run(
        [str(compiler), "build", "-t", "c11", "-o", str(c_file), str(qq_file)],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if emit.returncode != 0:
        raise RuntimeError(f"{label} {name} C11 emission failed:\n{emit.stdout}{emit.stderr}")

    cflags = [
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-function",
        "-Wno-unused-variable",
        "-Wno-unused-but-set-variable",
        "-Wno-misleading-indentation",
        "-Wno-array-bounds",
        "-O2",
    ]
    if sanitize:
        cflags.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
    cflags.extend([str(c_file), "-lm", "-pthread", "-o", str(bin_file)])

    cc_res = subprocess.run(cflags, cwd=ROOT, text=True, capture_output=True, check=False)
    if cc_res.returncode != 0:
        raise RuntimeError(f"{label} {name} C compile failed:\n{cc_res.stdout}{cc_res.stderr}")

    run_env = dict(os.environ)
    if sanitize:
        run_env["ASAN_OPTIONS"] = "detect_leaks=0"
    run_res = subprocess.run(
        [str(bin_file), *(extra_args or [])],
        cwd=temp,
        env=run_env,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if run_res.returncode != 0:
        raise RuntimeError(
            f"{label} {name} ({'san' if sanitize else 'plain'}) failed rc={run_res.returncode}\n"
            f"stdout={run_res.stdout!r}\nstderr={run_res.stderr!r}"
        )
    if run_res.stdout or run_res.stderr:
        raise RuntimeError(
            f"{label} {name} ({'san' if sanitize else 'plain'}) leaked unexpected output\n"
            f"stdout={run_res.stdout!r}\nstderr={run_res.stderr!r}"
        )


def check_compiler(compiler: Path, label: str, temp: Path, cc: str, use_san: bool) -> None:
    data_path = str(temp / f"{label}_data.bin")
    compile_and_run_c11(compiler, label, "fd_width", FD_WIDTH_SRC, temp, cc, [data_path], False)
    compile_and_run_c11(compiler, label, "signal_accept", SIGNAL_ACCEPT_SRC, temp, cc, None, False)
    compile_and_run_c11(compiler, label, "null_sync", NULL_SYNC_SRC, temp, cc, None, False)
    if use_san:
        compile_and_run_c11(compiler, label, "fd_width", FD_WIDTH_SRC, temp, cc, [data_path + ".san"], True)
        compile_and_run_c11(compiler, label, "signal_accept", SIGNAL_ACCEPT_SRC, temp, cc, None, True)
        compile_and_run_c11(compiler, label, "null_sync", NULL_SYNC_SRC, temp, cc, None, True)
    print(f"PASS {label} C11 descriptor width, signal accept, and null sync guards")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, help="Path to Stage 0 qqc binary")
    parser.add_argument("--selfhost", type=Path, help="Path to selfhost qq binary")
    parser.add_argument("--no-san", action="store_true", help="Skip ASan/UBSan probe runs")
    args = parser.parse_args()
    if not args.stage0 and not args.selfhost:
        parser.error("provide at least one of --stage0 or --selfhost")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("no C compiler found in PATH")
    with tempfile.TemporaryDirectory(prefix="qq-fd-width-c11-") as raw:
        temp = Path(raw)
        if args.stage0:
            check_compiler(args.stage0.resolve(), "stage0", temp, cc, not args.no_san)
        if args.selfhost:
            check_compiler(args.selfhost.resolve(), "selfhost", temp, cc, not args.no_san)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
