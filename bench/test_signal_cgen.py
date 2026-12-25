#!/usr/bin/env python3
"""Check Selfhost CGen signal-only, poll and accept output."""

from __future__ import annotations

import argparse
import ctypes
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    ROOT / "tests/qq/signal_cgen_only.qq",
    ROOT / "tests/qq/signal_cgen_wait.qq",
    ROOT / "tests/qq/signal_cgen_accept.qq",
)


def compile_fixture(compiler: Path, source: Path, temp: Path, cc: str) -> Path:
    c_source = temp / f"{source.stem}.c"
    binary = temp / source.stem
    built = subprocess.run(
        [str(compiler), "build", "-t", "c11", "-o", str(c_source), str(source)],
        cwd=ROOT,
        env={**os.environ, "QQ_STD": str(ROOT / "std")},
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"{source.name} CGen emission failed\n{built.stdout}{built.stderr}")
    linked = subprocess.run(
        [cc, "-O2", str(c_source), "-lm", "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if linked.returncode:
        raise RuntimeError(f"{source.name} CGen C compile failed\n{linked.stdout}{linked.stderr}")
    return binary


def compile_partial_fixture(compiler: Path, source: Path, temp: Path, cc: str) -> Path:
    c_source = temp / f"{source.stem}.c"
    binary = temp / source.stem
    built = subprocess.run(
        [str(compiler), "build", "-t", "c11", "-o", str(c_source), str(source)],
        cwd=ROOT,
        env={**os.environ, "QQ_STD": str(ROOT / "std")},
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"{source.name} CGen emission failed\n{built.stdout}{built.stderr}")
    linked = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(c_source), "-lm", "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if linked.returncode:
        raise RuntimeError(f"{source.name} strict C compile failed\n{linked.stdout}{linked.stderr}")
    return binary


def check_accept_platform_headers(temp: Path) -> None:
    source = (temp / "signal_cgen_accept.c").read_text()
    for header in ("pthread.h", "poll.h"):
        if f"#ifndef _WIN32\n#include <{header}>\n#endif\n" not in source:
            raise RuntimeError(f"CGen {header} include is not guarded on Windows")
    split = "#ifdef _WIN32\nstatic int64_t qq_tcp_accept"
    if split not in source or "#else\nstatic int64_t qq_tcp_accept" not in source:
        raise RuntimeError("CGen accept helper has no Windows/POSIX split")


def check_full_pipe_handler_errno(compiler: Path, temp: Path, cc: str) -> None:
    if os.name != "posix":
        return
    generated = temp / "signal_cgen_errno_generated.c"
    source = ROOT / "tests/qq/signal_cgen_only.qq"
    built = subprocess.run(
        [str(compiler), "build", "-t", "c11", "-o", str(generated), str(source)],
        cwd=ROOT,
        env={**os.environ, "QQ_STD": str(ROOT / "std")},
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"CGen errno fixture emission failed\n{built.stdout}{built.stderr}")
    harness = temp / "signal_cgen_errno.c"
    binary = temp / "signal_cgen_errno"
    harness.write_text(
        f'#define main qq_generated_main\n#include "{generated.as_posix()}"\n#undef main\n'
        "int main(void) {\n"
        " if (!qq_signal_install()) return 1;\n"
        " int fd = atomic_load_explicit(&qq_signal_wfd, memory_order_relaxed) - 1;\n"
        " if (fd < 0) return 2;\n"
        " unsigned char bytes[4096] = {0};\n"
        " for (;;) { ssize_t n = write(fd, bytes, sizeof(bytes));\n"
        "  if (n > 0) continue;\n"
        "  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;\n"
        "  return 3;\n"
        " }\n"
        " errno = EDOM;\n"
        " qq_signal_handler(SIGINT);\n"
        " if (errno != EDOM) return 4;\n"
        " if (atomic_load_explicit(&qq_signal_pending, memory_order_relaxed) != SIGINT) return 5;\n"
        " return 0;\n"
        "}\n"
    )
    linked = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
         "-Wno-misleading-indentation", "-O2", str(harness), "-lm", "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if linked.returncode:
        raise RuntimeError(f"CGen full-pipe errno compile failed\n{linked.stdout}{linked.stderr}")
    if subprocess.run([str(binary)], cwd=ROOT, check=False).returncode:
        raise RuntimeError("CGen full-pipe signal handler did not preserve errno")
    print("PASS CGen full-pipe signal handler preserves errno")


def run_signal(binary: Path, sig: signal.Signals, ready_line: str) -> None:
    proc = subprocess.Popen(
        [str(binary)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        if proc.stdout is None:
            raise RuntimeError("fixture stdout was not captured")
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        ready = selector.select(timeout=5)
        selector.close()
        line = proc.stdout.readline().strip() if ready else ""
        if line != ready_line:
            raise RuntimeError(f"{binary.name} did not reach {ready_line}")
        proc.send_signal(sig)
        status = proc.wait(timeout=5)
        if status != sig:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"{binary.name} returned {status} for {sig.name}\n{err}")
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise


def check_library(compiler: Path, temp: Path) -> None:
    target = "dylib" if sys.platform == "darwin" else "so"
    suffix = ".dylib" if target == "dylib" else ".so"
    library = temp / f"libsignal_cgen{suffix}"
    source = ROOT / "tests/qq/signal_library.qq"
    built = subprocess.run(
        [str(compiler), "build", "-t", target, "-o", str(library), str(source)],
        cwd=ROOT,
        env={**os.environ, "QQ_STD": str(ROOT / "std")},
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"CGen signal library build failed\n{built.stdout}{built.stderr}")
    lib = ctypes.CDLL(str(library))
    install = lib.signal_install_probe
    install.restype = ctypes.c_bool
    take = lib.signal_take_probe
    take.restype = ctypes.c_int64
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda sig, frame: seen.append(sig))
    try:
        if install() or take() != 0:
            raise RuntimeError("CGen library installed process signal callbacks")
        os.kill(os.getpid(), signal.SIGTERM)
        if seen != [signal.SIGTERM] or take() != 0:
            raise RuntimeError("CGen library changed the host signal disposition")
    finally:
        signal.signal(signal.SIGTERM, previous)
    poll_library = temp / f"libsignal_cgen_poll{suffix}"
    source = ROOT / "tests/qq/signal_library_poll.qq"
    built = subprocess.run(
        [str(compiler), "build", "-t", target, "-o", str(poll_library), str(source)],
        cwd=ROOT,
        env={**os.environ, "QQ_STD": str(ROOT / "std")},
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"CGen signal poll library build failed\n{built.stdout}{built.stderr}")
    probe = ctypes.CDLL(str(poll_library)).signal_poll_probe
    probe.restype = ctypes.c_int64
    if probe() != 0:
        raise RuntimeError("CGen library signal stubs or ordinary poll failed")
    print("PASS CGen shared-library signal install is disabled")
    print("PASS CGen shared-library poll uses ordinary readiness routing")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    compiler = args.selfhost.resolve()
    cc = shutil.which("cc")
    if cc is None:
        raise RuntimeError("CGen signal check requires cc")
    with tempfile.TemporaryDirectory(prefix="qq-signal-cgen-") as raw:
        temp = Path(raw)
        binaries = [compile_fixture(compiler, source, temp, cc) for source in SOURCES]
        check_accept_platform_headers(temp)
        check_full_pipe_handler_errno(compiler, temp, cc)
        partial = (
            ROOT / "tests/qq/signal_cgen_install_only.qq",
            ROOT / "tests/qq/signal_cgen_take_only.qq",
        )
        partial_bins = [compile_partial_fixture(compiler, source, temp, cc) for source in partial]
        for binary in partial_bins:
            if subprocess.run([str(binary)], cwd=ROOT, check=False).returncode != 0:
                raise RuntimeError(f"{binary.name} partial signal fixture failed")
        print("PASS CGen install-only and take-only -Werror fixtures")
        check_library(compiler, temp)
        if subprocess.run([str(binaries[0])], cwd=ROOT, check=False).returncode != 0:
            raise RuntimeError("signal-only CGen fixture failed")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            run_signal(binaries[1], sig, "READY")
            run_signal(binaries[2], sig, "READY")
            print(f"PASS CGen {sig.name} poll and accept wake")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
