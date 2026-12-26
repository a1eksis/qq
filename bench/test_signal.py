#!/usr/bin/env python3
"""Check process signal delivery while C11 poll and accept calls are blocked."""

from __future__ import annotations

import argparse
import os
import selectors
import signal
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLL_READY = ROOT / "tests/qq/signal_poll_ready.qq"
SOURCES = (
    ROOT / "tests/qq/signal_only.qq",
    ROOT / "tests/qq/signal_wait.qq",
    ROOT / "tests/qq/signal_waiters.qq",
    POLL_READY,
    ROOT / "tests/qq/signal_accept.qq",
)
PARTIAL_SOURCES = (
    ROOT / "tests/qq/signal_install_only.qq",
    ROOT / "tests/qq/signal_take_only.qq",
)

from signal_c11_fixtures import (
    ACCEPT_RACE,
    ACCEPT_RACE_MAIN,
    ACTIVE_ROLLBACK_MAIN,
    ALIAS_ACCEPT_MAIN,
    POLL_WAKE_MAIN,
    PREINSTALL_ACCEPT_MAIN,
    ROLLBACK_MAIN,
)

def check_install_rollback(temp: str, cc: str) -> None:
    helper_source = Path(temp) / "signal_rollback.c"
    helper_source.write_text(
        "#define _GNU_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#define QQ_SIGNAL_WAKE 1\n#define QQ_SIGNAL_TAKE_USED 1\n#include <errno.h>\n#include <poll.h>\n#include <stdint.h>\n"
        + (ROOT / "src/backend/c11/signal_runtime.c").read_text()
        + ROLLBACK_MAIN
    )
    binary = Path(temp) / "signal_rollback"
    built = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(helper_source), "-pthread", "-Wl,--wrap=sigaction", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"signal rollback fixture compile failed\n{built.stdout}{built.stderr}")
    for mode in range(3):
        run = subprocess.run([str(binary), str(mode)], cwd=ROOT, timeout=5, check=False)
        if run.returncode:
            raise RuntimeError(f"signal rollback fixture returned {run.returncode} for mode={mode}")
    print("PASS signal install rollback and retained partial wake")


def check_active_rollback(temp: str, cc: str) -> None:
    helper_source = Path(temp) / "signal_active_rollback.c"
    helper_source.write_text(
        "#define _GNU_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#define QQ_SIGNAL_TAKE_USED 1\n"
        "#include <errno.h>\n#include <pthread.h>\n#include <sched.h>\n"
        "#include <signal.h>\n#include <stdatomic.h>\n#include <stdint.h>\n"
        "#include <time.h>\n#include <unistd.h>\n"
        + (ROOT / "src/backend/c11/signal_runtime.c").read_text()
        + ACTIVE_ROLLBACK_MAIN
    )
    binary = Path(temp) / "signal_active_rollback"
    built = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(helper_source), "-pthread", "-Wl,--wrap=sigaction", "-Wl,--wrap=write", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"active signal rollback fixture compile failed\n{built.stdout}{built.stderr}")
    run = subprocess.run([str(binary)], cwd=ROOT, timeout=8, check=False)
    if run.returncode:
        raise RuntimeError(f"active signal rollback fixture returned {run.returncode}")
    print("PASS rollback waits for an active signal handler before closing the pipe")


def check_poll_wakers(temp: str, cc: str) -> None:
    helper_source = Path(temp) / "signal_poll_wakers.c"
    poll = (ROOT / "selfhost/src/cgen_poll.qq").read_text().partition('r"')[2].rsplit('")', 1)[0]
    helper_source.write_text(
        "#define _GNU_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#define QQ_SIGNAL_WAKE 1\n#define QQ_SIGNAL_TAKE_USED 1\n"
        "#include <errno.h>\n#include <poll.h>\n#include <pthread.h>\n"
        "#include <sched.h>\n#include <stdint.h>\n#include <stdatomic.h>\n"
        "#include <stdlib.h>\n#include <string.h>\n#include <time.h>\n"
        + (ROOT / "src/backend/c11/signal_runtime.c").read_text()
        + "static int qq_wait_ms(struct pollfd *p,nfds_t n,int ms,uint64_t end) "
          "{ (void)end; return poll(p,n,ms); }\n"
        + "#define QQ_POLL_SIGNAL 1\n"
        + poll
        + POLL_WAKE_MAIN
    )
    binary = Path(temp) / "signal_poll_wakers"
    built = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(helper_source), "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"signal poll-waker fixture compile failed\n{built.stdout}{built.stderr}")
    run = subprocess.run([str(binary)], cwd=ROOT, timeout=5, check=False)
    if run.returncode:
        raise RuntimeError(f"signal poll-waker fixture returned {run.returncode}")
    print("PASS concurrent signal pollers and simultaneous user readiness")


def check_accept_race(temp: str, cc: str) -> None:
    helper_source = Path(temp) / "signal_accept_race.c"
    helper_source.write_text(
        "#define QQ_SIGNAL_WAKE 1\n"
        + ACCEPT_RACE
        + (ROOT / "src/backend/c11/signal_runtime.c").read_text()
        + (ROOT / "src/backend/c11/signal_accept.c").read_text()
        + ACCEPT_RACE_MAIN
    )
    binary = Path(temp) / "signal_accept_race"
    built = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(helper_source), "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"concurrent accept fixture compile failed\n{built.stdout}{built.stderr}")
    run = subprocess.run([str(binary)], cwd=ROOT, timeout=5, check=False)
    if run.returncode:
        raise RuntimeError(f"concurrent accept signal wake returned {run.returncode}")
    print("PASS concurrent accept signal wake")


def check_accept_aliases(temp: str, cc: str) -> None:
    helper_source = Path(temp) / "signal_accept_aliases.c"
    helper_source.write_text(
        "#define QQ_SIGNAL_WAKE 1\n"
        + ACCEPT_RACE
        + (ROOT / "src/backend/c11/signal_runtime.c").read_text()
        + (ROOT / "src/backend/c11/signal_accept.c").read_text()
        + ALIAS_ACCEPT_MAIN
    )
    binary = Path(temp) / "signal_accept_aliases"
    built = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(helper_source), "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"duplicated-listener accept fixture compile failed\n{built.stdout}{built.stderr}")
    run = subprocess.run([str(binary)], cwd=ROOT, timeout=5, check=False)
    if run.returncode:
        raise RuntimeError(f"duplicated-listener accept fixture returned {run.returncode}")
    print("PASS concurrent accepts through duplicated listener descriptors")


def check_preinstall_accept(temp: str, cc: str) -> None:
    helper_source = Path(temp) / "signal_preinstall_accept.c"
    helper_source.write_text(
        "#define QQ_SIGNAL_WAKE 1\n"
        + ACCEPT_RACE
        + (ROOT / "src/backend/c11/signal_runtime.c").read_text()
        + (ROOT / "src/backend/c11/signal_accept.c").read_text()
        + PREINSTALL_ACCEPT_MAIN
    )
    binary = Path(temp) / "signal_preinstall_accept"
    built = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(helper_source), "-pthread", "-o", str(binary)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if built.returncode:
        raise RuntimeError(f"pre-install concurrent accept fixture compile failed\n{built.stdout}{built.stderr}")
    run = subprocess.run([str(binary)], cwd=ROOT, timeout=5, check=False)
    if run.returncode:
        raise RuntimeError(f"pre-install concurrent accept fixture returned {run.returncode}")
    print("PASS concurrent accept before signal installation")


def check_partial_signals(temp: str, compiler: Path, cc: str) -> None:
    for source in PARTIAL_SOURCES:
        c_source = Path(temp) / f"{source.stem}.c"
        binary = Path(temp) / source.stem
        emitted = subprocess.run(
            [str(compiler), "build", "-t", "c11", "-o", str(c_source), str(source)],
            cwd=ROOT, env={**os.environ, "QQ_STD": str(ROOT / "std")},
            text=True, capture_output=True, check=False,
        )
        if emitted.returncode:
            raise RuntimeError(f"{source.name} emission failed\n{emitted.stdout}{emitted.stderr}")
        built = subprocess.run(
            [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(c_source), "-lm", "-pthread", "-o", str(binary)],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        if built.returncode:
            raise RuntimeError(f"{source.name} strict C compile failed\n{built.stdout}{built.stderr}")
        if subprocess.run([str(binary)], cwd=ROOT, check=False).returncode:
            raise RuntimeError(f"{source.name} partial signal fixture failed")
    print("PASS C11 install-only and take-only -Werror fixtures")


def check_wasm_signal(selfhost: Path, tmp: Path) -> None:
    source = ROOT / "tests/qq/signal_sha256_wasm.qq"
    execute = shutil.which("node") is not None
    command = [str(selfhost), "run" if execute else "build", "-t", "wasm32"]
    if not execute:
        command += ["-o", str(tmp / "signal_sha256_wasm.wasm")]
    result = subprocess.run([*command, str(source)], cwd=ROOT,
                            env={**os.environ, "QQ_STD": str(ROOT / "std")},
                            capture_output=True, text=True, timeout=30)
    # The fixture returns the first digest byte for abc after checking the empty signal state.
    expected = 186 if execute else 0
    if result.returncode != expected or (execute and (result.stdout or result.stderr)):
        raise RuntimeError(f"Wasm signal fixture expected exit {expected}, got {result.returncode}\n"
                           f"{result.stdout}{result.stderr}")
    if execute:
        print("PASS Wasm signal state and SHA-256 runtime result")
    else:
        print("SKIP Wasm signal execution requires Node. Build passed.")


def main() -> int:
    if os.name != "posix":
        print("SKIP signal subprocess check requires POSIX")
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("--qqc", type=Path, required=True)
    parser.add_argument("--selfhost-qq", type=Path)
    args = parser.parse_args()
    compiler = args.qqc.resolve()
    with tempfile.TemporaryDirectory(prefix="qq-signal-") as temp:
        cc = shutil.which("cc")
        if not cc:
            raise RuntimeError("C11 signal test requires cc")
        if sys.platform.startswith("linux"):
            check_install_rollback(temp, cc)
            check_active_rollback(temp, cc)
            check_poll_wakers(temp, cc)
        check_accept_race(temp, cc)
        check_accept_aliases(temp, cc)
        check_preinstall_accept(temp, cc)
        check_partial_signals(temp, compiler, cc)
        fixtures = [(compiler, source) for source in SOURCES]
        if args.selfhost_qq:
            fixtures.append((args.selfhost_qq.resolve(), POLL_READY))
        for i, (driver, source) in enumerate(fixtures):
            binary = Path(temp) / f"{i}-{source.stem}"
            c_source = binary.with_suffix(".c")
            emitted = subprocess.run(
                [str(driver), "build", "-t", "c11", "-o", str(c_source), str(source)],
                cwd=ROOT,
                env={**os.environ, "QQ_STD": str(ROOT / "std")},
                text=True,
                capture_output=True,
                check=False,
            )
            if emitted.returncode:
                raise RuntimeError(f"{driver.name} {source.name} emission failed\n{emitted.stdout}{emitted.stderr}")
            built = subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(c_source), "-lm", "-pthread", "-o", str(binary)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            if built.returncode:
                raise RuntimeError(f"{driver.name} {source.name} compile failed\n{built.stdout}{built.stderr}")
            for name in ("SIGINT", "SIGTERM", "SIGHUP"):
                sig = getattr(signal, name)
                has_stdin = source == POLL_READY
                proc = subprocess.Popen(
                    [str(binary)],
                    stdin=subprocess.PIPE if has_stdin else None,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    if proc.stdout is None:
                        raise RuntimeError("fixture stdout was not captured")
                    selector = selectors.DefaultSelector()
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    ready = selector.select(timeout=5)
                    selector.close()
                    if not ready or proc.stdout.readline().strip() != "ready":
                        raise RuntimeError(f"fixture did not become ready for {name}")
                    if has_stdin and proc.stdin:
                        proc.stdin.write("x")
                        proc.stdin.flush()
                    os.kill(proc.pid, sig)
                    code = proc.wait(timeout=5)
                    expected = 0 if source.stem == "signal_waiters" else sig
                    if code != expected:
                        err = proc.stderr.read() if proc.stderr else ""
                        raise RuntimeError(f"{driver.name} {source.stem} {name} returned {code}, expected {expected}\n{err}")
                    print(f"PASS {driver.name} {source.stem} {name} wake and take")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stdin:
                        proc.stdin.close()
                    if proc.stderr:
                        proc.stderr.close()
        if args.selfhost_qq:
            selfhost = args.selfhost_qq.resolve()
            # Heap calls share low mask bits with the unmasked signal IDs on AArch64.
            heap = Path(temp) / "heap.qq"
            heap.write_text('import std/str\nmain() uses alloc io:\n b=str.buf_from("heap")\n b.push(" check")\n puts(b.as_str())\n')
            subprocess.run(
                [str(selfhost), "build", "-t", "aarch64-linux", "--release", "--verify-output",
                 "-o", str(heap.with_suffix(".elf")), str(heap)],
                cwd=ROOT, check=True, env={**os.environ, "QQ_STD": str(ROOT / "std")},
            )
            print("PASS AArch64 heap calls without signal handlers")
            check_wasm_signal(selfhost, Path(temp))
            subprocess.run(
                [sys.executable, str(ROOT / "bench/test_signal_accepted_mode.py"),
                 "--qqc", str(compiler), "--selfhost", str(selfhost)],
                cwd=ROOT, check=True,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
