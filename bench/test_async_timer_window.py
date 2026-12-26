#!/usr/bin/env python3
"""Check that a timer-only runtime can wait across interpreter poll windows."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TIMER = """\
import std/async.*

// Leave more than one interpreter sleep window after the first poll.
const _DELAY=20_200_000_000
struct Task: due uint

Task.poll(_ Turn<Task>) Step uses io:
 if due==0:
  puts("armed")
  wait=wait_ns(_DELAY)
  due=wait.wake_ns
  return wait
 assert(clock_ns()>=due)
 puts("completed")
 done()

main() uses alloc io net sync:
 rt=runtime<Task>()
 rt.spawn(Task{})
 start=clock_ns()
 rt.run()?
 assert(rt.active_count()==0&&clock_ns()-start>=_DELAY)
 puts("elapsed")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, required=True)
    parser.add_argument("--qqc", type=Path, required=True)
    parser.add_argument("--virtual-clock", action="store_true", help="advance time across empty polls on Linux")
    args = parser.parse_args()
    if args.virtual_clock and sys.platform != "linux":
        parser.error("--virtual-clock requires Linux")
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    with tempfile.TemporaryDirectory(prefix="qq_timer_window_") as temp:
        source = Path(temp) / "timer.qq"
        if args.virtual_clock:
            library = source.with_suffix(".so")
            fixture = ROOT / "bench" / "fixtures" / "async_timer_clock.c"
            build = subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared",
                                    "-fPIC", fixture, "-o", library, "-ldl"],
                                   capture_output=True, timeout=15)
            if build.returncode or build.stderr:
                raise AssertionError(build)
            settings["LD_PRELOAD"] = str(library)
        source.write_text(TIMER, encoding="utf-8")
        def check(compiler):
            result = subprocess.run(
                [compiler.resolve(), "run", "-t", "interp", "--release", source],
                cwd=ROOT, env=settings, capture_output=True, timeout=10 if args.virtual_clock else 45,
            )
            waits = b"timer poll 10000\ntimer poll 10000\ntimer poll 200\n" if args.virtual_clock else b""
            expected = (0, b"armed\ncompleted\nelapsed\n", waits)
            if (result.returncode, result.stdout, result.stderr) != expected:
                raise AssertionError((compiler, result))
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(check, (args.qq, args.qqc)))
    print("PASS Stage 0 and Selfhost interpreter timer windows")


if __name__ == "__main__":
    main()
