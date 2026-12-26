#!/usr/bin/env python3
"""Check that a timer-only runtime can wait across interpreter poll windows."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TIMER = """\
import std/async.*

// Leave more than one interpreter sleep window after the first poll.
const _DELAY=20_200_000_000
struct Task: armed bool

Task.poll(_ Turn<Task>) Step uses io:
 if !armed:
  armed=true
  puts("armed")
  return wait_ns(_DELAY)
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
    args = parser.parse_args()
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    with tempfile.TemporaryDirectory(prefix="qq_timer_window_") as temp:
        source = Path(temp) / "timer.qq"
        source.write_text(TIMER, encoding="utf-8")
        def check(compiler):
            result = subprocess.run(
                [compiler.resolve(), "run", "-t", "interp", "--release", source],
                cwd=ROOT, env=settings, capture_output=True, timeout=45,
            )
            expected = (0, b"armed\nelapsed\n", b"")
            if (result.returncode, result.stdout, result.stderr) != expected:
                raise AssertionError((compiler, result))
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(check, (args.qq, args.qqc)))
    print("PASS Stage 0 and Selfhost interpreter timer windows")


if __name__ == "__main__":
    main()
