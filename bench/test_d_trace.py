#!/usr/bin/env python3
"""Verification suite for `qq d --trace` (first-divergence differential tracing)."""

import argparse
import filecmp
import json
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from torture_output import run_cmd

ROOT = Path(__file__).resolve().parent.parent
IS_INTERP_EXPR = "(trust { x = 0; a = (&x) as uint; a >= 0x10000000 && a < 0x11000000 })"


def run(cmd, expected=0, *, cwd=ROOT):
    rc, out, err, timeout = run_cmd(cmd, 120, cwd, {**os.environ, "QQ_STD": str(ROOT / "std")})
    if timeout or rc != expected:
        reason = "timeout" if timeout else f"exit {rc}, expected {expected}"
        raise RuntimeError(f"{' '.join(cmd)}: {reason}\n{out}{err}")
    return out, err


def check_pass(qq, target, flags, src, count):
    out, _ = run([qq, "d", "--trace", "-t", target, *flags, src])
    if out.strip() != f"ok {count}":
        raise RuntimeError(f"{src} {target} {flags}: expected ok {count}, got {out!r}")


def check_json(cmd, failed):
    out, _ = run(cmd, failed)
    report = json.loads(out)
    if (report["total"], report["passed"], report["failed"]) != (1, 1 - failed, failed):
        raise RuntimeError(f"{' '.join(cmd)}: unexpected counts in {out}")
    return report


def check_trace_roots(qq, project):
    src = project / "src"
    src.mkdir(parents=True)
    (project / "qq.toml").write_text('name="sample"\nentry="src/app.qq"\nsrc="src"\n')
    (src / "app.qq").write_text("main() uint: 0\n")
    (src / "no_tests.qq").write_text("import app\nvalue() uint: 7\n")
    (src / "other.qq").write_text('test "selected": assert(true)\n')
    exe = str(ROOT / qq) if os.path.dirname(qq) else qq
    out, _ = run([exe, "test", "--trace", "--json"], cwd=project)
    report = json.loads(out)
    cases = [(Path(row["file"]).name, row["name"]) for row in report.get("cases", [])]
    if report["passed"] != 2 or cases != [("app.qq", "main"), ("other.qq", "selected")]:
        raise RuntimeError(f"unexpected project trace selection {report}")
    out, _ = run([exe, "d", "--trace", "src/no_tests.qq"], cwd=project)
    if out.strip() != "ok 0":
        raise RuntimeError(f"testless root traced an imported main {out!r}")


def check_divergences(qq: str, target: str, td: Path):
    cmd = [qq, "d", "--trace", "-t", target]

    def mismatch(name, source, *markers):
        path = td / f"div_{name}_{target}.qq"
        path.write_text(source)
        _, err = run([*cmd, str(path)], 1)
        for marker in ("first divergence at step", *markers):
            marker = marker.format(path=path)
            if not re.search(re.escape(marker) + r"(?!\w)", err):
                raise RuntimeError(f"{path}: missing {marker!r} in {err}")
        return str(path)

    scalar = mismatch(
        "int",
        "compute(n int) int uses mem:\n"
        f" if {IS_INTERP_EXPR}: n + 1 else: n + 2\n"
        '\ntest "int divergence":\n _ = compute(40)\n',
        "value mismatch", "in compute", "-> 41", "-> 42", "context:", "enter compute",
    )
    report = check_json([*cmd, "--json", scalar], 1)
    case, = report["cases"]
    div = case["divergence"]
    if (div["reason"] != "value mismatch" or div["target"] != target or div["fn"] != "compute"
            or div["file"] != scalar or div["line"] != 2 or not div["context"]
            or "-> 41 " not in div["interp"] or "-> 42 " not in div["compiled"]):
        raise RuntimeError(f"{scalar}: unexpected divergence {div}")

    mismatch(
        "str",
        "label() str uses mem:\n"
        f' if {IS_INTERP_EXPR}: "alpha" else: "bravo"\n'
        '\ntest "str divergence":\n _ = label()\n',
        "in label", "str(len=5",
    )
    mismatch(
        "fn",
        "left() int: 1\nright() int: 1\n"
        '\ntest "fn divergence":\n'
        f" _ = if {IS_INTERP_EXPR}: left() else: right()\n",
        "function mismatch", "enter left", "enter right",
    )
    mismatch(
        "fail",
        "check_err() int !bad_a|bad_b uses mem:\n"
        f" if {IS_INTERP_EXPR}: fail bad_a\n fail bad_b\n"
        '\ntest "fail divergence":\n _ = check_err() !_: 0\n',
        "in check_err", "!bad_a", "!bad_b",
    )
    mismatch(
        "trap",
        "check_trap() uses mem:\n"
        f" defer: assert({IS_INTERP_EXPR})\n"
        '\ntest "trap divergence":\n check_trap()\n',
        "trap  assert (0x1)", "{path}:2",
    )
    mismatch(
        "exit",
        "main() int uses mem io:\n"
        f" if !{IS_INTERP_EXPR}: exit(7)\n 0\n",
        "exit  7",
    )


def compare_build(qq, baseline, td, label, src, target, ext):
    outputs = []
    for name, compiler in (("new", qq), ("old", baseline)):
        path = td / f"{name}_{label}_{target}{ext}"
        run([compiler, "build", "-t", target, "-o", str(path), src])
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"missing {name} {label} {target} output")
        outputs.append(path)
    if not filecmp.cmp(*outputs, shallow=False):
        raise RuntimeError(f"non-identical {label} {target} output when --trace is off")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(ROOT / "bin/qq"))
    ap.add_argument("--baseline", default="")
    ap.add_argument("-j", "--jobs", type=int, default=2)
    args = ap.parse_args()
    if args.jobs < 1:
        ap.error("--jobs must be positive")

    features = "tests/qq/features.qq"
    count = len(re.findall(r"^test\b", (ROOT / features).read_text(), re.MULTILINE))
    if not count:
        raise RuntimeError(f"no tests in {features}")
    with tempfile.TemporaryDirectory(prefix="qq_d_trace_") as d, ThreadPoolExecutor(args.jobs) as pool:
        td = Path(d)
        check_trace_roots(args.qq, td / "project")
        prog = td / "standalone.qq"
        prog.write_text(
            "finish(): _=1\n"
            "get(ok bool) int!bad:\n"
            " if !ok:\n"
            "  defer: finish()\n"
            "  fail bad\n"
            " 42\n"
            "probe(ok bool) int:\n"
            " defer: finish()\n"
            " if true:\n"
            "  defer: finish()\n"
            "  x=get(ok) !bad: return 7\n"
            "  x\n"
            " else: 0\n"
            "main() int: if probe(false)==7 && probe(true)==42: 0 else: 1\n"
        )
        targets = ("wasm32", "native")
        # Start the longer Wasm runs first. Each negative fixture has a target-specific path.
        passing = [pool.submit(check_pass, args.qq, t, flags, features, count)
                   for t in targets for flags in ([], ["--release"])]
        mismatches = [pool.submit(check_divergences, args.qq, t, td) for t in reversed(targets)]
        passing.extend(pool.submit(check_pass, args.qq, t, [], str(prog), 1) for t in targets)
        passing.append(pool.submit(check_json, [args.qq, "d", "--trace", "--json", str(prog)], 0))
        for job in passing:
            job.result()
        print("PASS: passing suites (native + wasm32, debug + --release, standalone main, --json)")
        for job in mismatches:
            job.result()
        print("PASS: first-divergence pinpointing on native + wasm32 (int, str, fn, fail, trap, exit, --json)")
        if args.baseline:
            fib = td / "zero_overhead.qq"
            fib.write_text(
                "fib(n uint) uint: if n < 2: n else: fib(n - 1) + fib(n - 2)\n"
                "main() int: (fib(10) % 256) as int\n"
            )
            sources = (("selfhost", "selfhost/src/main.qq"), ("fib", str(fib)))
            builds = (("wasm32", ".wasm"), ("c11", ".c"), ("x86_64-linux", ".x64"), ("aarch64", ".a64"))
            checks = [pool.submit(compare_build, args.qq, args.baseline, td, label, src, target, ext)
                      for label, src in sources for target, ext in builds]
            for job in checks:
                job.result()
            print("PASS: zero-overhead bit-identical output (c11, x86_64-linux, aarch64, wasm32)")


if __name__ == "__main__":
    main()
