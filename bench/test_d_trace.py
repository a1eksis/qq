#!/usr/bin/env python3
"""Verification suite for `qq d --trace` (first-divergence differential tracing)."""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

IS_INTERP_EXPR = "(trust { x = 0; a = (&x) as uint; a >= 0x10000000 && a < 0x11000000 })"


def run(cmd, env=None):
    e = os.environ.copy()
    e["QQ_STD"] = str(ROOT / "std")
    if env:
        e.update(env)
    return subprocess.run(cmd, cwd=ROOT, env=e, capture_output=True, text=True)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_passing(qq: str, td: Path):
    # 1. Existing full language feature suite under native & wasm32 (debug + --release)
    n_tests = sum(1 for ln in (ROOT / "tests/qq/features.qq").read_text().splitlines() if ln.startswith('test "'))
    for tgt in ("native", "wasm32"):
        for extra in ([], ["--release"]):
            r = run([qq, "d", "--trace", "-t", tgt, *extra, "tests/qq/features.qq"])
            assert r.returncode == 0, f"features.qq {tgt} {extra} failed: {r.stdout}{r.stderr}"
            assert f"ok {n_tests}" in r.stdout, f"unexpected stdout for {tgt} {extra}: {r.stdout}"

    # 2. Standalone main() file (no test blocks) under --trace, -t wasm32, and --json
    prog = td / "standalone.qq"
    prog.write_text(
        "add(a, b int) int: a + b\n"
        "main() int:\n"
        " if add(20, 22) == 42: 0 else: 1\n"
    )
    for tgt in ("native", "wasm32"):
        r = run([qq, "d", "--trace", "-t", tgt, str(prog)])
        assert r.returncode == 0, f"standalone {tgt} failed: {r.stdout}{r.stderr}"
    r = run([qq, "d", "--trace", "--json", str(prog)])
    assert r.returncode == 0, f"standalone --json failed: {r.stdout}{r.stderr}"
    data = json.loads(r.stdout)
    assert data["total"] == 1 and data["passed"] == 1 and data["failed"] == 0


def test_divergences_for_target(qq: str, tgt: str, td: Path):
    # A. Scalar int return mismatch + --json schema check
    p = td / f"div_int_{tgt}.qq"
    p.write_text(
        "compute(n int) int uses mem:\n"
        + f" if {IS_INTERP_EXPR}: n + 1 else: n + 2\n"
        + "\ntest \"int divergence\":\n"
        + " _ = compute(40)\n"
    )
    r = run([qq, "d", "--trace", "-t", tgt, str(p)])
    assert r.returncode != 0, f"{tgt}: expected divergence failure"
    err = r.stderr
    assert "first divergence at step" in err and "value mismatch" in err, err
    assert "in compute" in err, err
    assert "-> 41" in err and "-> 42" in err, err
    assert "context:" in err and "enter compute" in err, err

    rj = run([qq, "d", "--trace", "-t", tgt, "--json", str(p)])
    assert rj.returncode != 0, f"{tgt}: expected --json divergence failure"
    jd = json.loads(rj.stdout)
    assert jd["failed"] == 1 and len(jd["cases"]) == 1
    div = jd["cases"][0]["divergence"]
    assert div["reason"] == "value mismatch"
    assert div["target"] == tgt
    assert div["fn"] == "compute"
    assert div["line"] == 2
    assert "-> 41" in div["interp"] and "-> 42" in div["compiled"]
    assert len(div["context"]) > 0

    # B. String return mismatch (length + FNV-1a-32 hash)
    ps = td / f"div_str_{tgt}.qq"
    ps.write_text(
        "label() str uses mem:\n"
        + f" if {IS_INTERP_EXPR}: \"alpha\" else: \"bravo\"\n"
        + "\ntest \"str divergence\":\n"
        + " _ = label()\n"
    )
    r = run([qq, "d", "--trace", "-t", tgt, str(ps)])
    assert r.returncode != 0 and "in label" in r.stderr and "str(len=5" in r.stderr, r.stderr

    # C. Control-flow / different function entered
    pc = td / f"div_fn_{tgt}.qq"
    pc.write_text(
        "left() int: 1\n"
        + "right() int: 1\n"
        + "\ntest \"fn divergence\":\n"
        + f" _ = if {IS_INTERP_EXPR}: left() else: right()\n"
    )
    r = run([qq, "d", "--trace", "-t", tgt, str(pc)])
    assert r.returncode != 0 and "function mismatch" in r.stderr, r.stderr
    assert "enter left" in r.stderr and "enter right" in r.stderr, r.stderr

    # D. Error tag (fail) mismatch
    pf = td / f"div_fail_{tgt}.qq"
    pf.write_text(
        "check_err() int !bad_a|bad_b uses mem:\n"
        + f" if {IS_INTERP_EXPR}: fail bad_a\n"
        + " fail bad_b\n"
        + "\ntest \"fail divergence\":\n"
        + " _ = check_err() !_: 0\n"
    )
    r = run([qq, "d", "--trace", "-t", tgt, str(pf)])
    assert r.returncode != 0 and "in check_err" in r.stderr, r.stderr
    assert "!bad_a" in r.stderr and "!bad_b" in r.stderr, r.stderr

    # E. Trap (assert) mismatch at exact file:line
    pt = td / f"div_trap_{tgt}.qq"
    pt.write_text(
        "check_trap() uses mem:\n"
        + f" assert({IS_INTERP_EXPR})\n"
        + "\ntest \"trap divergence\":\n"
        + " check_trap()\n"
    )
    r = run([qq, "d", "--trace", "-t", tgt, str(pt)])
    assert r.returncode != 0 and "trap  assert (0x1)" in r.stderr, r.stderr
    assert f"{pt}:2" in r.stderr, r.stderr

    # F. Early exit mismatch in standalone main()
    pe = td / f"div_exit_{tgt}.qq"
    pe.write_text(
        "main() int uses mem io:\n"
        + f" if !{IS_INTERP_EXPR}: exit(7)\n"
        + " 0\n"
    )
    r = run([qq, "d", "--trace", "-t", tgt, str(pe)])
    assert r.returncode != 0 and "exit  7" in r.stderr, r.stderr


def test_zero_overhead(qq: str, baseline: str, td: Path):
    prog = td / "zero_overhead.qq"
    prog.write_text(
        "fib(n uint) uint: if n < 2: n else: fib(n - 1) + fib(n - 2)\n"
        "main() int: (fib(10) % 256) as int\n"
    )
    for src_label, src_path in (("selfhost", "selfhost/src/main.qq"), ("fib", str(prog))):
        for tgt, ext in (("c11", ".c"), ("x86_64-linux", ".x64"), ("aarch64", ".a64"), ("wasm32", ".wasm")):
            out_new = td / f"new_{src_label}_{tgt}{ext}"
            out_old = td / f"old_{src_label}_{tgt}{ext}"
            r1 = run([qq, "build", "-t", tgt, "-o", str(out_new), src_path])
            r2 = run([baseline, "build", "-t", tgt, "-o", str(out_old), src_path])
            assert r1.returncode == 0, f"new build {src_label} {tgt} failed: {r1.stderr}"
            assert r2.returncode == 0, f"baseline build {src_label} {tgt} failed: {r2.stderr}"
            h1, h2 = sha256(out_new), sha256(out_old)
            assert h1 == h2, f"non-identical {src_label} {tgt} output when --trace is off: {h1} != {h2}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(ROOT / "bin/qq"))
    ap.add_argument("--baseline", default="")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="qq_d_trace_") as d:
        td = Path(d)
        test_passing(args.qq, td)
        print("PASS: passing suites (native + wasm32, debug + --release, standalone main, --json)")
        for tgt in ("native", "wasm32"):
            test_divergences_for_target(args.qq, tgt, td)
        print("PASS: first-divergence pinpointing on native + wasm32 (int, str, fn, fail, trap, exit, --json)")
        if args.baseline:
            test_zero_overhead(args.qq, args.baseline, td)
            print("PASS: zero-overhead bit-identical output (c11, x86_64-linux, aarch64, wasm32)")


if __name__ == "__main__":
    main()
