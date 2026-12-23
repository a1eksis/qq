#!/usr/bin/env python3
"""End-to-end cross-target tests for F-051 systems stdlib helpers in std/os and std/fs."""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QQ = ROOT / "bin" / "qq"

E2E_PROG = """\
import std/fs
import std/os
import std/str

main() int uses io alloc:
 if h = os.home_dir():
  if h.len == 0: return 1
 td = fs.temp_dir_new("qq_sys_e2e_") !_ { return 2 }
 defer _ = fs.remove_all(td)
 tf, tp = fs.temp_file_new("qq_sys_tf_") !_ { return 3 }
 defer _ = fs.remove(tp)
 tf.write_all("hello-exact-world") !_ { return 4 }
 tf.close()
 rf = fs.open(tp) !_ { return 5 }
 hdr byte[6]
 rf.read_exact(hdr[..]) !_ { return 6 }
 if (hdr[..] as str) != "hello-": return 7
 tail = rf.read_limit(11) !_ { return 8 }
 if tail != "exact-world": return 9
 rf.close()
 whole = fs.read_limit(tp, 17) !_ { return 10 }
 if whole != "hello-exact-world": return 11
 lim_hit = false
 _ = fs.read_limit(tp, 16) !limit { lim_hit = true; str.buf_new() } !_ { return 12 }
 if !lim_hit: return 13
 src = f"{td}/src"
 sub = f"{td}/src/d1"
 fs.mkdir_all(sub) !_ { return 14 }
 fs.write_all(f"{td}/src/a.txt", "AAA") !_ { return 15 }
 fs.write_all(f"{td}/src/d1/b.txt", "BBB") !_ { return 16 }
 dst = f"{td}/dst"
 fs.copy_dir(src, dst) !_ { return 17 }
 c1 = fs.read_all(f"{td}/dst/a.txt") !_ { return 18 }
 c2 = fs.read_all(f"{td}/dst/d1/b.txt") !_ { return 19 }
 if c1 != "AAA" || c2 != "BBB": return 20
 self_dst = f"{td}/src/d1/loop"
 self_err = false
 fs.copy_dir(src, self_dst) !io { self_err = true }
 if !self_err: return 21
 if !os.is_windows():
  res = os.capture(["/bin/sh", "-c", "printf OUT; printf ERR >&2; exit 5"]) !_ { return 22 }
  if res.code != 5 || res.ok() || res.stdout != "OUT" || res.stderr != "ERR": return 23
  out = os.exec_output(["printf", "%s|%s|%s", "ok", "", "$(echo no) ' \\" $HOME"]) !_ { return 24 }
  if out != "ok||$(echo no) ' \\" $HOME": return 25
  bin = os.exec_output(["/bin/sh", "-c", "printf 'a\\\\0b'"]) !_ { return 26 }
  if bin.len != 3 || bin[0] != 'a' || bin[1] != 0 || bin[2] != 'b': return 27
  lim_o = false
  _ = os.capture(["/bin/sh", "-c", "printf 123456"], 5) !limit { lim_o = true; os.Output{} } !_ { return 28 }
  if !lim_o: return 29
  lim_e = false
  _ = os.capture(["/bin/sh", "-c", "printf ok; printf 123456 >&2"], 5) !limit { lim_e = true; os.Output{} } !_ { return 30 }
  if !lim_e: return 31
  bad_ex = false
  _ = os.exec_output(["/bin/sh", "-c", "exit 9"]) !exec { bad_ex = true; str.buf_new() } !_ { return 32 }
  if !bad_ex: return 33
  dash = false
  _ = os.capture(["-c"]) !exec { dash = true; os.Output{} } !_ { return 34 }
  if !dash: return 35
 puts("SYS_STDLIB_OK")
 0
"""


def run(cmd, cwd, env, expect=0):
    p = subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=30,
    )
    if expect is not None and p.returncode != expect:
        raise AssertionError(
            f"cmd={cmd} rc={p.returncode} expect={expect}\n"
            f"STDOUT:\n{p.stdout.decode('utf-8', 'replace')}\n"
            f"STDERR:\n{p.stderr.decode('utf-8', 'replace')}"
        )
    return p


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(DEFAULT_QQ))
    args = ap.parse_args()
    qq = Path(args.qq).resolve()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))

    with tempfile.TemporaryDirectory(prefix="qq_sys_stdlib_") as td:
        tmp = Path(td)
        prog = tmp / "sys_e2e.qq"
        prog.write_text(E2E_PROG)

        # User code must remain zero-trust and zero-uses-mem.
        ap_res = run([qq, "audit", "--no-std", "--summary", "--json", prog], tmp, env)
        audit = json.loads(ap_res.stdout)
        assert audit["trust"] == 0 and audit["trust_arena"] == 0 and audit["uses_mem"] == 0, audit

        # Verify zero leftover temp files in a private TMPDIR.
        priv_tmp = tmp / "priv_tmp"
        priv_tmp.mkdir()
        run_env = dict(env, TMPDIR=str(priv_tmp))

        def check_run(cmd: list[str], label: str) -> None:
            p = run(cmd, tmp, run_env)
            assert p.stdout == b"SYS_STDLIB_OK\n", (label, p.stdout)
            leftovers = list(priv_tmp.iterdir())
            assert not leftovers, (label, leftovers)

        # 1. Native C11 backend.
        nat_bin = tmp / "sys_native"
        run([qq, "build", "-t", "native", "-o", nat_bin, prog], tmp, env)
        check_run([str(nat_bin)], "native")

        # 2. Direct host backend with --verify-output.
        sys_os, mach = platform.system(), platform.machine()
        direct_tgt = None
        if sys_os == "Linux" and mach == "x86_64":
            direct_tgt = "x86_64-linux"
        elif sys_os == "Linux" and mach == "aarch64":
            direct_tgt = "aarch64-linux"
        elif sys_os == "Darwin" and mach == "arm64":
            direct_tgt = "aarch64"
        if direct_tgt:
            dir_bin = tmp / "sys_direct"
            run([qq, "build", "--release", "-t", direct_tgt, "--verify-output", "-o", dir_bin, prog], tmp, env)
            check_run([str(dir_bin)], direct_tgt)

        # 3. Cross-compile and verify-output on Linux/macOS/Windows direct targets.
        for tgt in ("aarch64-linux", "aarch64", "x86_64-windows"):
            out = tmp / f"sys_{tgt}"
            run([qq, "build", "--release", "-t", tgt, "--verify-output", "-o", out, prog], tmp, env)
            assert out.exists() and out.stat().st_size > 0
            if tgt == "aarch64-linux" and shutil.which("qemu-aarch64"):
                check_run(["qemu-aarch64", str(out)], "qemu-aarch64")

        # 4. riscv64-linux compile and QEMU execution.
        rv_bin = tmp / "sys_riscv64"
        run([qq, "build", "--release", "-t", "riscv64-linux", "-o", rv_bin, prog], tmp, env)
        if shutil.which("qemu-riscv64"):
            check_run(["qemu-riscv64", str(rv_bin)], "qemu-riscv64")

        # 5. wasm32 compile + Node execution, plus web bundle compile.
        wasm_out = tmp / "sys.wasm"
        run([qq, "build", "-t", "wasm32", "-o", wasm_out, prog], tmp, env)
        assert wasm_out.exists() and wasm_out.stat().st_size > 0
        if shutil.which("node"):
            check_run([str(qq), "run", "-t", "wasm32", str(prog)], "wasm32")
        web_dir = tmp / "web_out"
        run([qq, "build", "-t", "web", "-o", web_dir, prog], tmp, env)
        assert (web_dir / "app.wasm").exists()

        # 6. Interpreter with --strict-borrows.
        check_run([str(qq), "run", "-t", "interp", "--strict-borrows", str(prog)], "interp")

    print("PASS: test_sys_stdlib (F-051 std/os capture & std/fs helpers)")


if __name__ == "__main__":
    main()
