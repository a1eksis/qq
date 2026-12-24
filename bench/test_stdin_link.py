#!/usr/bin/env python3
"""End-to-end tests for F-050 (-L/-l linker flags) and F-051 (safe zero-trust std/io stdin)."""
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


def run(cmd, cwd, env, stdin_bytes=None, expect=0):
    p = subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        input=stdin_bytes,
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


def test_linker_flags(qq: Path, env: dict[str, str], tmp: Path) -> None:
    lib_dir = tmp / "libs"
    space_dir = tmp / "lib dir"
    lib_dir.mkdir()
    space_dir.mkdir()

    dep_c = tmp / "dep.c"
    dep_c.write_text(
        "#include <stdint.h>\n"
        "int64_t qq_dep_scale(int64_t x) { return x * 3 + 1; }\n"
    )
    calc_c = tmp / "calc.c"
    calc_c.write_text(
        "#include <stdint.h>\n"
        "extern int64_t qq_dep_scale(int64_t x);\n"
        "int64_t qq_c_add_mul(int64_t a, int64_t b) { return qq_dep_scale(a + b); }\n"
    )

    cc = shutil.which("clang") or shutil.which("cc")
    ar = shutil.which("ar")
    assert cc and ar, "clang/cc and ar required for linker tests"

    run([cc, "-c", "-fPIC", dep_c, "-o", tmp / "dep.o"], tmp, env)
    run([cc, "-c", "-fPIC", calc_c, "-o", tmp / "calc.o"], tmp, env)
    run([ar, "rcs", lib_dir / "libqqtestdep.a", tmp / "dep.o"], tmp, env)
    run([ar, "rcs", lib_dir / "libqqtestcalc.a", tmp / "calc.o"], tmp, env)
    shutil.copy(lib_dir / "libqqtestdep.a", space_dir / "libqqtestdep.a")
    shutil.copy(lib_dir / "libqqtestcalc.a", space_dir / "libqqtestcalc.a")

    prog = tmp / "ext_app.qq"
    prog.write_text(
        "import std/io\n"
        "import std/os\n"
        'extern "qq_c_add_mul" c_add_mul(a, b int) int uses mem\n'
        "main() uses io alloc:\n"
        " v = trust { c_add_mul(5, 8) }\n"
        " io.println(f\"v={v} argc={os.argc()}\")\n"
    )

    # Missing -l fails at link time.
    run([qq, "build", "-t", "native", "-o", tmp / "fail_app", prog], tmp, env, expect=1)

    # Separate and joined -L/-l forms with static lib dependency ordering (-lcalc before -ldep).
    out_bin = tmp / "ext_app"
    run(
        [qq, "build", "-t", "native", "-L", lib_dir, "-lqqtestcalc", "-l", "qqtestdep", "-o", out_bin, prog],
        tmp,
        env,
    )
    p = run([out_bin], tmp, env)
    assert p.stdout == b"v=40 argc=1\n", p.stdout

    # Joined -L with a space in the directory path.
    out_space = tmp / "ext_space"
    run(
        [qq, "build", "-t", "native", f"-L{space_dir}", "-lqqtestcalc", "-lqqtestdep", "-o", out_space, prog],
        tmp,
        env,
    )
    p = run([out_space], tmp, env)
    assert p.stdout == b"v=40 argc=1\n", p.stdout

    # `qq run` with -L/-l and `--` passthrough args.
    p = run(
        [qq, "run", "-t", "native", "-L", lib_dir, "-lqqtestcalc", "-lqqtestdep", prog, "--", "-lnot-a-flag"],
        tmp,
        env,
    )
    assert p.stdout == b"v=40 argc=2\n", p.stdout

    # `qq test` with -L/-l.
    tprog = tmp / "ext_test.qq"
    tprog.write_text(
        'extern "qq_c_add_mul" c_add_mul(a, b int) int uses mem\n'
        'test "linked c archive":\n'
        " assert(trust { c_add_mul(10, 4) } == 43)\n"
    )
    p = run([qq, "test", "-t", "native", "-L", lib_dir, "-lqqtestcalc", "-lqqtestdep", tprog], tmp, env)
    assert b"1 passed, 0 failed" in p.stdout, p.stdout

    # Shared library (-t so on Linux, -t dylib on macOS) linking external archives.
    sh_tgt = "dylib" if platform.system() == "Darwin" else "so"
    wrap = tmp / "wrap.qq"
    wrap.write_text(
        'extern "qq_c_add_mul" c_add_mul(a, b int) int uses mem\n'
        "wrap_calc(a, b int) int: trust { c_add_mul(a, b) }\n"
    )
    sh_out = tmp / ("libwrap.dylib" if sh_tgt == "dylib" else "libwrap.so")
    run([qq, "build", "-t", sh_tgt, "-L", lib_dir, "-lqqtestcalc", "-lqqtestdep", "-o", sh_out, wrap], tmp, env)
    assert sh_out.exists() and sh_out.stat().st_size > 0

    # Safety & validation checks: every malformed or unsupported invocation must exit 2.
    bad_cases = [
        ["build", "-t", "native", "-l"],
        ["build", "-t", "native", "-L"],
        ["build", "-t", "native", "-l", "", prog],
        ["build", "-t", "native", "-L", "", prog],
        ["build", "-t", "native", "-l", "-Wl,--version", prog],
        ["build", "-t", "native", "-l-foo", prog],
        ["build", "-t", "native", "-L", "-o", prog],
        ["build", "-t", "native", "-L-o", prog],
        ["build", "-t", "native", "-l", "foo;id", prog],
        ["build", "-t", "native", "-l", "@resp", prog],
        ["build", "-t", "native", "-l", "../evil", prog],
        ["build", "-t", "native", "-l", "a b", prog],
        ["build", "-t", "native", "-l:", prog],
        ["build", "-t", "native", "-l:-x", prog],
        ["build", "-t", "native", "-l:../a.a", prog],
        ["build", "-t", "native", "-L", "a\nb", prog],
        ["build", "-t", "x86_64-linux", "-lm", prog],
        ["build", "-t", "c11", "-lm", prog],
        ["build", "-t", "staticlib", "-lm", prog],
        ["run", "-t", "interp", "-lm", prog],
        ["test", "-t", "interp", "-lm", tprog],
    ]
    for bad in bad_cases:
        p = run([qq, *bad], tmp, env, expect=2)
        assert p.stderr, bad


def test_safe_stdin(qq: Path, env: dict[str, str], tmp: Path) -> None:
    # Zero-trust, zero-uses-mem stdin program covering read_stdin, read_stdin_into, read_line, read_stdin_bytes.
    prog = tmp / "stdin_app.qq"
    prog.write_text(
        "import std/io\n"
        "import std/cli\n"
        "import std/str\n"
        "count_raw() uint!read uses io:\n"
        " buf byte[17]\n"
        " total = 0\n"
        " while true:\n"
        "  n = io.read_stdin_bytes(buf[..])?\n"
        "  if n == 0: break\n"
        "  total += n\n"
        " total\n"
        "main() int uses io alloc:\n"
        " opts = cli.args(\"tag\")\n"
        " if e = opts.validate(\"tag\", \"tag\"):\n"
        "  msg = e.message(\"tool [--tag TEXT] -\")\n"
        "  io.eprintln(msg)\n"
        "  return 2\n"
        " mode = if opts.pos_len() > 0: opts.pos_at(0) else: \"all\"\n"
        " if mode == \"-\":\n"
        "  for tag in opts.values(\"tag\"): io.println(tag)\n"
        "  for v in opts.rest: io.println(v)\n"
        "  mode = \"all\"\n"
        " if mode == \"all\":\n"
        "  b = io.read_stdin() !read { io.eprintln(\"read_err\"); return 1 }\n"
        "  io.print(f\"len={b.len}:\"); io.print(b.as_str())\n"
        " elif mode == \"cap\":\n"
        "  a = io.read_stdin(5) !read: return 1\n"
        "  b = str.buf_new(); b.push(\"stale\")\n"
        "  n = io.read_stdin_into(&b, 64) !read: return 1\n"
        "  io.print(f\"a={a.as_str()}|n={n}|b={b.as_str()}\")\n"
        " elif mode == \"limit\":\n"
        "  b = io.read_stdin_limit(5) !limit { io.print(\"limit:\"); io.print(io.read_stdin() !read: return 1); return 3 } !read: return 1\n"
        "  io.print(b)\n"
        " elif mode == \"lines\":\n"
        "  idx = 0\n"
        "  while true:\n"
        "   opt = io.read_line() !read: return 1\n"
        "   if ln = opt { io.println(f\"{idx}:{ln.as_str()}\"); idx++ }\n"
        "   else: break\n"
        " elif mode == \"raw\":\n"
        "  n = count_raw() !read: return 1\n"
        "  io.println(f\"raw={n}\")\n"
        " 0\n"
    )

    # Audit confirms zero trust and zero uses mem in user code.
    ap = run([qq, "audit", "--no-std", "--summary", "--json", prog], tmp, env)
    audit = json.loads(ap.stdout)
    assert audit["trust"] == 0 and audit["trust_arena"] == 0 and audit["uses_mem"] == 0, audit

    big_payload = (b"0123456789abcdef" * 700) + b"TAIL"  # 11204 bytes (> 4096 chunk)

    def verify_runner(cmd_prefix: list[str], label: str) -> None:
        p = run([*cmd_prefix, "all"], tmp, env, stdin_bytes=b"")
        assert p.stdout == b"len=0:", (label, p.stdout)

        p = run([*cmd_prefix, "all"], tmp, env, stdin_bytes=b"hello\nutf8:\xc3\xa9")
        assert p.stdout == b"len=13:hello\nutf8:\xc3\xa9", (label, p.stdout)

        p = run([*cmd_prefix, "all"], tmp, env, stdin_bytes=big_payload)
        assert p.stdout == f"len={len(big_payload)}:".encode() + big_payload, (label, len(p.stdout))

        p = run([*cmd_prefix, "--tag=one", "--tag", "two", "-", "--", "--raw"], tmp, env, stdin_bytes=b"x")
        assert p.stdout == b"one\ntwo\n--raw\nlen=1:x", (label, p.stdout)
        p = run([*cmd_prefix, "--tag", "--", "-"], tmp, env, expect=2)
        assert p.stderr == b"missing value for option 'tag'\ntool [--tag TEXT] -\n", (label, p.stderr)

        p = run([*cmd_prefix, "cap"], tmp, env, stdin_bytes=b"abcdefg")
        assert p.stdout == b"a=abcde|n=2|b=fg", (label, p.stdout)

        p = run([*cmd_prefix, "limit"], tmp, env, stdin_bytes=b"abcde")
        assert p.stdout == b"abcde", (label, p.stdout)
        p = run([*cmd_prefix, "limit"], tmp, env, stdin_bytes=b"abcdefg", expect=3)
        assert p.stdout == b"limit:g", (label, p.stdout)

        p = run([*cmd_prefix, "lines"], tmp, env, stdin_bytes=b"alpha\nbeta\r\n\ngamma")
        assert p.stdout == b"0:alpha\n1:beta\n2:\n3:gamma\n", (label, p.stdout)

        p = run([*cmd_prefix, "lines"], tmp, env, stdin_bytes=b"")
        assert p.stdout == b"", (label, p.stdout)

        p = run([*cmd_prefix, "raw"], tmp, env, stdin_bytes=b"x" * 100)
        assert p.stdout == b"raw=100\n", (label, p.stdout)

    # 1. Native C11 backend.
    nat_bin = tmp / "stdin_native"
    run([qq, "build", "-t", "native", "-o", nat_bin, prog], tmp, env)
    verify_runner([str(nat_bin)], "native")

    # 2. Direct host backend (x86_64-linux on Linux x86_64, aarch64 on macOS arm64, aarch64-linux on Linux arm64).
    sys_os, mach = platform.system(), platform.machine()
    direct_tgt = None
    if sys_os == "Linux" and mach == "x86_64":
        direct_tgt = "x86_64-linux"
    elif sys_os == "Linux" and mach == "aarch64":
        direct_tgt = "aarch64-linux"
    elif sys_os == "Darwin" and mach == "arm64":
        direct_tgt = "aarch64"
    if direct_tgt:
        dir_bin = tmp / "stdin_direct"
        run([qq, "build", "-t", direct_tgt, "-o", dir_bin, prog], tmp, env)
        verify_runner([str(dir_bin)], direct_tgt)

    # 3. wasm32 compilation + Node execution (when node is present).
    wasm_out = tmp / "stdin.wasm"
    run([qq, "build", "-t", "wasm32", "-o", wasm_out, prog], tmp, env)
    assert wasm_out.exists() and wasm_out.stat().st_size > 0
    if shutil.which("node"):
        p = run([qq, "run", "-t", "wasm32", prog, "--", "all"], tmp, env, stdin_bytes=b"wasm-in")
        assert p.stdout == b"len=7:wasm-in", p.stdout

    # 4. web target compilation must not break.
    web_dir = tmp / "web_out"
    run([qq, "build", "-t", "web", "-o", web_dir, prog], tmp, env)
    assert (web_dir / "app.wasm").exists()

    # 5. interp target (including --strict-borrows).
    verify_runner([str(qq), "run", "-t", "interp", str(prog), "--"], "interp")
    p_sb = run([qq, "run", "-t", "interp", "--strict-borrows", prog, "--", "lines"], tmp, env, stdin_bytes=b"x\r\ny\n")
    assert p_sb.stdout == b"0:x\n1:y\n", p_sb.stdout

    # 6. bufio.writer_stdout() buffered flush, auto-flush (> cap), and fd-1 preservation across close().
    wprog = tmp / "bufio_stdout.qq"
    wprog.write_text(
        "import std/bufio\n"
        "import std/io\n"
        "main() int uses io alloc:\n"
        " if args_len() > 1:\n"
        "  buffered = arg(1) == \"flush\"\n"
        "  w = bufio.writer_stdout(if buffered: 8 else: 3)\n"
        "  failed = false\n"
        "  w.write_str(\"abcdefgh\") !write: failed = true\n"
        "  if buffered:\n"
        "   assert(!failed)\n"
        "   w.flush() !write: failed = true\n"
        "   assert(w.view() == \"efgh\" && w.written() == 8)\n"
        "  else: assert(w.buffered() == 0 && w.written() == 4)\n"
        "  assert(failed)\n"
        "  return 0\n"
        " if true:\n"
        "  w = bufio.writer_stdout(4)\n"
        "  w.write_str(\"ab\") !write: return 1\n"
        "  w.write_str(\"012345\") !write: return 1\n"
        "  w.write_line(\"!\") !write: return 1\n"
        "  w.flush() !write: return 1\n"
        "  w.write_str(\"tail\") !write: return 1\n"
        "  w.close()\n"
        " io.print(\"+after\")\n"
        " 0\n"
    )
    want_w = b"ab012345!\ntail+after"
    w_nat = tmp / "bufio_stdout_nat"
    run([qq, "build", "-t", "native", "-o", w_nat, wprog], tmp, env)
    assert run([w_nat], tmp, env).stdout == want_w
    assert run([qq, "run", "-t", "interp", "--strict-borrows", wprog], tmp, env).stdout == want_w

    if sys_os == "Linux":
        import resource
        import signal

        def limit_output():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (4, 4))

        # Permit a four-byte prefix, then force the next write to fail.
        target = tmp / "partial"
        for mode in ("direct", "flush"):
            with target.open("wb") as out:
                subprocess.run([w_nat, mode], cwd=tmp, stdout=out, env=env, timeout=10,
                               check=True, preexec_fn=limit_output)
            assert target.read_bytes() == b"abcd"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(DEFAULT_QQ))
    args = ap.parse_args()
    qq = Path(args.qq).resolve()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))

    with tempfile.TemporaryDirectory(prefix="qq_stdin_link_") as td:
        tmp = Path(td)
        test_linker_flags(qq, env, tmp)
        test_safe_stdin(qq, env, tmp)

    print("PASS: test_stdin_link (F-050 -L/-l + F-051 safe stdin)")


if __name__ == "__main__":
    main()
