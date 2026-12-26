#!/usr/bin/env python3
"""Check interpreter and x86-64 trap backtraces, C11 #line, DWARF and ELF64 .symtab."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parent.parent


def run(cmd, cwd=ROOT):
    e = os.environ.copy()
    e["QQ_STD"] = str(ROOT / "std")
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_frames(stderr: str, path: str, inner_line: int, main_line: int):
    frames = [s.strip() for s in stderr.splitlines() if s.strip().startswith("in ")]
    sites = [("inner", inner_line), ("outer", 6), ("main", main_line)]
    if inner_line == 3:
        sites.insert(0, ("at", 12))
    assert frames == [f"in {fn} ({path}:{n})" for fn, n in sites], stderr


def test_x64_assert_guard(qq: str, td: Path):
    target = "x86_64-linux"
    runner = direct_runner(target, ROOT)
    src, exe = td / "assert_guard.qq", td / "assert_guard"
    src.write_text(
        "fill(s str) uint:\n"
        " row uint[65]\n"
        " assert(s.len<=64)\n"
        " for i..s.len+1: row[i]=i+1\n"
        " row[s.len]\n"
        "main() uint uses io:\n"
        " if args_len()!=2: return 2\n"
        " print_u(fill(arg(1)))\n"
        " 0\n"
    )
    for opts in ([], ["--release"], ["--release", "-g"]):
        r = run([qq, "build", "-t", target, "--verify-output", *opts, "-o", exe, src])
        assert r.returncode == 0, r.stderr
        if runner is None:
            continue
        for n in (0, 1, 64):
            out = run([*runner, exe, "a" * n])
            assert (out.returncode, out.stdout, out.stderr) == (0, f"{n + 1}\n", ""), out
        trap = run([*runner, exe, "a" * 65])
        assert (trap.returncode, trap.stdout) == (1, ""), trap
        expected = (
            "qq trap 0x01 (assert)\n"
            "  in fill (assert_guard.qq:3)\n"
            "  in main (assert_guard.qq:8)\n"
            if "-g" in opts else "qq trap 0x01\n"
        )
        assert trap.stderr == expected, trap


def test_trap_backtraces(qq: str, td: Path):
    # Repeated checks of the same kind and calls to the same function need distinct source locations.
    p = td / "oob.qq"
    p.write_text(
        "inner(xs const []uint, i uint) uint:\n"
        " assert(i != 2)\n"
        " if i == 3: return at(xs, i) + 1\n"
        " xs[i]\n"
        "outer(xs const []uint, i uint) uint:\n"
        " inner(xs, i) + 1\n"
        "main() uses io:\n"
        " a = [11, 22, 33]\n"
        " n = args_len()\n"
        " if n == 1: print_u(outer(a, 0xffff_ffff_ffff_ffff))\n"
        " else: print_u(outer(a, n))\n"
        "at(xs const []uint, i uint) uint: xs[i]\n"
    )
    r = run([qq, "run", "-t", "interp", str(p)])
    assert r.returncode == 1, r
    assert r.stderr.startswith(f"qq trap 5 (bounds) at {p}:4"), r.stderr
    check_frames(r.stderr, str(p), 4, 10)
    for target in ("aarch64-linux", "riscv64-linux"):
        runner = direct_runner(target, ROOT)
        if runner is None:
            continue
        exe = td / f"trap_{target}"
        c = run([qq, "build", "-t", target, "--release", "-g", "--verify-output", "-o", str(exe), str(p)])
        assert c.returncode == 0, c.stderr
        trace = run([*runner, str(exe)])
        assert trace.returncode == 1, trace
        assert trace.stderr.startswith("qq trap 0x05 (bounds)\n"), trace.stderr
        assert "index 18446744073709551615 >= len 3\n" in trace.stderr, trace.stderr
        check_frames(trace.stderr, p.name, 4, 10)
    test_x64_traps(qq, p)
    test_x64_assert_guard(qq, td)

    rec = td / "rec.qq"
    rec.write_text(
        "boom(n uint) uint:\n"
        " if n == 0: assert(false)\n"
        " boom(n - 1) + 1\n"
        "main() uint: boom(80)\n"
    )
    r2 = run([qq, "run", "-t", "interp", str(rec)])
    assert r2.returncode == 1, r2
    assert "qq trap 1 (assert)" in r2.stderr, r2.stderr
    assert "... (stack truncated)" in r2.stderr, r2.stderr
    for target in ("aarch64-linux", "riscv64-linux"):
        runner = direct_runner(target, ROOT)
        if runner is None:
            continue
        exe = td / f"rec_{target}"
        c = run([qq, "build", "-t", target, "--release", "-g", "--verify-output", "-o", exe, rec])
        assert c.returncode == 0, c.stderr
        trace = run([*runner, str(exe)])
        assert trace.returncode == 1, trace
        assert trace.stderr.count("  in boom (rec.qq:") == 64, trace.stderr
        assert trace.stderr.endswith("  ... (stack truncated)\n"), trace.stderr
    target = "x86_64-linux"
    runner = direct_runner(target, ROOT)
    if runner is not None:
        exe = td / "rec"
        c = run([qq, "build", "-t", target, "--release", "-g", "--verify-output", "-o", exe, rec])
        assert c.returncode == 0, c.stderr
        trace = run([*runner, exe])
        assert trace.returncode == 1, trace
        assert trace.stderr.count("  in boom (rec.qq:") == 64, trace.stderr
        assert trace.stderr.endswith("  ... (stack truncated)\n"), trace.stderr


def build_elf_pair(qq: str, p: Path, target: str):
    td = p.parent
    plain, g1, g2 = (td / (target + suffix) for suffix in ("_plain", "_g1", "_g2"))
    cmd = [qq, "build", "-t", target]
    for dest, flags in ((plain, []), (g1, ["-g"]), (g2, ["--debug", "--verify-output"])):
        r = run([*cmd, *flags, "-o", str(dest), str(p)])
        assert r.returncode == 0, r.stderr
    assert sha256(g1) == sha256(g2), f"{target} -g and verified --debug builds differ"
    return plain, g1


def test_x64_traps(qq: str, p: Path):
    target = "x86_64-linux"
    plain, debug = build_elf_pair(qq, p, target)
    assert p.parent.name.encode() not in debug.read_bytes(), "source directory leaked"
    runner = direct_runner(target, ROOT)
    if runner is None:
        return
    compact = run([*runner, str(plain)])
    assert compact.returncode == 1 and compact.stderr == "qq trap 0x05\n", compact
    for args, reason, inner_line, main_line, index in (
        ([], "0x05 (bounds)", 4, 10, 2**64 - 1),
        (["a"], "0x01 (assert)", 2, 11, None),
        (["a", "b"], "0x05 (bounds)", 3, 11, 3),
    ):
        r = run([*runner, str(debug), *args])
        assert r.returncode == 1 and r.stderr.startswith(f"qq trap {reason}"), r
        if index is not None:
            assert f"index {index} >= len 3" in r.stderr, r.stderr
        check_frames(r.stderr, p.name, inner_line, main_line)


def build_x64_oom(qq: str, td: Path, name: str, source: str, debug=True):
    src, exe = td / f"{name}.qq", td / (name + ("_debug" if debug else "_plain"))
    src.write_text(source)
    flags = ["-g"] if debug else []
    build = run([qq, "build", "-t", "x86_64-linux", "--release", "--verify-output",
                 *flags, "-o", str(exe), str(src)])
    assert build.returncode == 0, build.stderr
    return exe


def test_x64_oom_sites(qq: str, td: Path, runner):
    source = """recur(n uint, p *byte) uint uses alloc:
 if n > 0: return recur(n-1,p)+1
 _=trust { realloc(p,0x8000_0000_0000_0000) }
 0
main() uint uses alloc io:
 if args_len()==1:
  _=trust { alloc(0x8000_0000_0000_0000) }
  return 2
 p=trust { alloc(8) }
 f=recur
 f(if args_len()==2: 3 else: 80,p)
"""
    debug = build_x64_oom(qq, td, "oom_sites", source)
    plain = build_x64_oom(qq, td, "oom_sites", source, debug=False)
    compact = run([*runner, plain])
    assert (compact.returncode, compact.stdout, compact.stderr) == (1, "", "qq trap 0x12\n"), compact
    header = "qq trap 0x12 (oom)\n"
    recur = "  in recur (oom_sites.qq:2)\n"
    for argv, expected in (
        ([], "  in main (oom_sites.qq:7)\n"),
        (["x"], "  in recur (oom_sites.qq:3)\n" + recur * 3 + "  in main (oom_sites.qq:11)\n"),
        (["x", "y"], "  in recur (oom_sites.qq:3)\n" + recur * 63 + "  ... (stack truncated)\n"),
    ):
        trace = run([*runner, debug, *argv])
        assert (trace.returncode, trace.stdout, trace.stderr) == (1, "", header + expected), trace

    startup = build_x64_oom(qq, td, "oom_startup", """initial() uint:
 n=0
 for i..4: n+=i
 n
mut value=initial()
main() uint uses alloc state:
 if value!=6: return 2
 _=trust { alloc(0x8000_0000_0000_0000) }
 0
""")
    trace = run([*runner, startup])
    expected = header + "  in main (oom_startup.qq:8)\n"
    assert (trace.returncode, trace.stdout, trace.stderr) == (1, "", expected), trace


def run_x64_oom_after_ready(exe: Path, *args):
    import resource
    import select

    with subprocess.Popen([exe, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            ready, _, _ = select.select([proc.stdout], [], [], 10)
            assert ready and proc.stdout.read(1) == b"R", "allocation fixture did not reach its gate"
            status = Path(f"/proc/{proc.pid}/status").read_text()
            vm_kib = next(int(line.split()[1]) for line in status.splitlines() if line.startswith("VmSize:"))
            cap = (vm_kib + 32) * 1024
            resource.prlimit(proc.pid, resource.RLIMIT_AS, (cap, cap))
            stdout, stderr = proc.communicate(b"x", timeout=10)
            return proc.returncode, stdout, stderr.decode()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def test_x64_oom_mmap(qq: str, td: Path):
    realloc = build_x64_oom(qq, td, "oom_realloc", """main() uint uses alloc io mem sync:
 p=trust { alloc(64) }
 _=write_fd(1,"R".ptr,1)
 gate byte=0
 _=read_fd(0,&gate,1)
 if args_len()==2:
  _=mutex_new()
  return 2
 _=trust { realloc(p,40000) }
 3
""")
    trace = run_x64_oom_after_ready(realloc)
    assert trace == (1, b"", "qq trap 0x12 (oom)\n  in main (oom_realloc.qq:9)\n"), trace
    # Allocating inside an unrecorded runtime helper keeps the compact reason.
    trace = run_x64_oom_after_ready(realloc, "mutex")
    assert trace == (1, b"", "qq trap 0x12\n"), trace

    worker = build_x64_oom(qq, td, "oom_worker", """worker(n uint) uses alloc io mem:
 _=write_fd(1,"R".ptr,1)
 gate byte=0
 _=read_fd(0,&gate,1)
 _=trust { alloc(n) }
main() uint uses alloc io mem sync:
 h=thread_spawn(worker,40000)
 if h==0: return 2
 _=thread_join(h)
 3
""")
    trace = run_x64_oom_after_ready(worker)
    assert trace == (1, b"", "qq trap 0x12 (oom)\n  in worker (oom_worker.qq:5)\n"), trace


def test_c11_and_native_debuginfo(qq: str, td: Path):
    # A user directory named std is distinct from the selected SDK.
    p = td / "std" / "dbg.qq"
    p.parent.mkdir()
    p.write_text(
        "foo(x uint) uint: math.max_u(x, 42)\n"
        "main() uses io:\n"
        " print_u(foo(41))\n"
    )
    c_plain = td / "plain.c"
    c_dbg = td / "dbg.c"
    assert run([qq, "build", "-t", "c11", "-o", str(c_plain), str(p)]).returncode == 0
    assert run([qq, "build", "-t", "c11", "-g", "-o", str(c_dbg), str(p)]).returncode == 0
    assert "#line " not in c_plain.read_text()
    dbg_txt = c_dbg.read_text()
    assert '"std/math.qq"' in dbg_txt, dbg_txt
    assert f'#line 1 "{p}"' in dbg_txt, dbg_txt
    assert f'#line 2 "{p}"' in dbg_txt, dbg_txt
    assert f'#line 3 "{p}"' in dbg_txt, dbg_txt

    b1 = td / "nat_g1"
    b2 = td / "nat_g2"
    r1 = run([qq, "build", "-t", "native", "-g", "-o", str(b1), str(p)])
    # Relocate the SDK with its private dependencies.
    sdk = td / "renamed-sdk"
    shutil.copytree(ROOT / "std", sdk, symlinks=True)
    r2 = subprocess.run([qq, "build", "-t", "native", "-g", "-o", str(b2), str(p)], cwd=ROOT,
                        env=dict(os.environ, QQ_STD=str(sdk)), capture_output=True, text=True)
    assert r1.returncode == 0 and r2.returncode == 0, r1.stderr + r2.stderr
    out = run([str(b1)])
    assert out.returncode == 0 and out.stdout.strip() == "42", out
    assert sha256(b1) == sha256(b2), "native -g binary not deterministic"
    if shutil.which("readelf"):
        sec = run(["readelf", "-S", str(b1)])
        assert ".debug_info" in sec.stdout and ".debug_line" in sec.stdout, sec.stdout
        lines = run(["readelf", "--debug-dump=rawline", str(b2)])
        assert "math.qq" in lines.stdout and str(sdk) not in lines.stdout, lines.stdout
    if shutil.which("strings"):
        st = run(["strings", str(b1)])
        assert "/qq_link." not in st.stdout, "temp staging dir leaked into native -g binary"
    if shutil.which("gdb"):
        g = run(["gdb", "-batch", "-ex", f"break {p.name}:1", "-ex", "run", "-ex", "bt", str(b1)])
        assert g.returncode == 0 and f"{p}:1" in g.stdout and f"{p}:3" in g.stdout, g.stdout + g.stderr


def test_elf_symtab(qq: str, td: Path, target: str):
    p = td / "sym.qq"
    p.write_text(
        "foo(x uint) uint:\n"
        " assert(x > 0)\n"
        " x + 1\n"
        "twin(x uint) uint:\n"
        " assert(x > 0)\n"
        " x + 1\n"
        "main() uses io: print_u(foo(twin(40)))\n"
    )
    plain, g1 = build_elf_pair(qq, p, target)
    data = g1.read_bytes()
    assert b".symtab\0" not in plain.read_bytes() and b".symtab\0" in data and b".strtab\0" in data, target
    runner = direct_runner(target, ROOT)
    if runner is not None:
        out = run([*runner, str(g1)])
        assert out.returncode == 0 and out.stdout.strip() == "42", out
    if shutil.which("nm"):
        nm_g = run(["nm", "-n", str(g1)])
        assert nm_g.returncode == 0, nm_g.stderr
        for sym in (" T foo", " T twin", " T main", " T _start"):
            assert sym in nm_g.stdout, f"missing {sym!r} in nm output:\n{nm_g.stdout}"
    if shutil.which("readelf"):
        re_s = run(["readelf", "-Ws", str(g1)])
        assert re_s.returncode == 0 and ".symtab" in re_s.stdout, re_s.stdout
        rows = [line.split() for line in re_s.stdout.splitlines() if " FUNC " in line]
        funcs = {r[-1]: (int(r[1], 16), int(r[2])) for r in rows}
        assert funcs["_start"][0] == int.from_bytes(data[24:32], "little"), funcs
        for name, following in (("foo", "twin"), ("twin", "main"), ("main", "_start")):
            addr, size = funcs[name]
            assert size > 0 and addr + size <= funcs[following][0], funcs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(ROOT / "bin/qq"))
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_dbg_") as d:
        td = Path(d)
        test_trap_backtraces(args.qq, td)
        print("PASS: trap backtraces (nested frames, bounds operands and truncation)")
        runner = direct_runner("x86_64-linux", ROOT)
        if runner is not None:
            test_x64_oom_sites(args.qq, td, runner)
            print("PASS: x86_64-linux allocator call sites, recursion and global initialization")
        if runner == () and Path("/proc/self/status").is_file():
            test_x64_oom_mmap(args.qq, td)
            print("PASS: x86_64-linux mmap failures in realloc and a worker")
        test_c11_and_native_debuginfo(args.qq, td)
        print("PASS: C11 #line + native -g DWARF (.debug_info, gdb, deterministic)")
        for target in ("x86_64-linux", "aarch64-linux", "riscv64-linux"):
            test_elf_symtab(args.qq, td, target)
            print(f"PASS: {target} -g ELF64 function symbols and verified --debug parity")


if __name__ == "__main__":
    main()
