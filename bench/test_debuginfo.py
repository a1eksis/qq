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
        test_c11_and_native_debuginfo(args.qq, td)
        print("PASS: C11 #line + native -g DWARF (.debug_info, gdb, deterministic)")
        for target in ("x86_64-linux", "aarch64-linux", "riscv64-linux"):
            test_elf_symtab(args.qq, td, target)
            print(f"PASS: {target} -g ELF64 function symbols and verified --debug parity")


if __name__ == "__main__":
    main()
