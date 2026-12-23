#!/usr/bin/env python3
"""Verification suite for interpreter trap backtraces, C11 #line / DWARF -g, and ELF64 .symtab."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd, cwd=ROOT):
    e = os.environ.copy()
    e["QQ_STD"] = str(ROOT / "std")
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_interp_backtraces(qq: str, td: Path):
    p = td / "oob.qq"
    p.write_text(
        "inner(xs const []uint, i uint) uint: xs[i]\n"
        "outer(xs const []uint) uint: inner(xs, 99)\n"
        "main() uses io:\n"
        " a = [1, 2, 3]\n"
        " print_u(outer(a))\n"
    )
    r = run([qq, "run", "-t", "interp", str(p)])
    assert r.returncode == 1, r
    lines = r.stderr.strip().splitlines()
    assert lines[0].startswith("qq trap 5 (bounds) at ") and f"{p}:1" in lines[0], r.stderr
    assert f"in inner ({p}:1)" in lines[1], r.stderr
    assert f"in outer ({p}:2)" in lines[2], r.stderr
    assert f"in main ({p}:5)" in lines[3], r.stderr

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


def test_c11_and_native_debuginfo(qq: str, td: Path):
    p = td / "dbg.qq"
    p.write_text(
        "foo(x uint) uint: x + 1\n"
        "main() uses io:\n"
        " print_u(foo(41))\n"
    )
    c_plain = td / "plain.c"
    c_dbg = td / "dbg.c"
    assert run([qq, "build", "-t", "c11", "-o", str(c_plain), str(p)]).returncode == 0
    assert run([qq, "build", "-t", "c11", "-g", "-o", str(c_dbg), str(p)]).returncode == 0
    assert "#line " not in c_plain.read_text()
    dbg_txt = c_dbg.read_text()
    assert f'#line 1 "{p}"' in dbg_txt, dbg_txt
    assert f'#line 2 "{p}"' in dbg_txt, dbg_txt
    assert f'#line 3 "{p}"' in dbg_txt, dbg_txt

    b1 = td / "nat_g1"
    b2 = td / "nat_g2"
    r1 = run([qq, "build", "-t", "native", "-g", "-o", str(b1), str(p)])
    r2 = run([qq, "build", "-t", "native", "-g", "-o", str(b2), str(p)])
    assert r1.returncode == 0 and r2.returncode == 0, r1.stderr + r2.stderr
    out = run([str(b1)])
    assert out.returncode == 0 and out.stdout.strip() == "42", out
    assert sha256(b1) == sha256(b2), "native -g binary not deterministic"
    if shutil.which("readelf"):
        sec = run(["readelf", "-S", str(b1)])
        assert ".debug_info" in sec.stdout and ".debug_line" in sec.stdout, sec.stdout
    if shutil.which("strings"):
        st = run(["strings", str(b1)])
        assert "/qq_link_" not in st.stdout, "temp staging dir leaked into native -g binary"
    if shutil.which("gdb"):
        g = run(["gdb", "-batch", "-ex", f"break {p.name}:1", "-ex", "run", "-ex", "bt", str(b1)])
        assert g.returncode == 0 and f"{p}:1" in g.stdout and f"{p}:3" in g.stdout, g.stdout + g.stderr


def test_x64_elf_symtab(qq: str, td: Path):
    p = td / "sym.qq"
    p.write_text(
        "foo(x uint) uint: x + 1\n"
        "main() uses io:\n"
        " print_u(foo(41))\n"
    )
    plain = td / "x64_plain"
    g1 = td / "x64_g1"
    g2 = td / "x64_g2"
    assert run([qq, "build", "-t", "x86_64-linux", "-o", str(plain), str(p)]).returncode == 0
    r1 = run([qq, "build", "-t", "x86_64-linux", "-g", "--verify-output", "-o", str(g1), str(p)])
    r2 = run([qq, "build", "-t", "x86_64-linux", "-g", "--verify-output", "-o", str(g2), str(p)])
    assert r1.returncode == 0 and r2.returncode == 0, r1.stderr + r2.stderr
    out = run([str(g1)])
    assert out.returncode == 0 and out.stdout.strip() == "42", out
    assert sha256(g1) == sha256(g2), "x86_64-linux -g binary not deterministic"
    if shutil.which("nm"):
        nm_plain = run(["nm", str(plain)])
        assert "no symbols" in nm_plain.stderr.lower() or nm_plain.stdout.strip() == "", nm_plain
        nm_g = run(["nm", "-n", str(g1)])
        assert nm_g.returncode == 0, nm_g.stderr
        for sym in (" T foo", " T main", " T _start"):
            assert sym in nm_g.stdout, f"missing {sym!r} in nm output:\n{nm_g.stdout}"
    if shutil.which("readelf"):
        re_s = run(["readelf", "-s", str(g1)])
        assert re_s.returncode == 0 and ".symtab" in re_s.stdout, re_s.stdout
        assert " FUNC " in re_s.stdout and " foo" in re_s.stdout and " main" in re_s.stdout, re_s.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(ROOT / "bin/qq"))
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_dbg_") as d:
        td = Path(d)
        test_interp_backtraces(args.qq, td)
        print("PASS: interp trap backtraces (nested frames + truncation)")
        test_c11_and_native_debuginfo(args.qq, td)
        print("PASS: C11 #line + native -g DWARF (.debug_info, gdb, deterministic)")
        test_x64_elf_symtab(args.qq, td)
        print("PASS: x86_64-linux -g ELF64 .symtab/.strtab (nm, readelf -s, --verify-output, deterministic)")


if __name__ == "__main__":
    main()
