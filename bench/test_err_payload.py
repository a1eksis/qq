#!/usr/bin/env python3
"""Check the same typed error contracts with Stage 0 and Selfhost."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VALID = """import dep
type Read=field(uint)|column(uint)|eof
type Data=Read-eof
type Token=field(byte)
!sample(x ?uint) uint:
 n=x else fail field(4)
 n>0 else fail column(9)
 n
read(x ?uint) uint!Data: dep.get(x) catch {eof: 0}?
tail_result(x ?uint) uint!eof: x else fail eof
tail_return(x ?uint) uint!eof: return x else fail eof
poly<T>(x T) uint!bad(T): fail bad(x)
one(x ?uint) uint:
 a=read(x) !field(e)|column(e): e
 b=poly<byte>(2) catch bad(n): n as uint
 c=poly<uint>(4) !bad(n)|bad(n): n
 a+b+c+(poly<uint>(3) !bad(n): n)
"""
DEP = """get(x ?uint) uint!eof|field(uint)|column(uint):
 n=x else fail eof
 if n==1: fail field(4)
 if n==2: fail column(9)
 n
"""

# Each regression checks the responsible phase and source line.
INVALID = [
    ("E010", 1, "read() uint!bad(uint,byte): fail bad(0)"),
    ("E010", 2, "type A=x(uint)|y\ntype B=A-x(uint)"),
    ("E010", 2, "!f() uint: fail bad(7)\ng() uint: f() !bad(n"),
    ("E018", 2, "!read(x ?uint) uint:\n n=x else bad(4)\n n"),
    ("E104", 2, "type A=bad(byte)|eof\nread() uint!A-bad: fail bad(1)"),
    ("E116", 1, "read() uint!bad(uint): fail bad"),
    ("E116", 2, "type A=bad(byte)|eof\ntype B=bad(uint)|stop\ntype Both=A|B"),
    ("E116", 2, "f() uint!bad(byte): fail bad(1)\ng() uint!bad(uint): f()?"),
    ("E116", 2, "f() uint!x(uint)|y(byte): fail x(1)\ng() uint: f() !x(n)|y(n): n"),
    ("E116", 2, "struct Row: text str\nread(s str) uint!bad(Row): fail bad(Row{s})"),
    ("E116", 1, "!read(s str) uint: fail bad(s)"),
    ("E116", 5, "import std/vec\n!read(s str) uint uses alloc:\n v=vec.new<str>()\n v.push(s)\n fail bad(v)"),
    ("E105", 5, "mut log=0\nstruct M: id uint\nM.close() uses state: log+=id\n_give() void!bad(M): fail bad(M{1})\nread(): _=_give()"),
]


def run(compiler, *args, status=0):
    p = subprocess.run([compiler, *args], text=True, capture_output=True, timeout=20)
    assert p.returncode == status, (compiler, args, p.returncode, p.stdout[:300], p.stderr[:300])
    return p.stdout


def check(*compilers):
    with tempfile.TemporaryDirectory(prefix="qq_errors_") as root:
        case = Path(root) / "main.qq"
        (case.parent / "dep.qq").write_text(DEP)
        case.write_text(VALID)
        for compiler in compilers:
            data = json.loads(run(compiler, "sigs", "--json", "--layout", "--no-deps", case))["modules"][0]
            tags = {item["name"]: item.get("err_payloads") for item in data["err_aliases"] + data["fns"]}
            assert tags["Data"] == tags["sample"] == tags["read"] == {"column": "uint", "field": "uint"}, tags
            assert tags["Token"] == {"field": "byte"} and tags["poly"] == {"bad": "T"}, tags
        for style in ("--canon", "--pretty", "--dense"):
            case.write_text(VALID)
            formatted = run(compilers[-1], "fmt", style, case)
            case.write_text(formatted)
            assert formatted == run(compilers[-1], "fmt", style, case)
            for compiler in compilers:
                run(compiler, "check", case)
        (case.parent / "peer.qq").write_text("struct Code: n uint\n")
        case.write_text("type E=bad(peer.Code)\nonly_fn() uint!bad(peer.Code): 0\n")
        for compiler in compilers:
            run(compiler, "check", case)
        for code, line, src in INVALID:
            case.write_text(src + "\n")
            previous = None
            for compiler in compilers:
                errors = json.loads(run(compiler, "check", "--json", case, status=1))["errors"]
                diag = [(e["code"], e["line"], e["col"], e["msg"]) for e in errors]
                assert diag[0][:2] == (code, line), (compiler, src, diag)
                assert previous is None or previous == diag, (src, previous, diag)
                previous = diag
    print(f"Typed error signatures, formatter and {len(INVALID)} diagnostics agree")


if __name__ == "__main__":
    check(*(sys.argv[1:] or (ROOT / "target/release/qqc", ROOT / "bin/qq")))
