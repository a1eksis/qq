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
schema<T>(x T) uint!z(T)|Read|a|a(T)|z(T)|gone(T)-gone-field: fail z(x)
!inferred<T>(x T) uint: fail bad(x)
one(x ?uint) uint:
 a=read(x) !field(e)|column(e): e
 b=poly<byte>(2) catch bad(n): n as uint
 c=poly<uint>(4) !bad(n)|bad(n): n
 a+b+c+(poly<uint>(3) !bad(n): n)
fallback(n uint) uint: n+1
interpolate(x ?uint,n uint) uses alloc:
 _=f"{poly<uint>(3) !bad(d):d} {read(x) catch field(e)|column(e):e}"
 _=f"{poly<uint>(2) catch bad(m):0} {poly<uint>(1) !bad(t):t:04x}"
 _=f"{read(x) catch fallback(n):x}"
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
    ("E116", 2, "type A=bad\ntype B=bad(uint)\ntype C=A|B"),
    ("E116", 5, "import std/vec\n!read(s str) uint uses alloc:\n v=vec.new<str>()\n v.push(s)\n fail bad(v)"),
    ("E105", 5, "mut log=0\nstruct M: id uint\nM.close() uses state: log+=id\n_give() void!bad(M): fail bad(M{1})\nread(): _=_give()"),
    ("E130", 7, "import std/vec\nf() uint!bad(uint) uses alloc:\n v=vec.new<uint>()\n v.push(42)\n s=v.as_slice()\n v.close()\n fail bad(s[0])"),
    ("E123", 6, "import std/vec\nf() uint!bad(Vec<uint>) uses alloc:\n v=vec.new<uint>()\n v.push(42)\n v.close()\n fail bad(v)"),
    ("E123", 6, "import std/vec\nf(x uint) uint!bad(Vec<uint>) uses alloc:\n v=vec.new<uint>()\n v.push(42)\n v.close()\n x>0 else fail bad(v)\n x"),
    ("E123", 6, "import std/vec\nf() uint!bad(Vec<uint>) uses alloc:\n v=vec.new<uint>()\n v.push(1)\n defer v.close()\n fail bad(v)"),
]


def run(compiler, *args, status=0):
    p = subprocess.run([compiler, *args], text=True, capture_output=True, timeout=20)
    assert p.returncode == status, (compiler, args, p.returncode, p.stdout[:300], p.stderr[:300])
    return p.stdout


def bare_aliases(case, compilers):
    # A public alias can subtract a tag from a private alias without any payload declarations.
    case.write_text("type _All=missing|range\ntype Lookup=_All-range\n"
                    "read() uint!Lookup: fail missing\npkg probe() uint!_All: fail range\n")

    def inspect(exe, *flags, private=False):
        raw = run(exe, "sigs", "--json", "--no-deps", "--lines", *flags, case)
        mod, = json.loads(raw, object_pairs_hook=unique_keys)["modules"]
        aliases = mod.get("err_aliases", [])
        tags = {"Lookup": ["missing"]}
        funcs = {"read": tags["Lookup"]}
        if private:
            tags["_All"] = ["missing", "range"]
            funcs["probe"] = tags["_All"]
        assert {a["name"]: a["tags"] for a in aliases} == tags, mod
        assert all("err_payloads" not in a for a in aliases), aliases
        assert {f["name"]: f["errs"] for f in mod["fns"]} == funcs, mod
        if exe == compilers[-1]:
            lines = {"_All": 1, "Lookup": 2}
            assert all(a["line"] == lines[a["name"]] for a in aliases), aliases

    for exe in compilers:
        inspect(exe, "--layout")
    inspect(compilers[-1], "--pub")
    inspect(compilers[-1], private=True)


def unique_keys(pairs):
    result = dict(pairs)
    assert len(result) == len(pairs), pairs
    return result


def nominal_conflicts(case, compilers):
    (case.parent / "schema.qq").write_text("struct Packet<T>: value T\n")
    header = "import schema\nstruct Code: n uint\n"
    for payload, value, actual, previous in (
        ("Code", "Code{17}", "rival.Code", "source.Code"),
        ("schema.Packet<Code>", "schema.Packet<Code>{Code{17}}",
         "schema.Packet<rival.Code>", "schema.Packet<source.Code>"),
    ):
        for name in ("source", "rival"):
            (case.parent / f"{name}.qq").write_text(
                header + f"type Read=missing|bad({payload})\nfetch() uint!Read: fail bad({value})\n"
            )
        prefix = "import source as api\nimport rival\ntype Public=api.Read-missing\n"
        case.write_text(prefix + "forward() uint!Public: api.fetch() catch {missing: 0}?\n")
        for compiler in compilers:
            sigs = run(compiler, "sigs", "--json", "--layout", "--no-deps", case)
            module, = json.loads(sigs)["modules"]
            alias, = module["err_aliases"]
            fn, = module["fns"]
            short = payload.replace("schema.", "")
            assert (alias["name"], alias["tags"], alias["err_payloads"]) == ("Public", ["bad"], {"bad": short}), alias
            assert (fn["name"], fn["errs"], fn["err_payloads"]) == ("forward", ["bad"], {"bad": short}), fn
        case.write_text(prefix + "forward() uint!Public: rival.fetch() catch {missing: 0}?\n")
        for compiler in compilers:
            bad, = json.loads(run(compiler, "check", "--json", case, status=1))["errors"]
            assert (bad["code"], bad["line"], bad["col"]) == ("E116", 4, 24), bad
            assert bad["msg"].startswith(f"error 'bad({actual})' conflicts with 'bad({previous})' at "), bad
            assert "source.qq:3. Use a different tag or remap the error in a handler" in bad["msg"], bad


def check(*compilers):
    with tempfile.TemporaryDirectory(prefix="qq_errors_") as root:
        case = Path(root) / "main.qq"
        bare_aliases(case, compilers)
        (case.parent / "dep.qq").write_text(DEP)
        case.write_text(VALID)
        for compiler in compilers:
            raw = run(compiler, "sigs", "--json", "--layout", "--no-deps", case)
            data = json.loads(raw, object_pairs_hook=unique_keys)["modules"][0]
            tags = {item["name"]: item.get("err_payloads") for item in data["err_aliases"] + data["fns"]}
            assert tags["Data"] == tags["sample"] == tags["read"] == {"column": "uint", "field": "uint"}, tags
            assert tags["Token"] == {"field": "byte"} and tags["poly"] == {"bad": "T"}, tags
            # Uninstantiated templates retain alias names and the first declaration of each tag.
            errs = {item["name"]: item.get("errs") for item in data["fns"]}
            assert errs["schema"] == ["Read", "a", "z"] and tags["schema"] == {"z": "T"}, data
            assert errs["inferred"] == ["*"] and tags["inferred"] is None, data
            lines = run(compiler, "sigs", "--no-deps", case).splitlines()
            assert "schema<T>(x T) uint!z(T)|Read|a|a(T)|z(T)|gone(T)-gone-field" in lines, lines
            assert "inferred<T>(x T) uint!" in lines, lines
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
        guard_cases = [
            "f() uint!bad(uint): fail bad(42)\nmain(): _=f() !bad(n): n\n",
            "_dead<T>(x T) uint!bad(T): 7\nmain() uint: 7\ntest \"t\": assert(true)\n",
            "!_dead<T>(x T) uint: fail bad(x)\nmain() uint: 7\ntest \"t\": assert(true)\n",
            "type State=bad(uint)|missing-bad\nmain() uint: 7\ntest \"t\": assert(true)\n",
        ]
        for src in guard_cases:
            case.write_text(src)
            for compiler in compilers:
                run(compiler, "check", case)
                p = subprocess.run([compiler, "run", "-t", "interp", case], text=True, capture_output=True, timeout=20)
                assert p.returncode == 1 and "typed error payloads are not yet supported in codegen/run" in (p.stdout + p.stderr), (compiler, src, p.returncode, p.stdout, p.stderr)
                if 'test "' in src:
                    t = subprocess.run([compiler, "test", "-t", "interp", case], text=True, capture_output=True, timeout=20)
                    assert t.returncode == 1 and "typed error payloads are not yet supported in codegen/run" in (t.stdout + t.stderr), (compiler, src, t.returncode, t.stdout, t.stderr)
        nominal_conflicts(case, compilers)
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
