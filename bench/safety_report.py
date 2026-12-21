#!/usr/bin/env python3
"""Cross-check safety summaries against standalone checks, audit, verify and live edits."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from query_session import ROOT, same, session

OWNER = """struct Handle: n uint, text str
Handle.close(): n=0
f():
 x=Handle{1,"v"}
"""
ARENA_VIEW = """struct Pool: buf *byte, used uint
Pool.take() []byte uses alloc: trust arena { buf[0..1] }
Pool.reset(): used=0
f(p *Pool) uint uses alloc:
 s=p.take()
 p.reset()
 p.reset()
 s.len
"""
PARAM_VIEW = """import std/vec
struct Row: n uint
struct Table: rows vec.Vec<Row>
struct Holder: p *Table
get(t *Table,i uint) *Row uses alloc panic:
 defer:
  use v=vec.new<Holder>()
  v.push(Holder{t})
  v[0].p.rows.reserve(32)
  v[0].p.rows.reserve(64)
 &t.rows[i]
"""
MEM = """mut G uint=0
readp(p *uint) uint uses mem:
 G=load(p)
 G
count(p *uint) uint: trust {readp(p)}
value(p *uint) uint: trust arena {load(p)}
raw(p *uint,n uint) uint uses mem:
 t=n as *uint
 q=p+1
 q++
 q-=1
 q[0]+t[1]
"""


def check(qq, seed, cwd):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    main, dep = cwd / "main.qq", cwd / "helper.qq"

    def run(*args, exe=qq, code=0):
        r = subprocess.run([exe, *args, main.name], cwd=cwd, env=env, capture_output=True, timeout=15)
        assert r.returncode == code, (args, r.returncode, r.stdout[:500], r.stderr[:500])
        if "--json" in args:
            assert not r.stderr, (args, r.stderr[:500])
            return json.loads(r.stdout)
        return r.stdout, r.stderr

    def report(src, code=0):
        main.write_text(src)
        data = run("safety", "--json", code=code)
        assert data["ok"] == (code == 0), data
        if seed:
            assert run("safety", "--json", exe=seed, code=code) == data
        if data.get("unchecked_operations") is None:
            assert code == 1 and data["errors"]
            return data
        audit = run("audit", "--summary", "--json")
        verify = run("verify", "--brief", "--json", code=code)
        for key in ("trust_arena", "uses_mem", "extern", "axioms"):
            assert data[key] == audit[key], (key, data, audit)
        assert data["unsafe_blocks"] == audit["trust"] + audit["trust_arena"]
        for key in ("proved", "disproved", "assumed"):
            assert data[key] == verify[key], (key, data, verify)
        assert data["unresolved_obligations"] == verify["unknown"]
        parts = ("mem_calls", "raw_pointer_ops", "mem_casts", "global_accesses")
        assert data["unchecked_operations"] == sum(data[k] for k in parts)
        assert data["possible_leaks"] == len(data.get("warnings", []))
        return data

    # The first inference pass sees an unresolved return type at both casts.
    d = report("f() int: (value() as int) + int(value())\nvalue(): 7\n")
    assert d["ok"] and d["mem_casts"] == d["unchecked_operations"] == 0, d
    d = report(MEM)
    assert (d["unsafe_blocks"], d["trust_arena"], d["uses_mem"]) == (2, 1, 2)
    assert (d["root_unsafe_blocks"], d["root_uses_mem"]) == (2, 2), d
    assert (d["mem_calls"], d["raw_pointer_ops"], d["mem_casts"], d["global_accesses"]) == (3, 5, 1, 2), d
    d = report("get<T>(p *T) T: trust {load(p)}\nf(p *uint,b *byte) uint: get<uint>(p)+(get<byte>(b) as uint)\n")
    assert d["unsafe_blocks"] == 1 and d["root_unsafe_blocks"] == 1 and d["root_uses_mem"] == 0 and d["mem_calls"] == 2, d
    # F08: safe root code importing std/ reports 0 root TCB while preserving whole-program totals.
    d = report('import std/str\nf(s str) uint: str.parse_u64(s) !_: 0\n')
    assert d["ok"] and d["unsafe_blocks"] > 0 and d["root_unsafe_blocks"] == 0 and d["root_uses_mem"] == 0, d
    out, err = run("safety")
    assert not err and b"root_trust=0 root_mem=0" in out, (out, err)
    assert report("bad(): assert(false)\n", 1)["disproved"] == 1
    assert report("div(n uint) uint: 1/n\n")["unresolved_obligations"] == 1
    # Only a completed slice with the same offset on both sides has a known width.
    window = "at(s const []byte,i,j uint) byte:\n w=s[i..i+8]\n w[7]\n"
    assert report(window)["proved"] == 1
    assert report(window.replace("i+8", "j+8"))["unresolved_obligations"] == 1
    assert report(window.replace(" w[7]", " w=s[i..j]\n w[7]"))["unresolved_obligations"] == 1
    assert report(OWNER)["possible_leaks"] == 0
    assert not run("c", "--warn-leaks", "--json").get("warnings")
    discarded = OWNER.replace("x=Handle", "_=Handle")
    assert report(discarded)["possible_leaks"] == 0
    projected = discarded.rstrip() + ".text\n"
    d = report(projected)
    assert d["possible_leaks"] == 1
    warn, = d["warnings"]
    assert (warn["code"], warn["file"], warn["line"], warn["col"]) == ("E131", "main.qq", 4, 4)
    assert run("c", "--warn-leaks", "--json")["warnings"] == [warn]
    for command in (("c", "--warn-leaks"), ("check", "--warn-leaks"), ("safety",)):
        out, err = run(*command)
        assert err.count(b"warning[E131]") == 1
        if command == ("safety",):
            assert b"possible_leaks=1" in out
    assert report(OWNER + " x.close()\n")["possible_leaks"] == 0
    d = report(OWNER + " x.close()\n x.close()\n", 1)
    assert d["ownership_errors"] == 1 and d["errors"][0]["code"] == "E123", d
    assert d["unchecked_operations"] is None and d["unresolved_obligations"] is None
    d = report('f() uses alloc:\n use b=str.buf_new()\n s=b.as_str()\n b.push("abc")\n _=s.len\n', 1)
    assert d["ownership_errors"] == 1 and d["errors"][0]["code"] == "E130", d
    assert d["errors"][0]["mutation"] == {"file": "main.qq", "line": 4, "col": 2}
    if seed:
        seed_err, = run("check", "--json", exe=seed, code=1)["errors"]
        assert seed_err["code"] == "E130" and seed_err["mutation"] == d["errors"][0]["mutation"]
    main.write_text("f() uses alloc:\n use v=vec.new<uint>()\n v.push(1)\n p=v.at(0) else return\n v.push(2)\n v.push(3)\n _=*p\n")
    err, = run("c", "--json", code=1)["errors"]
    assert (err["code"], err["line"], err["col"]) == ("E130", 7, 5), err
    assert err["mutation"] == {"file": "main.qq", "line": 5, "col": 2}, err
    d = report("f(flag bool):\n x=1\n y=2\n p=if flag: &x else: &y\n if flag:\n  x=3\n else:\n  y=4\n x=5\n _=*p\n", 1)
    assert d["errors"][0]["msg"] == "use of 'p' invalidated by mutation of 'x'", d
    assert d["errors"][0]["mutation"] == {"file": "main.qq", "line": 6, "col": 3}, d
    assert d["errors"][0]["binding"] == {"file": "main.qq", "line": 4, "col": 2}
    # A typed shadow declares a different local. A reassignment keeps the first declaration.
    for ty, line in ((" *uint", 5), ("", 4)):
        main.write_text(f"f():\n x=1\n y=2\n p=&x\n p{ty}=&y\n y=3\n _=*p\n")
        for exe in filter(None, (qq, seed)):
            err, = run("check", "--json", exe=exe, code=1)["errors"]
            assert err["code"] == "E130" and err["line"] == 7, err
            assert err["binding"] == {"file": "main.qq", "line": line, "col": 2}, err
            assert err["mutation"] == {"file": "main.qq", "line": 6, "col": 2}, err
    # A deferred close can invalidate a returned local. A condition introduces
    # its view in the loop header. Neither location is the final read.
    for src, line in (
        ("import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s=v.as_slice()\n defer: v.close()\n return s\n", 3),
        ("check(b bytes) uint uses alloc:\n if b.len==0: return 0\n opt ?str=b as str\n"
         " while opt as t:\n  b[0]='X'\n  return t.len\n 0\n", 4),
    ):
        main.write_text(src)
        for exe in filter(None, (qq, seed)):
            err, = run("check", "--json", exe=exe, code=1)["errors"]
            assert err["code"] == "E130" and err["binding"] == {"file": "main.qq", "line": line, "col": 2}, err
    # Repeated writes keep the first site. Building the deferred container is still valid.
    for src, line, col in ((ARENA_VIEW, 6, 2), (PARAM_VIEW, 9, 3)):
        err, = report(src, 1)["errors"]
        expected = {"file": "main.qq", "line": line, "col": col}
        assert err["code"] == "E130" and err["mutation"] == expected, err
        if src == PARAM_VIEW:
            assert "binding" not in err, err
        if seed:
            seed_err, = run("check", "--json", exe=seed, code=1)["errors"]
            assert seed_err["code"] == "E130" and seed_err["mutation"] == expected, seed_err
    err, = report("bad(raw str.Buf) str uses alloc: raw.as_str()\n", 1)["errors"]
    assert err["code"] == "E130" and "mutation" not in err and "binding" not in err, err
    # A moved buffer's view follows its new owner. Implicit cleanup has no write location.
    main.write_text('f() uses alloc:\n x=str.buf_new()\n y=str.buf_new()\n text=x.as_str()\n'
                    ' y=x\n x=str.buf_new()\n y.push("next")\n _=text.len\n' + main.read_text())
    for exe in filter(None, (qq, seed)):
        for flags in ((), ("--fix", "--dry-run")):
            out, notes = run("check", *flags, exe=exe, code=1)
            assert not out and notes.count(b"error[E130]") == 2, (out, notes)
            assert notes.count(b"note:") == 2 and b"main.qq:7:2: note: borrow invalidated here" in notes, notes
            assert b"main.qq:4:2: note: view declared here" in notes
        compact, stderr = run("check", "--compact", exe=exe, code=1)
        assert not stderr and compact.count(b"(mutation at ") == 1, compact
        assert b"8:4 E130 use of 'text' invalidated by mutation of 'y' (mutation at 7:2) (binding at 4:2)" in compact
    report("f(\n", 1)
    main.unlink()
    assert run("safety", "--json", code=1)["errors"][0]["code"] == "E001"

    for args in (["--json"], ["--bad", "--json"]):
        p = subprocess.run([qq, "safety", *args], cwd=cwd, env=env, capture_output=True, timeout=10)
        assert p.returncode == 2 and not p.stderr, p
        assert json.loads(p.stdout)["errors"][0]["code"] == "E001"

    main.write_text("answer(n uint=1) uint: n\nmain(): assert(helper.value()==answer())\n")
    dep.write_text("value() uint: 1\n")
    with session(qq, cwd, main.name) as query:
        clean = same(query, "c", "safety", "x main", "s", "safety")
        assert clean["ok"] and clean["possible_leaks"] == 0
        dep.write_text("value() uint: 1\n" + OWNER)
        assert same(query, "safety", "c", "safety")["possible_leaks"] == 0
        dep.write_text("value() uint: 1\n" + discarded)
        assert same(query, "safety", "c", "safety")["possible_leaks"] == 0
        dep.write_text("value() uint: 1\n" + projected)
        assert same(query, "safety", "c", "safety")["possible_leaks"] == 1
        dep.write_text("value() uint: 1\n" + OWNER + " x.close()\n x.close()\n")
        assert same(query, "safety", "c", "safety")["ownership_errors"] == 1
        dep.write_text('value() uint: 1\nf() uses alloc:\n use b=str.buf_new()\n s=b.as_str()\n b.push("abc")\n _=s.len\n')
        err, = same(query, "safety", "c")["errors"]
        assert err["mutation"] == {"file": "helper.qq", "line": 5, "col": 2}, err
        assert err["binding"] == {"file": "helper.qq", "line": 4, "col": 2}, err
        dep.write_text("value(\n")
        assert not same(query, "safety", "c")["ok"]
        dep.write_text("value() uint: 1\n")
        assert same(query, "x main", "safety") == clean
        main.write_text(MEM)
        assert same(query, "safety", "s", "c", "safety")["unchecked_operations"] == 11
        assert not query("safety unknown")["ok"]
        # F08: dep TCB excluded from root_unsafe_blocks / root_uses_mem in standalone & qq serve.
        dep.write_text("raw(p *uint) uint uses mem: load(p)\nvalue(p *uint) uint: trust {raw(p)}\narena_v(p *uint) uint: trust arena {load(p)}\n")
        main.write_text("main(p *uint) uint: helper.value(p)+helper.arena_v(p)\n")
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (2, 1, 0, 0), d
        main.write_text("mine(p *uint) uint uses mem: load(p)\nmain(p *uint) uint: helper.value(p)+helper.arena_v(p)+trust {mine(p)}\n")
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (3, 2, 1, 1), d
    with session(qq, cwd, main.name, dep.name) as query:
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (3, 2, 3, 2), d
    (cwd / "qq.toml").write_text('entry = "main.qq"\n')
    with session(qq, cwd) as query:
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (3, 2, 1, 1), d
    (cwd / "qq.toml").unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.qqc and args.qqc.resolve(), Path(tmp))
    print("safety report checks passed")
