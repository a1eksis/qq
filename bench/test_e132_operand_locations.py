#!/usr/bin/env python3
"""Check E132 locations for explicit operands in both compilers."""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NOTE = "conflicting operand here"
SWAP = "swap(a,b *uint):\n t=*a\n *a=*b\n *b=t\nf():\n x=1\n"
RECEIVER = 'import std/str\nf() uses alloc:\n b=str.buf_from("x")\n'
DEFAULT = "set(a,b *uint,n uint=1+2):\n *a=n\n *b=n\nf():\n x=1\n"
SET3 = "set(a,b,c *uint):\n *a=1\n *b=2\n *c=3\nf():\n x=1\n y=2\n"
SET3_DEFAULT = "set(a,b,c *uint,n uint=1+2):\n *a=n\n *b=n\n *c=n\nf():\n x=1\n y=2\n"
FSTRING = ('import std/str\ntouch(b *str.Buf) uint uses alloc:\n b.push("q")\n b.len\n'
           'f() uses alloc:\n b=str.buf_from("x")\n')
SLICE_METHOD = ('struct Counter: n uint\n'
                'Counter.mix(dst []uint,src const []uint,k uint=1) { n++; dst[0]+=src[0]+n+k }\n')
SLICE_CALL = SLICE_METHOD + 'run(a []uint,m uint):\n c=Counter{}\n'
ARENA_MIXED = (
    'import std/mem\nconsume(s str,p *mem.Arena,a,b *uint) uses alloc:\n _=s.len\n p.reset()\n'
    ' *a=1\n *b=2\nf() uses alloc:\n use pool=mem.arena_new(32)\n s=pool.dup("view") ?? ""\n x=1\n'
    ' consume(\n  s,\n  &pool,\n  &x,\n  &x)\n'
)
INDEX_WRITE = 'write(p *uint) uint { *p=7; *p }\n'
INDEX_LOCALS = 'f():\n a=[1,2]\n v=0\n'
WRAPPER = 'import std/vec\nstruct Ctx: v vec.Vec<uint>\nstruct Holder: ctx *Ctx\n'
VISIT = 'visit(dst *Ctx, h *Holder) uint: dst.v.len + h.ctx.v.len\n'
FIELD = 'f() uses alloc:\n use c=Ctx{v=vec.new<uint>()}\n h=Holder{ctx=&c}\n'
TWO_FIELDS = (
    WRAPPER.replace('ctx *Ctx', 'ctx,other *Ctx') + VISIT
    + 'f() uses alloc:\n use z=Ctx{v=vec.new<uint>()}\n use a=Ctx{v=vec.new<uint>()}\n h=Holder{ctx=&z other=&a}\n'
)


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    owner: str = ""
    primary: tuple[int, int] = (0, 0)
    origin: tuple[int, int] | None = None


CASES = (
    Case("positional", SWAP + " swap(\n  &x,\n  &x)\n", "x", (9, 3), (8, 3)),
    Case("reordered_named", SWAP + " swap(\n  b=&x,\n  a=&x)\n", "x", (9, 5), (8, 5)),
    Case("later_named_pair", SET3 + " set(\n  c=&y,\n  b=&x,\n  a=&x)\n", "x", (11, 5), (10, 5)),
    Case("nonadjacent_named_pair", SET3 + " set(\n  c=&x,\n  a=&y,\n  b=&x)\n", "x", (11, 5), (9, 5)),
    Case("literal_slot_before_pair",
         SET3_DEFAULT + " set(c=&y,n=3,b=&x,a=&x)\n", "x", (8, 22), (8, 17)),
    Case("omitted_default_with_unique_pair",
         SET3_DEFAULT + " set(&x,&y,&x)\n", "x", (8, 12), (8, 6)),
    Case("interleaved_literal",
         "set3(a *uint,n uint,b *uint):\n *a=n\n *b=n\nf():\n x=1\n set3(&x,4,&x)\n",
         "x", (6, 12), (6, 7)),
    Case("explicit_receiver", RECEIVER + " b.push(\n  b.as_str())\n", "b", (5, 3), (4, 2)),
    Case("method_slice_source_first", SLICE_CALL + " c.mix(src=a[..m],dst=a[..m])\n", "a", (5, 23), (5, 12)),
    Case("method_slice_destination_first", SLICE_CALL + " c.mix(dst=a[..m],src=a[..m])\n", "a", (5, 23), (5, 12)),
    Case("method_disjoint_slices", SLICE_CALL + " c.mix(src=a[m..],dst=a[..m])\n"),
    Case("method_slice_receiver_conflict",
         "struct Holder: data bytes\nHolder.mix(x,y bytes): data[0]+=x[0]+y[0]\n"
         "run(a,b bytes,m uint):\n h=Holder{a}\n h.mix(a[..m],b[..m])\n", "a", (5, 2)),
    Case("method_slice_implicit_receiver",
         SLICE_METHOD + "Counter.run(a []uint,m uint): mix(src=a[..m],dst=a[..m])\n", "a", (3, 31)),
    Case("method_slice_mutating_bound", "step(p *uint) uint { *p+=1; *p }\n" + SLICE_CALL
         + " c.mix(src=a[..step(&m)],dst=a[..m])\n", "a", (6, 2)),
    Case("omitted_computed_default", DEFAULT + " set(&x,&x)\n", "x", (6, 9), (6, 6)),
    Case("explicit_computed_operand", DEFAULT + " set(&x,&x,1+2)\n", "x", (6, 2)),
    Case("ambiguous_pair",
         "set3(a,b,c *uint):\n *a=1\n *b=2\n *c=3\nf():\n x=1\n set3(&x,&x,&x)\n",
         "x", (7, 2)),
    Case("two_repeated_addresses",
         "set4(a,b,c,d *uint):\n *a=1\n *b=2\n *c=3\n *d=4\nf():\n x=1\n y=2\n set4(&x,&y,&x,&y)\n",
         "x", (9, 2)),
    Case("implicit_receiver", "struct Box: n uint\nBox.copy(p *uint): n=*p\nBox.run(): copy(&n)\n",
         "self", (3, 12)),
    Case("formatted_push", FSTRING + ' b.push(f"{touch(&b)}")\n', "b", (7, 2)),
    Case("detached_formatted_push", FSTRING + ' s=f"{touch(&b)}"\n b.push(s.as_str())\n'),
    Case("synthetic_global_operand",
         "mut G uint=0\nset(a,b *uint) uses state:\n G++\n *a=G\n *b=G\nf() uses state:\n x=1\n set(&x,&x)\n",
         "x", (8, 2)),
    Case("arena_before_direct", ARENA_MIXED, "pool", (11, 2)),
    Case("arena_append_before_direct", ARENA_MIXED.replace("p.reset()", '_=p.dup("more")'), "x", (11, 2)),
    Case("indexed_read_before_direct",
         INDEX_WRITE + "consume(n uint,x *uint,m uint,y *uint) { *x=n; *y=m }\n" + INDEX_LOCALS +
         " consume(a[0],&v,write(&a[0]),&v)\n", "a", (6, 18), (6, 10)),
    Case("named_indexed_read_before_direct",
         INDEX_WRITE + "consume(x,y *uint,m,n uint) { *x=n; *y=m }\n" + INDEX_LOCALS +
         " consume(n=a[0],y=&v,m=write(&a[0]),x=&v)\n", "a", (6, 24), (6, 12)),
    Case("indexed_mutation_written_before_read",
         INDEX_WRITE + "consume(m uint,x *uint,n uint,y *uint) { *x=n; *y=m }\n" + INDEX_LOCALS +
         " consume(write(&a[0]),&v,a[0],&v)\n", "v", (6, 2)),
    Case("indexed_read_without_direct_conflict",
         INDEX_WRITE + "consume(n uint,x *uint,m uint,y *uint) { *x=n; *y=m }\n" + INDEX_LOCALS +
         " w=0\n consume(\n  a[0],&v,\n  write(&a[0]),&w)\n", "a", (9, 3), (8, 3)),
    Case("indexed_read_ambiguous",
         INDEX_WRITE + "consume(n uint,x *uint,m,k uint): *x=n+m+k\n" + INDEX_LOCALS +
         " consume(a[0],&v,write(&a[0]),a[0])\n", "a", (6, 2)),
    Case("stored_pointer", WRAPPER + VISIT + FIELD + ' _=visit(h.ctx,&h)\n', "c", (8, 16), (8, 10)),
    Case("other_stored_pointer", TWO_FIELDS + ' _=visit(h.other,&h)\n', "a", (9, 18), (9, 10)),
    Case("indirect_stored_pointer", WRAPPER + VISIT + FIELD + ' p=&h\n _=visit(p.ctx,p)\n', "c", (9, 16), (9, 10)),
    Case("repeated_stored_pointer", WRAPPER + 'visit(a,b *Ctx) uint: a.v.len + b.v.len\n' + FIELD
         + ' _=visit(h.ctx,h.ctx)\n', "c", (8, 16), (8, 10)),
    Case("named_stored_pointer", WRAPPER + VISIT + FIELD + ' _=visit(dst=h.ctx,h=&h)\n', "c", (8, 22), (8, 14)),
    Case("named_wrapper_first", WRAPPER + VISIT + FIELD + ' _=visit(h=&h,dst=h.ctx)\n', "h", (8, 19), (8, 12)),
    Case("caller_owned_pointer", WRAPPER + VISIT + 'f(h *Holder):\n _=visit(h.ctx,h)\n', "h", (6, 16), (6, 10)),
    Case("shared_stored_pointer", WRAPPER + VISIT.replace(' *', ' const *') + FIELD + ' _=visit(h.ctx,&h)\n'),
    Case("distinct_places", SWAP + " y=2\n swap(&x,&y)\n"),
    Case("separate_named_addresses", SET3 + " z=3\n set(c=&z,a=&x,b=&y)\n"),
    Case("separate_owner", RECEIVER + ' other=str.buf_from("y")\n b.push(other.as_str())\n'),
)


def check(driver, directory, case):
    filename = "main.qq"
    (directory / filename).write_text(case.source, encoding="utf-8")

    def run(*flags):
        return subprocess.run([driver, "check", "--no-cache", *flags, filename], cwd=directory, text=True,
                              env={"QQ_STD": str(ROOT / "std")}, capture_output=True, timeout=30)

    result = run("--json")
    report = json.loads(result.stdout)
    errors = report.get("errors", [])
    assert result.returncode == len(errors) == int(bool(case.owner)), (case.name, report, result.stderr)
    assert report["ok"] == (not case.owner), (case.name, report)
    if not errors:
        return
    row, = errors
    expected = {"code": "E132", "file": filename, "line": case.primary[0], "col": case.primary[1],
                "msg": f"cannot borrow '{case.owner}' as mutable while also borrowed in the same call"}
    if case.origin:
        expected["origin"] = {"file": filename, "line": case.origin[0], "col": case.origin[1],
                              "reason": NOTE, "chain": []}
    row.pop("level", None)
    assert row == expected, (case.name, row, expected)
    plain = run()
    text = plain.stdout + plain.stderr
    assert plain.returncode == 1 and f"{filename}:{case.primary[0]}:{case.primary[1]}:" in text, text
    if case.origin:
        assert f"{filename}:{case.origin[0]}:{case.origin[1]}: note: {NOTE}" in text, text
    else:
        assert NOTE not in text, text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-e132-", dir=Path.cwd()) as temp:
        folder = Path(temp)
        for driver in (args.qqc.resolve(), args.qq.resolve()):
            for case in CASES:
                check(driver, folder, case)
    print(f"PASS {len(CASES)} E132 location and repair cases in both compilers")


if __name__ == "__main__":
    main()
