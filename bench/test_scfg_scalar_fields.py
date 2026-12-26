#!/usr/bin/env python3
"""Pair-check scalar reads through inline fields of copied records."""
import argparse
from collections import Counter
from pathlib import Path
import tempfile

from test_scfg_cutover_gate import ROOT, check


def cases():
    head = """import std/vec
struct Inner: n uint, text str
struct Row: inner Inner
struct Ctx: rows Vec<Row>
append(ctx *Ctx) uses alloc: ctx.rows.push(Row{Inner{7,"next"}})
f(ctx *Ctx,i uint) uint uses alloc mem:
"""
    body = " append(ctx)\n row.inner.n\n"
    yield "nested_snapshot", head + " row=ctx.rows[i]\n" + body, []
    yield "nested_pointer", head + " row=ctx.rows.ref(i)\n" + body, [("E130", 9, 2)]
    yield "nested_address", head + " row=ctx.rows[i]\n append(ctx)\n p=&row.inner.n\n *p\n", []
    flat = head.replace("struct Inner: n uint, text str\nstruct Row: inner Inner", "struct Row: n uint, text str")
    flat = flat.replace('Row{Inner{7,"next"}}', 'Row{7,"next"}')
    yield "flat_snapshot", flat + " row=ctx.rows[i]\n" + body.replace(".inner", ""), []
    yield "retained_view", """import std/vec
struct Row: n uint, values []uint
f() uint uses alloc mem:
 use source=vec.new<uint>()
 source.push(7)
 use rows=vec.new<Row>()
 rows.push(Row{1,source.as_slice()})
 row=rows[0]
 source.push(8)
 row.values[0]
""", [("E130", 10, 2)]
    yield "closed_field", """struct Inner: n uint
Inner.close(): n=0
struct Row: inner Inner
f() uint:
 row=Row{Inner{7}}
 row.inner.close()
 row.inner.n
""", [("E123", 7, 2)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    compilers = args.stage0.resolve(), args.selfhost.resolve()
    if compilers[0].samefile(compilers[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    passed = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_scalar_fields_", dir=ROOT / "target") as folder:
        for name, source, expected in cases():
            total += 1
            path = Path(folder) / f"{name}.qq"
            path.write_text(source)
            first, second = (check(binary, path) for binary in compilers)
            local, imported, _ = first
            if first != second or imported or local != Counter(expected):
                print(f"FAIL {name}", first[:2], second[:2], "expected", expected)
                continue
            passed += 1
    print(f"Scalar fields passed {passed}/{total} paired cases")
    return int(passed != total)


if __name__ == "__main__":
    raise SystemExit(main())
