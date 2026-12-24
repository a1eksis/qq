#!/usr/bin/env python3
"""Require local cutover diagnostics at the ordinary checker's recorded sites."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .safety_cfg_cutover import ROOT, GateError, check_report, signature
else:
    from safety_cfg_cutover import ROOT, GateError, check_report, signature


def cases():
    cell = """import std/cell
eat(c cell.Cell<uint>) uint: c.get()
"""
    yield "closure_pointer_close", [("E123", 6, 2), ("E130", 7, 5), ("E130", 7, 18)], """import std/str
main() int uses alloc:
 use b = str.buf_from("clos-ptr-0123456789abcdef")
 s = b.as_str()
 g = || &b
 g().close()
 if s.len > 0 && s[0] == 'c': return 1
 0
"""
    yield "interface_pointer_close", [("E130", 13, 5), ("E130", 13, 18)], """import std/str
iface Getter:
 get() *str.Buf
struct Hold: b str.Buf
Hold.close() uses alloc: b.close()
Hold.get() *str.Buf: &b
kill(g Getter) uses alloc:
 g.get().close()
main() int uses alloc:
 use h = Hold{b=str.buf_from("iface-ptr-0123456789abcdef")}
 s = h.b.as_str()
 kill(&h as Getter)
 if s.len > 0 && s[0] == 'i': return 1
 0
"""
    yield "returned_pointer_assign", [("E123", 6, 2), ("E130", 7, 5), ("E130", 7, 18)], """import std/str
get_p(b *str.Buf) *str.Buf: b
main() int uses alloc:
 use b = str.buf_from("deref-assign-0123456789abcdef")
 s = b.as_str()
 *get_p(&b) = str.buf_from("replaced-0123456789abcdef")
 if s.len > 0 && s[0] == 'd': return 1
 0
"""
    yield "cell_move", [("E123", 6, 10)], cell + """main() int:
 c = cell.new<uint>(7)
 a = eat(c)
 b = eat(c)
 if a + b == 14: return 1
 0
"""
    yield "cell_pointer_after_move", [("E130", 7, 2), ("E130", 8, 5)], cell + """main() int:
 c = cell.new<uint>(7)
 p = &c
 _ = eat(c)
 p.set(9)
 if p.get() == 9: return 1
 0
"""
    yield "cell_partial_move", [("E123", 6, 10)], """import std/cell
struct Wrap: c cell.Cell<uint>, k uint
eat(c cell.Cell<uint>) uint: c.get()
main() int:
 w = Wrap{c=cell.new<uint>(5), k=1}
 _ = eat(w.c)
 if w.c.get() == 5: return 1
 0
"""
    yield "cell_capture_after_move", [("E130", 7, 5)], cell + """main() int:
 c = cell.new<uint>(11)
 f = || c.get()
 _ = eat(c)
 if f() == 11: return 1
 0
"""
    yield "cell_branch_move", [("E123", 7, 5)], cell + """main() int:
 c = cell.new<uint>(1)
 if true:
  _ = eat(c)
 if c.get() == 1: return 1
 0
"""
    yield "cell_deref_copy", [("E123", 5, 7)], """import std/cell
main() int:
 c = cell.new<uint>(1)
 p = &c
 c2 = *p
 c2.set(2)
 if c.get() == 1: return 1
 0
"""
    yield "return_nested_closure", [("E130", 8, 6), ("E122", 4, 12), ("E122", 4, 17)], """import std/str
main() int uses alloc:
 use b = str.buf_from("3level-outer-0123456789abcdef")
 f1 = || { || { || b.as_str() } }
 f2 = f1()
 f3 = f2()
 b.push("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
 s = f3()
 if s.len > 0 && s[0] == '3': return 1
 0
"""
    yield "sibling_closures", [("E130", 8, 5), ("E130", 8, 18)], """import std/str
main() int uses alloc:
 use b = str.buf_from("two-clos-0123456789abcdef")
 reader = || b.as_str()
 writer = || b.push("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
 s = reader()
 writer()
 if s.len > 0 && s[0] == 't': return 1
 0
"""
    yield "cell_view", [("E134", 5, 6), ("E134", 5, 2), ("E130", 7, 6)], """import std/cell
import std/str
main() int uses alloc:
 use b = str.buf_from("cell-view-0123456789abcdef")
 c = cell.new<str>(b.as_str())
 b.push("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
 s = c.get()
 if s.len > 0 && s[0] == 'c': return 1
 0
"""
    yield "shared_cell", [("E134", 3, 1)], """import std/par
import std/cell
f(sh *par.Shared<cell.Cell<uint>>) uint:
 sh.as_ref().get()
main() int:
 0
"""
    yield "scalar_metadata", [("E130", 10, 6)], """struct Raw: p *byte, len uint
Raw.close(): _ = len
Raw.view() const *byte: p
Raw.shrink(): len = 0
main() int:
 x byte = 65
 r = Raw{p=&x, len=1}
 v = r.view()
 r.shrink()
 if *v == 65: return 1
 0
"""


def check(binary, path):
    process = subprocess.run([binary, "check", "--json", "--safety-cfg-cutover", path],
                             cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                             text=True, capture_output=True, timeout=60)
    data = json.loads(process.stdout)
    rows = check_report(data, process.returncode, require_solver_work=True)
    if data["safety_cfg_cutover"].get("summaries_converged") is not True:
        raise GateError("summaries did not converge")
    local = Counter((row["code"], row["line"], row["col"]) for row in rows
                    if row["level"] == "error" and (ROOT / row["file"]).resolve() == path)
    return local, len(rows) - local.total(), signature(rows, path.parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    total = matched = local_hits = 0
    with tempfile.TemporaryDirectory(prefix="scfg_gate_", dir=ROOT / "target") as folder:
        for name, expected, source in cases():
            total += 1
            path = Path(folder) / (name + ".qq")
            path.write_text(source)
            try:
                first, second = (check(binary, path) for binary in binaries)
            except (GateError, OSError, ValueError, subprocess.TimeoutExpired) as error:
                print("FAIL", name, error)
                continue
            actual, other, _ = first
            if all({row[0] for row in result[0]} >= {row[0] for row in expected}
                   for result in (first, second)):
                local_hits += 1
            if first != second:
                print("FAIL", name, "compiler diagnostics differ", list(actual), list(second[0]))
            elif actual != Counter(expected) or other:
                print("FAIL", name, "expected", expected, "local", sorted(actual.elements()), "other", other)
            else:
                matched += 1
    print(f"Cutover gate passed {matched}/{total} paired cases, local code coverage {local_hits}/{total}")
    return int(matched != total)


if __name__ == "__main__":
    raise SystemExit(main())
