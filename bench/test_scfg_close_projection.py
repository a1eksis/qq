#!/usr/bin/env python3
"""Pair-check direct and dereferenced pointer close invalidation in both compilers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from cases import build_cases
from safety_cfg_parity import CASES as SHADOW_CASES

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '''import std/str
f_direct() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 b.close()
 v.len
f_one() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 p.close()
 v.len
f_one_deref() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 (*p).close()
 v.len
f_two() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 q=&p
 (*q).close()
 v.len
f_three() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 q=&p
 r=&q
 (**r).close()
 v.len
'''
EXPECTED_LINES = (6, 12, 18, 25, 33)


def cases():
    yield "levels", SOURCE, tuple(("E130", n) for n in EXPECTED_LINES)
    yield "loop_result", """struct Item: n uint
Item.close(): n=0
read(i uint) ?Item!missing:
 if i==99: fail missing
 if i==1: return Item{i}
 none
check(n uint)!missing:
 for i..n:
  _=read(i)?==none
""", ()
    # Closing a descriptor does not close the data borrowed by its elements.
    yield "live_copy", SHADOW_CASES["borrowed_copy_live"][0], ()
    yield "closed_table", SHADOW_CASES["borrowed_table_closed"][0], (("E130", 9),)
    # A pointer returned by a call lacks the drop slot of a direct local address.
    entry = "struct Entry: n uint\nEntry.close(): n=0\n"
    local = entry + "take(p *Entry) *Entry: p\nf():\n e=Entry{1}\n"
    for name, addr, expected in (
        ("local", "&e", ()), ("call", "take(&e)", (("E123", 7),)),
    ):
        yield "owner_address_" + name, local + f" p={addr}\n *p=Entry{{2}}\n", expected
    yield "owner_address_optional", local.replace(") *Entry:", ") ?*Entry:") + (
        " if p=take(&e):\n  *p=Entry{2}\n"), (("E123", 7),)
    # A fixed array owns its elements. A slice only describes the caller's storage.
    for name, ty, expected in (
        ("array", "Entry[2]", ()), ("slice", "[]Entry", (("E123", 5),)),
    ):
        yield "owner_slot_" + name, entry + f"put(e {ty}):\n p=&e[0]\n *p=Entry{{2}}\n", expected
    for name, address, expected in (
        ("fresh", "p=&*a", ()), ("copy", "p=a", (("E123", 7),)),
        ("rebind", "p=&e; p=&e", (("E123", 7),)),
        ("addressed", "p=&e; _=&p", (("E123", 7),)),
    ):
        yield "owner_slot_" + name, entry + f"put():\n e=Entry{{1}}\n a=&e\n {address}\n *p=Entry{{2}}\n", expected
    # Only the pointer initialized outside the loop carries a rebind to the next iteration.
    for name, setup, reset, expected in (
        ("carried", "p=&e", "", (("E123", 6),)),
        ("fresh", "_=e.n", "p=&e; ", ()),
    ):
        yield "owner_loop_" + name, entry + (
            f"put(a *Entry):\n e=Entry{{0}}\n {setup}\n for i..2 {{ {reset}*p=Entry{{i}}; p=a }}\n"), expected
    for name, release, expected in (
        ("missing", "_=c", (("E123", 5),)),
        ("explicit", "drop_val(p)", ()),
        ("conditional", "if c: drop_val(p)", (("E123", 5),)),
        ("branches", "if c { p.close() } else { drop_val(p) }", ()),
        ("other", "drop_val(q)", (("E123", 5),)),
        ("redirect", "drop_val(p); p=q", (("E123", 5),)),
        ("reused", "drop_val(p); *p=Entry{1}", (("E123", 5),)),
    ):
        yield "owner_store_" + name, entry + f"put(p,q *Entry,c bool):\n {release}\n *p=Entry{{2}}\n", expected

    base = """struct Ref: p *uint
Ref.close(): _=p
pass(p *Ref) *Ref: p
f(n uint):
 h=Ref{&n}
"""
    for name, action in (
        ("direct", "h.close()"),
        ("explicit", "q=&h; (*q).close()"),
        ("chain", "q=&h; r=&q; (**r).close()"),
        ("helper", "q=pass(&h); q.close()"),
    ):
        yield name, base + f" {action}\n _=n\n", ()
    yield "receiver", base + " q=&h; (*q).close()\n _=h.p\n", (("E123", 7),)
    yield from replacements()
    # The selected owner loses its view. The sibling remains usable.
    pair = """struct Owner: n uint
Owner.close(): n=0
Owner.view() *uint: &n
struct Pair: x,y *Owner
f():
 a=Owner{1}
 b=Owner{2}
 v=a.view()
 w=b.view()
 h=Pair{&a,&b}
 p=&h
 q=&p
 (**q).x.close()
 _=*w
 _=*v
"""
    yield "projected", pair, (("E130", 15),)
    drop = pair.replace("f():", "release(p *Pair): drop_val(p.x)\nf():").replace("(**q).x.close()", "release(*q)")
    yield "projected_drop", drop, (("E123", 14), ("E130", 16))
    yield "drop_rebound", """struct Owner: n uint
Owner.close(): n=0
release(p *Owner):
 local=Owner{1}
 q=p
 q=&local
 drop_val(q)
f() uint:
 a=Owner{2}
 release(&a)
 a.n
""", ()
    close_field = pair.replace("f():", "Pair.close(): x.close()\nf():")
    yield "borrowed_owner", close_field.replace("(**q).x.close()", "p.close()"), (("E123", 14),)
    # Dropping the inline record reaches a borrowed owner only through a child cleanup.
    for name, close in (("storage", ""), ("direct", "p.close()"), ("defer", "defer p.close()"), ("callback", "cb(p)")):
        method = "Loan.close(): " + close if close else ""
        yield "inline_" + name, f"""struct Owner: n uint
Owner.close(): n=0
struct Loan: p *Owner, cb fn(*Owner)
{method}
struct State: loan Loan, own Owner
struct Holder: value State
Holder.close(): drop_val(&value)
run(cb fn(*Owner)):
 o=Owner{{1}}
 h=Holder{{value=State{{loan=Loan{{p=&o =cb}} own=Owner{{2}}}}}}
""", (("E123", 10),) if close else ()
    # A sibling field can still be read after the record's pointer loses its owner.
    record = """struct Owner: n uint
Owner.close(): n=0
struct Counter: n uint
Counter.load() uint: n
struct Record: count Counter, ptr *Owner
Record.read() uint: ptr.n
take(r Record) uint: r.ptr.n
f() uint:
 o=Owner{1}
 r=Record{ptr=&o count=Counter{7}}
 o.close()
"""
    for name, expr, stale in (
        ("sibling_method", "r.count.load()", False),
        ("sibling_field", "r.count.n", False),
        ("selected_pointer", "r.ptr.n", True),
        ("record_method", "r.read()", True),
        ("record_argument", "take(r)", True),
    ):
        yield name, record + f" {expr}\n", (("E130", 12),) if stale else ()
    copied = record.replace(" o.close()", " c=r.count\n o.close()")
    yield "sibling_copy_before_close", copied + " c.load()\n", ()
    retained = copied.replace(" c=r.count", " c=r.ptr")
    yield "pointer_copy_before_close", retained + " c.n\n", (("E130", 13),)
    # The implicit field still belongs to the parameter inside a shadowing scope.
    yield "shadowed_use_field", """struct Item: n uint
Item.close(): n=0
struct H: p *Item
alias(use row *H,q *Item) uint:
 p=q
 if true:
  defer { row uint=0; p.close() }
 q.n
""", (("E123", 8), ("E130", 8))
    fixtures = {c.name: c.code for c in build_cases()}
    for case, expected in (
        ("defer_pointer_field_valid", ()),
        ("with_cleanup_replace", ()),
        ("drop_box_nested_reader", ()),
        ("drop_box_nested_close", (("E123", 8),)),
        ("mutability_shared_lock_released", (("E130", 6),)),
    ):
        yield case, fixtures[case], expected


def check(binary: Path, source_path: Path) -> tuple[tuple[str, int], ...]:
    result = subprocess.run(
        [str(binary), "check", "--json", "--safety-cfg-cutover", str(source_path.relative_to(ROOT))],
        cwd=ROOT,
        env=dict(os.environ, QQ_STD=str(ROOT / "std")),
        timeout=60,
        text=True,
        capture_output=True,
    )
    assert result.returncode in (0, 1), (binary, result.stderr)
    data = json.loads(result.stdout)
    assert data["ok"] == (result.returncode == 0), data
    report = data["safety_cfg_cutover"]
    assert report["complete"] and report["summaries_converged"], report
    assert report["fns_checked"] == report["fns_eligible"] and not report["fns_failed"], report
    local = []
    for error in data.get("errors", []):
        path = Path(error["file"])
        if not path.is_absolute():
            path = ROOT / path
        if path.resolve() == source_path.resolve():
            local.append((error["code"], error["line"]))
    return tuple(sorted(local))


def replacements():
    update = """import std/str
struct Table: pool str.Buf
Table.close() uses alloc: pool.close()
replace(t *Table,flag bool) uses alloc:
 staged=Table{}
 if flag { t.close(); *t=staged }
read(flag bool) uint uses alloc:
 t=Table{}
 replace(&t,flag)
 t.pool.len
"""
    yield "replaced", update, ()
    passed = update.replace("flag bool) uses alloc:\n staged=Table{}", "flag bool,staged Table) uses alloc:").replace("replace(&t,flag)", "replace(&t,flag,Table{})")
    yield "passed_owner", passed, ()
    matched = update.split("replace(", 1)[0] + """enum Stage: Full(Table), Empty
replace(t *Table,staged Stage) uses alloc:
 match staged:
  .Full(staged) { t.close(); *t=staged }
  .Empty: return
read() uint uses alloc:
 t=Table{}
 replace(&t,Stage.Full(Table{}))
 t.pool.len
"""
    yield "matched_owner", matched, ()
    yield "replaced_view", update.replace(" replace(&t", " v=t.pool.as_str()\n replace(&t").replace(" t.pool.len", " v.len"), (("E130", 11),)
    partial = update.replace("if flag { t.close(); *t=staged }", "t.close(); if flag: *t=staged")
    yield "conditional_write", partial, (("E123", 10),)
    other = update.replace("read(flag", " if !flag: t.close()\nread(flag")
    yield "independent_close", other, (("E123", 10), ("E123", 11))
    drop = """import std/str
replace(flag bool,dst *str.Buf) !bad uses alloc:
 if flag: fail bad
 next=str.buf_from("new")
 drop_val(dst)
 *dst=next
read(flag bool) uint uses alloc:
 b=str.buf_from("old")
 replace(flag,&b) !bad: return b.len
 b.len
"""
    yield "drop_replaced", drop, ()
    after = drop.replace(" if flag: fail bad\n", "").replace(" *dst=next", " if flag: fail bad\n *dst=next")
    yield "drop_early_exit", after, (("E123", 9), ("E123", 10))
    yield "prior_exit", """import std/str
struct Table: pool str.Buf
Table.close() uses alloc: pool.close()
struct Pair: x,y Table
replace(t,u *Table,flag bool) uses alloc:
 staged=Table{}
 if flag { t.close(); return }
 t.close()
 *t=staged
read(flag bool) uint uses alloc:
 t=Table{}
 u=Table{}
 replace(&t,&u,flag)
 t.pool.len
""", (("E123", 13), ("E123", 14))
    yield "payload_direct", """import std/str
struct Row: pool str.Buf, text str
Row.close() uses alloc: pool.close()
enum Item: Full(Row), Empty
replace(t *Row,src Row) uses alloc:
 t.close(); *t=src
read() uint uses alloc:
 b=str.buf_from("hello")
 r=Row{}
 replace(&r,Row{text=b.as_str()})
 b.push("x")
 r.text[0] as uint
""", (("E123", 12), ("E130", 12))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_close_", dir=ROOT / "target") as directory:
        for name, source, expected in cases():
            source_path = Path(directory) / f"{name}.qq"
            source_path.write_text(source)
            reports = tuple(check(binary, source_path) for binary in binaries)
            assert reports == (expected, expected), (name, reports, expected)
            total += len(EXPECTED_LINES) if name == "levels" else 1
    print(f"Pointer close projections {total}/{total} paired cases passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
