#!/usr/bin/env python3
"""Check same-call descriptor table reads in both Safety CFG solvers."""
import argparse
from collections import Counter
import os
from pathlib import Path
import tempfile

from safety_cfg_parity import ROOT, compare, run
from test_scfg_cutover_gate import check


def cases():
    prefix = """import std/vec
f(s str) uses alloc:
 v=vec.new<str>()
 v.push("x")
"""
    descriptor = prefix.replace('"x"', 's')
    yield "external_slices", prefix + " v.push(s[..1])\n v.push(s[1..])\n", "pass"
    yield "external_loop", prefix + " for i..s.len: v.push(s[i..])\n v.push(s[..])\n", "pass"
    yield "same_table_after_external", prefix + " v.push(s[..1])\n v.push(v.as_slice()[0])\n", "alias"
    yield "literal", prefix + " v.push(v.as_slice()[0])\n", "alias"
    yield "descriptor", descriptor + " v.set(0,v.as_const_slice()[0])\n", "alias"
    yield "pointer", prefix + " p=&v\n v.push(p.as_slice()[0])\n", "alias"
    yield "subslice", prefix + " v.push(v.as_slice()[0][..1])\n", "alias"
    yield "const_subslice", descriptor + " v.push(v.as_const_slice()[0][..1])\n", "alias"
    yield "set_subslice", descriptor + " v.set(0,v.as_slice()[0][..1])\n", "alias"
    yield "array", prefix + " v.push([v.as_slice()[0]][0])\n", "alias"
    yield "branch", prefix + ' v.push(if s.len>0: v.as_slice()[0] else: "a")\n', "alias"
    record = """import std/vec
struct Out: name str, texts vec.Vec<str>, ids vec.Vec<uint>
"""
    for name, store, call in (("field", "out.name=part", "put(part,out)"),
                              ("vector", "out.texts.push(part)", "out.add(part)")):
        helper = ("put(s str,out *Out) uses alloc: out.ids.push(s.len)" if name == "field"
                  else "Out.add(s str) uses alloc: ids.push(s.len)")
        yield "retained_record_" + name, record + f"""{helper}
parse(raw str,out *Out,i uint) uses alloc:
 for j..2:
  part=raw[i..]
  if j==0: {store}
  else: {call}
""", "pass"
    for args, call in (("s str,out *Out", "s,out"), ("out *Out,s str", "out,s")):
        yield "stored_write_" + call[0], record + f"""put({args}) uses alloc: out.ids.push(s.len)
parse(s str,out *Out) uses alloc:
 out.name=s
 xs=out.ids.as_slice()
 put({call})
 _=xs.len
""", "write"
    siblings = record.replace("ids vec.", "ids,other vec.")
    for name, body, kind in (
        ("other", "out.other.push(s.len)", "sibling"),
        ("same", "out.ids.push(s.len)", "write"),
        ("deferred", "defer { out.ids.push(1) }\n out.other.push(s.len)", "write"),
    ):
        yield "named_record_" + name, siblings + f"""put(s str,out *Out) uses alloc:
 {body}
parse(s str,out *Out) uses alloc:
 out.name=s
 xs=out.ids.as_slice()
 put(out=out,s=s)
 _=xs.len
""", kind
    yield "retained_table_argument", record + """put(s str,out *Out) uses alloc: out.texts.push(s)
parse(s str,out *Out) uses alloc:
 out.texts.push(s)
 put(out.texts.as_slice()[0],out)
""", "alias"
    yield "retained_fields", """import std/vec
struct Out: ids vec.Vec<uint>, name str, texts vec.Vec<str>
parse(raw str,out *Out) uses alloc:
 for i..2:
  part=raw[..]
  out.ids.push(i)
  if i==0: out.name=part
  else: out.texts.push(part)
""", "pass"
    yield "retained_field_table", """import std/vec
struct Out: ids vec.Vec<uint>, name str, texts vec.Vec<str>
use_part(raw str,out *Out) uses alloc:
 out.name=raw[..]
 out.texts.push(raw[..])
 out.texts.push(out.texts.as_slice()[0])
""", "alias"
    yield "other_arm", prefix + """ w=vec.new<str>()
 w.push("y")
 v.push(if s.len>0: w.as_slice()[0] else: v.as_const_slice()[0])
""", "alias"
    yield "match", prefix + " v.push(match s.len>0 {true: v.as_slice()[0]; false: s})\n", "alias"
    yield "match_copy", prefix + ' v.push(match s.len>0 {true: { x=v.as_slice()[0]; x }; false: s})\n', "pass"
    # Both arms join with the same two pointer targets. Only one arm reads a table.
    for selected, other, kind in (("v", "w", "alias"), ("w", "v", "legacy_alias")):
        yield "branch_pointer_" + selected, prefix + f""" w=vec.new<str>()
 w.push("y")
 p=&v
 v.push(if s.len>0 {{ p=&{selected}; p.as_const_slice()[0] }} else {{ p=&{other}; s }})
""", kind
    yield "nested_branch", prefix + ' v.push(if s.len>0: (if s.len>1: v.as_slice()[0] else: "q") else: s)\n', "alias"
    yield "trust_tail", prefix + ' v.push(trust { if s.len>0: v.as_slice()[0] else: s })\n', "alias"
    fallible = prefix.replace("f(s str)", "recover(s str) str!empty { s.len>0 else empty; s }\nf(s str)")
    yield "catch_tail", fallible + " v.push(recover(s) !empty: v.as_const_slice()[0])\n", "alias"
    yield "catch_copy", fallible + " v.push(recover(s) !empty: { x=v.as_const_slice()[0]; x })\n", "pass"
    yield "argument", """import std/vec
append(s str,v *vec.Vec<str>) uses alloc: v.push(s)
f() uses alloc:
 v=vec.new<str>()
 v.push("x")
 append(v.as_const_slice()[0],&v)
""", "alias"
    row = """import std/vec
struct Row: text str, n uint
f(s str) uses alloc:
 v=vec.new<Row>()
 v.push(Row{"x",1})
"""
    yield "record", row + " v.push(v.as_slice()[0])\n", "alias"
    yield "field", row + " v.push(Row{v.as_slice()[0].text,0})\n", "alias"
    yield "field_subslice", row.replace('"x"', 's') + " v.push(Row{v.as_slice()[0].text[..1],0})\n", "alias"
    yield "scalar_field", row + " v.push(Row{s,v.as_slice()[0].n})\n", "pass"
    yield "condition", prefix + ' v.push(if v.as_slice()[0].len>0: s else: "a")\n', "pass"
    yield "bound", prefix + " v.push(s[..v.as_slice()[0].len])\n", "pass"
    yield "branch_copy", prefix + ' v.push(if s.len>0 { x=v.as_slice()[0]; x } else { "a" })\n', "pass"
    # The legacy checker still reports E132 for the named copy. Its table read has finished.
    yield "copied", prefix + " x=v.as_slice()[0]\n v.push(x[..1])\n", "legacy_alias"
    incoming = """import std/vec
emit(s str,out *vec.Vec<str>) uses alloc:
"""
    rows = """import std/vec
struct Row: key str, value str
emit(key,value str,out *vec.Vec<Row>) uses alloc:
"""
    push = "out.push(Row{key[..] value})"
    yield "incoming_rows", rows + f" for i..2: {push}\n", "pass"
    yield "incoming_table_read", rows + f" {push}\n out.push(Row{{out.as_slice()[0].key value}})\n", "alias"
    yield "incoming_table_write", rows + f" {push}\n saved=out.as_slice()\n {push}\n _=saved.len\n", "write"
    copied = rows + f" {push}\n p=out\n"
    yield "incoming_copy_read", copied + " out.push(Row{p.as_slice()[0].key value})\n", "alias"
    yield "incoming_copy_write", copied + f" saved=p.as_slice()\n {push}\n _=saved.len\n", "write"
    slots = rows.replace("out *", "out,other *") + f" {push}\n"
    yield "incoming_rebind", slots + " p=out\n out=other\n _=p.len\n", "pass"
    yield "incoming_forwarded", """import std/vec
collect(entry str,roots *vec.Vec<str>) uses alloc: roots.push(entry)
append(roots *vec.Vec<str>,entry str) uses alloc:
 roots.push(entry)
 collect(entry,roots)
""", "pass"
    yield "incoming_overlap", """import std/vec
pair(a,b *vec.Vec<str>) uses alloc:
 a.push("x")
 b.push("y")
emit(roots *vec.Vec<str>,entry str) uses alloc:
 roots.push(entry)
 p=roots
 pair(p,roots)
""", "alias"
    yield "incoming_swap", slots + " out,other=(other,out)\n _=other.len\n", "pass"
    kept = "import std/str\n" + rows + f" {push}\n"
    yield "incoming_element_lifetime", kept + """read() uses alloc:
 b=str.buf_from("key")
 out=vec.new<Row>()
 emit(b.as_str(),"v",&out)
 b.close()
 _=out.get(0).key
""", "write"
    pair = incoming.replace("emit(s str", "emit(key,value str") + " out.push(key)\n out.push(value)\n"
    for elem, helper, first, second in (
        ("str", pair, "out.get(0)", "out.get(1)"),
        ("Row", rows + " out.push(Row{key value})\n", "out.get(0).key", "out.get(0).value"),
    ):
        inputs = "import std/str\n" + helper + f"""read() uses alloc:
 a=str.buf_from("a")
 b=str.buf_from("b")
 out=vec.new<{elem}>()
 emit(a.as_str(),b.as_str(),&out)
"""
        yield "independent_inputs_" + elem, inputs + " b.clear()\n _=a.len\n", "pass"
        yield "retained_first_" + elem, inputs + f" a.clear()\n _={first}.len\n", "write"
        yield "retained_second_" + elem, inputs + f" b.clear()\n _={second}.len\n", "write"
    yield "pointer_input", incoming + " out.push(s)\n" * 3, "pass"
    yield "pointer_copy", incoming + " p=out\n for i..2: p.push(s)\n", "pass"
    yield "pointer_watch", """import std/vec
append(s str,a,b *vec.Vec<str>,flag bool) uint uses alloc:
 watch=&s
 p=if flag: a else: b
 for i..2: p.push(s)
 (*watch).len
""", "pass"
    yield "retained", prefix + """ x=v.as_slice()
 v.push(v.as_slice()[0])
 _=x.len
""", "stale"
    yield "retained_table", incoming + """ out.push(s)
 x=out.as_slice()
 out.push(out.as_slice()[0])
 _=x.len
""", "stale"
    rebound = prefix + """ w=vec.new<str>()
 w.push("y")
 p=&v
 p=&w
"""
    yield "rebound", rebound + " v.push(p.as_const_slice()[0])\n", "pass"
    yield "rebound_subslice", rebound + " v.push(p.as_const_slice()[0][..1])\n", "pass"
    yield "separate", prefix + " w=vec.new<str>()\n w.push(v.as_slice()[0])\n", "pass"
    yield "read_only", """import std/vec
read(a,b str): _=a.len+b.len
f() uses alloc:
 v=vec.new<str>()
 v.push("x")
 read(v.as_slice()[0],v.as_slice()[0])
 v.push("y")
""", "pass"
    # The call stores into a possible table after the two pointer alternatives join.
    joined = """import std/vec
struct Pair: first str, second str
put(s,t str,v *vec.Vec<Pair>) uses alloc: v.push(Pair{s t})
read(which bool) uses alloc:
 a byte[4]
 b byte[4]
 x=vec.new<Pair>()
 y=vec.new<Pair>()
 p=if which: &x else: &y
 put(a as str,b as str,p)
"""
    yield "joined_live", joined + " _=p.get(0).first.len\n", "pass"
    yield "joined_first", joined + " a[0]=3\n _=p.get(0).first.len\n", "write"
    yield "joined_copy", joined + " item=p.get(0)\n b[0]=3\n _=item.second.len\n", "write"
    yield "joined_slice", joined + " saved=p.as_const_slice()\n a[0]=3\n _=saved[0].first.len\n", "write"
    yield "joined_rebound", joined + """ z=vec.from([Pair{"x" "y"}])
 p=&z
 a[0]=3
 _=p.get(0).first.len
""", "pass"
    filled = """import std/str
import std/vec
struct Data: first,second vec.Vec<str>
read(d *Data,b *str.Buf,flag bool) uses alloc:
 d.first.push(b.as_str())
"""
    reset = " d.first.clear()\n b.clear()\n"
    read = " _=d.first.get(0).len\n"
    yield "cleared_field", filled + reset + ' d.first.push("new")\n' + read, "pass"
    # These stored views outlive their buffer even though the ordinary checker accepts them.
    yield "cleared_sibling", filled + reset.replace("first", "second") + read, "stored"
    yield "cleared_branch", filled + " if flag:" + reset + read, "stored"
    saved = filled + " old=d.first.get(0)\n"
    yield "cleared_saved_view", saved + reset + " _=old.len\n", "write"
    # Do not instantiate Vec<Entry>.close elsewhere in these cases.
    slot = """import std/vec
struct Entry: n uint
read(v *vec.Vec<Entry>):
"""
    for name, access, mutation in (
        ("pop", "v.ref(0)", "_=v.pop()"),
        ("clear", "v.ref_mut(0)", "v.clear()"),
        ("truncate", "&v[0]", "v.truncate(0)"),
    ):
        yield "removed_slot_" + name, slot + f" p={access}\n {mutation}\n _=p.n\n", "write"
    yield "copied_slot", slot + " n=v.ref(0).n\n _=v.pop()\n _=n\n", "pass"
    yield "generic_close", """struct Entry: n uint
struct Bag: ptr *Entry, len uint
Bag.item() const *Entry: ptr
Bag.shrink(): len--
Bag.close<T>(): _=len
read(v *Bag):
 p=v.item()
 v.shrink()
 _=p.n
""", "write"
    yield "scalar", """import std/vec
f() uses alloc:
 v=vec.new<uint>()
 v.push(1)
 v.push(v.as_slice()[0])
""", "pass"
    fields = """import std/vec
struct Data: a,b vec.Vec<uint>
use_both(x,y []uint) uint: x.len+y.len
"""
    yield "copied_fields", fields + "f(p *Data) uint:\n d=p\n use_both(d.a.as_slice(),d.b.as_slice())\n", "pass"
    yield "copied_same", fields + "f(p *Data) uint:\n d=p\n use_both(d.a.as_slice(),d.a.as_slice())\n", "alias"
    yield "optional_fields", fields + "f(p ?*Data) uint: if d=p: use_both(d.a.as_slice(),d.b.as_slice()) else: 0\n", "pass"
    yield "parameter_index_copy", """import std/vec
f(p *vec.Vec<str>) uses alloc:
 p.push(p.as_slice()[0])
""", "alias"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    total = failures = 0
    with tempfile.TemporaryDirectory(prefix="scfg_index_", dir=ROOT / "target") as folder:
        for name, source, kind in cases():
            total += 1
            path = Path(folder) / f"{name}.qq"
            path.write_text(source)
            last = len(source.splitlines())
            expected = Counter()
            if kind in ("alias", "stale"):
                expected["E132", last - int(kind == "stale"), 2] += 1
            if kind in ("stale", "write", "stored"):
                expected["E130", last, 4] += 1
            try:
                reports = [run(b, path.relative_to(ROOT), kind in ("pass", "stored"))[0] for b in binaries]
                compare(*reports)
                assert reports[0]["fns_solved"] and not reports[0]["fns_widened"], reports[0]
                shadow = Counter((r["code"], r["primary"]["line"], r["primary"]["col"])
                                 for r in reports[0]["findings"])
                first, second = (check(b, path) for b in binaries)
                assert first == second, "cutover diagnostics differ"
                assert shadow == first[0] == expected, (shadow, first[0], expected)
            except (AssertionError, ValueError) as error:
                print("FAIL", name, error)
                failures += 1
    print(f"Vector table reads {total - failures}/{total} paired cases passed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
