#!/usr/bin/env python3
"""Check that const validation preserves writes, exports and loan diagnostics."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .safety_cfg_cutover import ROOT, check_report
else:
    from safety_cfg_cutover import ROOT, check_report


def cell_cases():
    wrapper = """import std/cell
struct Wrap: n cell.Cell<uint>, k uint
Wrap.inc(): n.set(n.get()+1)
Wrap.outer(): inc()
Wrap.exchange(other const *cell.Cell<uint>): n.swap(other)
Wrap.plain(): k++
Wrap.mix() { inc(); k++ }
Wrap.rebind(): n=cell.new(1 as uint)
check(x const *Wrap, y const *cell.Cell<uint>):
"""
    yield "shared", wrapper + " x.inc()\n x.outer()\n x.exchange(y)\n _=y.replace(2)\n", []
    yield "mixed", wrapper + " x.inc()\n x.plain()\n x.mix()\n x.outer()\n x.rebind()\n", [("E114", line, 2) for line in (11, 12, 14)]
    yield "lookalike", """struct Cell<T>: n T
Cell<T>.set(v T): n=v
Cell<T>.replace(v T) T { old=n; n=v; old }
Cell<T>.swap(y *Cell<T>) { t=n; n=y.n; y.n=t }
check(x const *Cell<uint>, y *Cell<uint>):
 x.set(2)
 _=x.replace(3)
 x.swap(y)
""", [("E114", 6, 2), ("E114", 7, 4), ("E114", 8, 2)]
    yield "owning", """import std/cell
struct Item: n uint
Item.close(): n=0
check(p const *cell.Cell<Item>):
 p.set(Item{1})
 use old=p.replace(Item{2})
 _=old.n
""", []

    handles = """import std/cell
struct Box: item cell.Cell<uint>
consume(b Box): _=b
check():
 b=Box{cell.new<uint>(1)}
 d=cell.new<uint>(2)
 p=&b.item
 q=&b.item
 r=&d
 d.swap(p)
 p.swap(p)
 _=p.replace(3)
 q.set(4)
"""
    yield "projected", handles + " _=q.get()\n _=r.get()\n", []
    yield "moved_box", handles + " consume(b)\n _=r.get()\n _=q.get()\n", [("E130", 16, 4)]
    yield "moved_other", handles + " _=cell.into_inner(d)\n _=q.get()\n _=r.get()\n", [("E130", 16, 4)]
    yield "same_name", """struct Cell<T>: n T
Cell<T>.swap(y *Cell<T>) { t=n; n=y.n; y.n=t }
check():
 x=Cell<uint>{1}
 x.swap(&x)
""", [("E132", 5, 2)]


def copy_cases():
    yield "index_pointer", """struct Pool: data byte[1]
Pool.bytes() *byte uses mem: data.ptr
Pool.close(): data[0]=0
letter(out *Pool) str uses mem:
 p=out.bytes()
 p[0]='A'
 p[..1] as str
closed() uint uses mem:
 out=Pool{}
 s=letter(&out)
 out.close()
 s.len
escaped() str uses mem:
 a byte[1]
 p=a.ptr
 p[0]='A'
 p[..1] as str
""", [("E122", 13, 1), ("E130", 12, 2)]
    yield "index_owner", """import std/str
read() uint uses alloc mem:
 a=str.buf_from("a")
 b=str.buf_from("b")
 p=a.ptr
 p[0]='A'
 s=p[..1] as str
 b.clear()
 _=s.len
 a.clear()
 s.len
""", [("E130", 11, 2)]

    upload = """struct Row: n uint
struct Rec: n Row
struct List: items []Rec
List.read() []Rec: items
struct Ctx: buffer uint
Ctx.submit(data []Rec):
 trust { memcpy(buffer as *byte,data.ptr as const *byte,data.len*Rec.size) }
Ctx.draw(list const *List): submit(list.read())
"""
    yield "record_copy", upload, []
    yield "fixed_width", upload.replace("Rec.size", "8"), []
    yield "wrong_width", upload.replace("Rec.size", "16"), [("E114", 8, 36)]
    yield "view_element", upload.replace("n Row", "n *uint"), [("E114", 8, 36)]
    other = upload.replace("data.len", "other.len").replace("buffer uint", "buffer uint, other []Rec")
    yield "wrong_slice", other, [("E114", 8, 36)]
    for name, write in (("export", "saved=data"), ("mutate", "data[0].n.n=42")):
        body = upload.replace("buffer uint", "buffer uint, saved []Rec")
        yield name, body.replace(" trust", " " + write + "\n trust"), [("E114", 9, 36)]
    arena = """struct Pool: slots Vec<*byte>
Pool.bytes(n uint) *byte uses alloc:
 trust arena:
  p = alloc(n)
  slots.push(p)
  slots[slots.len-1]
Pool.dup(s str) str uses alloc:
 p=bytes(s.len)
 trust:
  memcpy(p,s.ptr,s.len)
  p[..s.len] as str
f(out *Pool) str uses alloc:
 b byte[2]=[65,66]
 out.dup(b as str)
"""
    yield "arena_payload", arena, []
    retained = arena.replace("slots Vec<*byte>", "slots Vec<*byte>, saved str").replace(
        " p=bytes(s.len)", " saved=s\n p=bytes(s.len)")
    yield "arena_saved_source", retained, [("E122", 15, 2)]
    yield "arena_returns_input", arena.replace("p[..s.len] as str", "s"), [("E122", 12, 1), ("E122", 14, 2)]
    for name, write in (("store", "store((out as uint + n) as *str,s)"),
                        ("copy", "memcpy((out as uint + n) as *byte,&s as const *byte,str.size)")):
        yield "address_" + name, f"""write(out *str,s str,n uint) uses mem:
 {write}
run(out *str) uses mem:
 b byte[2]=[65,66]
 write(out,b as str,0)
""", [("E122", 5, 2)]
    yield "descriptor_bytes", """cp(dst *byte,src []byte) uses mem: memcpy(dst,src.ptr as const *byte,src.len)
copy(dst *str) uses mem:
 b byte[32]
 s=b[..]
 a byte[16]
 memcpy(a.ptr,&s as const *byte,16)
 cp(dst as *byte,a[..])
""", [("E122", 7, 2)]


def buffer_copies():
    copy = """import std/str
append(out *str.Buf,s str) uses alloc:
 if s.len==0 { src=0; _=src; return }
 out.reserve(s.len)
 trust:
  dst=out.ptr
  src=s.ptr as const *byte
  if s.len>1 { out.reserve(s.len); dst=out.ptr }
  memcpy(dst+out.len,src,s.len)
  out.len+=s.len
example() uses alloc:
 out=str.buf_new()
 inp=str.buf_from("xx")
 append(&out,inp.as_str())
 inp.close()
 assert(out.as_str()=="xx")
"""
    yield "buffer_bytes", copy, []
    live = copy.replace(" append(&out", " old=out.as_str()\n append(&out").replace(" inp.close()", " _=old.len\n inp.close()")
    yield "buffer_previous_view", live, [("E130", 16, 4)]
    retained = copy.replace("  out.len+=s.len", "  out.ptr=src as *byte\n  out.len=s.len")
    yield "buffer_retains_source", retained, [("E130", 17, 9)]


CHAN_SLOTS = """import std/sync
main() int uses alloc sync:
 q=sync.chan<uint>(1)
 if !q.send(7): return 1
 if (q.recv()??0)!=7: return 2
 0
"""


def validate(binary, path):
    result = subprocess.run([binary, "check", "--json", "--safety-cfg-cutover", path],
                            env=dict(os.environ, QQ_STD=str(ROOT / "std")), cwd=ROOT,
                            text=True, capture_output=True, timeout=30)
    data = json.loads(result.stdout)
    rows = check_report(data, result.returncode, require_solver_work=True)
    marker = data["safety_cfg_cutover"]
    if marker.get("summaries_converged") is not True:
        raise AssertionError((binary, path, marker))
    return sorted((row["file"], row["code"], row["line"], row["col"]) for row in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_const_", dir=ROOT / "target") as folder:
        paths = [(Path("std/cell.qq"), [])]
        for name, source, positions in (*cell_cases(), *copy_cases(), *buffer_copies()):
            path = Path(folder) / (name + ".qq")
            path.write_text(source)
            paths.append((path.relative_to(ROOT), positions))
        chan = Path(folder) / "chan_slots.qq"
        chan.write_text(CHAN_SLOTS)
        paths.append((chan.relative_to(ROOT), []))
        failures = 0
        for path, positions in paths:
            expected = [(str(path), *location) for location in positions]
            actual = [validate(binary, path) for binary in binaries]
            if path == chan.relative_to(ROOT):
                # The channel case scopes findings to its callers and std/sync.
                files = {str(path), "std/sync.qq"}
                actual = [[row for row in rows if row[0] in files] for rows in actual]
            if actual != [expected, expected]:
                failures += 1
                print("FAIL", path, expected, actual)
    print(f"Const cutover passed {len(paths) - failures}/{len(paths)} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
