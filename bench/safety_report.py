#!/usr/bin/env python3
"""Cross-check safety summaries against standalone checks, audit, verify and live edits."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from query_session import ROOT, same, session

UNRESOLVED = ("root_unresolved_obligations", "std_unresolved_obligations", "dependency_unresolved_obligations")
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
readp(p *uint) uint uses mem state:
 G=load(p)
 G
count(p *uint) uint uses state: trust {readp(p)}
value(p *uint) uint: trust arena {load(p)}
raw(p *uint,n uint) uint uses mem:
 t=n as *uint
 q=p+1
 q++
 q-=1
 q[0]+t[1]
"""


def check(qq, seed, cwd, *, seed_checks_only=False):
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
        if seed and not seed_checks_only:
            old = run("safety", "--json", exe=seed, code=code)
            # qqc delegates to bin/qq, which may predate all four source counters.
            fields = ("root_extern", *UNRESOLVED)
            assert old == data or old == {k: v for k, v in data.items() if k not in fields}, (old, data)
        if data.get("unchecked_operations") is None:
            assert code == 1 and data["errors"]
            if "unchecked_operations" in data:
                assert data["reachable_trust_count"] is None and data["reachable_extern_count"] is None, data
                assert all(data[k] is None for k in ("unresolved_obligations", *UNRESOLVED)), data
            return data
        audit = run("audit", "--summary", "--json")
        verify = run("verify", "--brief", "--json", code=code)
        for key in ("trust_arena", "uses_mem", "extern", "axioms"):
            assert data[key] == audit[key], (key, data, audit)
        assert data["unsafe_blocks"] == audit["trust"] + audit["trust_arena"]
        for key in ("proved", "disproved", "assumed"):
            assert data[key] == verify[key], (key, data, verify)
        assert data["unresolved_obligations"] == verify["unknown"]
        assert sum(data[k] for k in UNRESOLVED) == data["unresolved_obligations"], data
        parts = ("mem_calls", "raw_pointer_ops", "mem_casts")
        assert data["unchecked_operations"] == sum(data[k] for k in parts)
        assert data["possible_leaks"] == len(data.get("warnings", []))
        tsites = data["reachable_trust_sites"]
        rexts = data["reachable_externs"]
        assert data["reachable_trust_count"] == len(tsites), data
        assert data["reachable_extern_count"] == len(rexts), data
        assert tsites == sorted(tsites, key=lambda r: (r["file"], r["line"], r["fn"])), tsites
        assert rexts == sorted(rexts, key=lambda r: (r["file"], r["line"], r["symbol"], r["c_name"])), rexts
        for row in (*tsites, *rexts):
            assert "/Users/" not in row["file"] and "/tmp/" not in row["file"], row
        return data

    # Each parenthesized chain parses independently. Both the expression and
    # the nested statements cross the walkers' recursion budget.
    expr = "(trust { first() })"
    for _ in range(3):
        expr = "(" + expr + " + 1.0" * 200 + ")"
    nested = "if true { " * 130 + "_=leaf()" + " }" * 130
    d = report('extern "c_first" first() f64\nextern "c_second" second() f64\nextern "c_unused" unused() f64\n'
               f'deep() f64: {expr}\nleaf() f64: trust {{ second() }}\ndead() f64: trust {{ unused() }}\n'
               f'main():\n _=deep()\n {nested}\n')
    assert (d["unsafe_blocks"], d["reachable_trust_count"], d["reachable_extern_count"], d["root_extern"]) == (3, 2, 2, 3), d
    sites = run("audit", "--json")["items"]
    assert [site["name"] for site in sites if site["kind"] == "trust"] == ["deep", "leaf", "dead"], sites

    # The first inference pass sees an unresolved return type at both casts.
    d = report("f() int: (value() as int) + int(value())\nvalue(): 7\n")
    assert d["ok"] and d["mem_casts"] == d["unchecked_operations"] == 0, d
    d = report("""import std/par
recv(o *par.OneShot<uint>) ?uint uses sync panic: o.recv()
try_recv(o *par.OneShot<uint>) ?uint uses sync panic: o.try_recv()
""")
    fns = {row["fn"] for row in d["reachable_trust_sites"]}
    assert d["root_uses_mem"] == 0, d
    assert "mem.Uninit.take_live" not in fns, d
    assert "par.OneShot.recv" not in fns and "par.OneShot.try_recv" not in fns, d
    d = report("""import std/par
take(s *par.Shared<uint>) ?uint uses alloc sync: s.take_last()
close(s *par.Shared<uint>) uses alloc sync: s.close()
take_lock(s *par.SharedLock<uint>) ?uint uses alloc sync: s.take_last()
close_lock(s *par.SharedLock<uint>) uses alloc sync: s.close()
""")
    assert d["root_uses_mem"] == 0, d
    assert "mem.Uninit.take_live" not in {row["fn"] for row in d["reachable_trust_sites"]}, d
    d = report(MEM)
    assert (d["unsafe_blocks"], d["trust_arena"], d["uses_mem"], d["uses_state"]) == (2, 1, 2, 2)
    assert (d["root_unsafe_blocks"], d["root_uses_mem"], d["root_uses_state"]) == (2, 2, 2), d
    assert (d["mem_calls"], d["raw_pointer_ops"], d["mem_casts"], d["global_accesses"]) == (3, 5, 1, 2), d
    # Packed addresses and a cast on the same expression count independently.
    d = report("""packed struct Row: pad byte, items uint[2], link *uint
Row.first() *byte uses mem: (&items[0]) as *byte
follow(r *Row) *uint: &*r.link
""")
    assert (d["raw_pointer_ops"], d["mem_casts"], d["unchecked_operations"]) == (1, 1, 2), d
    d = report("mut counter uint=0\nbump() uint uses state { counter+=1; counter }\n")
    assert d["ok"] and (d["unsafe_blocks"], d["uses_mem"], d["root_uses_mem"], d["unchecked_operations"]) == (0, 0, 0, 0), d
    assert (d["uses_state"], d["root_uses_state"], d["global_accesses"]) == (1, 1, 2), d
    d = report("get<T>(p *T) T: trust {load(p)}\nf(p *uint,b *byte) uint: get<uint>(p)+(get<byte>(b) as uint)\n")
    assert d["unsafe_blocks"] == 1 and d["root_unsafe_blocks"] == 1 and d["root_uses_mem"] == 0 and d["mem_calls"] == 2, d
    site, = d["reachable_trust_sites"]
    assert (site["fn"], site["trust_blocks"]) == ("main.get", 1), d
    # Library roots include uninstantiated exports and pkg entry points, never private receivers or dead tests.
    library = """extern "kept" used() uint
extern "dead" unused() uint
_call() uint uses mem: used()
_dead() uint uses mem: unused()
_load<T>(p *T) T: trust {load(p)}
read<T>(p *T) T: _load(p)
pkg entry(p *uint) uint: trust {load(p)}
struct Box<T>: x T
Box<T>.fetch() uint: trust {_call()}
struct _Hidden<T>: x T
_Hidden<T>.fetch() uint: trust {_dead()}
test "private": trust {_=unused()}
"""
    d = report(library)
    assert [(s["fn"], s["trust_blocks"], s["uses_mem"]) for s in d["reachable_trust_sites"]] == [
        ("main._call", 0, True), ("main._load", 1, False), ("main.entry", 1, False), ("main.Box.fetch", 1, False)
    ], d
    assert [x["c_name"] for x in d["reachable_externs"]] == ["kept"], d
    d = report(library + "main() uint: 0\n")
    assert d["reachable_trust_count"] == d["reachable_extern_count"] == 0, d
    # One specialization can fold away a source branch. Its library declaration still has both blocks.
    d = report("read<T>(p *T) uint:\n if T.size==0: return trust {0}\n trust {load(p); 1}\nf(p *uint) uint: read(p)\n")
    site, = d["reachable_trust_sites"]
    assert site["trust_blocks"] == d["root_unsafe_blocks"] == 2, d
    # Give a nested lambda one source site even when a specialization folds its branch away.
    for cond in ("==", ">"):
        d = report(f"calc<T>(x T) uint:\n if T.size{cond}0:\n  f Fn() uint=|| {{ trust {{2}} }}\n  return f()\n 0\ngo() uint: calc(1)\n")
        site, = d["reachable_trust_sites"]
        assert site["fn"].startswith("main.<lambda@3:") and site["trust_blocks"] == d["root_unsafe_blocks"] == 1, d
    # Follow a named value, selective import and qualified receiver while respecting a shadowing parameter.
    dep.write_text("run() uint: trust {1}\nextra<T>(p *T) T: trust {load(p)}\n"
                   "dead() uint: trust {2}\nstruct Cell<T>: p *T\nCell<T>.fetch() T: trust {load(p)}\n")
    src = ("import helper as h\nimport helper: extra,dead\n"
           "read<T>(c *h.Cell<T>,p *T,dead fn() uint) T:\n f=h.run\n _=f()+dead()\n _=extra(p)\n c.fetch()\n"
           'test "fallback": trust {_=0}\ntest "pure": assert(true)\n')
    d = report(src)
    assert [s["fn"] for s in d["reachable_trust_sites"]] == ["helper.run", "helper.extra", "helper.Cell.fetch"], d
    d = report(src.replace("read<T>", "_read<T>"))
    site, = d["reachable_trust_sites"]
    assert (site["fn"], site["uses_mem"]) == ("fallback", False), d
    dep.unlink()
    # F08: safe root code importing std/ reports 0 root TCB while preserving whole-program totals.
    d = report('import std/str\nf(s str) uint: str.parse_u64(s) !_: 0\n')
    assert d["ok"] and d["unsafe_blocks"] > 0 and d["root_unsafe_blocks"] == 0 and d["root_uses_mem"] == 0, d
    out, err = run("safety")
    assert not err and b"root_trust=0 root_mem=0" in out and b"reachable_trust=" in out and b"reachable_extern=0" in out, (out, err)
    # Transitive reachability: pure 0-trust program importing std/json and std/math reports 0 reachable trust/extern.
    d = report('import std/math\nimport std/json\nmain() uint:\n p=json.parser(" true")\n ok=p.parse_bool() ?? false\n math.clamp_u(if ok: 7 else: 0, 1, 10)\n')
    assert d["ok"] and d["unsafe_blocks"] > 0 and d["root_unsafe_blocks"] == 0, d
    assert d["reachable_trust_count"] == 0 and d["reachable_extern_count"] == 0, d
    assert d["reachable_trust_sites"] == [] and d["reachable_externs"] == [], d
    # Slot initialization and overwrite are checked even when the inner type has a destructor.
    d = report('import std/mem\nstruct H: x uint\nH.close(): x=0\nmain():\n u=mem.uninit<H>()\n u.write(H{1})\n u.write(H{2})\n')
    assert d["reachable_trust_count"] == 0, d
    # A drop-free cell setter through a shared reference needs no raw memory operations.
    d = report('import std/cell\nmain():\n c=cell.new(3 as uint)\n p const *cell.Cell<uint>=&c\n p.set(c.get()+2)\n assert(c.get()==5)\n')
    assert d["reachable_trust_count"] == 0, d
    # An internal append can keep indices across growth without borrowing a slice through reserve.
    d = report("import std/vec\ngrow(v *vec.Vec<uint>,lo,hi uint) uses alloc: v.extend_from_within(lo,hi)\n")
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert d["root_uses_mem"] == d["root_unsafe_blocks"] == 0, d
    assert "vec.Vec._grow" in sites and not ({"vec.Vec.extend_slice", "vec.Vec.push"} & sites), sites
    # Transitive reachability: std/vec lists ONLY reachable trust/mem functions, excluding dead std/vec functions.
    d = report('import std/vec\nmain() uses alloc:\n use v=vec.new<uint>()\n v.push(1)\n x=v.pop()??0\n assert(v.len==0&&x==1)\n')
    assert d["ok"] and d["root_unsafe_blocks"] == 0 and d["reachable_extern_count"] == 0, d
    v_fns = {r["fn"] for r in d["reachable_trust_sites"]}
    assert v_fns == {"vec.oom", "vec.Vec._grow", "vec.Vec._write_slot", "vec.Vec._take_slot",
                     "_core_unsafe.empty", "_core_unsafe.dispose"}, v_fns
    assert all(r["is_std"] and r["file"] == "std/" + r["fn"].split(".")[0] + ".qq"
               for r in d["reachable_trust_sites"]), d["reachable_trust_sites"]
    # A safe caller can sort through a callback without inheriting `mem` effects.
    d = report('import std/vec\nsort(v *vec.Vec<uint>):\n'
               ' v.sort_by(|a,b| if *a<*b: -1 elif *a>*b: 1 else: 0)\n'
               ' v.reverse()\n v.sort_by_key(|a| *a)\n v.sort_by_key(|a| (*a&1)==0)\n'
               'sort_str(v *vec.Vec<str>): v.sort_by_key(|a| *a)\n'
               'main() uses alloc:\n v=vec.new<uint>()\n for i..128: v.push(127-i)\n sort(&v)\n'
               ' s=vec.new<str>()\n s.push("z")\n s.push("a")\n sort_str(&s)\n')
    assert d["ok"] and d["root_unsafe_blocks"] == d["root_uses_mem"] == 0, d
    # Callback comparisons run outside the three slot permutations.
    sites = d["reachable_trust_sites"]
    assert all(r["is_std"] for r in sites), sites
    assert {(r["file"], r["fn"], r["trust_blocks"]) for r in sites} == {
        ("std/vec.qq", "vec.oom", 1),
        ("std/vec.qq", "vec.Vec._grow", 1),
        ("std/vec.qq", "vec.Vec._write_slot", 1),
        ("std/_core_unsafe.qq", "_core_unsafe.empty", 1),
        ("std/_core_unsafe.qq", "_core_unsafe.dispose", 1),
        ("std/_core_unsafe.qq", "_core_unsafe.swap_at", 1),
        ("std/_core_unsafe.qq", "_core_unsafe.rotate_right", 1),
        ("std/_core_unsafe.qq", "_core_unsafe.reverse", 1),
        ("std/_sort_core.qq", "_sort_core.cmp_str", 1),
        ("std/_bit_repr.qq", "_bit_repr.r_u32_le", 0),
        ("std/_bit_repr.qq", "_bit_repr.r_u64_le", 0),
    }, sites
    # Capacity checks share one package-private OOM trap across stdlib modules.
    d = report("""import std/vec
import std/str
import std/sync
import std/map
import std/owned_map
main() uses alloc sync panic:
 _=vec.with_cap<uint>(1)
 _=str.buf_with_cap(1)
 _=sync.chan<uint>(1)
 _=map.u64_with_cap(1)
 _=map.str_with_cap(1)
 _=map.with_cap<uint,uint>(1)
 _=owned_map.with_cap<uint>(1)
""")
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert "vec.oom" in sites and not ({"vec._oom", "str._oom", "sync._oom", "map_hash.oom"} & sites), sites
    assert d["root_uses_mem"] == 0, d
    # Only elements with a close method need the per-element drop helper.
    vector = """import std/vec
struct Drop: n uint
Drop.close(): n=0
main() uses alloc:
 v=vec.new<Drop>()
 v.push(Drop{1})
 v.close()
"""
    owning = {r["fn"] for r in report(vector)["reachable_trust_sites"]}
    plain = {r["fn"] for r in report(vector.replace("Drop.close(): n=0", ""))["reachable_trust_sites"]}
    assert {"_core_unsafe.empty", "_core_unsafe.dispose"} <= owning, owning
    assert not ({"vec.Vec.close", "vec.Vec._elem_ptr"} & owning), owning
    assert owning - plain == {"_core_unsafe._drop_at"}, (owning, plain)
    # Only the table lookup and the initialized key read need trust for scalar keys.
    d = report("import std/map\nhas(m *map.Map<uint,uint>) bool: m.has(7)\n")
    assert d["root_unsafe_blocks"] == d["root_uses_mem"] == 0, d
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert sites == {"map.Map._find", "mem.Uninit.as_const_ptr"}, sites
    # Empty map constructors and their cleanup use the same storage primitives.
    d = report('import std/map\nmain() uses alloc:\n'
               ' _=map.str_new_keyed(1,2)\n _=map.u64_new_fast()\n _=map.u64_new_keyed(1,2)\n'
               ' _=map.new_fast<uint,uint>()\n _=map.new_keyed<uint,uint>(1,2)\n')
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert sites == {"_core_unsafe.empty", "_core_unsafe.dispose"}, sites
    # Transitive reachability: std/sync lists ONLY reachable sync primitives, excluding dead channel/pool code.
    d = report('import std/sync\nmain() uses alloc sync:\n use m=sync.mutex()\n m.lock()\n m.unlock()\n')
    assert d["ok"] and d["root_unsafe_blocks"] == 0 and d["reachable_extern_count"] == 0, d
    s_fns = {r["fn"] for r in d["reachable_trust_sites"]}
    assert {"sync.mutex", "sync.Mutex.lock", "sync.Mutex.unlock", "sync.Mutex.close"} <= s_fns, s_fns
    assert not ({"sync.chan", "sync.pool_new", "sync.par_for"} & s_fns), s_fns
    # Reading a shared value does not touch the condition variable.
    d = report("import std/par\nview(s const *par.Shared<uint>,v *par.SharedLock<uint>) uint uses sync:\n"
               " value=v.get()\n g=v.lock()\n value+*g.as_mut()+*s.as_ref()\n")
    locks = {"sync.Mutex.lock", "sync.Mutex.unlock"}
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert sites == locks | {"par.LockGuard.close"}, sites
    # Writers wake existing waiters without allocating a condition variable.
    d = report("import std/par\nset(v *par.SharedLock<uint>) uses sync: v.set(7)\n")
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert sites == locks | {"sync.Cond.wake_all_if_live", "sync._aload"}, sites
    d = report("import std/par\njoin(j *par.Future<uint>) uint uses sync alloc: j.join()\n"
               "close(j *par.Future<uint>) uses sync alloc: j.close()\n")
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert d["root_unsafe_blocks"] == d["root_uses_mem"] == 0, d
    assert sites == {"sync.Thread.join", "_core_unsafe.empty", "_core_unsafe.dispose"}, sites
    # Public Shared/OneShot callers keep `mem` private while initialized values use the live helper.
    d = report('import std/par\nmain() uses alloc sync panic:\n'
               ' s=par.shared(1); _=s.take_last()\n t=par.shared(2); t.close()\n'
               ' u=par.shared_lock(3); _=u.take_last()\n v=par.shared_lock(4); v.close()\n'
               ' o=par.oneshot<uint>(); o.send(5); _=o.recv(); o.close()\n q=par.oneshot<uint>(); _=q.try_recv(); q.close()\n')
    sites = {r["fn"] for r in d["reachable_trust_sites"]}
    assert d["root_unsafe_blocks"] == d["root_uses_mem"] == 0, d
    assert {"par.Shared.take_last", "par.SharedLock.take_last"} <= sites, sites
    assert "mem.Uninit.take" not in sites, sites
    # Transitive reachability: two externs where only one is reachable from main lists ONLY the reachable extern.
    d = report('extern "c_used_sym" used_ext(x uint) uint\nextern "c_dead_sym" dead_ext(x uint) uint\n'
               'helper(x uint) uint uses mem: used_ext(x)\ndead_helper(x uint) uint uses mem: dead_ext(x)\n'
               'main() uint: trust { helper(1) }\n')
    assert d["ok"] and d["extern"] == 2 and d["reachable_extern_count"] == 1, d
    assert d["reachable_externs"] == [{"symbol": "main.used_ext", "c_name": "c_used_sym", "file": "main.qq", "line": 1}], d
    assert d["reachable_trust_sites"] == [
        {"fn": "main.helper", "file": "main.qq", "line": 3, "trust_blocks": 0, "trust_arena": 0, "uses_mem": True, "is_std": False},
        {"fn": "main.main", "file": "main.qq", "line": 5, "trust_blocks": 1, "trust_arena": 0, "uses_mem": False, "is_std": False},
    ], d["reachable_trust_sites"]
    out, err = run("safety")
    assert not err and b"reachable_trust=2 reachable_extern=1" in out, (out, err)
    # Absolute path invocation must not leak /tmp/ or /Users/ into reachable manifests.
    abs_r = subprocess.run([qq, "safety", "--json", str(main.resolve())], cwd=cwd, env=env, capture_output=True, timeout=15)
    assert abs_r.returncode == 0 and not abs_r.stderr, abs_r
    abs_d = json.loads(abs_r.stdout)
    assert abs_d["reachable_externs"] == d["reachable_externs"] and abs_d["reachable_trust_sites"] == d["reachable_trust_sites"], abs_d
    assert report("bad(): assert(false)\n", 1)["disproved"] == 1
    assert report("div(n uint) uint: 1/n\n")["unresolved_obligations"] == 1
    # Only a completed slice with the same offset on both sides has a known width.
    window = "at(s const []byte,i,j uint) byte:\n w=s[i..i+8]\n w[7]\n"
    assert report(window)["proved"] == 1
    assert report(window.replace("i+8", "j+8"))["unresolved_obligations"] == 1
    assert report(window.replace(" w[7]", " w=s[i..j]\n w[7]"))["unresolved_obligations"] == 1
    row = "sum(s const []byte,i,n uint) uint:\n w=s[i..i+n]\n a=0\n for x..n: a+=w[x] as uint\n a\n"
    assert report(row)["proved"] == 1
    assert report(row.replace("i+n", "n+i"))["proved"] == 1
    assert report(row.replace(" a=0", " n++\n a=0"))["unresolved_obligations"] == 1
    pairs = row.replace("x..n", "x..(1+n)/2")
    assert report(pairs)["proved"] == 2
    assert report(pairs.replace("x..", "x..="))["unresolved_obligations"] == 1
    stride = row.replace(" a=0", " m=(n+1)/2\n a=0").replace("x..n: a+=w[x]", "x..m:\n  j=2*x\n  a+=w[j]")
    assert report(stride)["proved"] == 2
    assert report(stride.replace("2*x", "3*x"))["unresolved_obligations"] == 1
    assert report(stride.replace("x..", "x..="))["unresolved_obligations"] == 1
    triples = stride.replace("(n+1)/2", "n/3").replace("2*x", "x*3").replace("w[j]", "w[j+2]")
    assert report(triples)["proved"] == 2
    assert report(triples.replace("n/3", "(n+1)/3"))["unresolved_obligations"] == 1
    # A nonempty rounded-up pair count implies a nonempty view, even with uint wrap.
    tail = "struct Size: n uint\ntail(s str,i uint,p Size) byte:\n w=s[i..i+p.n]\n m=(p.n+1)/2\n if m==0: return 0\n k=2*m-1\n k min=p.n-1\n w[k]\n"
    assert report(tail)["proved"] == 2
    assert report(tail.replace("p.n+1", "p.n+2"))["unresolved_obligations"] == 1
    assert report(tail.replace(" m=", " p.n++\n m=", 1))["unresolved_obligations"] == 1
    assert report("head(s str) byte:\n if (s.len+1)/2==0: return 0\n s[0]\n")["proved"] == 2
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
    # Follow private calls through a cycle and a locally supplied callback.
    # A trusted call, a user field and a forwarded callback must not explain
    # the unrelated cast in a generic function.
    main.write_text("""import std/str
import std/vec
struct Row: len uint
append(b *str.Buf):
 trust { _shrink(b) }
 _visit(b,2)
_visit(b *str.Buf,n uint):
 if n>0: _nested(b,n-1)
_nested(b *str.Buf,n uint):
 if n>0: _visit(b,n-1)
 trust { b.len=0 }
 b.len+=n
_shrink(b *str.Buf): b.len--
reset(v *vec.Vec<uint>):
 with v
 len=0
_run<F>(f F): _=f()
_work() uint { use v=str.buf_from("x"); _shrink(&v); 0 }
local() uses alloc: _run(move || { _work() })
unrelated<F>(r *Row,b *str.Buf,f F):
 trust { _visit(b,2) }
 r.len++
 _=0 as *uint
 _run(f)
forward(r *Row,b *str.Buf) uses alloc mem: unrelated(r,b,move || { _work() })
""")
    for exe in filter(None, (qq, seed)):
        errors = run("check", "--json", exe=exe, code=1)["errors"]
        assert all(e["code"] == "E105" and "fix" not in e for e in errors), errors
        grow, reset, shrink, other = errors
        assert grow["mutation"] == {"file": "main.qq", "line": 12, "col": 2}, grow
        assert ".push()" in grow["msg"] and ".truncate()" not in grow["msg"], grow
        assert reset["mutation"] == {"file": "main.qq", "line": 16, "col": 2} and ".clear()" in reset["msg"], reset
        assert shrink["mutation"] == {"file": "main.qq", "line": 13, "col": 22} and ".truncate()" in shrink["msg"], shrink
        assert "mutation" not in other and other["msg"].endswith(": mem"), other
        assert other["origin"] == {"file": "main.qq", "line": 23, "col": 4, "reason": "unsafe cast requires mem", "chain": ["unrelated"]}, other
        _, notes = run("check", exe=exe, code=1)
        assert notes.count(b"note:") == 4 and b"main.qq:12:2: note: protected length access" in notes, notes
        assert b"main.qq:23:4: note: unsafe cast requires mem" in notes, notes
    # E105 causal provenance (chain and leaf trigger) and best-effort cost/ownership.
    main.write_text('import std/json\n_advance(s str) uint:\n p=json.parser(s)\n p.pos=1\n p.pos\nmain() int:\n n=_advance("{}")\n if n==1: 0 else: 1\n')
    for exe in filter(None, (qq, seed)):
        err, = run("check", "--json", exe=exe, code=1)["errors"]
        assert err["code"] == "E105" and err["line"] == 6, err
        assert err["origin"] == {"file": "main.qq", "line": 4, "col": 2, "reason": "writing field 'pos' of protected std struct 'json.Parser' requires mem. Use a public method on the struct when it provides the needed operation", "chain": ["main", "_advance"]}, err
        _, notes = run("check", exe=exe, code=1)
        assert b"main.qq:4:2: note: writing field 'pos' of protected std struct 'json.Parser' requires mem. Use a public method on the struct when it provides the needed operation (via main -> _advance)" in notes, notes
        compact, cerr = run("check", "--compact", exe=exe, code=1)
        assert not cerr and b"main.qq:6:1 E105 function 'main' performs undeclared effect(s): mem (origin at 4:2)" in compact, (compact, cerr)
    cost_e105 = run("cost", "--json", code=1)
    assert not cost_e105["ok"] and cost_e105["errors"][0]["code"] == "E105", cost_e105
    cost_fns = {f["name"]: f for f in cost_e105["functions"]}
    assert "mem" in cost_fns["main._advance"]["inferred_effects"] and "mem" in cost_fns["main.main"]["inferred_effects"], cost_fns
    own_e105 = run("ownership", "main", "--full", "--json", code=0)
    assert own_e105["ok"] and own_e105["effect_errors"] == 1 and "mem" in own_e105["inferred_effects"], own_e105
    with session(qq, cwd, main.name) as query:
        assert same(query, "c", "cost", "cost --fn _advance", "ownership main --full") == own_e105
    # Nested std struct field method call points directly to the offending receiver method.
    main.write_text('import std/http\nmain() uses io alloc net:\n srv=http.serve_listen("127.0.0.1",0) !_: return\n _=srv.ln.set_nonblock(true) !_: return\n srv.close()\n')
    for exe in filter(None, (qq, seed)):
        err, = run("check", "--json", exe=exe, code=1)["errors"]
        assert err["code"] == "E105" and err["origin"] == {"file": "main.qq", "line": 4, "col": 4, "reason": "calling 'set_nonblock' on field 'ln' of protected std struct 'http.Server' requires mem. Use a public method on the struct when it provides the needed operation", "chain": ["main"]}, err
    # Follow aliases to the local whose storage escapes. A join has no unique declaration.
    d = report("""alias() str uses alloc:
 b=str.buf_from("hi")
 s=b.as_str()
 t=s
 t
choose(flag bool) str uses alloc:
 a=str.buf_from("x")
 b=str.buf_from("y")
 s=if flag: a.as_str() else: b.as_str()
 s
""", 1)
    for exe in filter(None, (qq, seed)):
        first, other = run("check", "--json", exe=exe, code=1)["errors"]
        assert first["code"] == other["code"] == "E122" and "return str.Buf" in first["msg"], first
        assert first["origin"] == d["errors"][0]["origin"] == {
            "file": "main.qq", "line": 2, "col": 2, "reason": "local 'b' declared here", "chain": []}, first
        assert "origin" not in other, other
        _, notes = run("check", exe=exe, code=1)
        assert notes.count(b"note:") == 1 and b"main.qq:2:2: note: local 'b' declared here" in notes, notes
        compact, _ = run("check", "--compact", exe=exe, code=1)
        assert compact.count(b"(origin at ") == 1 and b"(origin at 2:2)" in compact, compact
    # Follow a stored alias to its local, but do not pick a branch at a join.
    d = report("""store(out **uint,flag bool):
 x=1
 y=2
 link=&x
 *out=link
 *out=if flag: &x else: &y
""", 1)
    for exe in filter(None, (qq, seed)):
        first, other = run("check", "--json", exe=exe, code=1)["errors"]
        assert first["code"] == other["code"] == "E122" and first["line"] == 5, first
        assert first["origin"] == d["errors"][0]["origin"] == {
            "file": "main.qq", "line": 2, "col": 2, "reason": "local 'x' declared here", "chain": []}, first
        assert "origin" not in other, other
    # A loop-body local is introduced below the loop caret. An index has no second site.
    main.write_text("""body() uint:
 p ?*uint=none
 for i..3:
  y=i+1
  p=&y
  break
 if p as q: return *q
 0
index() uint:
 p ?const *uint=none
 for i..3: p=&i
 if p as q: return *q
 0
copy() uint:
 p ?uint=none
 for i..3: p=i
 p else return 0
""")
    for exe in filter(None, (qq, seed)):
        local, index = run("check", "--json", exe=exe, code=1)["errors"]
        assert [(d["code"], d["line"], d["col"]) for d in (local, index)] == [
            ("E122", 3, 2), ("E122", 11, 2)], (local, index)
        for row, name in ((local, "y"), (index, "i")):
            assert row["msg"] == (
                f"reference to loop-scoped variable '{name}' cannot escape loop "
                "(copy the value or keep the reference inside the loop)"
            ), row
        assert local["origin"] == {
            "file": "main.qq", "line": 4, "col": 3, "reason": "local 'y' declared here", "chain": []}, local
        assert "origin" not in index, index
    # Named arguments still use source order when a call can store through a parameter and in a global.
    d = report("""iface Sink: put(p *uint) uses state
save(s Sink,p *uint) uses state: s.put(p)
bad(s Sink) uses state:
 x=1
 save(p=&x,s=s)
""", 1)
    for exe in filter(None, (qq, seed)):
        err, = run("check", "--json", exe=exe, code=1)["errors"]
        assert err["code"] == "E122" and "in a global" in err["msg"], err
        assert err["origin"] == d["errors"][0]["origin"] == {
            "file": "main.qq", "line": 5, "col": 9, "reason": "argument 1 borrows local data", "chain": []}, err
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
    # An implicit branch cleanup has a declaration but no explicit write site.
    main.write_text("choose(flag bool) uint uses alloc:\n s=if flag:\n  buf=str.repeat(\"x\",1)\n"
                    "  buf.as_str()\n else: \"empty\"\n s.len\n")
    for exe in filter(None, (qq, seed)):
        err, = run("check", "--json", exe=exe, code=1)["errors"]
        assert (err["code"], err["line"], err["col"]) == ("E130", 4, 3), err
        assert err["msg"] == ("scope cleanup closes 'buf' before this view can be used "
                              "(keep the owner alive or make an owned copy)"), err
        assert "mutation" not in err and err["origin"] == {
            "file": "main.qq", "line": 3, "col": 3, "reason": "owner declared here", "chain": []}, err
        _, notes = run("check", exe=exe, code=1)
        assert b"main.qq:3:3: note: owner declared here" in notes, notes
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
    assert err["code"] == "E122" and "mutation" not in err and "binding" not in err, err
    # A moved buffer's view follows its new owner. Implicit cleanup has no write location.
    main.write_text('f() uses alloc:\n x=str.buf_new()\n y=str.buf_new()\n text=x.as_str()\n'
                    ' y=x\n x=str.buf_new()\n y.push("next")\n _=text.len\n' + main.read_text())
    for exe in filter(None, (qq, seed)):
        for flags in ((), ("--fix", "--dry-run")):
            out, notes = run("check", *flags, exe=exe, code=1)
            assert not out and notes.count(b"error[E130]") == 1 and notes.count(b"error[E122]") == 1, (out, notes)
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
        assert same(query, "safety", "s", "c", "safety")["unchecked_operations"] == 9
        assert not query("safety unknown")["ok"]
        # F08: dep TCB excluded from root_unsafe_blocks / root_uses_mem in standalone & qq serve.
        dep.write_text("raw(p *uint) uint uses mem: load(p)\nvalue(p *uint) uint: trust {raw(p)}\narena_v(p *uint) uint: trust arena {load(p)}\n")
        main.write_text("main(p *uint) uint: helper.value(p)+helper.arena_v(p)\n")
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (2, 1, 0, 0), d
        main.write_text("mine(p *uint) uint uses mem: load(p)\nmain(p *uint) uint: helper.value(p)+helper.arena_v(p)+trust {mine(p)}\n")
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (3, 2, 1, 1), d
        # Live edit toggling reachable externs in qq serve matches cold qq safety --json byte-for-byte.
        dep.write_text('extern "c_live" ext_a() uint\nextern "c_dead" ext_b() uint\nrun_a() uint: trust { ext_a() }\nrun_b() uint: trust { ext_b() }\n')
        main.write_text("main() uint: helper.run_a()\n")
        d = same(query, "safety")
        assert d["reachable_externs"] == [{"symbol": "helper.ext_a", "c_name": "c_live", "file": "helper.qq", "line": 1}], d
        main.write_text("main() uint: helper.run_b()\n")
        d = same(query, "safety")
        assert d["reachable_externs"] == [{"symbol": "helper.ext_b", "c_name": "c_dead", "file": "helper.qq", "line": 2}], d
        dep.write_text("raw(p *uint) uint uses mem: load(p)\nvalue(p *uint) uint: trust {raw(p)}\narena_v(p *uint) uint: trust arena {load(p)}\n")
        main.write_text("mine(p *uint) uint uses mem: load(p)\nmain(p *uint) uint: helper.value(p)+helper.arena_v(p)+trust {mine(p)}\n")
    with session(qq, cwd, main.name, dep.name) as query:
        d = same(query, "safety")
    assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"], d["root_extern"]) == (3, 2, 3, 2, 0), d
    (cwd / "qq.toml").write_text('entry = "main.qq"\n')
    with session(qq, cwd) as query:
        d = same(query, "safety")
        assert (d["unsafe_blocks"], d["uses_mem"], d["root_unsafe_blocks"], d["root_uses_mem"]) == (3, 2, 1, 1), d
    (cwd / "qq.toml").unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    parser.add_argument("--seed-checks-only", action="store_true",
                        help="run Stage 0 check diagnostics without forwarding safety to Selfhost")
    args = parser.parse_args()
    if args.seed_checks_only and not args.qqc:
        parser.error("--seed-checks-only requires --qqc")
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.qqc and args.qqc.resolve(), Path(tmp), seed_checks_only=args.seed_checks_only)
    print("safety report checks passed")
