#!/usr/bin/env python3
"""Check that symbol selection uses function identity and retains unresolved callers."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, wd):
    (wd / "helper.qq").write_text('leaf(x uint) uint: x+1\ntest "peer": assert(false)\n')
    app = wd / "app.qq"
    app.write_text("""import helper
leaf(x uint) uint: x+2
struct Handler: cb fn(uint) uint
struct Panel: h Handler
route(x uint) uint { p=Panel{Handler{helper.leaf}}; p.h.cb(x) }
relay(x uint) uint:
 cb=helper.leaf
 d=cb
 h=Handler{d}
 f=h.cb
 f(x)
apply(f fn(uint) uint) uint: f(1)
identity<T>(x T) T: x
test "same": assert(false)
test "same": assert(relay(identity(3))==4)
test "known":
 cb=move || { identity(1) }
 assert(route(1)==2)
test "callback": assert(apply(leaf)==3)
test "local": assert(leaf(1)==3)
""")

    def selected(name, *args, status=0, source=app.name):
        p = subprocess.run([qq, "test", "--json", "-t", "interp", "--affected", name, *args, app.name],
                           cwd=wd, capture_output=True, env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=10)
        assert p.returncode == status, (name, p)
        obj = json.loads(p.stdout)
        assert obj["failed"] == status and len(obj.get("cases", [])) == obj["total"], obj
        sources = {source} if isinstance(source, str) else set(source)
        assert all(Path(c["file"]).name in sources for c in obj.get("cases", [])), obj
        return [c["name"] for c in obj.get("cases", [])]

    assert selected("helper.leaf") == ["same", "known", "callback"]
    assert selected("app.leaf") == ["callback", "local"]
    assert selected("identity") == ["same", "known", "callback"]
    assert selected("helper.leaf", "-k", "o") == ["known"]  # -k alone would also select "local".
    assert selected("leaf", status=1) == ["<affected>"]
    assert selected("missing", "-k", "no-match", status=1) == ["<affected>"]

    # No root tests. Follow the imported caller, leaving helper's unrelated failing test out.
    (wd / "via.qq").write_text('import helper\nrelay() uint: helper.leaf(0)\n'
                               'boot() uint: 7\nmut N=boot()\ntest "imported": assert(relay()==1)\n')
    app.write_text("import via\nmain() uint: via.relay()\n")
    assert selected("helper.leaf", source="via.qq") == ["imported"]
    assert selected("via.boot", source="via.qq") == ["imported"]

    # Static initializer dependencies retain that module's tests and every root test.
    # An unresolved callback may affect startup too, without selecting unrelated imported tests.
    with (wd / "via.qq").open("a") as via:
        via.write('apply(f fn(uint) uint) uint: f(0)\nmut M=apply(helper.leaf)\n'
                  'test "initializer": assert(N==7&&M==1)\n')
    app.write_text('import via\nuntouched() uint: 9\ntest "root": assert(true)\n')
    for name in ("via.boot", "helper.leaf"):
        assert selected(name, source=("app.qq", "via.qq")) == ["root", "imported", "initializer"]
    assert selected("untouched") == ["root"]
    assert selected("via.boot", "-k", "initializer", source="via.qq") == ["initializer"]

    app.write_text("""import std/vec
seed() uint: 7
mut N=seed()
mut visits=0
test "read":
 assert(N==7)
 visits++
 v=vec.with_cap<byte>(65536)
 v.push(3)
 v.grow_zeros(65537)
 assert(v[0]==3&&v[65536]==0&&v[65537..].len==0)
test "unrelated": assert(visits==0)
""")
    assert selected("seed") == ["read", "unrelated"]

    # Import aliases stay useful when two modules share a basename.
    (wd / "alt").mkdir()
    (wd / "alt/helper.qq").write_text("leaf(x uint) uint: x+2\nstruct P: n uint\nP.read() uint: n\n")
    app.write_text("""import helper as left
import alt/helper as right
apply(f Fn(uint) uint) uint: (|| f(1))()
test "first": assert(left.leaf(1)==2)
test "second": assert(apply(|x| right.leaf(x))==3)
test "capture": assert(apply(|x| x)==1)
test "method" { p=right.P{5}; assert(p.read()==5) }
""")
    assert selected("left.leaf") == selected("helper.leaf") == ["first"]
    assert selected("right.leaf") == ["second", "capture"]
    assert selected("right.P.read") == ["method"]
    (wd / "peer.qq").write_text("import helper as right\nread() uint: right.leaf(0)\n")
    p = subprocess.run([qq, "impact", "right.leaf", "--json", app.name, "peer.qq"], cwd=wd,
                       capture_output=True, env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=10)
    assert p.returncode == 1 and "ambiguous" in json.loads(p.stdout)["err"], p


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as tmp:
        check(parser.parse_args().qq.resolve(), Path(tmp))
    print("affected test selection passed")
