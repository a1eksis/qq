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
relay(x uint) uint: helper.leaf(x)
apply(f fn(uint) uint) uint: f(1)
identity<T>(x T) T: x
test "same": assert(false)
test "same": assert(relay(identity(3))==4)
test "known": assert(helper.leaf(1)==2)
test "callback": assert(apply(leaf)==3)
test "local": assert(leaf(1)==3)
""")

    def selected(name, *args, status=0):
        p = subprocess.run([qq, "test", "--json", "-t", "interp", "--affected", name, *args, app.name],
                           cwd=wd, capture_output=True, env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=10)
        assert p.returncode == status, (name, p)
        obj = json.loads(p.stdout)
        assert obj["failed"] == status and len(obj.get("cases", [])) == obj["total"], obj
        return [c["name"] for c in obj.get("cases", [])]

    assert selected("helper.leaf") == ["same", "known", "callback"]
    assert selected("app.leaf") == ["callback", "local"]
    assert selected("identity") == ["same", "callback"]
    assert selected("helper.leaf", "-k", "known") == ["known"]
    for name in ("leaf", "missing"):
        assert selected(name, status=1) == ["<affected>"]

    app.write_text("""seed() uint: 7
mut N=seed()
test "read": assert(N==7)
test "unrelated": assert(true)
""")
    assert selected("seed") == ["read", "unrelated"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as tmp:
        check(parser.parse_args().qq.resolve(), Path(tmp))
    print("affected test selection passed")
