#!/usr/bin/env python3
"""Check file-private record fields after name resolution in both compilers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
API = """struct Row: n,_value uint
struct Task: _run fn(uint) uint
struct Named: _0 uint
struct Box<T>: _item T
pkg struct Peer: n,_local uint
Row.read() uint: _value
Row._read() uint: _value
_hidden() uint: 1
Row.set(v uint): self._value=v
make() Row: Row{1,2}
get<T>(box Box<T>) T: box._item
invoke(t Task) uint: t._run(1)
pair() (Row,uint): (make(),2)
sum(t (uint,uint)) uint: t.0+t.1
"""

# Explicit assignments include positional slots. Omitted fields remain zero-initialized.
PRIVATE = (
    ("_read", "method(x api.Row) uint: x._read()"),
    ("_value", "read(x api.Row) uint: x._value"),
    ("_value", "write(x *api.Row): x._value=1"),
    ("_value", "deref(x *api.Row): (*x)._value+=1"),
    ("_value", "address(x *api.Row) *uint: &x._value"),
    ("_value", "view(x const *api.Row) uint: x._value"),
    ("_value", "optional(x ?api.Row) ?uint: x?._value"),
    ("_value", "named() api.Row: api.Row{_value=2}"),
    ("_value", "positional() api.Row: api.Row{1,2}"),
    ("_value", "short(_value uint) api.Row: {=_value}"),
    ("_value", "copy(use x *api.Row) api.Row: api.Row{=_value}"),
    ("_run", "call(t api.Task) uint: t._run(1)"),
    ("_run", "bare(use t *api.Task) uint: _run(1)"),
    ("_value", "implicit(x api.Row) uint:\n with x\n _value"),
    ("_value", "assign(x *api.Row):\n with x\n _value=1"),
    ("_item", "generic(b api.Box<uint>) uint: b._item"),
    ("_local", "sibling(x api.Peer) uint: x._local"),
    ("_0", "field(x api.Named) uint: x._0"),
    ("_0", "index(x api.Named) uint: x.0"),
    ("_value", "unpack() uint:\n row,_=api.pair()\n row._value"),
    ("_value", "apply(g Fn() uint) uint: g()\ncapture(x api.Row) uint: apply(||x._value)"),
    ("_value", "mut saved=api.make()._value\nread() uint uses state: saved"),
    ("_value", 'reflect(x api.Row):\n for f in api.Row.fields: if f.name=="_value": _=f.get(x)'),
    ("_value", 'update(x *api.Row):\n for f in api.Row.fields: if f.name=="_value": *f.ptr(x)=1'),
)

VALID = """import api
import std/vec
import std/json
iterate(it json.ObjIter) bool: it.ok()
tuples() uint:
 row,v=api.pair()
 api.sum((row.n,v))
shadow(x *api.Row,_value uint) uint:
 with x
 _value+=1
 _value
callback(use t *api.Task,_run fn(uint) uint) uint: _run(1)
public(x *api.Row,b api.Box<uint>,p api.Peer) uint:
 x.n+=1
 x.set(p.n)
 empty=api.Row{}
 y=api.Row{n=x.n}
 z=api.Row{7}
 empty.n+y.n+z.n+x.read()+api.get(b)
metadata() uint:
 for f in api.Row.fields: if f.name=="_value": return f.index
 0
size(v const *Vec<uint>) uint: v.len
resize(v *Vec<uint>) uses mem: v.len=1
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    with tempfile.TemporaryDirectory(prefix="qq-private-fields-") as td:
        folder = Path(td)
        (folder / "api.qq").write_text(API, encoding="utf-8")

        def check(text, code=(), field=None, suggestion=None):
            expected = (code,) if isinstance(code, str) else code
            (folder / "probe.qq").write_text(text, encoding="utf-8")
            diagnostics = []
            for exe in (args.qqc.resolve(), args.qq.resolve()):
                result = subprocess.run([exe, "check", "--json", "probe.qq"], cwd=folder,
                                        env=env, capture_output=True, text=True, timeout=20)
                assert result.stdout, (exe, text, result.stderr)
                row = json.loads(result.stdout)
                errors = row.get("errors", [])
                assert result.returncode == int(bool(code)) and row["ok"] == (not code), (exe, text, row)
                assert tuple(e["code"] for e in errors) == expected, (exe, text, row)
                if code == "E108":
                    assert errors[0].get("suggest", {}).get("s") == suggestion, (exe, text, row)
                if field:
                    assert all(field in e["msg"] and e["file"] == "probe.qq" for e in errors), (exe, text, row)
                    diagnostics.append([(e["line"], e["col"], e["msg"]) for e in errors])
            if field:
                assert diagnostics[0] == diagnostics[1], (text, diagnostics)

        check(VALID)
        check("import api\nf(use x api.Row) api.Row: {=_value,_value}\n", ("E113", "E108", "E113"), "_value")
        check("import api as other\nread() uint: other._hidden()\n", "E113", "_hidden")
        check("import api: _hidden\nread() uint: 1\n", "E113", "_hidden")
        # A package-private member is visible in its package. The diagnostic must distinguish it from a private field.
        child = folder / "child"
        child.mkdir()
        (child / "qq.toml").write_text('name="child"\nversion="1.0.0"\n')
        (child / "api.qq").write_text(API)
        check("import child/api\nread(x api.Peer) uint: x.n\n", "E113", "package of 'api'")
        check("import std/vec\nresize(v *Vec<uint>): v.len=1\n", "E105")
        # Only suggest a binding if the corrected token would resolve to it.
        check("import api\nconst _value=3\nf(use x *api.Row) uint: _valu\n", "E108")
        check("import api\nf(use x *api.Row,_value uint) uint: _valu\n", "E108", suggestion="_value")
        for name, source in PRIVATE:
            check(f"import api\n{source}\n", "E113", name)
    print("PASS private field access, initialization, reflection and shadowing in both compilers")


if __name__ == "__main__":
    main()
