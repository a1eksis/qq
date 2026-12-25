#!/usr/bin/env python3
"""Focused checks for symbol docs and safety origin accounting."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from query_session import session


def run(qq: Path, std: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, QQ_STD=str(std))
    return subprocess.run(
        [str(qq), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def check_declarations(qq: Path, sdk: Path) -> None:
    # Public declarations may refer to private values or sit beside private notes.
    (sdk / "doc_case.qq").write_text("""/// A public pair.
struct Pair<T>: first T, _reserved uint, second T
Pair<T>.get() T: first
Pair<T>.read() T: first
Pair<T>._secret() uint: _reserved
pkg Pair<T>.internal() uint: _reserved
read() uint: 1
enum State: Ready, Busy
iface Readable: get() uint
type Trouble = short | bad
mut counter uint = 0
extern "value_u" value() uint uses io
pkg struct Internal: n uint
struct _Hidden: n uint
_Hidden.read() uint: n
/// Private notes.
const _offset = 3; const OFFSET = _offset + 2
test "test_only": assert(OFFSET==5)
""")
    public = {
        "Pair": "struct Pair<T> {first, second T}\nDocumentation: A public pair.",
        "Pair.get": "Pair<T>.get() T",
        "Pair.read": "Pair<T>.read() T",
        "read": "read() uint",
        "State": "enum State: Ready Busy",
        "Readable": "iface Readable: get() uint",
        "Trouble": "type Trouble=short|bad",
        "counter": "mut counter uint",
        "value": 'extern "value_u" value() uint uses io',
        "OFFSET": "const OFFSET=5",
    }
    for name, expected in public.items():
        result = run(qq, sdk, "doc", "std/doc_case." + name)
        assert result.returncode == 0 and result.stdout.strip() == "Signature: " + expected, result
    documented = run(qq, sdk, "doc", "std/doc_case.Pair")
    assert documented.stdout == "Signature: struct Pair<T> {first, second T}\nDocumentation: A public pair.\n\n", documented
    method = run(qq, sdk, "doc", "std/doc_case.Pair.get")
    assert method.stdout == "Signature: Pair<T>.get() T\n\n", method
    for name in ("Internal", "_Hidden", "_Hidden.read", "_offset", "get", "test_only",
                 "Pair._secret", "Pair.internal", "Pair<T>air", "<T>Pair", "Pair<>",
                 "Pair<T><U>", "Pair<T>.g<U>et"):
        result = run(qq, sdk, "doc", "std/doc_case." + name)
        assert result.returncode == 2 and not result.stdout and "public symbol not found" in result.stderr, result


def check(qq: Path, std: Path) -> None:
    doc = run(qq, std, "doc", "std/fs.write_atomic")
    assert doc.returncode == 0, (doc.stdout, doc.stderr)
    assert "Signature: write_atomic(" in doc.stdout
    assert "Effects: alloc io" in doc.stdout
    assert "Error triggers: io, open, write" in doc.stdout
    assert "Documentation: " in doc.stdout
    assert len(doc.stdout) < 2000

    for shown, canonical in (
        ("std/vec.new<T>", "std/vec.new"),
        ("std/vec.Vec<T>.pop", "std/vec.Vec.pop"),
        ("std/map.Map<K,V>.get", "std/map.Map.get"),
        ("std/map.Map<str,vec.Vec<uint>>.get", "std/map.Map.get"),
        ("std/map.Map<str,Vec2<uint>>.get", "std/map.Map.get"),
        ("std/map.Map<(str,uint),vec.Vec<uint>>.get", "std/map.Map.get"),
        ("std/vec.Vec<[]uint>.pop", "std/vec.Vec.pop"),
        ("std/map.Map<str,OwnedFn() uint>.get", "std/map.Map.get"),
        ("std/map.Map<str,OwnedFn() -> uint>.get", "std/map.Map.get"),
        ("std/map.Map<str,OwnedFn() -> []uint>.get", "std/map.Map.get"),
        ("std/map.Map<(str,uint,),vec.Vec<uint,>,>.get", "std/map.Map.get"),
    ):
        result = run(qq, std, "doc", shown)
        expected = run(qq, std, "doc", canonical)
        assert result.returncode == 0 and result.stdout == expected.stdout, result
    for name in ("std/vec.new<T", "std/vec.Vec<T>>.pop", "std/vec.Vec<T><U>.pop",
                 "std/vec.Vec<T>air.pop", "std/vec.<T>Vec.pop", "std/vec.Vec<>.pop",
                 "std/vec.Vec<T>.p<U>op", "std/map.Map<str,vec.Vec<>>.get",
                 "std/map.Map<str,vec.Vec<uint><bool>>.get",
                 "std/map.Map<str,vec.Vec<uint>tail>.get",
                 "std/vec.Vec<<uint>>.pop", "std/map.Map<str,<uint>>.get",
                 "std/map.Map<str,vec.<uint>>.get", "std/map.Map<,str>.get",
                 "std/map.Map<str,,vec.Vec<uint>>.get",
                 "std/map.Map<(str,vec.Vec<uint,,>),uint>.get",
                 "std/map.Map<(str,map.Map<str,,uint>),uint>.get",
                 "std/map.Map<(str,,uint),uint>.get", "std/map.Map<str,7<uint>>.get",
                 "std/map.Map<str,OwnedFn() ->>.get",
                 "std/map.Map<(str,uint>.get", "std/map.Map<str,uint[4>.get",
                 "std/map.Map<([str)],uint>.get"):
        result = run(qq, std, "doc", name)
        assert result.returncode == 2 and not result.stdout and "public symbol not found" in result.stderr, result

    method = run(qq, std, "doc", "std/html.Tag.attr")
    assert method.returncode == 0, (method.stdout, method.stderr)
    assert "Signature: Tag.attr(" in method.stdout
    assert "Documentation: " in method.stdout

    compact = run(qq, std, "doc", "--compact", "std/fs", "std/http")
    assert compact.returncode == 0, (compact.stdout, compact.stderr)
    cards = [card for card in compact.stdout.strip().split("\n\n") if card]
    assert len(cards) == 2, compact.stdout
    assert "open(path str)" in cards[0] and "std/fs" in cards[0], cards[0]
    assert all(len(card.encode()) <= 340 for card in cards), [len(c.encode()) for c in cards]

    api = run(qq, std, "api", "std/fs", "std/http")
    assert api.returncode == 0 and api.stdout == compact.stdout, (api.stdout, api.stderr)
    api_empty = run(qq, std, "api")
    assert api_empty.returncode == 2 and not api_empty.stdout and "usage: qq api <mod...>" in api_empty.stderr, api_empty
    api_help = run(qq, std, "help", "api")
    assert api_help.returncode == 0 and "qq api <mod...>" in api_help.stdout, api_help

    guide = run(qq, std, "guide", "std", "fz")
    assert guide.returncode == 2 and "std/fs" in guide.stderr, (guide.stdout, guide.stderr)

    for mod_file in ("std/html.qq", "std/bytes.qq"):
        file_doc = run(qq, std, "doc", mod_file)
        assert file_doc.returncode == 0, (mod_file, file_doc.stdout, file_doc.stderr)
        assert file_doc.stdout.strip(), (mod_file, file_doc.stdout, file_doc.stderr)

    with tempfile.TemporaryDirectory(prefix="qq-introspection-") as raw:
        root = Path(raw)
        check_declarations(qq, root)
        grouped = root / "grouped.qq"
        grouped.write_text(
            'extern "c_make" make() (OwnedFn() uint, uint)\n'
        )
        sigs = run(qq, std, "sigs", "--no-deps", str(grouped))
        assert sigs.returncode == 0, (sigs.stdout, sigs.stderr)
        assert "make() (OwnedFn() uint, uint)" in sigs.stdout
        assert "make() ((OwnedFn()" not in sigs.stdout
        source = root / "main.qq"
        source.write_text('extern "c_probe" probe() uint\nmain() uint uses mem: probe()\n')
        safety = run(qq, std, "safety", "--json", str(source))
        assert safety.returncode == 0, (safety.stdout, safety.stderr)
        report = json.loads(safety.stdout)
        assert report["root_extern"] == 1, report
        parts = (
            "root_unresolved_obligations",
            "std_unresolved_obligations",
            "dependency_unresolved_obligations",
        )
        assert all(name in report for name in parts), report
        assert report["unresolved_obligations"] == sum(report[name] for name in parts)
        source.write_text("""make(a uint) (OwnedFn(uint) uint) uses alloc:
 move |x uint| { trust { a+x } }
main() int uses alloc:
 f=make(1)
 _=f(2)
 0
""")
        safety = run(qq, std, "safety", "--json", str(source))
        assert safety.returncode == 0, (safety.stdout, safety.stderr)
        report = json.loads(safety.stdout)
        cli_counts = (report["unsafe_blocks"], report["root_unsafe_blocks"], report["reachable_trust_count"])
        with session(qq, root, source.name, std=std) as query:
            assert query("c")["ok"]
            live = query("safety")
        live_counts = (live["unsafe_blocks"], live["root_unsafe_blocks"], live["reachable_trust_count"])
        assert cli_counts == live_counts == (1, 1, 1), (report, live)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=Path("bin/qq"))
    parser.add_argument("--std", type=Path, default=Path("std"))
    args = parser.parse_args()
    check(args.qq.resolve(), args.std.resolve())
    print("introspection checks passed")


if __name__ == "__main__":
    main()
