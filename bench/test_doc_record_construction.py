#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check exact record documentation against the corresponding literal rules."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(qq, std, work):
    any_literal = "Record literals require the mem effect outside this module."
    with_fields = "Record literals with field initializers require the mem effect outside this module."
    omitted = "Omitting a field that requires explicit initialization adds the mem effect outside this module."
    pkg_only = "Some fields are visible only within the package."
    private = "Some fields are private to this module."

    def run(command, *args, sdk=std, status=0):
        proc = subprocess.run(
            [qq, command, *args], cwd=work, env=dict(os.environ, QQ_STD=str(sdk)),
            capture_output=True, text=True, timeout=20,
        )
        assert proc.returncode == status and not proc.stderr, (command, args, proc)
        return proc.stdout

    def literal(imports, function, code=None, sdk=std, also=()):
        src = work / "literal.qq"
        src.write_text(imports + "\n\n" + function + "\n", encoding="utf-8")
        output = json.loads(run("check", "--json", src, sdk=sdk, status=0 if code is None else 1))
        assert output["ok"] == (code is None), output
        if code:
            codes = {row["code"] for row in output["errors"]}
            assert code in codes and codes <= {code, *also}, output

    frame = run("doc", "std/ws.Frame")
    assert with_fields in frame and any_literal not in frame, frame
    literal("import std/ws", "make() ws.Frame: ws.Frame{}")
    literal("import std/ws", "make() ws.Frame: ws.Frame{opcode=1}", "E105")
    literal("import std/ws", "make() ws.Frame uses mem: ws.Frame{opcode=1}")

    file = run("doc", "std/fs.File")
    assert any_literal in file and private in file and with_fields not in file, file
    assert "_can_pread" not in file, file
    literal("import std/fs", "make() fs.File: fs.File{}", "E105")
    literal("import std/fs", "make() fs.File uses mem: fs.File{_can_pread=false}", "E113")

    header = run("doc", "std/http.Header")
    assert all(note not in header for note in (any_literal, with_fields, omitted, private, pkg_only)), header
    literal("import std/http", "make() http.Header: http.Header{name_len=3}")

    requires_init = (
        ("box", "Box"), ("cell", "SyncCell"), ("sync", "Chan"), ("par", "Future"),
        ("par", "RwLock"), ("par", "ReadGuard"), ("par", "WriteGuard"),
        ("channel", "Sender"), ("channel", "Receiver"),
    )
    for module, name in requires_init:
        card = run("doc", f"std/{module}.{name}")
        assert any_literal in card and with_fields not in card, card
        ty = f"{module}.{name}<uint>"
        imports = f"import std/{module}"
        literal(imports, f"make() {ty}: {ty}{{}}", "E105", also=("E133",))
        literal(imports, f"make() {ty} uses mem: {ty}{{}}")
    literal("import std/sync", "make() sync.Chan<uint>: sync.Chan<uint>{cap=4}", "E105", also=("E133",))
    literal("import std/sync", "make() sync.Chan<uint> uses mem: sync.Chan<uint>{cap=4}")

    vector = run("doc", "std/vec.Vec")
    assert with_fields in vector and any_literal not in vector, vector
    literal("import std/vec", "make() vec.Vec<uint>: vec.Vec<uint>{}")
    literal("import std/vec", "make() vec.Vec<uint>: vec.Vec<uint>{len=0}", "E105")
    literal("import std/vec", "make() vec.Vec<uint> uses mem: vec.Vec<uint>{len=0}")

    sdk = work / "sdk"
    sdk.mkdir()
    (sdk / "http.qq").write_text("struct Header: value uint, pkg stamp uint, _state uint\n", encoding="utf-8")
    visibility = run("doc", "std/http.Header", sdk=sdk)
    assert pkg_only in visibility and private in visibility and "stamp" not in visibility, visibility
    assert all(note not in visibility for note in (any_literal, with_fields, omitted)), visibility
    literal("import std/http", "make() http.Header: http.Header{stamp=1}", "E113", sdk=sdk)
    literal("import std/http", "make() http.Header: http.Header{value=1}", sdk=sdk)

    (sdk / "fs.qq").write_text("struct File: fd int\n", encoding="utf-8")
    (sdk / "http.qq").write_text("import std/fs\nstruct Header: file fs.File\n", encoding="utf-8")
    nested = run("doc", "std/http.Header", sdk=sdk)
    assert omitted in nested and any_literal not in nested and with_fields not in nested, nested
    literal("import std/http", "make() http.Header: http.Header{}", "E105", sdk=sdk)
    literal("import std/http\nimport std/fs",
            "make(file fs.File) http.Header: http.Header{file=file}", sdk=sdk)

    (sdk / "http.qq").write_text("import std/fs: File\nstruct Header<File>: value File\n", encoding="utf-8")
    shadow = run("doc", "std/http.Header", sdk=sdk)
    assert with_fields in shadow and any_literal not in shadow and omitted not in shadow, shadow
    literal("import std/http", "make() http.Header<uint>: http.Header<uint>{}", sdk=sdk)
    literal("import std/http", "make() http.Header<uint>: http.Header<uint>{value=1}", "E105", sdk=sdk)

    (sdk / "fs.qq").write_text("const N=1\nstruct File: fd int\n", encoding="utf-8")
    (sdk / "par.qq").write_text("struct Shared<T>: value T\n", encoding="utf-8")
    (sdk / "http.qq").write_text(
        "import std/fs\nimport std/fs: File\nimport std/par: Shared\nconst M=1\nconst ZERO=0\n"
        "struct Named<M>: items fs.File[M]\n"
        "struct Qualified<T>: items Shared<T>[fs.N]\n"
        "struct Expr<M>: items fs.File[M+0]\n"
        "struct NamedZero<T>: items fs.File[ZERO]\n"
        "struct ExprZero<T>: items fs.File[1-1]\n"
        "struct Shadowed<File>: items fs.File[File.size-1]\n",
        encoding="utf-8",
    )
    for name in ("Named", "Qualified", "Expr", "NamedZero", "ExprZero", "Shadowed"):
        all_literals = name in ("Named", "Qualified", "Expr")
        card = run("doc", f"std/http.{name}", sdk=sdk)
        assert (any_literal in card) == all_literals and (with_fields in card) != all_literals, card
        ty = f"http.{name}<byte>"
        literal("import std/http", f"make() {ty}: {ty}{{}}", "E105" if all_literals else None, sdk=sdk)
        if all_literals:
            literal("import std/http", f"make() {ty} uses mem: {ty}{{}}", sdk=sdk)


    (sdk / "mem.qq").write_text("struct Uninit<T>: value T\n", encoding="utf-8")
    (sdk / "wrap.qq").write_text(
        "import std/fs\n"
        "struct Wrap<T>: file fs.File\n"
        "struct Pair<A,B>: value A\n"
        "enum First<A,B>: Item(A), Other(B)\n"
        "struct Bound<A,B>: items fs.File[A.size-1]\n",
        encoding="utf-8",
    )
    (sdk / "http.qq").write_text(
        "import std/fs\nimport std/mem\nimport std/wrap: Wrap, Pair, First, Bound\n"
        "struct FixedField<T>: item Wrap<T>\n"
        "struct FixedArgument<T>: item Pair<fs.File,T>\n"
        "struct BoundArgument<T>: item Bound<uint,T>\n"
        "struct BoundZero<T>: item Bound<byte,T>\n"
        "struct BoundVariable<T>: item Bound<T,T>\n"
        "struct NestedArgument<T>: item Pair<Wrap<T>,T>\n"
        "struct FirstVariant<T>: item First<fs.File,T>\n"
        "struct LaterVariant<T>: item First<uint,Wrap<T>>\n"
        "struct Optional<T>: item ?Wrap<T>\n"
        "struct Uninitialized<T>: item mem.Uninit<Wrap<T>>\n",
        encoding="utf-8",
    )
    required = ("FixedField", "FixedArgument", "BoundArgument", "NestedArgument", "FirstVariant")
    controls = ("BoundZero", "BoundVariable", "LaterVariant", "Optional", "Uninitialized")
    for name in required + controls:
        card = run("doc", f"std/http.{name}", sdk=sdk)
        needs_mem = name in required
        assert (any_literal in card) == needs_mem and (with_fields in card) != needs_mem, card
        ty = f"http.{name}<byte>"
        literal("import std/http", f"make() {ty}: {ty}{{}}", "E105" if needs_mem else None, sdk=sdk)
        if needs_mem:
            literal("import std/http", f"make() {ty} uses mem: {ty}{{}}", sdk=sdk)
    literal("import std/http", "make() http.BoundVariable<uint>: http.BoundVariable<uint>{}", "E105", sdk=sdk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--std", type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-doc-record-") as root:
        check(args.qq, args.std, Path(root))
    print("record construction documentation checks passed")


if __name__ == "__main__":
    main()
