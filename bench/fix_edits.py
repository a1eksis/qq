#!/usr/bin/env python3
"""Replay byte edits and compare both compilers against exact source bytes."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, stage0, wd):
    path = wd / "p.qq"

    def run(exe, status, *args):
        result = subprocess.run([exe, "check", *args, "p.qq"], cwd=wd, capture_output=True,
                                env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=15)
        assert result.returncode == status, (exe, args, result.stdout[:500], result.stderr[:500])
        return result.stdout

    def verify(marked, *inserts):
        # Each @ marks an insertion point in the unmodified source.
        parts = marked.split("@")
        inserts = inserts or ("?",) * (len(parts) - 1)
        assert len(inserts) + 1 == len(parts)
        raw = "".join(parts).encode()
        expected = (parts[0] + "".join(a + b for a, b in zip(inserts, parts[1:]))).encode()
        path.write_bytes(raw)
        plan = json.loads(run(qq, 1, "--json", "--fix", "--dry-run"))
        if stage0:
            for row in run(stage0, 1, "--json").splitlines():
                fix = json.loads(row).get("fix")
                if fix:
                    lo, hi = fix["p"]
                    assert 0 <= lo <= hi <= len(raw) and raw[lo:hi] == fix["old"].encode()
                    assert fix["new"] != fix["old"]
        assert path.read_bytes() == raw
        got, last = raw, len(raw) + 1
        for edit in plan["edits"]:
            a, b = edit["p"]
            assert edit["file"] == "p.qq" and 0 <= a == b < last, edit
            got = got[:a] + edit["s"].encode() + got[b:]
            got.decode()
            last = a
        assert got == expected, (plan, got, expected)
        for q in (qq, stage0):
            if not q:
                continue
            flags = ["--atomic"] if q == qq else []
            path.write_bytes(raw)
            run(q, 0, "--fix", *flags)
            assert path.read_bytes() == expected, (q, path.read_bytes(), expected)
            run(q, 0, "--fix", *flags)
            assert path.read_bytes() == expected

    verify('f(x=1) uint!bad: x\nmain() { a=f(f()@)@; b=1+f()@ }\n')
    verify('f(x) uint!bad: x\r\nmain(): _=f(\r\n 2 // )\r\n )@+1')
    verify('f() str!bad: "a"\nmain(): _=@f()@[0]\n', "(", "?)")
    verify('f() str!bad: "a"\nmain(): _=f()@?[0]\n', "? ")
    verify('f() ?uint!bad: 1\nmain(): _=f()@??0\n', "? ")
    verify('struct S: n uint\nS.a() S!bad: S{n}\nmain() { s=S{3}; x=s.a()@.a()@ }')
    verify('struct S: v str\nS.a() str!bad: v\nmain() { s=S{"x"}; _=@(s).a()@[0] }', "(", "?)")
    verify('f() uint!bad: 7\nmain() uses alloc { use b=f"π🪷 {f()@} { f()@ }" }\n')
    verify('f() uint!bad: 7\ng<T>(x T) uint!bad: 1+f()@\nmain() { x=g(1)?; y=g("x")? }\n')
    verify('g(\r\n a str=")"\r\n )!other@ { puts(a); fail oh }', "|oh uses io")
    verify('g(a) uint!oh@ uses alloc@ req a<4 ens ret<8 { puts("x"); fail ok }\n', "|ok", " io")
    verify('type Io = net|disk\ng()!Io-disk@: fail other\n', "|other")
    verify('g()@ match 1 { _: puts("é") }', " uses io")
    verify('g()!other@ { puts("x"); fail yes }\n', "|yes uses io")
    verify('f() uint!bad: 7\nmain() { ' + '; '.join(['_=f()@+1'] * 80) + ' }\n')

    (wd / "peer.qq").write_text("receive() uint: 1\n_secret() uint: 4\n")
    for src, code, miss, answer in (
        ("f(total) uint: totla", "E108", "totla", "total"),
        ('f(total) uses alloc { use b=f"π🪷 {totl}" }', "E108", "totl", "total"),
        ("f(total) uint: totaal", "E108", "totaal", "total"),
        ("f(total) uint: toTal", "E108", "toTal", "total"),
        ("import peer\r\nf() uint: peer.recieve()", "E108", "recieve", "receive"),
        ("enum E: Ready, Done\nf() E: .Raedy", "E107", "Raedy", "Ready"),
        ("enum E: Ready, Done\nf() E: E.Raedy", "E107", "Raedy", "Ready"),
        ("struct Rec: count uint\nf(t Rec) uint: t.coutn", "E109", "coutn", "count"),
        ("struct R: n uint\nR.index() uint: n\nf(t R) uint: t.indxe()", "E109", "indxe", "index"),
        ("f(s str) uint: s.lne", "E109", "lne", "len"),
        ("enum E<T>: Ready(T), Done\nf() E<uint>: E<uint>.Raedy(1)", "E107", "Raedy", "Ready"),
        ("decode<T>(x T) T: x\nf() uint: decoed<uint>(1)", "E108", "decoed", "decode"),
        ("struct R: green uint\nenum E: Ready\nf(E R) uint: E.gree", "E109", "gree", "green"),
        ("f(x (uint,byte)) uint: x.noname()", "E109", "noname", None),
        ("enum E<T>: Ready(T), Done\nf() E<byte>: E.Raedy(1)", "E107", "Raedy", "Ready"),
        ("f(cat,car) uint: cap", "E108", "cap", None),
        ("import peer\nf() uint: peer._secre()", "E108", "_secre", None),
    ):
        raw = src.encode()
        a = raw.rindex(miss.encode())
        b = a + len(miss)
        for q in (qq, stage0):
            if not q:
                continue
            path.write_bytes(raw)
            out = run(q, 1, "--json", "--fix")
            assert path.read_bytes() == raw
            errors = json.loads(out)["errors"] if q == qq else [json.loads(line) for line in out.splitlines()]
            assert len(errors) == 1 and errors[0]["code"] == code, errors
            assert errors[0].get("suggest") == ({"p": [a, b], "s": answer} if answer else None), errors
            if answer:
                path.write_bytes(raw[:a] + answer.encode() + raw[b:])
                run(q, 0)

    for q in (qq, stage0):
        if not q:
            continue
        path.write_text("enum Tag<T>: Data(T), End\nf() Tag<word>: Tag<byte>.Data(1)\n")
        out = run(q, 1, "--json")
        errors = json.loads(out)["errors"] if q == qq else [json.loads(line) for line in out.splitlines()]
        assert len(errors) == 1 and errors[0]["code"] == "E116", errors
        assert all(t in errors[0]["msg"] for t in ("Tag<word>", "Tag<byte>")), errors

        # The first repair makes g fallible, so its two callers need a second pass.
        cascade = 'f() uint!bad: 7\ng<T>(x T) uint: 1+f()@\nmain() { x=g(1)@; y=g("x")@ }\n'
        path.write_text(cascade.replace("@", ""))
        run(q, 0, "--fix", *(["--atomic"] if q == qq else []))
        assert path.read_text() == cascade.replace("@", "?")
        for sub in ("disk", "Bad"):
            before = f"type Io = net|disk\ntype Bad = disk|other\ng()!Io-{sub}: fail disk\n".encode()
            path.write_bytes(before)
            run(q, 1, "--fix")
            assert path.read_bytes() == before
        dep = wd / "dep.qq"
        dep.write_text('go(): puts("private")\n')
        path.write_text('import dep\nmain() uses io: dep.go()\n')
        run(q, 1, "--fix")
        assert dep.read_text() == 'go(): puts("private")\n'

    path.write_bytes(b'main(): puts("unchanged")\r\n')
    other = wd / "other.qq"
    other.write_text('g() uint: "wrong"\n')
    run(qq, 1, "--fix", "--atomic", "other.qq")
    assert path.read_bytes() == b'main(): puts("unchanged")\r\n'
    for flags in (("--atomic",), ("--atomic", "--dry-run", "--fix")):
        run(qq, 2, *flags)
    other.write_text('g(): puts("locked")\n')
    other.chmod(0o444)
    try:
        if not os.access(other, os.W_OK):
            run(qq, 1, "--fix", "--atomic", "other.qq")
            assert path.read_bytes() == b'main(): puts("unchanged")\r\n'
            assert other.read_text() == 'g(): puts("locked")\n'
    finally:
        other.chmod(0o600)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--stage0", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.stage0 and args.stage0.resolve(), Path(tmp))
    print("source edit checks passed")
