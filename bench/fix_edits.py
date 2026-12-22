#!/usr/bin/env python3
"""Replay byte edits and compare both compilers against exact source bytes."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, stage0, wd):
    path = wd / "p.qq"

    def run(exe, status, *args, manifest=False):
        inputs = [] if manifest else ["p.qq"]
        result = subprocess.run([exe, "check", *args, *inputs], cwd=wd, capture_output=True,
                                env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=15)
        assert result.returncode == status, (exe, args, result.stdout[:500], result.stderr[:500])
        if "--json" in args and status == 2:
            assert not result.stderr, result.stderr
        return result.stdout

    def report(q, status, *args, manifest=False):
        data = json.loads(run(q, status, "--json", *args, manifest=manifest))
        assert data["ok"] is (status == 0), data
        return data

    for q in filter(None, (qq, stage0)):
        for args in ((), ("--stack-limit",), ("--atomic",), ("--stack-limit", "18446744073709551616")):
            err, = report(q, 2, *args, manifest=True)["errors"]
            assert err["code"] == "E001" and err["file"] == "<input>" and err["msg"]
        bad = '--bad"flag'
        reply = json.loads(run(q, 2, bad, "--json"))
        assert not reply["ok"] and bad in reply["errors"][0]["msg"]
        path.write_text("f(): _=1\n")
        assert report(q, 0, "--stack-limit", "+4096") == {"ok": True}

    # Stage outside all executable-relative SDK roots, even when the checkout has std/.
    dest = wd / "stage/usr/local/bin"
    dest.mkdir(parents=True)
    app = wd / "stage/project"
    lib = app / "lib"
    lib.mkdir(parents=True)
    (app / "qq.toml").write_text('std = "lib"\n')
    (lib / "vec.qq").write_text("struct Vec<T>: len T\n")
    (lib / "other.qq").write_text("one() uint: unknown\ntwo() uint: unknown\n")
    env = os.environ.copy()
    env.pop("QQ_STD", None)
    for q in filter(None, (qq, stage0)):
        exe = shutil.copy2(q, dest)
        for source, status, hints in (
            ("main() uint: 1", 0, 0),
            ("main() uint: missing", 1, 0),
            ("import std/vec\nmain() uint: missing", 1, 0),
            ("import std/other\nmain() uint: 1", 1, 1),
            ("size(a Vec<uint>,b Vec<uint>) uint: a.len+b.len", 1, 1),
        ):
            (app / "main.qq").write_text(source + "\n")
            for fmt in ("--json", "--compact"):
                r = subprocess.run([exe, "check", fmt, "main.qq"], cwd=app, env=env, capture_output=True, timeout=15)
                assert r.returncode == status and r.stdout.count(b"QQ_STD") == hints, r

    # A missing literal SDK root resolves only for a read-only check.
    sdk = wd / "sdk"
    sdk.mkdir()
    lib = sdk / "lookup.qq"
    original = b"read() uint: 9\n"
    for q in filter(None, (qq, stage0)):
        for arg in ("std/lookup", "std/lookup.qq"):
            cmd = [q, "check", "--json", arg]
            opts = dict(cwd=wd, env=dict(os.environ, QQ_STD=str(sdk)), capture_output=True, timeout=15)
            lib.write_bytes(original)
            result = subprocess.run(cmd, **opts)
            assert result.returncode == 0 and json.loads(result.stdout)["ok"], result
            result = subprocess.run([q, "sigs", "--json", arg], **opts)
            assert result.returncode == 0 and b"read" in result.stdout, result
            lib.write_bytes(b"f(): print_u(1)\n")
            for flags in ([], ["--dry-run"], ["--atomic"]):
                result = subprocess.run([*cmd, "--fix", *flags], **opts)
                assert result.returncode == 1 and json.loads(result.stdout)["errors"][0]["code"] == "E001", result
                assert lib.read_bytes() == b"f(): print_u(1)\n"

    # EOF closes indentation scopes. Those markers belong to the enclosing blocks.
    for head, close in (("f(c=2,", ")"), ("f(c=2,\n", ")"), ("f(", ")"), ("(1,", ")"), ("[2,", "]"), ("{n=2,", "}")):
        for prefix in ("main(): _=", "main():\n _=", "main():\n if true:\n  _="):
            raw = (prefix + head).encode()
            path.write_bytes(raw)
            for q in filter(None, (qq, stage0)):
                err, = report(q, 1)["errors"]
                assert (err["code"], err["line"], err["col"]) == ("E010", raw.count(b"\n") + 1, len(raw.rpartition(b"\n")[2]) + 1), err
                assert f"expected `{close}`" in err["msg"], err

    # Missing operands have the same syntax code inside and outside interpolation.
    for prefix, suffix in (("main(): _=1+", ""), ('main() uses alloc: use t=f"🙂 {1+', '}"')):
        path.write_text(prefix + suffix)
        col = len(prefix.encode()) + 1
        for q in filter(None, (qq, stage0)):
            err, = report(q, 1)["errors"]
            assert (err["code"], err["line"], err["col"]) == ("E010", 1, col), err
            assert run(q, 1, "--compact").startswith(f"p.qq:1:{col} E010 ".encode())

    # Interpolation can cross lines. Only QQ whitespace is ignored at its edges.
    for code, marked in (
        ("E010", 'f(n uint) uses alloc:\r\n _=f"{{{\r\n n}}}π{n+   @:4d}"'),
        ("E116", 'f(x f64,n uint) uses alloc:\r\n _=f"{{{\r\n x:.2f }}}"; _=f"π {@n:.2f}"'),
        ("E006", 'f(x f64) uses alloc: _=f"{@\u00a0x:.2f}"'),
        ("E006", 'f(n uint) uses alloc: _=f"{n:4d@\u00a0}"'),
    ):
        prefix, suffix = marked.split("@")
        path.write_bytes((prefix + suffix + "\n").encode())
        want = (code, prefix.count("\n") + 1, len(prefix.rsplit("\n", 1)[-1].encode()) + 1)
        for q in filter(None, (qq, stage0)):
            plain = report(q, 1)
            assert report(q, 1, "--fix", "--dry-run") == plain
            errors = plain["errors"]
            assert want in [(e["code"], e["line"], e["col"]) for e in errors], errors

    # Generic expansion preserves field-name locations. Positional errors point at the value.
    prefix = 'build<T>(v T): _=Box<T>{label="π" value=v '
    for code, marked in (("E115", "@extra=v"), ("E108", "@value=v"), ("E115", "=@v"), ("E115", "@7")):
        line = prefix + marked + "}"
        path.write_text("struct Box<T>: label str, value T\n" + line.replace("@", "") + "\nmain(): build(1)\n")
        for q in filter(None, (qq, stage0)):
            err, = report(q, 1)["errors"]
            assert (err["code"], err["line"], err["col"]) == (code, 2, line.encode().index(b"@") + 1), err

    # All three locations use byte columns, including after non-ASCII text.
    mutate, read = ' _="é漢"; ', ' _="🔥"; _='
    declare = ' _="α"; '
    path.write_text(f'f() uses alloc:\n b=str.buf_new()\n{declare}s=b.as_str()\n'
                    f'{mutate}b.push("x")\n{read}s.len\n')
    for q in filter(None, (qq, stage0)):
        err, = report(q, 1)["errors"]
        col = len(read.encode()) + 1
        assert (err["code"], err["line"], err["col"]) == ("E130", 5, col), err
        assert err["mutation"] == {"file": "p.qq", "line": 4, "col": len(mutate.encode()) + 1}
        assert err["binding"] == {"file": "p.qq", "line": 3, "col": len(declare.encode()) + 1}
        compact = run(q, 1, "--compact")
        assert compact.startswith(f"p.qq:5:{col} E130 ".encode())
        assert compact.rstrip().endswith(f" (mutation at 4:{len(mutate.encode()) + 1}) (binding at 3:{len(declare.encode()) + 1})".encode()), compact
        if q == stage0:
            assert json.loads(run(q, 1, "--jsonl")) == err

    # The same spelling names different locals in the two arms of an initializer.
    arms = "if flag { p=&x; x=3; *p } else { p=&y; y=4; *p }"
    for template in ("_=[@]", "_=Row{@}", "for i..(@): _=i", "a uint[5]; a[@]=0"):
        line = " " + template.replace("@", arms)
        path.write_text("struct Row: n uint\nf(flag bool):\n x=1\n y=2\n" + line + "\n")
        for q in filter(None, (qq, stage0)):
            errors = sorted(report(q, 1)["errors"], key=lambda e: e["col"])
            assert [e["code"] for e in errors] == ["E130", "E130"], errors
            for e, (name, store) in zip(errors, (("p=&x", "x=3"), ("p=&y", "y=4"))):
                assert e["binding"] == {"file": "p.qq", "line": 5, "col": line.index(name) + 1}, e
                assert e["mutation"] == {"file": "p.qq", "line": 5, "col": line.index(store) + 1}, e

    # A grouped handler may consume the colon or leave a format suffix. @ marks the offending byte.
    for code, marked in (("E002", "f() !a|b:@0x"), ("E010", "f() !a | b :7@x"), ("E116", "@f() !a|b:7:0x")):
        line = ' use s=f"🔥 { ' + marked + ' }"'
        path.write_text('f() uint!a|b: fail a\nmain() uses alloc:\n' + line.replace("@", "") + "\n")
        for q in filter(None, (qq, stage0)):
            err, = report(q, 1)["errors"]
            assert (err["code"], err["line"], err["col"]) == (code, 3, line.encode().index(b"@") + 1), err

    if stage0:
        # A repair, an error and a warning share one report. The legacy stream keeps discovery order.
        path.write_text("struct H: n uint, text str\nH.close(): n=0\nf(): _=H{1,\"q\"}.text\ng(): print_u(1)\n")
        flags = ("--fix", "--dry-run", "--warn-leaks")
        dry = report(stage0, 1, *flags)
        assert dry["fixed"] == len(dry["edits"]) == 1
        err, = dry["errors"]
        warn, = dry["warnings"]
        assert (err["code"], warn["code"]) == ("E105", "E131")
        rows = [json.loads(line) for line in run(stage0, 1, "--jsonl", *flags).splitlines()]
        assert rows == [warn, err, {"fixed": 1, "edits": dry["edits"]}]
        assert report(stage0, 0, "--fix", "--warn-leaks") == {"ok": True, "warnings": [warn], "fixed": 1}

    def verify(marked, *inserts, old=""):
        # Each @ stands for the original bytes replaced by this edit.
        parts = marked.split("@")
        inserts = inserts or (("" if old else "?"),) * (len(parts) - 1)
        assert len(inserts) + 1 == len(parts)
        raw = old.join(parts).encode()
        expected = (parts[0] + "".join(a + b for a, b in zip(inserts, parts[1:]))).encode()
        path.write_bytes(raw)
        plan = report(qq, 1, "--fix", "--dry-run")
        if stage0:
            dry = report(stage0, 1, "--fix", "--dry-run")
            assert dry["errors"] == report(stage0, 1)["errors"]
            assert dry["edits"] == plan["edits"] and dry["fixed"] == plan["fixed"], (dry, plan)
            for row in dry["errors"]:
                fix = row.get("fix")
                if fix:
                    lo, hi = fix["p"]
                    assert 0 <= lo <= hi <= len(raw) and raw[lo:hi] == fix["old"].encode()
                    assert fix["new"] != fix["old"]
        assert path.read_bytes() == raw
        got, last = raw, len(raw) + 1
        for edit in plan["edits"]:
            a, b = edit["p"]
            assert edit["file"] == "p.qq" and 0 <= a <= b < last and raw[a:b] == old.encode(), edit
            got = got[:a] + edit["s"].encode() + got[b:]
            got.decode()
            last = a
        assert got == expected, (plan, got, expected)
        for q, flags in ((qq, ["--atomic"]), (stage0, []), (stage0, ["--atomic"])):
            if not q:
                continue
            path.write_bytes(raw)
            run(q, 0, "--fix", *flags)
            assert path.read_bytes() == expected, (q, path.read_bytes(), expected)
            assert report(q, 0, "--fix", *flags) == {"ok": True}
            assert path.read_bytes() == expected

    verify('YES=true\nmain() uses alloc:\n use s=f"猫 {if YES@{ i=1; i++; i } else: 0}"\n assert(s.len>0)\n', " ", old=":")
    verify('FLAG=1\nmain() { x=1; _=if x==FLAG@{x++; x} else { 0 } }\n', " ", old=":")
    verify('peek() uint@ { pad byte[64]; pad[0] as uint }\n'
           'reset() void@ { n uint; _=n }\n'
           'next() uint@ { n byte=4; n as uint }\n', old=":")
    verify('peek() uint@{ // scratch\r\n pad byte[64]\r\n pad[0] as uint\r\n}\r\n'
           'last() byte@{ b byte[2]=[1,2]; b[1] }\n', " ", " ", old=":")
    # Only the function body needs repair. The statement controls must stay byte-identical.
    verify('start(): assert(true)\r\nupdate(): assert(true)\r\n'
           'main() { _="漢🙂"; ready=true; x=8; if ready: { start(); update() }\r\n'
           ' if ready:{\r\n assert(x>0)\r\n x >>= 1\r\n}\r\n'
           ' else: { use:=x; assert(use==8) }; assert(step(x)==10) }\r\n'
           'step(n uint) uint@ { v=n+1; v*2 }\r\n', old=":")
    for q in filter(None, (qq, stage0)):
        # A split condition or type argument can resemble a second assignment.
        for body in ("{req=if\n n:=x: n else: 0}", "{v=x as Box<Box<\n uint>>=n}"):
            path.write_text("build(x ?uint) Config: " + body + "\n")
            report_ = report(q, 1, "--fix", "--dry-run")
            assert not report_.get("edits") and all(e["code"] != "E017" for e in report_["errors"])
        for fields in ("val()", "x=assert(true)", "with(true)", "assert(true), assert(false)", "assert(true); val()"):
            path.write_text("val() uint: 3\nwith(b bool): assert(b)\nmain(): { " + fields + " }\n")
            issue = report(q, 1, "--fix", "--dry-run")
            assert not issue.get("edits") and [e["code"] for e in issue["errors"]] == ["E116"], issue
        # Syntax errors take precedence over a repairable missing effect in a different function.
        path.write_bytes(b'f(): print_u(1)\nmain(): _=1+')
        syntax = report(q, 1, "--fix", "--dry-run")
        assert [e["code"] for e in syntax["errors"]] == ["E010"] and "edits" not in syntax, syntax
        raw = b'main(): { missing(); return }\n'
        path.write_bytes(raw)
        plain = report(q, 1)
        assert [e["code"] for e in plain["errors"]] == ["E017"]
        assert report(q, 1, "--fix", "--atomic") == plain and path.read_bytes() == raw
        path.write_bytes(b'main(): { print_u(2); return }\n')
        assert report(q, 0, "--fix", "--atomic")["fixed"] == 2
        assert path.read_bytes() == b'main() uses io { print_u(2); return }\n'

    # Positional fields can start with a contextual name. A colon here is required.
    path.write_text("""struct Pair: a,b uint
with(n uint) uint: n+1
basic(with,n uint) Pair: {with n}
mixed(use,n uint) Pair: {use b=n}
calls() Pair: {with(4),6}
struct One: a uint
pick(ok bool) One: if ok: {with(4)} else: {with(2)}
arm(n uint) One: match n { 0: {n}, _: {1} }
struct Duo: a uint, byte uint
duo(n uint) Duo: { n byte=4 }
struct Trio: a byte[2], b,c byte
trio(pad byte[2],byte byte[2]) Trio: {pad byte[0]; pad[0]}
pick_trio<uint>(pad byte[2],byte byte[2]) uint: {pad byte[0]; pad[0]}
check_trio() Trio: pick_trio<Trio>([1,2],[3,4])
scope(with uint[2], p Pair) uint { with [p][0]; with[a] }
FLAG=1
tick(x uint) uint { if x==FLAG:{ x++ }; x }
""")
    for attempt in range(2):
        before = path.read_bytes()
        for q in filter(None, (qq, stage0)):
            assert not report(q, 0, "--fix", "--dry-run").get("edits")
            assert path.read_bytes() == before
        dense = subprocess.check_output([qq, "fmt", "--dense", path.name], cwd=wd, timeout=10)
        assert b"FLAG {x++}" in dense
        if attempt:
            assert dense == before
        path.write_bytes(dense)

    # Only named buffers against other names or literal bytes have a local edit.
    verify('f() uses alloc:\n a=str.buf_new(); b=str.buf_new()\n _="漢"; _=a@=="x"; _="y"!=b@; _=a@==b@\n',
           *(".as_str()",) * 4)
    for q in filter(None, (qq, stage0)):
        path.write_text('f() uses alloc:\n a=str.buf_new()\n _=a<"x"; _=a==1; _=str.buf_new()=="x"\n')
        result = report(q, 1, "--fix", "--dry-run")
        assert len(result["errors"]) >= 3 and not result.get("edits"), result

        # A trailing '?' would propagate from the fallback call, leaving the catch unhandled.
        before = b"g() uint!open|read: fail read\nfallback() uint: 42\nmain() uint: g() catch open: fallback()\n"
        path.write_bytes(before)
        for flags in (("--dry-run",), ()):
            result = report(q, 1, "--fix", *flags)
            err, = result["errors"]
            assert err["code"] == "E112" and "'read'" in err["msg"], result
            assert not err.get("fix") and not result.get("edits"), result
            assert path.read_bytes() == before

        # Inserting '?' on a branch result would skip the outer handler.
        for expr in ("trust {read()}", "trust {read() catch read()}", "trust {none ?? read()}",
                     "(if true: read() else: 1)", "(match true {true: 1, false: read()})"):
            line = f"probe() uint: {expr} catch {{a|b:7}}"
            before = f"read() uint!a|b: fail b\n{line}\n".encode()
            path.write_bytes(before)
            for flags in (("--dry-run",), (), ("--atomic",)):
                result = report(q, 1, "--fix", *flags)
                err, = result["errors"]
                assert (err["code"], err["line"], err["col"]) == ("E112", 2, line.rindex("read()") + 1), result
                assert "'a|b'" in err["msg"] and "outer handler" in err["msg"], result
                assert not err.get("fix") and not result.get("edits"), result
                assert path.read_bytes() == before

    verify("read() uint!a|b uses mem: fail b\nmain() uint: trust {read()@}\n", "?")
    # The repaired call propagates the tag out of main, including under schedule replay.
    child = subprocess.run([qq, "run", "-t", "interp", "--interleave=2", path.name],
                           cwd=wd, capture_output=True, timeout=15)
    assert child.returncode == 1 and b"returned error 'b'" in child.stderr and b"trap" not in child.stderr, child
    for compiler in filter(None, (qq, stage0)):
        child = subprocess.run([compiler, "run", path.name], cwd=wd, capture_output=True, timeout=15)
        assert (child.returncode, child.stdout, child.stderr) == (1, b"", b"qq error: b\n"), child
    verify("f() bool!x: fail x\ng() uint: trust {if f()@: 1 else: 0} catch 7\n", "?")

    # Missing mem needs review, even when implicit cleanup also adds effects.
    before = (b"import std/sync\nimport std/vec\nstruct W: ms sync.Mutex[2]\nf(): _=W{}\n"
              b"g(v vec.Vec<uint>) uses io: _=v.ptr\nh(s str): _=s.ptr\n")
    path.write_bytes(before)
    for q in filter(None, (qq, stage0)):
        for flags in (("--dry-run",), (), ("--atomic",)):
            plan = report(q, 1, "--fix", *flags)
            errors = plan["errors"]
            assert len(errors) == 3 and all(e["code"] == "E105" and "mem" in e["msg"] and "fix" not in e for e in errors), plan
            assert not plan.get("edits") and not plan.get("fixed") and path.read_bytes() == before, plan
    verify("import std/vec\nf(v vec.Vec<uint>) uses mem@: _=v.ptr\n", " alloc")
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
    # Removing the edit marker leaves a full verification chunk and a one-byte tail.
    for size in (4096, 4097):
        verify('g()@: puts("x")\n//'.ljust(size + 1, "x"), " uses io")
    verify('g()!other@ { puts("x"); fail yes }\n', "|yes uses io")
    verify('f() uint!bad: 7\nmain() { ' + '; '.join(['_=f()@+1'] * 80) + ' }\n')
    # D3 transfer-habit --fix replacements (import dot, uses pipe, let/mut/func prefixes, empty wild arm).
    verify('import std@fs\nmain(): _=0\n', "/", old=".")
    verify('import std/str\nmain() uses io@alloc:\n puts("hi")\n _=str.buf_new().len\n', " ", old="|")
    verify('main():\n @x = 1\n _=x\n', "", old="let ")
    verify('main():\n @x = 1\n _=x\n', "", old="let mut ")
    verify('main():\n @x = 1\n _=x\n', "", old="mut ")
    verify('@add(a, b uint) uint: a + b\nmain(): _=add(1, 2)\n', "", old="func ")
    verify('f(x uint):\n match x:\n  1: _=x\n  _@\n', ": {}", old=":")
    # Deduplicated single errors on fallible else and map["k"].
    for src, code in (
        ("g() uint!bad: fail bad\nf(): x = g() else return\n", "E116"),
        ('import std/map\nf() uint uses alloc:\n m = map.str_new()\n m["k"]\n', "E116"),
    ):
        path.write_text(src)
        for q in filter(None, (qq, stage0)):
            errs = report(q, 1)["errors"]
            assert len(errs) == 1 and errs[0]["code"] == code, (q, errs)

    (wd / "peer.qq").write_text("receive() uint: 1\n_secret() uint: 4\n")
    for src, code, miss, answer in (
        ("f(total) uint: totla", "E108", "totla", "total"),
        ('f(total) uses alloc { use b=f"π🪷 {totl}" }', "E108", "totl", "total"),
        ("f(total) uint: totaal", "E108", "totaal", "total"),
        ("f(total) uint: toTal", "E108", "toTal", "total"),
        ("import peer\r\nf() uint: peer.recieve()", "E108", "recieve", "receive"),
        ("enum E: Ready, Done\nf() E: .Raedy", "E107", "Raedy", "Ready"),
        ("enum E: Ready, Done\nf() E: E.Raedy", "E107", "Raedy", "Ready"),
        ("struct R: count uint\nf() R: R{coutn=3}", "E115", "coutn", "count"),
        ("struct R<T>: count T\r\nf() R<uint>: {coutn:1}", "E115", "coutn", "count"),
        ("struct R: cat,car uint\nf() R: R{cap=1}", "E115", "cap", None),
        ("struct R: count uint\nf(coutn) R: R{=coutn}", "E115", "coutn", None),
        ("struct R: count uint\nf() R: R{coutn=1 count=2}", "E115", "coutn", None),
        ("struct R: count uint\nf() R: R{1 coutn=2}", "E115", "coutn", None),
        ("struct R: n,mat uint\nf() R: R{n=1 max=2}", "E115", "max", "mat"),
        ("struct Rec: count uint\nf(t Rec) uint: t.coutn", "E109", "coutn", "count"),
        ("struct R: n uint\nR.index() uint: n\nf(t R) uint: t.indxe()", "E109", "indxe", "index"),
        ("f(s str) uint: s.lne", "E109", "lne", "len"),
        ("f(s str) uint: (\r\n s.\r\n lne\r\n)", "E109", "lne", "len"),
        ('f(s str) uses alloc { msg=f"π: {s.lne}" }', "E109", "lne", "len"),
        ("f(s str) uint: s[1..].lne", "E109", "lne", "len"),
        ("enum E<T>: Ready(T), Done\nf() E<uint>: E<uint>.Raedy(1)", "E107", "Raedy", "Ready"),
        ("decode<T>(x T) T: x\nf() uint: decoed<uint>(1)", "E108", "decoed", "decode"),
        ("struct R: green uint\nenum E: Ready\nf(E R) uint: E.gree", "E109", "gree", "green"),
        ("f(x (uint,byte)) uint: x.noname()", "E109", "noname", None),
        ("struct R: cat,car uint\nf(t R) uint: t.cap", "E109", "cap", None),
        ("enum Kind: A,B\nf() Kind: Kind.Missing", "E107", "Missing", None),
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
            errors = report(q, 1, "--fix")["errors"]
            assert path.read_bytes() == raw
            assert len(errors) == 1 and errors[0]["code"] == code, errors
            assert errors[0].get("suggest") == ({"p": [a, b], "s": answer} if answer else None), errors
            pos = raw.count(b"\n", 0, a) + 1, a - raw.rfind(b"\n", 0, a)
            assert (errors[0]["line"], errors[0]["col"]) == pos, errors
            if answer:
                path.write_bytes(raw[:a] + answer.encode() + raw[b:])
                run(q, 0)

    for q in (qq, stage0):
        if not q:
            continue
        path.write_text("enum Tag<T>: Data(T), End\nf() Tag<word>: Tag<byte>.Data(1)\n")
        errors = report(q, 1)["errors"]
        assert len(errors) == 1 and errors[0]["code"] == "E116", errors
        assert all(t in errors[0]["msg"] for t in ("Tag<word>", "Tag<byte>")), errors

        # The first repair makes g fallible, so its two callers need a second pass.
        cascade = 'f() uint!bad: 7\ng<T>(x T) uint: 1+f()@\nmain() { x=g(1)@; y=g("x")@ }\n'
        path.write_text(cascade.replace("@", ""))
        run(q, 0, "--fix", "--atomic")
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

        # Imported files participate only with an explicit root or a manifest.
        assert not report(q, 1, "--fix", "--dry-run").get("edits")
        run(q, 1, "--fix", "--atomic")
        manifest = wd / "qq.toml"
        manifest.write_text('entry = "p.qq"\n')
        try:
            dry = report(q, 1, "--fix", "--dry-run", manifest=True)
            assert dry["fixed"] == 1 and Path(dry["edits"][0]["file"]).name == dep.name
            assert dep.read_text() == 'go(): puts("private")\n'
            run(q, 0, "--fix", "--atomic", manifest=True)
            assert dep.read_text() == 'go() uses io: puts("private")\n'
        finally:
            manifest.unlink()

        # A discarded edit must not shift suggestions or hide errors still on disk.
        other = wd / "other.qq"
        peer = b'g(): puts("other")\n'
        other.write_bytes(peer)
        for raw, extra in (
            (b'main(): puts("x")\nf(total) uint: totla\n', ()),
            ('f(total) uint { puts("π🪷"); totla }\r\n'.encode(), ("other.qq",)),
        ):
            path.write_bytes(raw)
            plain = report(q, 1, *extra)
            dry = report(q, 1, "--fix", "--dry-run", *extra)
            assert dry["fixed"] == 1 + len(extra) and dry["errors"] == plain["errors"]
            failed = report(q, 1, "--fix", "--atomic", *extra)
            assert failed == plain and not failed.get("fixed"), failed
            typo = next(e for e in failed["errors"] if e["code"] == "E108")
            lo, hi = typo["suggest"]["p"]
            assert raw[lo:hi] == b"totla" and typo["suggest"]["s"] == "total"
            assert path.read_bytes() == raw and other.read_bytes() == peer

        # Each caller needs one more round. Reporting an abort grants no extra repairs.
        chain = "f0() uint!bad: 1\n" + "".join(f"f{i}() uint: f{i-1}()+1\n" for i in range(1, 9))
        path.write_text(chain)
        assert report(q, 0, "--fix", "--atomic")["fixed"] == 8
        assert path.read_text() == chain.replace("()+", "()?+")
        chain += "f9() uint: f8()+1\n"
        path.write_text(chain)
        assert run(q, 1, "--json", "--fix", "--atomic") == run(q, 1, "--json")
        assert path.read_text() == chain

        before = b'main(): puts("unchanged")\r\n'
        path.write_bytes(before)
        other.write_text('g() uint: "wrong"\n')
        run(q, 1, "--fix", "--atomic", "other.qq")
        assert path.read_bytes() == before
        for flags in (("--atomic",), ("--atomic", "--dry-run", "--fix")):
            run(q, 2, *flags)

        # p.qq is last, so a failed write must also roll back other.qq.
        other.write_bytes(peer)
        other.chmod(0o640)
        path.chmod(0o444)
        try:
            if not os.access(path, os.W_OK):
                failed = report(q, 1, "--fix", "--atomic", "other.qq")
                assert not failed.get("fixed") and failed["errors"][0]["code"] == "E001", failed
                assert path.read_bytes() == before and other.read_bytes() == peer
                assert failed["errors"][0]["file"] == "p.qq", failed
        finally:
            path.chmod(0o600)
        done = report(q, 0, "--fix", "--atomic", "other.qq", "./p.qq")
        if q == stage0 and os.name == "posix":
            assert other.stat().st_mode & 0o777 == 0o640
        assert done["fixed"] == 2
        assert path.read_bytes() == before.replace(b"():", b"() uses io:")
        assert other.read_bytes() == peer.replace(b"():", b"() uses io:")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--stage0", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.stage0 and args.stage0.resolve(), Path(tmp))
    print("source edit checks passed")
