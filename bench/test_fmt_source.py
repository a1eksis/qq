#!/usr/bin/env python3
"""Check source validity, comment boundaries and stable formatting across both lexers."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LITERAL = br'f"{\"x//}\"}"'
SOURCE = (b"/// Preserve docs.\nmain() uses alloc:\n  _ = " + LITERAL +
          b" // tail\n  _ = 0 // next\n")
CALLBACKS = b"""call(f Fn(uint) uint) uint: f(8)
pick(n,max uint) uint: max
struct Pair: a,min uint
main() uint:
 n=1
 hi=call(|x| { n max= pick(n max=x); n })
 lo=call(|x| {
  a=12
  a min= x
  b=a
  min=4
  p=Pair{b min=min}
  p.a+p.min
 })
 hi*10+lo
"""
EXPLICIT_RECORD_PREFIX = b"""struct P: n uint
struct Box<T>: v T
id<T>(v T) T: v
pick(f Fn(Box<uint>) Box<uint>, p P) uint: f(Box<uint>{p.n}).v
pair(a,b P) uint: 10*a .n+b.n
make(n uint) P: .{=n}
main() uint uses alloc:
 a P[2] = [P{1} .{2}]
 s=f"{pair(.{7} .{8})}"
 n=pick(id<
  Box<uint>> .{3})
 pair(make(n) .{4})+pair(a[1] .{5})+s.len
"""
BARE_CR = (
    b"main() uint:\r 1\n",
    b"main() uint: 1 // tail\rbad syntax\n",
    b"// line\rbad syntax\nmain() uint: 1\n",
)
CR_MESSAGE = rb"carriage return|\bcr\b|crlf|\\r"
BAD_INPUTS = [
    *((raw, CR_MESSAGE) for raw in BARE_CR),
    (b"// \xff\nmain() uint: 1\n", rb"utf-?8"),
    (b"\xef\xbb\xbfmain() uint: 1\n", rb"bom|byte.order|utf-?8"),
]


def interpolation(qq, qqc, cwd, source, run, settings):
    if __package__:
        from .lsp_session import Client, span, stdio_process, units
    else:
        from lsp_session import Client, span, stdio_process, units
    base = ("measure(s str,x uint) uint: s.len+x\nlater() uint: 7\n"
            "take(a,b,c str,d uint) uint: a.len+b.len+c.len+d\n"
            "parse(s str) uint!bad|other: s.len\nmain() uint uses alloc:\n")
    nested = r'a=f"{f\"é{measure(\"🙂\", later()):04x}\"}"'

    def diagnostic(expression, needle, code):
        text = base + " " + expression + "\n 0\n"
        source.write_text(text)
        prefix = text[:text.index(needle)]
        where = (prefix.count("\n") + 1, len(prefix.rsplit("\n", 1)[-1].encode()) + 1)
        for exe in (qq, qqc):
            errors = json.loads(run(exe, "check", "--json", source.name, status=1))["errors"]
            assert [(e["code"], e["line"], e["col"]) for e in errors] == [(code, *where)], errors

    for expression in (
        nested,
        # Two enclosing interpolations remove escapes at the same byte boundary.
        r'a=f"{f\"{take("α\", \\"🙂", \"é\\", later()):04x}\"}"',
        r'a=f"{f\"{take("a\", f\\"b{parse("x") !bad|other:later}", f\"c\\", 7)}\"}"',
        r'a=f"π{measure(r\"🙂\", later()):04x}"',
        r'a=f"{measure(\"🙂\",' + "\n  later())}\"",
    ):
        diagnostic(expression.replace("later", "missing"), "missing", "E108")
    diagnostic(nested.replace("later()", "`"), "`", "E006")

    # Restoring a position must not decode the inner token a second time.
    source.write_text('pair(x str,y str="default") uint: 20*x.len+y.len\nmain() uint uses alloc:\n'
                      + r' s=f"{f\"{pair("x\", \"y")}\"}"' + "\n s.len\n")
    for exe in (qq, qqc):
        run(exe, "run", "-t", "interp", source.name, status=2)

    # Reference lookup needs the original token slice even before the first escape.
    text = base + " " + nested + "\n" + r' b=f"{later()+measure(\"ok\", 0)}"' + "\n 0\n"
    uri = source.as_uri()
    with stdio_process([qq, "lsp"], cwd=cwd, env=settings) as proc:
        client = Client(proc)
        client.call("initialize", {"capabilities": {}})
        client.send("initialized", {})
        assert not client.edit("Open", text, 1, uri)
        for line in (base.count("\n"), base.count("\n") + 1):
            pos = units(text.splitlines()[line].split("later")[0]) + 1
            assert client.definition(line, pos, uri) == {"uri": uri, "range": span(1, 0, 5)}
        client.call("shutdown", None)
        client.send("exit", None)


def unexpected_character(qq, qqc, source, run):
    for ch, shown in (("$", "$"), ("×", "×"), ("🌟", "🌟"), ("\\", "\\"), ("\u200e", r"\u{200e}")):
        source.write_bytes(f"main() uint:\r\n 1 {ch}\r\n".encode())
        raw = f"unexpected character '{ch}'"
        rendered = f"unexpected character '{shown}'"
        compact = f"{source.name}:2:4 E006 {rendered}\n".encode()
        header = re.escape(f"{source.name}:2:4: error[E006]: {rendered}".encode())
        for exe in (qqc, qq):
            data = json.loads(run(exe, "check", "--json", source.name, status=1))
            diagnostic, = data["errors"]
            assert not data["ok"] and (
                diagnostic["file"], diagnostic["line"], diagnostic["col"], diagnostic["code"], diagnostic["msg"]
            ) == (source.name, 2, 4, "E006", raw), data
            assert run(exe, "check", "--compact", source.name, status=1) == compact
            run(exe, "check", source.name, status=1, message=rb"(?m)^" + header + rb"$")


def verify(qq, qqc, cwd):
    source = cwd / "input.qq"
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")

    def run(exe, *args, status=0, message=None):
        p = subprocess.run([exe, *args], cwd=cwd, env=settings, capture_output=True, timeout=20)
        assert p.returncode == status, p
        if message:
            assert b"input.qq" in p.stderr and re.search(message, p.stderr, re.I), p
            p.stderr.decode("utf-8")
        else:
            assert not p.stderr, p
        return p.stdout

    def check(data, message=None):
        source.write_bytes(data)
        for exe in (qq, qqc):
            run(exe, "check", source.name, status=int(bool(message)), message=message)

    interpolation(qq, qqc, cwd, source, run, settings)
    unexpected_character(qq, qqc, source, run)

    # The escaped string contains comment and brace tokens. Only the actual
    # trailing comments disappear in dense mode. All modes preserve the docs.
    crlf = SOURCE.replace(b"\n", b"\r\n")
    check(crlf)
    check(SOURCE)
    for mode in ("--canon", "--pretty", "--dense"):
        source.write_bytes(SOURCE)
        out = run(qq, "fmt", mode, source.name)
        assert out.count(LITERAL) == 1 and out.count(b"/// Preserve docs.") == 1, out
        assert re.search(rb"(?m)^ +_ *= *0\b", out), out
        for comment in (b"// tail", b"// next"):
            assert out.count(comment) == int(mode != "--dense"), out
        check(out)
        assert run(qq, "fmt", mode, source.name) == out
        assert not run(qq, "fmt", mode, "--check", source.name)
        source.write_bytes(crlf)
        assert not run(qq, "fmt", mode, "-w", source.name)
        assert source.read_bytes() == out
        source.write_bytes(b"")
        assert not run(qq, "fmt", mode, source.name)

    # Parentheses suppress newlines. Keep word assignments distinct from names
    # in calls, record literals and fresh bindings on the next physical line.
    # Preserve the separator before a new .{...} argument and the tight prefix inside it.
    for data, expected in ((CALLBACKS, 92), (EXPLICIT_RECORD_PREFIX, 61)):
        for flags in (None, (), ("--canon",), ("--pretty",), ("--dense",)):
            source.write_bytes(data)
            if flags is not None:
                formatted = run(qq, "fmt", *flags, source.name)
                source.write_bytes(formatted)
                assert run(qq, "fmt", *flags, source.name) == formatted
            for exe in (qq, qqc):
                run(exe, "run", "-t", "interp", source.name, status=expected)

    # Columns use original UTF-8 byte offsets, even after a CRLF and a multibyte scalar.
    source.write_bytes("// header\r\n// π\rmain() uint: 1\n".encode())
    for exe in (qq, qqc):
        data = json.loads(run(exe, "check", "--json", source.name, status=1))
        assert [(d["code"], d["line"], d["col"]) for d in data["errors"]] == [("E006", 2, 6)], data

    for raw, message in BAD_INPUTS:
        if raw in BARE_CR:
            check(raw, message)
        else:
            source.write_bytes(raw)
        for flags in ((), ("--check",), ("--dense", "-w")):
            assert not run(qq, "fmt", *flags, source.name, status=1, message=message)
            assert source.read_bytes() == raw, (flags, raw)

    # A failed input must neither poison the next file nor hide its own error.
    good = cwd / "next.qq"
    good.write_bytes(SOURCE)
    original, message = BAD_INPUTS[-1]
    source.write_bytes(original)
    expected = run(qq, "fmt", "--pretty", good.name)
    assert not run(qq, "fmt", "--pretty", "-w", source.name, good.name,
                   status=1, message=message)
    assert source.read_bytes() == original and good.read_bytes() == expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_fmt_source_") as td:
        verify(args.qq.resolve(), args.qqc.resolve(), Path(td))
    print("PASS formatter stability, source diagnostics and multi-file writes")


if __name__ == "__main__":
    main()
