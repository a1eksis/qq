#!/usr/bin/env python3
"""Check cleanup locations in Stage 0 and Selfhost."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HANDLE = """struct Handle: n uint
Handle.close(): _=n
"""
PAIR = HANDLE + "struct Pair: a,b Handle\n"
IMPLICIT = "cannot implicitly close '{}' with a closed field"


def partial(line, col, owner, site=None):
    origin = None
    if site:
        origin = (*site[:2], f"This call closes '{owner}.{site[2]}'. Leave it live for cleanup of '{owner}'.")
    return (line, col, "E123", IMPLICIT.format(owner), origin)


CASES = (
    ("stdlib-field", """import std/str
struct Pair: a,b str.Buf
probe(p Pair) uses alloc:
 p.a.close()
 _=p.b.len
""", (partial(3, 1, "p", (4, 2, "a")),)),
    ("conditional-close", PAIR + """probe(p Pair,c bool):
 if c: p.a.close()
 _=p.b.n
""", (partial(4, 1, "p"),)),
    ("different-branch-sites", PAIR + """probe(p Pair,c bool):
 if c: p.a.close() else: p.a.close()
 _=p.b.n
""", (partial(4, 1, "p"),)),
    ("same-site-on-both-edges", PAIR + """probe(p Pair,c bool):
 p.a.close()
 if c: _=p.b.n
 _=p.b.n
""", (partial(4, 1, "p", (5, 2, "a")),)),
    ("two-fields", PAIR + """probe(p Pair):
 p.a.close()
 p.b.close()
""", (partial(4, 1, "p"),)),
    ("nested", HANDLE + """struct Inner: item Handle
struct Outer: inner Inner
probe(p Outer):
 p.inner.item.close()
""", (partial(5, 1, "p"),)),
    ("indexed", HANDLE + """struct Bag: items [2]Handle
probe(p Bag):
 p.items[0].close()
""", (partial(4, 1, "p"),)),
    ("function-scope", PAIR + """left(p Pair):
 p.a.close()
 _=p.b.n
right(p Pair):
 p.b.close()
 _=p.a.n
""", (partial(4, 1, "p", (5, 2, "a")), partial(7, 1, "p", (8, 2, "b")))),
    ("helper-call", PAIR + """done(handle *Handle): handle.close()
probe(p Pair):
 done(&p.a)
""", (partial(5, 1, "p", (6, 2, "a")),)),
    ("conditional-helper-reinit", PAIR + """maybe(q *Handle,c bool):
 if c: q.close()
probe(p Pair,c bool):
 maybe(&p.a,c)
 p.a=Handle{2}
 p.a.close()
""", (partial(6, 1, "p", (9, 2, "a")),
      (7, 2, "E123", "helper may leave an owning field only conditionally closed", None))),
    ("reinit-close", PAIR + """probe(p Pair):
 p.a.close()
 p.a=Handle{2}
 p.a.close()
""", (partial(4, 1, "p", (7, 2, "a")),)),
    ("branch-reinit-close", PAIR + """probe(p Pair,c bool):
 if c: p.a.close() else: p.a.close()
 p.a=Handle{2}
 p.a.close()
""", (partial(4, 1, "p", (7, 2, "a")),)),
    ("reinit-clears-only-one-path", PAIR + """probe(p Pair):
 p.a.close()
 p.b.close()
 p.a=Handle{2}
""", (partial(4, 1, "p", (6, 2, "b")),)),
    ("separate-exits", PAIR + """probe(p Pair,c bool):
 if c:
  p.a.close()
  return
 p.b.close()
""", (partial(4, 1, "p", (6, 3, "a")),)),
    ("whole-owner-replacement", PAIR + """probe(p Pair):
 p.a.close()
 p=Pair{Handle{3} Handle{4}}
""", (partial(4, 1, "p", (5, 2, "a")),)),
    ("uninitialized-owner", PAIR + """probe():
 p Pair
 p.a=Handle{1}
 p.b=Handle{2}
 p.a.close()
""", (partial(5, 2, "p", (8, 2, "a")),)),
    ("packed-owning-field", HANDLE + """packed struct Pair: a,b Handle
probe(p Pair) uses mem:
 p.a.close()
""", (partial(4, 1, "p", (5, 2, "a")),
      (5, 2, "E116", "cannot call method on unaligned packed struct field", None))),
    *((f"{layout}pointer-field", HANDLE + f"""{layout}struct Boxed: a *Handle
Boxed.close(): a.close()
probe(h *Handle):
 b=Boxed{{h}}
 b.a.close()
""", (partial(6, 2, "b", (7, 2, "a")),)) for layout in ("", "packed ")),
)

# Leaving the field live repairs the cleanup in every layout.
LEAVE_ALIVE = ("stdlib-field", "uninitialized-owner", "packed-owning-field", "pointer-field", "packed pointer-field")
REPAIRS = tuple((f"leave-{name}-live", source.replace("\n p.a.close()\n", "\n _=0\n")
                 .replace("\n b.a.close()\n", "\n _=0\n"), ())
                for name, source, _ in CASES if name in LEAVE_ALIVE)
REPAIRS += (("reinitialize-owned-field", PAIR + """probe(p Pair):
 p.a.close()
 p.a=Handle{2}
""", ()),)

RETURN_OWNER = """import std/str
struct Wrap: name str.Buf
make(bad bool) Wrap !bad uses alloc:
 use b=str.buf_from("ok")
 if bad: fail bad
 Wrap{name=b}
"""
MANAGED_HANDLE = HANDLE + "sink(h Handle): _=h.n\n"
DEFER_OWNER = MANAGED_HANDLE + """probe():
 h=Handle{1}
 defer h.close()
 sink(h)
"""
DOUBLE_MANAGED = DEFER_OWNER.replace(" h=Handle", " use h=Handle")
RETURN_REPLAY = MANAGED_HANDLE + """probe(b bool):
 use h=Handle{1}
 defer sink(h)
 if b: return
"""
NESTED_REPLAY = MANAGED_HANDLE + """probe():
 use h=Handle{1}
 defer:
  use k=Handle{2}
  defer sink(h)
  defer sink(k)
"""
USE_MOVE = "cannot move '{}' from a 'use' binding (bind without 'use' to transfer ownership)"
DEFER_MOVE = "cannot move 'h' while a 'defer' needs it (borrow it or let the new owner handle cleanup)"
BOTH_MOVE = "cannot move 'h' with both 'use' and 'defer' scheduled (remove both to transfer ownership)"
CLEANUP = "cleanup scheduled here"
MANAGED_MOVES = (
    ("return-from-use", RETURN_OWNER,
     ((6, 12, "E123", USE_MOVE.format("b"), (4, 2, CLEANUP)),)),
    ("pass-with-defer", DEFER_OWNER,
     ((7, 7, "E123", DEFER_MOVE, (6, 2, CLEANUP)),
      (6, 8, "E123", "use of moved owning value 'h'", None))),
    ("pass-with-both-cleanups", DOUBLE_MANAGED,
     ((7, 7, "E123", BOTH_MOVE, (6, 2, CLEANUP)),
      (6, 8, "E123", "use of moved owning value 'h'", None))),
    ("use-pending-at-return", RETURN_REPLAY,
     ((6, 13, "E123", USE_MOVE.format("h"), (5, 2, CLEANUP)),)),
    ("use-pending-in-nested-defer", NESTED_REPLAY,
     ((9, 14, "E123", USE_MOVE.format("k"), (7, 3, CLEANUP)),
      (8, 14, "E123", USE_MOVE.format("h"), (5, 2, CLEANUP)))),
    ("defer-pending-in-same-scope", DEFER_OWNER.replace(" sink(h)", " defer sink(h)"),
     ((7, 13, "E123", DEFER_MOVE, (6, 2, CLEANUP)),
      (6, 8, "E123", "use of moved owning value 'h'", None))),
)
MANAGED_REPAIRS = (
    ("return-without-use", RETURN_OWNER.replace(" use b=", " b="), ()),
    ("borrow-with-defer", DEFER_OWNER.replace("sink(h Handle)", "sink(h const *Handle)").replace(" sink(h)", " sink(&h)"), ()),
    ("remove-both-cleanups", DOUBLE_MANAGED.replace(" use h=", " h=").replace(" defer h.close()\n", ""), ()),
)


def check(compiler, folder, name, source, expected, *, plain=False):
    path = folder / "main.qq"
    path.write_text(source, encoding="utf-8")

    def run(*flags):
        return subprocess.run(
            [str(compiler), "check", "--no-cache", *flags, str(path)], text=True, capture_output=True,
            timeout=30, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
        )

    proc = run("--json")
    assert proc.returncode == int(bool(expected)), (compiler, name, proc.stdout, proc.stderr)
    rows = []
    for item in json.loads(proc.stdout).get("errors", []):
        assert Path(item["file"]).resolve() == path, (compiler, name, item)
        origin = item.get("origin")
        if origin:
            assert Path(origin["file"]).resolve() == path and not origin.get("chain"), (compiler, name, item)
            origin = (origin["line"], origin["col"], origin["reason"])
        rows.append((item["line"], item["col"], item["code"], item["msg"], origin))
    assert Counter(rows) == Counter(expected), (compiler, name, rows, expected)
    if plain:
        proc = run()
        output = proc.stdout + proc.stderr
        assert proc.returncode == 1, (compiler, name, output)
        for line, col, code, msg, origin in expected:
            assert f":{line}:{col}: error[{code}]: {msg}" in output, (compiler, name, output)
            if origin:
                assert f":{origin[0]}:{origin[1]}: note: {origin[2]}" in output, (compiler, name, output)
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        for case in CASES + MANAGED_MOVES + REPAIRS + MANAGED_REPAIRS:
            stage0 = check(options.qqc.resolve(), folder, *case, plain=case in MANAGED_MOVES)
            selfhost = check(options.qq.resolve(), folder, *case, plain=case in MANAGED_MOVES)
            assert stage0 == selfhost, (case[0], stage0, selfhost)
    print(f"PASS {len(CASES + MANAGED_MOVES)} E123 cleanup cases and {len(REPAIRS + MANAGED_REPAIRS)} repairs in both compilers")
