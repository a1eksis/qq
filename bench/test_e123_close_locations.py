#!/usr/bin/env python3
"""Check close-site evidence in Stage 0 and Selfhost."""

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


def check(compiler, folder, name, source, expected):
    path = folder / "main.qq"
    path.write_text(source, encoding="utf-8")
    proc = subprocess.run(
        [str(compiler), "check", "--json", "--no-cache", str(path)],
        text=True,
        capture_output=True,
        timeout=30,
        env=dict(os.environ, QQ_STD=str(ROOT / "std")),
    )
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
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        for case in CASES + REPAIRS:
            stage0 = check(options.qqc.resolve(), folder, *case)
            selfhost = check(options.qq.resolve(), folder, *case)
            assert stage0 == selfhost, (case[0], stage0, selfhost)
    print(f"PASS {len(CASES)} E123 close-site cases and {len(REPAIRS)} repairs in both compilers")
