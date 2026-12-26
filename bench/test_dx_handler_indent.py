"""Guard against a second indented statement becoming an unconditional argument."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = """mut count=0
load() uint!bad: 7
tick() uint uses state:
 count+=1
 8
take(a uint,b uint=0) uint: a+b
skip<T>(f T,b uint=0) uint: b
main() uint uses state:
"""
AMBIGUOUS = """ _=take(load() !bad:
  tick()
  tick()
 )
 count
"""
NEGATIVE = """ok() int!bad: 7
take(a int,b int=0) int: a+b
wrapper() int!stop:
 take(ok() catch bad:
  fail stop
  -1)
main() int: wrapper() !stop: 9
"""
ESCAPED = r'''label() str!bad: "ok"
pair(x str,y uint=0) uint: x.len+y
main() uint uses alloc:
 a=f"{pair(label() !bad:
  \"two\"
 3)}"
 0
'''
CONTROLS = """both() uint!bad|other: fail other
identity<T>(x T) T: x
label() str!bad: "ok"
pair(x str,y uint) uint: x.len+y
""" + HEADER + """ a=take(load() !bad: {
  tick()
  tick()
 })
 b=take(load() catch bad:
  tick(),
  1)
 c=take(load() !bad:
  tick()
 )
 d=take(both() !bad:
  tick()
 !other: 4)
 e=take(load() !bad: 8
  2)
 f=load() !bad:
  tick()
  tick()
 g,h=(load() !bad:
  tick(),
  load() catch bad:
  tick())
 i=take(load() !bad:
  identity<uint>(8)
  -1)
 j=take(load() !bad:
  r"hello
world"
  .len)
 k=pair(label() !bad:
  r"two
lines" 3)
 assert(a==7 && b==8 && c==7 && d==4 && e==9 && f==7)
 assert(g==7 && h==7 && i==7 && j==7 && k==5)
 p=take(if true { 7 } else:
  tick(),
  1)
 q=take(if true { 7 } else {
  tick()
  tick()
 })
 r=take(match true:
  _: 7,
  1)
 assert(p==8 && q==7 && r==8)
 count
"""


def check_call_only_scope(run, driver):
    outer = "main() int:\n assert(true)\n @\n 0\n"
    handler = "load() int!bad: fail bad\nmain() int:\n load() !_: {\n  @\n  0\n }\n"
    hint = "bare `{ ... }` is a struct literal. Use `if true { ... }` for a local scope"
    generic = "struct literal requires a struct type"

    def rejects(source, expected):
        result = run(source, "check", "--json", "--no-cache")
        assert result.returncode == 1, (driver, source, result)
        errors = json.loads(result.stdout)["errors"]
        actual = [(e["code"], e["line"], e["col"], e["msg"]) for e in errors]
        assert actual == expected, (driver, source, actual)

    for snippet, block, line, col in (
        (outer, "{ assert(true) }", 3, 2),
        (handler, "{ assert(true in (true,false)) // validate\n   assert(true) }", 4, 3),
    ):
        rejects(snippet.replace("@", block), [("E116", line, col, hint)])
        result = run(snippet.replace("@", "if true " + block), "check", "--json", "--no-cache")
        assert result.returncode == 0, (driver, result)

    for prefix, block, line, col in (
        ("", "{}", 3, 2),
        ("", "_={ assert(true) }", 3, 4),
        ("", "{ assert(true), assert(true) }", 3, 2),
        ("", "{ (assert(true)), }", 3, 2),
        ("number() int: 1\n", "{ assert(true); number() }", 4, 2),
        ("with(x int): assert(x==0)\n", "{ with(0) }", 4, 2),
    ):
        rejects(prefix + outer.replace("@", block), [("E116", line, col, generic)])
    rejects(outer.replace("@", "{ n=1 }"), [("E116", 3, 2, hint)])
    rejects(outer.replace("@", "{ assert() }"), [
        ("E111", 3, 4, "'assert' expects 1 argument(s), got 0"),
        ("E116", 3, 2, generic),
    ])


def check(driver, folder):
    def run(source, *args):
        (folder / "main.qq").write_text(source, encoding="utf-8")
        return subprocess.run([driver, *args, "main.qq"], check=False, cwd=folder, text=True,
                              env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
                              capture_output=True, timeout=30)

    for body in (
        HEADER + AMBIGUOUS,
        HEADER + AMBIGUOUS.replace("!bad", "catch bad"),
        HEADER + AMBIGUOUS.replace("take(", "[").replace(" )", " ]"),
        HEADER + AMBIGUOUS.replace("take(", "(1, "),
        HEADER + AMBIGUOUS.replace("load()", "if false: 9 else: load()"),
        HEADER + AMBIGUOUS.replace("!bad:", "!bad: // fallback"),
        HEADER + AMBIGUOUS.replace("load() !bad:", "if true { 7 } else:"),
        HEADER + AMBIGUOUS.replace("!bad:", "!bad: if false { 2 } else:"),
        HEADER + AMBIGUOUS.replace("!bad:", "catch bad: if false: 2 else:"),
        HEADER + AMBIGUOUS.replace("load() !bad:", "trust:"),
        HEADER + AMBIGUOUS.replace("take(load() !bad:", "skip(||:"),
        HEADER + AMBIGUOUS.replace("take(load() !bad:", "skip(move ||:"),
        HEADER + AMBIGUOUS.replace("load() !bad:\n  tick()", "match true:\n  _ => tick()"),
        NEGATIVE,
        ESCAPED,
    ):
        report = run(body, "check", "--json")
        assert report.returncode == 1, (driver, body, report.stdout, report.stderr)
        errors = json.loads(report.stdout)["errors"]
        where = [(e["code"], e["line"], e["col"]) for e in errors]
        stop = body.rindex(":", 0, body.rindex("\n "))
        assert where == [("E010", body.count("\n", 0, stop) + 1, stop - body.rindex("\n", 0, stop))], errors
        assert "'{ ... }'" in errors[0]["msg"] and "','" in errors[0]["msg"], errors

    same_line = ESCAPED.replace(r'\"two\"' + "\n", 'r"two\n"')
    same_line = same_line.replace("pair(x", "pair(h,x").replace("pair(label", r'pair(\"one\", label')
    result = run(same_line, "check", "--json")
    assert not result.returncode, (driver, result.stdout, result.stderr)
    result = run(CONTROLS, "run", "-t", "interp")
    assert not result.returncode, (driver, result.returncode, result.stdout, result.stderr)
    check_call_only_scope(run, driver)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-handler-") as td:
        for exe in (args.qqc, args.qq):
            check(exe.resolve(), Path(td))
    print("PASS handler boundaries in both compilers")


if __name__ == "__main__":
    main()
