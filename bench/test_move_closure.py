#!/usr/bin/env python3
"""Check owned closure diagnostics and ordinary operators on a value named move."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    ("fallible_literal", "E116", "fallible move", """main() uint uses alloc:
 f OwnedFn()=move || { fail bad }
 0
"""),
    ("fallible_branch", "E116", "fallible move", """main() uint uses alloc:
 z=move || { fail bad }
 f OwnedFn()=if true: z else: return 1
 0
"""),
    ("result_guard", "E116", "signature does not match", """opt<F>(f F) ?F: f
main() uint uses alloc:
 f OwnedFn()=opt(move || { 8 }) else return 1
 0
"""),
    ("scoped_callback", "E116", "expected 'Fn(*uint)', got 'owned closure'", """test "scoped and owned callbacks":
 f Fn(*uint)=move |x *uint| { *x+=1 }
"""),
    ("void", "E116", "must have a value type", 'test "void": f=move |p void| { 1 }\n'),
    ("return_capture", "E122", "returned value refers to local", """bad() *uint:
 n=0
 f=move || { &n }
 f()
"""),
    ("return_argument", "E122", "returned value refers to local", """bad() *uint:
 n=0
 f=move |p *uint| { p }
 f(&n)
"""),
    ("moved_argument", "E123", "moved owning value 'b'", """import std/str
bad() uses alloc:
 b=str.buf_from("hello")
 f=move |s str.Buf| { s }
 _=f(b)
 _=b.len
"""),
    ("malformed", "E010", "expected a type", 'test "missing type": f=move |p *| { p }\n'),
    ("missing_pointee", "E010", "expected a type", 'test "missing type": f=move |p const ***, q uint| { p }\n'),
    ("missing_element", "E010", "expected a type", 'test "missing type": f=move |p ?[]| { p }\n'),
    ("depth", "E020", "nesting depth", 'test "depth": f=move |p ' + "*" * 520 + 'uint| { 1 }\n'),
    ("spelling", "E108", "try 'mode'", 'test "spelling":\n mode=false\n _=move || true\n'),
    ("expression", "E010", "move |x uint| { x+1 }", '''test "typed expression":
 f=move |x uint| x+1
 assert(f(4)==5)
'''),
    ("logical", "E108", "move || { x+1 }", '''test "zero arguments":
 x=41
 f=move || x+1
 assert(f()==42)
'''),
)
VALID = '''struct Flag: move bool
Flag.read(rhs bool) bool: move || rhs
read(use p Flag,rhs bool) bool: move || rhs
logic(move, rhs bool) bool: move || rhs
mask(move, a, b, c uint) uint: move | a + b | c
product(move, a, b, c uint) uint: move | a * b | c
sum(x,y uint) uint: x+y

test "logical and bitwise operators on a binding named move":
 assert(logic(false,true) && Flag{false}.read(true) && read(Flag{false},true))
 assert(mask(1,3,3,8)==15 && product(1,2,3,8)==15)
 move=1
 x=2
 y=4
 z=8
 assert(sum(move | x y | z)==15)
 assert(3 in (1+move || { 3 }()))

test "braces keep closure syntax available":
 move=false
 assert(move || true)
 f=move || { 42 }
 g=move |x,y uint| { x+y }
 assert(f()==42 && g(1,2)==3)
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-move-closure-") as temp:
        directory = Path(temp)
        for name, code, hint, text in CASES:
            source = directory / f"{name}.qq"
            source.write_text(text, encoding="utf-8")
            results = []
            for exe in (args.qqc.resolve(), args.qq.resolve()):
                result = subprocess.run([exe, "check", "--json", source], cwd=ROOT, env=env,
                                        text=True, capture_output=True, timeout=30)
                if result.returncode != 1:
                    raise SystemExit(f"{exe.name} {name} unexpectedly returned {result.returncode}\n{result.stdout}{result.stderr}")
                errors = json.loads(result.stdout)["errors"]
                codes = [e["code"] for e in errors]
                if codes != [code] or hint not in errors[0]["msg"]:
                    raise SystemExit(f"{exe.name} {name} unexpected diagnostics {errors}")
                results.append([(e["code"], e["line"], e["col"], e["msg"]) for e in errors])
            if results[0] != results[1]:
                raise SystemExit(f"{name} compiler mismatch {results}")
        (directory / "flags.qq").write_text("move=false\n", encoding="utf-8")
        # Speculatively parsing each array index as a type used to reparse the nested expression.
        index = "move | a[" * 32 + "0" + "]" * 32
        nested = f'\ntest "nested indexes":\n move=0\n a=[0]\n assert(({index})==0)\n'
        (directory / "valid.qq").write_text(VALID + nested, encoding="utf-8")
        (directory / "imported.qq").write_text('import flags.*\ntest "imported": assert(move || true)\n', encoding="utf-8")
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for name in ("valid.qq", "imported.qq"):
                subprocess.run([exe, "test", "-t", "interp", directory / name], cwd=ROOT, env=env, check=True, timeout=60)
    print("PASS owned closure diagnostics and contextual move operators in both compilers")


if __name__ == "__main__":
    main()
