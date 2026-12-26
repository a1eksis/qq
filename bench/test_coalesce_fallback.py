#!/usr/bin/env python3
"""Exercise early exits from an optional fallback in both compilers."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = """import std/str

step(out *uint, digit uint) uint:
 *out=*out*10+digit
 digit
present(out *uint, yes bool) ?uint:
 _=step(out,2)
 if yes: 7 else: none
sum(a,b,c uint) uint: a+b+c
add(a,b uint) uint: a+b
read(out *uint, yes bool) uint:
 defer _=step(out,5)
 value=present(out,yes) ?? return 3
 sum(step(out,1), value, step(out,4))
fail_read(n ?uint) uint!missing: add(n ?? fail missing,1)
choose(n ?uint) uint: (n ?? return 2+3)*2
normal(n ?uint) bool: n ?? 3 == 3
guard(n ?bool, out *uint):
 if n ?? return:
  *out=8
guard_braced(n ?bool, out *uint) {
 if n ?? return { *out=9 }
}
struct Pair: n uint
pair(p ?Pair) Pair: p ?? return .{10}
part(s str, start ?uint, out *uint):
 v=s[start ?? return ..2]
 *out=v.len
get(i uint) ?uint: if i==1: none else: i+1
gate(i uint) ?bool: if i==1: none else: true
scan(out *uint, use_break bool) uint:
 n=0
 for i..3:
  defer *out+=1
  if use_break:
   n=n*10+add(get(i) ?? break,0)
  else:
   n=n*10+(get(i) ?? continue)
 n
loop_header() uint:
 n=0
 for i..3:
  while gate(i) ?? break: break
  n++
 n
buffer(yes bool) ?str.Buf uses alloc:
 if !yes: return none
 str.repeat("x",4)
count(yes bool) uint uses alloc:
 use b=buffer(yes) ?? return 5
 b.len

main() uint uses alloc panic:
 out=0
 assert(read(&out,true)==12 && out==2145)
 out=0
 assert(read(&out,false)==3 && out==25)
 assert((fail_read(none) !missing: 8)==8)
 assert((fail_read(6) !missing: 8)==7)
 assert(choose(3)==6 && choose(none)==5)
 assert(normal(none) && !normal(4))
 out=0
 guard(none,&out)
 assert(out==0)
 guard(true,&out)
 assert(out==8)
 guard_braced(none,&out)
 assert(out==8)
 guard_braced(true,&out)
 assert(out==9)
 assert(pair(none).n==10 && pair(Pair{11}).n==11)
 part("ab",none,&out)
 assert(out==9)
 part("ab",0,&out)
 assert(out==2)
 out=0
 assert(scan(&out,false)==13 && out==3)
 out=0
 assert(scan(&out,true)==1 && out==2)
 assert(loop_header()==1)
 assert(count(true)==4 && count(false)==5)
 0
"""
PAYLOAD = """add(a,b uint) uint: a+b
read(n ?uint) uint!bad(uint): add(n ?? fail bad(add(3,4)),1)
handle(n ?uint) uint: read(n) !bad(value): value
"""
INVALID = (
    ("no_loop", "f(x ?uint) uint: x ?? break\n", "E119", "'break' requires an enclosing loop"),
    ("no_loop_continue", "f(x ?uint) uint: x ?? continue\n", "E119", "'continue' requires an enclosing loop"),
    ("missing_value", "f(x ?uint) uint: x ?? return\n", "E116", "missing return value"),
    ("missing_tag", "add(a,b uint) uint: a+b\nf(x ?uint) uint!bad: add(x ?? fail,1)\n", "E011", "expected error tag"),
    ("unhandled_error", "f(x ?uint) ?uint!bad: if x==none: fail bad else: x\ng(x ?uint) uint: f(x) ?? return 8\n",
     "E112", "unhandled error"),
    ("defer", "f(x ?uint):\n defer { _=(x ?? return) }\n", "E116", "inside a 'defer' block"),
)


def run(exe: Path, source: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(exe), *args, source.name], cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True, text=True, timeout=25, check=False,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-coalesce-fallback-") as raw:
        root = Path(raw)
        program = root / "runtime.qq"
        program.write_text(RUNTIME, encoding="utf-8")
        payload = root / "payload.qq"
        payload.write_text(PAYLOAD, encoding="utf-8")
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for target in ("interp", "native"):
                proc = run(exe, program, "run", "-t", target)
                assert proc.returncode == 0, (exe, target, proc)
            proc = run(exe, payload, "check", "--json")
            assert proc.returncode == 0 and json.loads(proc.stdout)["ok"], (exe, proc)
            for name, text, code, message in INVALID:
                source = root / f"{name}.qq"
                source.write_text(text, encoding="utf-8")
                proc = run(exe, source, "check", "--json")
                row = json.loads(proc.stdout)
                assert proc.returncode == 1 and not row["ok"], (exe, name, proc)
                assert [(e["code"], message in e["msg"]) for e in row["errors"]] == [(code, True)], (exe, name, row)
    print("PASS early coalescing exits in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
