#!/usr/bin/env python3
"""Check optional void tags, expression effects and Wasm stack balance."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
CASES = (
    ("injection", 47, """
mut seen uint = 0
mut published ?void = none
produce(k uint) uses state:
 if published==none: seen=seen*10+k
read(pick bool) ?void uses state: return if pick: produce(1) else: produce(2)
retained() ?void uses state:
 defer { produce(5) }
 return produce(4)
nested() ? ?void uses state: return produce(6)
forward(x ?void) ?void: return x?
main() uint uses state:
 local ?void = produce(3)
 if local==none||seen!=3: return 1
 if forward(read(false))==none||forward(none)!=none||seen!=32: return 2
 if retained()==none||seen!=3245: return 3
 if x=nested():
  if x==none||seen!=32456: return 4
 else: return 5
 published=produce(7)
 if published==none||seen!=324567: return 6
 47
"""),
    ("operators", 47, """
mut seen uint = 0
produce(k uint) uses state { seen=seen*10+k }
optional(found bool) ?void uses state:
 if found: return produce(1)
 none
main() uint uses state panic:
 optional(false) ?? produce(2)
 optional(true) ?? trap()
 value ?void=none
 value ??= if seen==21: produce(4) else: produce(9)
 value ??= trap()
 if _=optional(false): return 1
 elif proof=value:
  use_proof = || { _=proof; uint(11) }
  if use_proof()!=11: return 2
 else: return 2
 while proof=value:
  _ = proof
  value=none
 if seen!=214||value!=none: return 3
 47
"""),
    ("zero_width", 47, """
mut seen uint=0
produce(k uint) uses state { seen=seen*10+k }
where(p *uint,k uint) *void uses state mem:
 produce(k)
 p as *void
probe(p *uint) ?void uses state mem: return load(where(p,1))
read(p *uint) ?void uses state mem: return *where(p,2)
pair() (void,uint) uses state: (produce(7),47)
main() uint uses state mem:
 n=23
 if probe(&n)==none||read(&n)==none: return 1
 store(where(&n,3),produce(4))
 *where(&n,5)=produce(6)
 value ?void=none
 answer=0
 value,answer=pair()
 result = match load(where(&n,8)):
  0: answer
  _: 3
 if value==none||seen!=12345678||n!=23: return 2
 result
"""),
    ("terminating_record", 39, """
struct Record: a, b, c uint
make() ?Record: Record{2,3,4}
read(stop,pick bool) uses io:
 if stop: return if pick: exit(37) else: exit(39)
 make()
main() uint uses io:
 _=read(true,false)
 99
"""),
)


WASM_ABI = ("void_parameter", 47, """
keep(_ignored void,n uint) uint: n
main() uint:
 f fn(void,uint) uint=keep
 _=f
 47
""")


def run(command, env):
    return subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=60)


def check(args, target, name, expected, source, tmp, env):
    src = tmp / f"{name}.qq"
    src.write_text(source.lstrip(), encoding="utf-8")
    flags = ["--release", "-t", target]
    if target in ("interp", "native"):
        result = run([args.qq, "run", *flags, src], env)
    else:
        artifact = tmp / (f"{name}.c" if target == "c11" else f"{name}.wasm")
        options = []
        if target == "wasm32-wasi":
            receipt = tmp / f"{name}.json"
            options = ["--verify-output", "--receipt", receipt]
        result = run([args.qq, "build", *flags, *options, "-o", artifact, src], env)
        if result.returncode:
            return f"build failed\n{result.stderr}"
        if target == "c11":
            exe = tmp / f"{name}-c11"
            result = run([args.clang, "-std=c11", "-O2", artifact, "-lm", "-o", exe], env)
            if result.returncode:
                return f"C11 compile failed\n{result.stderr}"
            result = run([exe], env)
        else:
            if json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"] is not True:
                return "Wasm output verification did not pass"
            result = run([args.wasmtime, "run", artifact], env)
    if (result.returncode, result.stdout, result.stderr) != (expected, "", ""):
        return f"expected exit {expected}, got {result.returncode}\n{result.stdout}{result.stderr}"
    return ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-t", "--target", action="append", choices=("interp", "native", "c11", "wasm32-wasi"))
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--wasmtime", default="wasmtime")
    args = parser.parse_args()
    args.qq = args.qq.resolve()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    failed = False
    with tempfile.TemporaryDirectory(prefix="qq-optional-void-") as root:
        for target in args.target or ("c11", "wasm32-wasi"):
            cases = CASES + (WASM_ABI,) if target == "wasm32-wasi" else CASES
            for name, expected, source in cases:
                error = check(args, target, name, expected, source, Path(root), env)
                print(f"{'FAIL' if error else 'PASS'} {target} {name}")
                if error:
                    print(error)
                failed |= bool(error)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
