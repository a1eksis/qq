#!/usr/bin/env python3
"""Check x86-64 forwarding-call inlining with verified output and side effects."""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''
import std/io
mut calls uint = 0

leaf(x uint) uint: x * 3 + 7
forward(x uint) uint: leaf(x)
forward2(x uint) uint: forward(x)
maybe(x uint) ?uint:
 if (x & 3) == 0: return none
 x * 5 + 1
forward_opt(x uint) ?uint: maybe(x)
touch(v bool) bool uses state:
 calls++
 v
forward_bool(v bool) bool uses state:
 touch(v)

main() int uses io alloc state:
 total = 0
 for i..200000: total += forward2(i)
 a = false && forward_bool(true)
 b = true && forward_bool(false)
 c = true || forward_bool(true)
 d = false || forward_bool(true)
 io.println(f"sum={total} calls={calls} bools={a}{b}{c}{d}")
 opt_total = 0; opt_hits = 0
 for i..200000:
  if v = forward_opt(i):
   opt_total += v; opt_hits++
 io.println(f"optional={opt_total} hits={opt_hits}")
 0
'''
EXPECTED = b"sum=60001100000 calls=2 bools=falsefalsetruetrue\noptional=75000150000 hits=150000\n"
OPTIONAL_VALUE_SOURCE = r'''
import std/io
maybe(x uint) ?uint:
 if (x & 3) == 0: return none
 x * 5 + 1
forward_opt(x uint) ?uint: maybe(x)
main() int uses io alloc:
 total = 0
 for i..1000:
  value = forward_opt(i)
  total += value ?? 0
 io.println(f"assigned={total}")
 0
'''
OPTIONAL_VALUE_EXPECTED = b"assigned=1875750\n"
FALLBACK_SOURCE = r'''
import std/io
import std/str
forward_find(hay, needle str) ?uint: str.find(hay, needle)
main() int uses io alloc:
 hay = "prefix-target-end"; total = 0; found = 0; missing = 0
 for i..10000:
  if v = forward_find(hay, "target"):
   total += v; found++
  if forward_find(hay, "absent") == none: missing++
 io.println(f"found={total}/{found} missing={missing}")
 0
'''
FALLBACK_EXPECTED = b"found=70000/10000 missing=10000\n"
SIGNED_FALLBACK_SOURCE = r'''
import std/io
slow(x int) ?int:
 a = x + 1; b = a + 1; c = b + 1; d = c + 1; e = d + 1; f = e + 1
 if x < 0: return x
 none
forward_signed(x int) ?int: slow(x)
main() int uses io alloc:
 total int = 0; hits = 0
 for i..4:
  x = (i as int) - 2
  if v = forward_signed(x):
   total += v; hits++
 io.println(f"signed={total} hits={hits}")
 0
'''
SIGNED_FALLBACK_EXPECTED = b"signed=-3 hits=2\n"
CHAIN_SOURCE = r'''
import std/io
maybe(x uint) ?uint:
 if (x & 3) == 0: return none
 x * 5 + 1
forward_opt(x uint) ?uint: maybe(x)
forward_opt2(x uint) ?uint: forward_opt(x)
main() int uses io alloc:
 total = 0; hits = 0
 for i..1000:
  if v = forward_opt2(i):
   total += v; hits++
 io.println(f"chain={total} hits={hits}")
 0
'''
CHAIN_EXPECTED = b"chain=1875750 hits=750\n"
SHAPE_SOURCE = r'''
maybe(x uint) ?uint:
 if (x & 3) == 0: return none
 x * 5 + 1
forward_opt(x uint) ?uint: maybe(x)
main() int uses alloc:
 total = 0
 for i..1000:
  if v = forward_opt(i): total += v
 if total == 1875750: 0 else: 1
'''
ADDRESS_SOURCE = r'''
import std/io
get(p *uint) uint uses mem: *p
forward(x uint) uint uses mem: get(&x)
main() int uses io alloc mem:
 x = 7
 got = forward(x)
 io.println(f"got={got} x={x}")
 0
'''
ADDRESS_EXPECTED = b"got=7 x=7\n"
STATEFUL_SOURCE = r'''
import std/io
mut calls uint = 0
side(x uint) ?uint uses state:
 calls++
 if (x & 1) == 0: return none
 x + 10
forward1(x uint) ?uint uses state: side(x)
forward2(x uint) ?uint uses state: forward1(x)
main() int uses io alloc state:
 total = 0
 for i..4:
  if value = forward2(i): total += value
 io.println(f"sum={total} calls={calls}")
 0
'''
STATEFUL_EXPECTED = b"sum=24 calls=4\n"
CALL_FREE_GUARD_SOURCE = r'''
import std/io
mut calls uint = 0
touch(v bool) bool uses state:
 calls++
 v
stateful_leaf(v bool) bool uses state: touch(v)
stateful_mid1(v bool) bool uses state: stateful_leaf(v)
stateful_mid2(v bool) bool uses state: stateful_mid1(v)
main() int uses io alloc state:
 result = stateful_mid2(true)
 io.println(f"calls={calls} result={result}")
 0
'''
CALL_FREE_GUARD_EXPECTED = b"calls=1 result=true\n"
FLOAT_FORWARD_SOURCE = r'''
import std/io
slow_f64(a f64, b f64) ?f64:
 x1 = a + 1.0; x2 = x1 + b; x3 = x2 * 2.0; x4 = x3 - 1.0; x5 = x4 + a; x6 = x5 + b
 if x6 < 0.0: return none
 x6
forward_f64(a f64, b f64) ?f64: slow_f64(a + 2.0, b)
main() int uses io alloc:
 total = 0.0
 for i..5:
  if v = forward_f64(i as f64 + 1.0, i as f64 + 10.0): total += v
 io.println(f"fsum={total}")
 0
'''
FLOAT_FORWARD_EXPECTED = b"fsum=260\n"


# An elif uses the array bound scratch register. The three-statement
# predicate can inline inside a loop body but needs a call in its header.
LOOP_SOURCE = r'''
const A byte[1]=[1]
classify(a byte) uint:
 if a==1: 2
 elif A[a]==1: 3
 else: 4

class_sum() uint:
 s="\x00\x00\x00\x00"
 n=0
 for v in s:
  n+=classify(v)
 n

keep(a,b uint) bool:
 c=a+b
 d=c*2
 d==206

match_last() uint:
 s="abcdef"
 for v in s if keep(v,1): return 1
 0

select_range() uint:
 n=0
 for i..6 if keep(i,100): n+=i
 n

run_while() uint:
 i=102
 while keep(i,1):
  if i!=102: break
  i++
 i

main() int uses io:
 print_u(class_sum())
 print_u(match_last())
 print_u(select_range())
 print_u(run_while())
 0
'''
LOOP_EXPECTED = b"12\n1\n3\n103\n"


def run(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise AssertionError(f"command failed ({result.returncode}): {args}\n{result.stdout}{result.stderr}")
    return result


def build_verified(qq: Path, out: Path, name: str, source: str, expected: bytes,
                   env: dict[str, str]) -> Path:
    src, exe, receipt = out / f"{name}.qq", out / name, out / f"{name}_receipt.json"
    src.write_text(source)
    run([str(qq), "build", "--release", "-g", "-O3", "--verify-output", "-t", "x86_64-linux",
         "--receipt", str(receipt), "-o", str(exe), str(src)], env=env)
    output = subprocess.check_output([exe], env=env)
    if output != expected:
        raise AssertionError((name, output, expected))
    proof = json.loads(receipt.read_text())
    if not proof["backend_verified"]:
        raise AssertionError(f"{name} direct output was not verified")
    print(f"PASS {name} verified={proof['verified_functions']} functions/{proof['verified_instructions']} instructions")
    return exe


def transfers_to(assembly: str, symbol: str) -> bool:
    target = re.escape(symbol)
    return re.search(rf"\b(?:call|jmp)(?:q)?\b[^\n]*<{target}(?:\+[^>]*)?>", assembly) is not None


def has_non_address_memory_operand(assembly: str) -> bool:
    for line in assembly.splitlines():
        if re.search(r"\blea\w*\b", line):
            continue
        if re.search(r"\([^)]*%[a-z0-9]+\)", line):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        print("SKIP x86-64 Linux only")
        return 0
    qq = args.qq.resolve()
    env = os.environ.copy()
    env["QQ_STD"] = str(ROOT / "std")
    with tempfile.TemporaryDirectory(prefix="qq_x64_forward_") as temp:
        out = Path(temp)
        exe = build_verified(qq, out, "forward", SOURCE, EXPECTED, env)
        assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(exe)]).stdout
        for symbol in ("forward2", "forward", "leaf", "forward_opt", "maybe"):
            if transfers_to(assembly, symbol):
                raise AssertionError(f"forwarding leaf call to {symbol} remains in main")
        shape = build_verified(qq, out, "shape", SHAPE_SOURCE, b"", env)
        shape_assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(shape)]).stdout
        if has_non_address_memory_operand(shape_assembly):
            raise AssertionError("optional forwarding result still uses a stack temporary")
        build_verified(qq, out, "loop_headers", LOOP_SOURCE, LOOP_EXPECTED, env)
        build_verified(qq, out, "address", ADDRESS_SOURCE, ADDRESS_EXPECTED, env)
        build_verified(qq, out, "optional_value", OPTIONAL_VALUE_SOURCE, OPTIONAL_VALUE_EXPECTED, env)
        build_verified(qq, out, "fallback", FALLBACK_SOURCE, FALLBACK_EXPECTED, env)
        build_verified(qq, out, "signed_fallback", SIGNED_FALLBACK_SOURCE, SIGNED_FALLBACK_EXPECTED, env)
        chain = build_verified(qq, out, "chain", CHAIN_SOURCE, CHAIN_EXPECTED, env)
        chain_assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(chain)]).stdout
        for symbol in ("forward_opt2", "forward_opt"):
            if transfers_to(chain_assembly, symbol):
                raise AssertionError(f"forwarding wrapper call to {symbol} remains in chain main")
        if not transfers_to(chain_assembly, "maybe"):
            raise AssertionError("non-leaf optional function was inlined at depth 2")
        stateful = build_verified(qq, out, "stateful", STATEFUL_SOURCE, STATEFUL_EXPECTED, env)
        stateful_assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(stateful)]).stdout
        if not transfers_to(stateful_assembly, "side"):
            raise AssertionError("stateful optional leaf call was removed from main")
        call_free_guard = build_verified(qq, out, "call_free_guard", CALL_FREE_GUARD_SOURCE,
                                         CALL_FREE_GUARD_EXPECTED, env)
        call_free_assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(call_free_guard)]).stdout
        if not transfers_to(call_free_assembly, "stateful_leaf"):
            raise AssertionError("effectful depth-2 forwarding call was removed from main")
        float_fwd = build_verified(qq, out, "float_forward", FLOAT_FORWARD_SOURCE, FLOAT_FORWARD_EXPECTED, env)
        float_assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(float_fwd)]).stdout
        if not transfers_to(float_assembly, "slow_f64"):
            raise AssertionError("non-inlined float target slow_f64 missing from main")
        if re.search(r"%xmm(?:[4-9]|1[0-5])\b", float_assembly):
            raise AssertionError("forwarding wrapper pinned float args in caller-saved xmm4..xmm15 across call")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
