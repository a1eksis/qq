#!/usr/bin/env python3
"""Exercise closed SSA, verification and allocated C11 against an independent scalar oracle."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import random
import re
import tempfile

import mir_byte_view_cases
import mir_inline_cases
from seed_fixture import ROOT, seed_copy
from torture_output import run_cmd

PILOT = "selfhost/mir"
TESTS = [f"{PILOT}/mir_test.qq"]
MASK = (1 << 64) - 1
DATA = bytes((0, 255, 17, 128, 64, 3, 33))
SOURCE = """prefix(s str,n uint) uint:
 a=0
 for i..n:
  if i<s.len: a+=s[i] as uint
 a
gcd(a,b uint) uint:
 while b!=0:
  t=a%b
  a=b
  b=t
 a
guarded(a,b uint) uint:
 if b==0: return a+1
 a/b
raw(s str,i,d uint) uint: (s[i] as uint)/d
rotate(a,b,c,n uint) uint:
 while n>0:
  t=a; a=b; b=c; c=t; n--
 a+10*b+100*c
mix(x,y,z uint) uint:
 a=(x+y)*(y+z)
 b=(x+y)*(y+z)
 ((a+b)^x)+(y*z)
shift(x,y uint) uint: ((x<<y)^(x>>y))/(y|1)
full(s str) uint:
 a=0
 for i..s.len: a+=s[i] as uint
 a
change(s,t str) uint:
 a=0
 for i..s.len:
  a+=s[i] as uint
  s=t
 a
divide(s str,i,d uint) uint: (i/d)+(s[i] as uint)
choose(b bool,v uint) uint: if b: v else: ~v
nested(n uint) uint:
 s=0
 for i..n:
  if i==4: continue
  for j..n:
   if j>i: break
   if (i+j)&1==0: s+=i^j
 s
odd(a,b,c uint) uint:
 x=(a<<65)+1
 y=(b|1)*(c|1)
 z=((b>>63)<<1)-1
 q=((a|12)<<(b&3))/12
 a/x+b/y+c/z+c/(1<<b)+b/((a|0x8000000000000000)>>c)+c/q
wrapping(a,b uint) uint: a/((b<<1)+2)
guard_first(s,t str,n uint,flip bool) uint:
 if n>s.len: return 0
 if flip: s=t
 total=0
 for i..n: total+=s[i] as uint
 total

guard_selected(s,t str,n uint,flip bool) uint:
 if flip: s=t
 if n>s.len: return 0
 total=0
 for i..n: total+=s[i] as uint
 total
order(a,b uint) uint:
 r=0
 if a==b: r+=1
 if a!=b: r+=2
 if a<b: r+=4
 if a<=b: r+=8
 if a>b: r+=16
 if a>=b: r+=32
 r
keep(a,b uint) bool:
 flag=a<b
 if flag: return flag
 a==b
first(a,b uint) uint: a
ordered(s str,i,d uint) uint: first(b=i/d,a=s[i] as uint)
selected(s str,i,d uint,b bool) uint: if b: ordered(s,i,d) else: first(i,d)
cyclic(s str,i uint) uint: (s[i%s.len] as uint)+i/s.len
revoke(s str,i,d,n uint) uint:
 i<s.len && d!=0 else return 0
 a=0
 for j..n:
  a+=(s[i] as uint)/d
  d=j
 a
select_byte(s str,i,d uint) uint:
 base=6+i
 value=match s[i] as uint:
  0 | 17: base
  16..128: 102/d
  128..=255: if d==0: base+1 else: 30/d
  _: 5
 base+value

classify(x,y uint,b bool) uint:
 match x:
  1..1: x/y
  0 | 0xffffffffffffffff: if b: y else: x+y
  0xfffffffffffffffe..=0xffffffffffffffff: 7
  1..4:
   match b:
    false: 13
    _: x/y
  _: 9

inspect(s str,i uint) uint:
 match s[i] as uint:
  0: 6
  _: 6

order_match(s str,i,d uint) uint:
 (i/d)+(match s[i] as uint { 0: d+1; _: 3 })

inline_mix(a,b uint,take bool) uint:
 x=if take: a else: b
 step uint = x
 step++
 a+=3
 return a*10+step+b

inline_order(s str,i,d uint,take bool) uint:
 keep=70+i
 keep+inline_mix(b=i/d,a=s[i] as uint,take=if i==1: take else: !take)+i+(s[0] as uint)

chain_value(s str,lo,i,d uint) bool: lo<=i<(if lo==0: s[i] as uint else: 100/d)<=128

chain_guard(s str,lo,i,d uint) uint:
 if !(lo<=i<s.len): return 333
 if d>=(s[i] as uint)>0: return 200
 i+s.len

is_xml_char(cp uint) bool:
 cp==0x9||cp==0xa||cp==0xd||(0x20 <=cp <=0xd7ff)||(0xe000 <=cp <=0xfffd)||(0x10000 <=cp <=0x10ffff)

requires_upgrade(status uint) bool: status in 101, 426

days_in_month(y,m uint) uint:
 if m in 4,6,9,11: 30
 elif m==2: if y%4==0&&(y%100!=0||y%400==0): 29 else: 28
 else: 31

member_order(s str,i,d,k uint) uint:
 if !((s[i] as uint) in ((if k==0: 255 else: 100/d),(s[k] as uint),17)): return 0
 1

wide_member(n uint) bool: n in 255,65535,4294967295,0xffff_ffff_ffff_ffff

exit_leaf(s str,i,d uint) uint:
 if i==0: return 81/d
 d!=0 else return s[i] as uint
 v=s[i] as uint
 v+40/d

exit_nested(s str,i,d uint,skip bool) uint:
 if skip: return 9
 y=exit_leaf(d=d,s=s,i=i)
 if i==1: return y+7
 y+71

exit_caller(s str,i,d uint,skip bool) uint:
 (s[0] as uint)+exit_nested(s,i,if i==2: 60/d else: d,skip)
""" + mir_inline_cases.SOURCE + mir_byte_view_cases.SOURCE


def run(*cmd, status=0):
    rc, out, err, expired = run_cmd([str(x) for x in cmd], 90, ROOT)
    if expired or rc != status or err:
        raise ValueError(f"{cmd} exit={rc} expired={expired}\n{out}{err}")
    return out


def tests(compiler, target):
    out = run(compiler, "test", "--json", "--release", "--warn-leaks", "-t", target, *TESTS)
    report = json.loads(out)
    expected = Counter((path, name) for path in TESTS for name in
                       re.findall(r'^test "([^"]+)"', (ROOT / path).read_text(), re.M))
    cases = report["cases"]
    seen = Counter((case["file"], case["name"]) for case in cases)
    if (seen != expected or set(TESTS) != {path for path, _ in seen}
            or report["total"] != report["passed"] or report["passed"] != seen.total()
            or report["failed"] or any(c["ok"] is not True or c.get("skipped") for c in cases)):
        raise ValueError(out)
    print(f"{target} passed {seen.total()} MIR tests", flush=True)


def call_exit(fid, args):
    s, i, d = args[:3]
    lead = 0
    if fid == 38:
        if s:
            return 1, None
        lead = DATA[0]
        if i == 2:
            if not d:
                return 2, None
            d = 60 // d
    if fid != 36:
        if args[3]:
            return 0, lead + 9
        lead += 7 if i == 1 else 71
    if i == 0:
        return (0, lead + 81 // d) if d else (2, None)
    if s or i >= len(DATA):
        return 1, None
    return 0, lead + DATA[i] + (40 // d if d else 0)


def extra_expected():
    yield from mir_inline_cases.expected(DATA, MASK, 39)
    yield from mir_byte_view_cases.expected(DATA, MASK, 43)


def vectors(with_extra=True):
    rng = random.Random(719)
    for k in range(64):
        x, y, z = (rng.getrandbits(64) for _ in range(3))
        if k < 4:
            x, y, z = MASK, (0, 1, 63, 64)[k], k
        n = k % 15
        yield 0, (0, n), sum(DATA[:n])
        yield 1, (x, y), math.gcd(x, y)
        yield 2, (x, y), x // y if y else x + 1
        d = k % 5
        yield 3, (0, n, d), DATA[n] // d if n < len(DATA) and d else None
        a = [x, y, z] * 2
        i = n % 3
        yield 4, (x, y, z, n), a[i] + 10 * a[i + 1] + 100 * a[i + 2]
        yield 5, (x, y, z), (2 * (x + y) * (y + z) ^ x) + y * z
        yield 6, (x, y), (((x << (y & 63)) & MASK) ^ (x >> (y & 63))) // (y | 1)
        yield 9, (0, n, d), n // d + DATA[n] if d and n < len(DATA) else None
        yield 18, (x, y), x
        ordered = DATA[n] if n < len(DATA) and d else None
        yield 19, (0, n, d), ordered
        yield 20, (0, n, d, k & 1), ordered if k & 1 else n
        yield 21, (0, x), DATA[x % len(DATA)] + x // len(DATA)
        if k < 15:
            yield 11, (n,), sum(i ^ j for i in range(n) if i != 4 for j in range(i + 1) if (i + j) % 2 == 0)
        odd = ((y | 1) * (z | 1)) & MASK
        quotient = x // (((x << 1) + 1) & MASK) + y // odd + z // (1 if y >> 63 else MASK)
        quotient += z // ((((x | 12) << (y & 3)) & MASK) // 12)
        yield 12, (x, y, z), quotient + (z >> (y & 63)) + y // ((x | (1 << 63)) >> (z & 63))
        divisor = ((x << 1) + 2) & MASK
        yield 13, (y, x), y // divisor if divisor else None
        if k%4==0:
            y=x
        yield 16, (x, y), 14 if x < y else 41 if x == y else 50
        yield 17, (x, y), int(x <= y)
    for s, t, flip in ((0, 1, 1), (1, 0, 1), (0, 1, 0), (1, 0, 0)):
        selected = DATA if (t if flip else s) == 0 else b""
        for n in range(len(DATA) + 2):
            args = s, t, n, flip
            result = sum(selected[:n]) if n <= len(selected) else None
            yield 14, args, 0 if n > (0 if s else len(DATA)) else result
            yield 15, args, result or 0
    yield 21, (1, MASK), None
    yield 7, (0,), sum(DATA)
    yield 7, (1,), 0
    yield 8, (0, 0), sum(DATA)
    yield 8, (0, 1), None
    yield 8, (1, 0), 0
    yield 8, (2, 0), None
    yield 10, (1, MASK), MASK
    yield 10, (0, 1), MASK - 1
    yield 10, (2, 7), None
    yield 10, (MASK, 7), None
    yield 22, (0, 1, 2, 1), DATA[1] // 2
    yield 22, (0, 1, 2, 2), None
    yield 22, (0, 1, 0, 2), 0
    yield 22, (0, len(DATA), 2, 2), 0
    yield 23, (0, 0, 0), 12
    yield 23, (0, 2, 0), 16
    yield 23, (0, 3, 0), 19
    yield 23, (0, 1, 5), 13
    yield 23, (0, 4, 0), None
    yield 23, (0, 4, 2), 61
    yield 23, (0, 5, 0), 16
    yield 23, (0, len(DATA), 0), None
    yield 24, (1, 0, 0), 13
    yield 24, (2, 0, 1), None
    yield 24, (3, 2, 1), 1
    yield 24, (4, 0, 1), 9
    yield 24, (0, 21, 1), 21
    yield 24, (MASK, 2, 0), 1
    yield 24, (MASK - 1, 0, 0), 7
    yield 24, (MASK - 2, 0, 0), 9
    yield 25, (0, 0), 6
    yield 25, (1, 0), None
    yield 26, (1, 2, 0), None
    yield 26, (1, 2, 2), None
    yield 26, (0, 1, 1), 4
    yield 26, (0, 0, 6), 7
    for a, b, take in ((2, 7, 1), (2, 7, 0), (MASK, MASK, 0)):
        yield 27, (a, b, take), 10 * (a + 3) + (a if take else b) + 1 + b
    for s, i, d, take in ((0, 1, 2, 1), (0, 1, 2, 0), (0, 2, 1, 0),
                          (0, 0, 3, 1), (0, 4, 0, 1), (0, len(DATA), 1, 0),
                          (0, len(DATA), 0, 0), (1, 0, 5, 1)):
        result = None
        if not s and i < len(DATA) and d:
            a, b = DATA[i], i // d
            test = take if i == 1 else not take
            result = 70 + 2 * i + DATA[0] + 10 * (a + 3) + 1 + (a if test else b) + b
        yield 28, (s, i, d, take), result
    for s, lo, i, d in ((0, 4, 1, 0), (1, 0, 0, 0), (0, 0, 1, 0),
                        (0, 0, 2, 0), (0, 0, 0, 0), (0, 0, len(DATA), 0),
                        (0, 1, 1, 0), (1, 1, 2, 2), (1, 1, 50, 2), (0, 1, MASK, 1)):
        result = 0
        if lo <= i:
            data = b"" if s else DATA
            middle = (100 // d if d else None) if lo else (data[i] if i < len(data) else None)
            result = None if middle is None else int(i < middle <= 128)
        yield 29, (s, lo, i, d), result
    for s, lo, i, d in ((0, 2, 1, MASK), (1, 0, 0, MASK), (0, 0, len(DATA), 0),
                        (0, 0, 0, 0), (0, 1, 2, 16), (0, 2, 2, 17), (0, 1, 1, 255)):
        n = 0 if s else len(DATA)
        result = 333 if not lo <= i < n else 200 if d >= DATA[i] > 0 else i + n
        yield 30, (s, lo, i, d), result
    spans = ((0x20, 0xd7ff), (0xe000, 0xfffd), (0x10000, 0x10ffff))
    points = {0, 8, 9, 10, 11, 12, 13, 14, MASK}
    points.update(x + delta for span in spans for x in span for delta in (-1, 0, 1))
    for cp in sorted(points):
        yield 31, (cp,), int(cp in (9, 10, 13) or any(a <= cp <= b for a, b in spans))
    for status in (100, 101, 102, 425, 426, 427, MASK):
        yield 32, (status,), int(status in (101, 426))
    for y, m in ((1900, 2), (1996, 2), (1999, 2), (2000, 2), (2100, 2),
                 (0, 1), (0, 4), (0, 6), (0, 9), (0, 11), (0, 12)):
        if m == 2:
            result = 28 + (y % 400 == 0 or y % 4 == 0 and y % 100 != 0)
        else:
            result = 30 if m in (4, 6, 9, 11) else 31
        yield 33, (y, m), result
    for s, i, d, k in ((1, 0, 0, 1), (0, len(DATA), 0, 1), (0, 0, 0, 1),
                       (0, 1, 0, 0), (0, 5, 30, MASK), (0, 2, 1, MASK),
                       (0, 4, 1, 4), (0, 2, 1, 1), (0, 3, 1, 1)):
        n = 0 if s else len(DATA)
        if i >= n or (k and not d):
            result = None
        elif DATA[i] == (100 // d if k else 255):
            result = 1
        else:
            result = None if k >= n else int(DATA[i] in (DATA[k], 17))
        yield 34, (s, i, d, k), result
    members = (255, 65535, (1 << 32) - 1, MASK)
    for n in sorted({(x + d) & MASK for x in members for d in (-1, 0, 1)}):
        yield 35, (n,), int(n in members)
    for args in ((0, 0, 0), (1, 0, 0), (1, 0, 3), (0, 0, 1), (0, 1, 0),
                 (0, 1, 6), (0, 2, 0), (0, 2, 99), (1, 2, 0), (0, 4, 7),
                 (0, len(DATA), 2), (0, MASK, 0)):
        yield 36, args, call_exit(36, args)[1]
        for fid in (37, 38):
            for skip in (0, 1):
                inputs = (*args, skip)
                yield fid, inputs, call_exit(fid, inputs)[1]
    if with_extra:
        for fid, args, status, result in extra_expected():
            yield fid, args, None if status else result


def expected():
    for fid, args, result in vectors(with_extra=False):
        status = 0
        if result is None and (fid == 10 or (fid == 8 and args[0] >= 2)):
            status = 3
        elif result is None and fid in (13, 21, 22, 24):
            status = 2
        elif result is None and fid == 28:
            status = 2 if not args[2] else 1
        elif result is None and fid == 29:
            status = 2 if args[1] else 1
        elif result is None and fid == 34:
            status = 2 if not args[0] and args[1] < len(DATA) and not args[2] else 1
        elif result is None and fid in (36, 37, 38):
            status = call_exit(fid, args)[0]
        elif result is None and fid == 23:
            status = 1 if args[1] >= len(DATA) else 2
        elif result is None and fid in (25, 26):
            status = 2 if fid == 26 and not args[2] else 1
        elif result is None:
            # f3 indexes first. The other mixed cases divide before indexing.
            status = 1 if fid in (8, 14) or (fid == 3 and args[1] >= len(DATA)) or args[2] else 2
        yield fid, args, status, (result or 0) & MASK
    yield from extra_expected()


def harness():
    rows = []
    for fid, args, status, result in expected():
        fields = ",".join(f"UINT64_C({arg})" for arg in args)
        rows.append(f"{{f{fid},{{{fields}}},{status},UINT64_C({result})}}")
    body = """
#include <stddef.h>
#if __STDC_HOSTED__
#include <stdio.h>
#endif
typedef int (*Fn)(uint64_t*,const uint64_t*,const View*,uint64_t);
static const struct {Fn f; uint64_t args[4]; int status; uint64_t result;} cases[] = {
""" + ",\n".join(rows) + """
};
int main(void) {
 const unsigned char bytes[]={""" + ",".join(map(str, DATA)) + """};
 const View views[]={{bytes,sizeof bytes},{NULL,0}};
 for(size_t i=0;i<sizeof cases/sizeof cases[0];i++) {
  uint64_t got=UINT64_C(92837);
  int status=cases[i].f(&got,cases[i].args,views,2);
  if(status!=cases[i].status || got!=(status ? UINT64_C(92837) : cases[i].result)) {
#if __STDC_HOSTED__
   fprintf(stderr,"mismatch at case %zu\\n",i);
#endif
   return 1;
  }
 }
 return 0;
}
"""
    return body, len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_mir_") as td:
        tmp = Path(td)
        tests(seed_copy(tmp, args.qqc.resolve()), "interp")
        tests(args.qq.resolve(), "x86_64-linux")
        driver, src, c, exe = (tmp / name for name in ("driver", "sample.qq", "out.c", "out"))
        run(args.qq.resolve(), "build", "--release", "--verify-output", "-t", "x86_64-linux",
            "-o", driver, f"{PILOT}/mir_c11.qq")
        unsupported = (
            "unsupported(x int) int: x\n",
            "signed_chain(x uint) bool: -7<(x as int)<7\n",
            "identity<T>(x T) T: x\n",
            mir_inline_cases.budget_source(30),
            mir_inline_cases.budget_selection(31),
            "const OMITTED=3\n",
            "exit_arm(n uint) uint:\n v=match n:\n  0: return 9\n  _: 1\n v+7\n",
        ) + mir_byte_view_cases.UNSUPPORTED
        for extra in unsupported:
            src.write_text(SOURCE + extra)
            if run(driver, src, 2, status=1):
                raise ValueError(f"partial emission after {extra!r}")
        for near in (mir_inline_cases.budget_source(29), mir_inline_cases.budget_selection(30)):
            src.write_text(near)
            if run(driver, src, 2).count("int f") != 2:
                raise ValueError("inline statement budget rejected the limit")
        src.write_text(SOURCE)
        body, count = harness()
        for regs in (0, 1, 2, 8):
            output = run(driver, src, regs)
            checks = output.count("return 1;"), output.count("return 2;")
            if checks != (37, 21):
                raise ValueError(f"expected 37 bounds checks and 21 division checks, got {checks}")
            c.write_text(output + body)
            run("clang", "-O2", "-std=c11", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                c, "-o", exe)
            run(exe)
            print(f"{regs} registers passed {count} C11 comparisons", flush=True)


if __name__ == "__main__":
    main()
