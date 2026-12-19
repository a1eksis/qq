#!/usr/bin/env python3
"""Swift compile time, binary size and runtime with the same workloads as suite.py."""
import os
import tempfile

if __package__:
    from .measure import bench, fmt_rss, peak_rss, require_tools, run
else:
    from measure import bench, fmt_rss, peak_rss, require_tools, run

MIX = """\
let n: UInt64 = 100_000_000 &+ (UInt64(CommandLine.arguments.count) >> 20)
var acc: UInt64 = 0xcbf29ce484222325
var i: UInt64 = 0
while i < n {
    acc ^= i &* 0x9e3779b97f4a7c15
    acc = acc &* 0x100000001b3
    acc ^= acc >> 33
    i &+= 1
}
print(acc)
"""
FIB = """\
@inline(never)
func fib(_ n: UInt64) -> UInt64 { n < 2 ? n : fib(n &- 1) &+ fib(n &- 2) }
let n: UInt64 = 38 &+ (UInt64(CommandLine.arguments.count) >> 20)
print(fib(n))
"""
QSORT = """\
let n = 2_000_000 + (CommandLine.arguments.count >> 20)
var a = [UInt64](repeating: 0, count: n)
var x: UInt64 = 0x123456789abcdef
for i in 0..<n {
    x = x &* 6364136223846793005 &+ 1442695040888963407
    a[i] = x
}
a.sort()
print(a[0] ^ a[n / 2] ^ a[n - 1])
"""
MATMUL = """\
let n = 256 + (CommandLine.arguments.count >> 20)
var a = [Double](repeating: 0, count: n * n)
var b = [Double](repeating: 0, count: n * n)
var c = [Double](repeating: 0, count: n * n)
for i in 0..<n {
    for j in 0..<n {
        a[i * n + j] = Double((i * 17 + j * 31) & 255) * 0.00390625
        b[i * n + j] = Double((i * 13 + j * 7 + 5) & 255) * 0.00390625
    }
}
for i in 0..<n {
    let ai = i * n; let ci = i * n
    for k in 0..<n {
        let aik = a[ai + k]; let bk = k * n
        for j in 0..<n { c[ci + j] += aik * b[bk + j] }
    }
}
var sum = 0.0
for x in c { sum += x }
print(UInt64(sum * 1000.0))
"""


def main():
    require_tools("swiftc")
    ver = run(["swiftc", "--version"]).stdout.splitlines()[0]
    print(f"# Swift Baseline ({ver})\n")
    with tempfile.TemporaryDirectory(prefix="qq_swift_") as tmp:
        hp = f"{tmp}/hello.swift"; open(hp, "w").write('print("hello")\n')
        hb = f"{tmp}/hello"
        hm, hmn, _ = bench(["swiftc", "-O", hp, "-o", hb], runs=3, warmup=1)
        hsz = os.path.getsize(hb)
        s5 = []
        for k in range(625):
            s5.append(
                f"func fn_{k}(_ x: UInt64) -> UInt64 {{\n"
                f" let a = x &+ {k}\n let b = a &* 3 &+ 1\n var c = b ^ (a >> 2)\n"
                f" if c > 100 {{ c &-= 50 }}\n for i: UInt64 in 0..<4 {{ c &+= i &+ {k} }}\n return c\n}}\n"
            )
        s5.append("var s: UInt64 = 0\n")
        for k in range(625): s5.append(f"s &+= fn_{k}({k})\n")
        s5.append("print(s)\n")
        s5_txt = "".join(s5)
        p5 = f"{tmp}/s5.swift"; open(p5, "w").write(s5_txt)
        b5 = f"{tmp}/s5"
        m5, mn5, _ = bench(["swiftc", "-O", p5, "-o", b5], runs=3, warmup=1)
        r5 = peak_rss(["swiftc", "-O", p5, "-o", b5])
        print(f"- `swiftc -O` hello: **{hm:.2f} ms** (min {hmn:.2f} ms) | `hello` binary: **{hsz:,} B**")
        print(f"- `swiftc -O` 5k LOC (625 fns, {s5_txt.count(chr(10))} LOC): **{m5:.2f} ms** (min {mn5:.2f} ms) | peak RSS: **{fmt_rss(r5)}**\n")
        print("| Benchmark | `swiftc -O` ms | `swiftc -Ounchecked` ms | Checksum |")
        print("|---|---:|---:|---:|")
        expected = {
            "mix_work": "9505040092296301030",
            "fib_rec": "39088169",
            "quicksort": "9224889313135777590",
            "matmul": "4161600000",
        }
        for name, src in (("mix_work", MIX), ("fib_rec", FIB), ("quicksort", QSORT), ("matmul", MATMUL)):
            sp = f"{tmp}/{name}.swift"; open(sp, "w").write(src)
            bo = f"{tmp}/{name}_O"; bu = f"{tmp}/{name}_Ou"
            run(["swiftc", "-O", sp, "-o", bo])
            run(["swiftc", "-Ounchecked", sp, "-o", bu])
            mo, mno, checked = bench([bo])
            mu, mnu, unchecked = bench([bu])
            oo, ou = checked.stdout.strip(), unchecked.stdout.strip()
            if not oo == ou == expected[name]:
                raise AssertionError(f"{name}: got -O={oo} -Ounchecked={ou}, expected {expected[name]}")
            print(f"| `{name}` | {mo:.2f} / {mno:.2f} | {mu:.2f} / {mnu:.2f} | `{oo}` |")

if __name__ == "__main__":
    main()
