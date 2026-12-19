#!/usr/bin/env python3
"""Extended benchmark comparing qq vs clang vs rustc vs Go (compile, RSS, runtime, concurrency, tokens)."""
import argparse
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QQ = os.environ.get("QQ_BIN", os.path.join(ROOT, "target", "release", "qq"))

EXTRA = {
    "par_mix": {
        "desc": "18-core parallel mix_work (1.8B iters; qq dynamic par_for vs static splits in C/Rust/Go)",
        "qq": """\
_work(lo,hi,raw) uses mem sync:
 out=raw as *sync.Atomic
 acc=0
 for i in lo..hi:
  x=i+0x9e3779b97f4a7c15
  x=(x^(x>>30))*0xbf58476d1ce4e5b9
  x=(x^(x>>27))*0x94d049bb133111eb
  acc+=x^(x>>31)
 _=out.add(acc)
main() uses io alloc mem sync panic:
 n=1800000000+(args_len()>>20)
 use p=sync.pool_new(0) !_: trap()
 acc=sync.atomic(0)
 sync.par_for(p,n,_work,(&acc) as uint)
 print_u(acc.load())
""",
        "rs": """\
use std::sync::atomic::{AtomicU64, Ordering};
fn main() {
    let n: u64 = 1_800_000_000 + ((std::env::args().len() as u64) >> 20);
    let nw = std::thread::available_parallelism().map_or(1, |x| x.get()) as u64;
    let out = AtomicU64::new(0);
    let base = n / nw;
    let rem = n % nw;
    std::thread::scope(|s| {
        let mut cur = 0u64;
        for i in 0..nw {
            let lo = cur;
            let hi = lo + base + u64::from(i < rem);
            cur = hi;
            let o = &out;
            s.spawn(move || {
                let mut acc: u64 = 0;
                for j in lo..hi {
                    let mut x = j.wrapping_add(0x9e3779b97f4a7c15);
                    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
                    acc = acc.wrapping_add(x ^ (x >> 31));
                }
                o.fetch_add(acc, Ordering::Relaxed);
            });
        }
    });
    println!("{}", out.load(Ordering::Relaxed));
}
""",
        "go": """\
package main
import ("fmt"; "os"; "runtime"; "sync"; "sync/atomic")
func main() {
    n := uint64(1800000000) + (uint64(len(os.Args)) >> 20)
    nw := uint64(runtime.NumCPU())
    var out atomic.Uint64
    var wg sync.WaitGroup
    base, rem, cur := n/nw, n%nw, uint64(0)
    for i := uint64(0); i < nw; i++ {
        lo := cur; step := base; if i < rem { step++ }; hi := lo + step; cur = hi
        wg.Add(1)
        go func(lo, hi uint64) {
            defer wg.Done()
            acc := uint64(0)
            for j := lo; j < hi; j++ {
                x := j + 0x9e3779b97f4a7c15
                x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
                x = (x ^ (x >> 27)) * 0x94d049bb133111eb
                acc += x ^ (x >> 31)
            }
            out.Add(acc)
        }(lo, hi)
    }
    wg.Wait()
    fmt.Println(out.Load())
}
""",
        "c": """\
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
typedef struct { uint64_t lo, hi, res; } Task;
static void *work(void *p) {
    Task *t = (Task *)p;
    uint64_t acc = 0;
    for (uint64_t i = t->lo; i < t->hi; i++) {
        uint64_t x = i + 0x9e3779b97f4a7c15ULL;
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
        acc += x ^ (x >> 31);
    }
    t->res = acc;
    return NULL;
}
int main(int argc, char **argv) {
    (void)argv;
    uint64_t n = 1800000000ULL + ((uint64_t)argc >> 20);
    long nw = sysconf(_SC_NPROCESSORS_ONLN);
    if (nw < 1) nw = 1;
    Task *ts = calloc((size_t)nw, sizeof(Task));
    pthread_t *ths = calloc((size_t)nw, sizeof(pthread_t));
    uint64_t base = n / (uint64_t)nw, rem = n % (uint64_t)nw, cur = 0;
    for (long i = 0; i < nw; i++) {
        ts[i].lo = cur; ts[i].hi = cur + base + ((uint64_t)i < rem); cur = ts[i].hi;
        if (i > 0) pthread_create(&ths[i], NULL, work, &ts[i]);
    }
    work(&ts[0]);
    uint64_t out = ts[0].res;
    for (long i = 1; i < nw; i++) { pthread_join(ths[i], NULL); out += ts[i].res; }
    printf("%" PRIu64 "\\n", out);
    free(ths); free(ts);
    return 0;
}
""",
    },
    "par_mix_dyn": {
        "desc": "18-core parallel mix_work (1.8B iters; all 5 use shared atomic-cursor dynamic chunking)",
        "qq": """\
_work(lo,hi,raw) uses mem sync:
 out=raw as *sync.Atomic
 acc=0
 for i in lo..hi:
  x=i+0x9e3779b97f4a7c15
  x=(x^(x>>30))*0xbf58476d1ce4e5b9
  x=(x^(x>>27))*0x94d049bb133111eb
  acc+=x^(x>>31)
 _=out.add(acc)
main() uses io alloc mem sync panic:
 n=1800000000+(args_len()>>20)
 use p=sync.pool_new(0) !_: trap()
 acc=sync.atomic(0)
 sync.par_for(p,n,_work,(&acc) as uint)
 print_u(acc.load())
""",
        "rs": """\
use std::sync::atomic::{AtomicU64, Ordering};
fn main() {
    let n: u64 = 1_800_000_000 + ((std::env::args().len() as u64) >> 20);
    let nw = std::thread::available_parallelism().map_or(1, |x| x.get()) as u64;
    let mut chunk = n / (nw * 16);
    if chunk < 4096 { chunk = (n - 1) / nw + 1; }
    let next = AtomicU64::new(0);
    let out = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..nw {
            let nx = &next;
            let o = &out;
            s.spawn(move || {
                let mut acc: u64 = 0;
                loop {
                    let lo = nx.fetch_add(chunk, Ordering::Relaxed);
                    if lo >= n { break; }
                    let hi = (lo + chunk).min(n);
                    for j in lo..hi {
                        let mut x = j.wrapping_add(0x9e3779b97f4a7c15);
                        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
                        acc = acc.wrapping_add(x ^ (x >> 31));
                    }
                }
                o.fetch_add(acc, Ordering::Relaxed);
            });
        }
    });
    println!("{}", out.load(Ordering::Relaxed));
}
""",
        "go": """\
package main
import ("fmt"; "os"; "runtime"; "sync"; "sync/atomic")
func main() {
    n := uint64(1800000000) + (uint64(len(os.Args)) >> 20)
    nw := uint64(runtime.NumCPU())
    chunk := n / (nw * 16)
    if chunk < 4096 { chunk = (n - 1) / nw + 1 }
    var next, out atomic.Uint64
    var wg sync.WaitGroup
    for i := uint64(0); i < nw; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            acc := uint64(0)
            for {
                lo := next.Add(chunk) - chunk
                if lo >= n { break }
                hi := lo + chunk
                if hi > n { hi = n }
                for j := lo; j < hi; j++ {
                    x := j + 0x9e3779b97f4a7c15
                    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
                    x = (x ^ (x >> 27)) * 0x94d049bb133111eb
                    acc += x ^ (x >> 31)
                }
            }
            out.Add(acc)
        }()
    }
    wg.Wait()
    fmt.Println(out.Load())
}
""",
        "c": """\
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
typedef struct {
    _Atomic uint64_t next;
    uint64_t pad[7];
    uint64_t n, chunk;
} Shared;
typedef struct { Shared *sh; uint64_t res; } Task;
static void *work(void *p) {
    Task *t = (Task *)p;
    Shared *sh = t->sh;
    uint64_t n = sh->n, chunk = sh->chunk, acc = 0;
    for (;;) {
        uint64_t lo = atomic_fetch_add_explicit(&sh->next, chunk, memory_order_relaxed);
        if (lo >= n) break;
        uint64_t hi = lo + chunk;
        if (hi > n) hi = n;
        for (uint64_t i = lo; i < hi; i++) {
            uint64_t x = i + 0x9e3779b97f4a7c15ULL;
            x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
            x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
            acc += x ^ (x >> 31);
        }
    }
    t->res = acc;
    return NULL;
}
int main(int argc, char **argv) {
    (void)argv;
    uint64_t n = 1800000000ULL + ((uint64_t)argc >> 20);
    long nw = sysconf(_SC_NPROCESSORS_ONLN);
    if (nw < 1) nw = 1;
    uint64_t chunk = n / ((uint64_t)nw * 16ULL);
    if (chunk < 4096ULL) chunk = (n - 1ULL) / (uint64_t)nw + 1ULL;
    Shared sh = { .next = 0, .n = n, .chunk = chunk };
    Task *ts = calloc((size_t)nw, sizeof(Task));
    pthread_t *ths = calloc((size_t)nw, sizeof(pthread_t));
    for (long i = 0; i < nw; i++) {
        ts[i].sh = &sh;
        if (i > 0) pthread_create(&ths[i], NULL, work, &ts[i]);
    }
    work(&ts[0]);
    uint64_t out = ts[0].res;
    for (long i = 1; i < nw; i++) { pthread_join(ths[i], NULL); out += ts[i].res; }
    printf("%" PRIu64 "\\n", out);
    free(ths); free(ts);
    return 0;
}
""",
    },
    "div_mix": {
        "desc": "Constant-divisor div/mod (100M iters — magic-number reciprocal)",
        "qq": """\
main() uses io:
 n=100000000+(args_len()>>20)
 acc=0x123456789abcdef
 for i..n: acc+=(i+acc)/10+(acc%7)+(i/1000000007)
 print_u(acc)
""",
        "rs": """\
fn main() {
    let n = 100_000_000u64 + ((std::env::args().len() as u64) >> 20);
    let mut acc: u64 = 0x123456789abcdef;
    for i in 0..n {
        acc = acc.wrapping_add(i.wrapping_add(acc) / 10).wrapping_add(acc % 7).wrapping_add(i / 1_000_000_007);
    }
    println!("{acc}");
}
""",
        "go": """\
package main
import ("fmt"; "os")
func main() {
    n := uint64(100000000) + (uint64(len(os.Args)) >> 20)
    acc := uint64(0x123456789abcdef)
    for i := uint64(0); i < n; i++ {
        acc += (i + acc)/10 + (acc%7) + (i/1000000007)
    }
    fmt.Println(acc)
}
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argv;
    uint64_t n = 100000000ULL + ((uint64_t)argc >> 20);
    uint64_t acc = 0x123456789abcdefULL;
    for (uint64_t i = 0; i < n; i++) acc += (i + acc) / 10 + (acc % 7) + (i / 1000000007);
    printf("%" PRIu64 "\\n", acc);
    return 0;
}
""",
    },
    "iface_disp": {
        "desc": "Dynamic dispatch (200M virtual calls, alternating 2 impls)",
        "qq": """\
iface Step: apply(x) uint
struct Add: k
Add.apply(x): x+k
struct Xor: k
Xor.apply(x): x^k
main() uses io mem:
 n=200000000+(args_len()>>20)
 a=Add{k=3}; b=Xor{k=0x9e3779b9}
 s Step[2]=[&a,&b]
 acc=1
 for i..n: acc=s[i&1].apply(acc)
 print_u(acc)
""",
        "rs": """\
trait Step { fn apply(&self, x: u64) -> u64; }
struct Add(u64);
impl Step for Add { fn apply(&self, x: u64) -> u64 { x.wrapping_add(self.0) } }
struct Xor(u64);
impl Step for Xor { fn apply(&self, x: u64) -> u64 { x ^ self.0 } }
fn main() {
    let n = 200_000_000u64 + ((std::env::args().len() as u64) >> 20);
    let (a, b) = (Add(3), Xor(0x9e3779b9));
    let s: [&dyn Step; 2] = [std::hint::black_box(&a), std::hint::black_box(&b)];
    let mut acc = 1u64;
    for i in 0..n { acc = s[(i & 1) as usize].apply(acc); }
    println!("{acc}");
}
""",
        "go": """\
package main
import ("fmt"; "os")
type Step interface { Apply(uint64) uint64 }
type Add struct{ k uint64 }
func (a *Add) Apply(x uint64) uint64 { return x + a.k }
type Xor struct{ k uint64 }
func (x *Xor) Apply(v uint64) uint64 { return v ^ x.k }
//go:noinline
func runStep(s []Step, n uint64) uint64 {
    acc := uint64(1)
    for i := uint64(0); i < n; i++ {
        acc = s[i&1].Apply(acc)
    }
    return acc
}
func main() {
    n := uint64(200000000) + (uint64(len(os.Args)) >> 20)
    s := []Step{&Add{3}, &Xor{0x9e3779b9}}
    fmt.Println(runStep(s, n))
}
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
typedef struct { uint64_t (*apply)(const void *, uint64_t); } Vtbl;
typedef struct { const void *d; const Vtbl *v; } Step;
static uint64_t add_f(const void *d, uint64_t x) { return x + *(const uint64_t *)d; }
static uint64_t xor_f(const void *d, uint64_t x) { return x ^ *(const uint64_t *)d; }
static const Vtbl va = {add_f}, vx = {xor_f};
int main(int argc, char **argv) {
    (void)argv;
    uint64_t n = 200000000ULL + ((uint64_t)argc >> 20);
    uint64_t k0 = 3, k1 = 0x9e3779b9ULL;
    volatile Step s0 = {&k0, &va}, s1 = {&k1, &vx};
    uint64_t acc = 1;
    for (uint64_t i = 0; i < n; i++) {
        Step s = (i & 1) == 0 ? s0 : s1;
        acc = s.v->apply(s.d, acc);
    }
    printf("%" PRIu64 "\\n", acc);
    return 0;
}
""",
    },
    "go_mix_work": {
        "desc": "Go baseline for 100M mix_work",
        "go": """\
package main
import ("fmt"; "os")
func main() {
    n := uint64(100000000) + (uint64(len(os.Args)) >> 20)
    acc := uint64(0xcbf29ce484222325)
    for i := uint64(0); i < n; i++ {
        acc ^= i * 0x9e3779b97f4a7c15
        acc *= 0x100000001b3
        acc ^= acc >> 33
    }
    fmt.Println(acc)
}
""",
    },
    "go_fib_rec": {
        "desc": "Go baseline for fib(38)",
        "go": """\
package main
import ("fmt"; "os")
func fib(n uint64) uint64 { if n < 2 { return n }; return fib(n-1) + fib(n-2) }
func main() { fmt.Println(fib(38 + (uint64(len(os.Args)) >> 20))) }
""",
    },
    "go_quicksort": {
        "desc": "Go slices.Sort baseline (2M u64)",
        "go": """\
package main
import ("fmt"; "slices")
func main() {
    const n = 2000000
    a := make([]uint64, n)
    x := uint64(0x123456789abcdef)
    for i := 0; i < n; i++ { x = x*6364136223846793005 + 1442695040888963407; a[i] = x }
    slices.Sort(a)
    fmt.Println(a[0] ^ a[n>>1] ^ a[n-1])
}
""",
    },
    "go_matmul": {
        "desc": "Go 256x256 f64 matmul baseline",
        "go": """\
package main
import ("fmt"; "os")
func main() {
    n := 256 + (len(os.Args) >> 20)
    nn := n * n
    a, b, c := make([]float64, nn), make([]float64, nn), make([]float64, nn)
    for i := 0; i < n; i++ {
        for j := 0; j < n; j++ {
            a[i*n+j] = float64((i*17+j*31)&255) * 0.00390625
            b[i*n+j] = float64((i*13+j*7+5)&255) * 0.00390625
        }
    }
    for i := 0; i < n; i++ {
        row := i * n
        for k := 0; k < n; k++ {
            aik := a[row+k]; brow := k * n
            for j := 0; j < n; j++ { c[row+j] += aik * b[brow+j] }
        }
    }
    s := 0.0
    for _, v := range c { s += v }
    fmt.Println(uint64(s * 1000.0))
}
""",
    },
}


def run(cmd, cwd=ROOT, env=None):
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as e:
        sys.stderr.write(f"FAIL: {' '.join(cmd)}\n{e.stderr}{e.stdout}\n")
        raise


def bench(cmd, runs=5, warmup=2):
    for _ in range(warmup):
        run(cmd)
    ts, out = [], ""
    for _ in range(runs):
        t0 = time.perf_counter()
        p = run(cmd)
        ts.append((time.perf_counter() - t0) * 1e3)
        out = p.stdout.strip()
    return statistics.median(ts), min(ts), out


def rss(cmd, cwd=ROOT, env=None):
    p = subprocess.run(["/usr/bin/time", "-l", *cmd], cwd=cwd, env=env, check=True, capture_output=True, text=True)
    m = re.search(r"(\d+)\s+maximum resident set size", p.stderr)
    return int(m.group(1)) if m else 0


def main():
    ap = argparse.ArgumentParser(description="Extended qq benchmark vs Go, Rust, and Clang.")
    ap.add_argument("--only", default="", help="Comma-separated subset of section-3 benchmarks (e.g. par_mix_dyn,div_mix)")
    args = ap.parse_args()
    only = [s.strip() for s in args.only.split(",") if s.strip()]
    gover = run(["go", "version"]).stdout.strip()
    print(f"# qq Extended Benchmark (vs Go, Rust, Clang)\n- Go: `{gover}`\n")
    with tempfile.TemporaryDirectory(prefix="qq_v3b_") as tmp:
        # Go compile time & hello size & 5k LOC compile time
        gmod = os.path.join(tmp, "gomod")
        os.makedirs(gmod)
        open(f"{gmod}/go.mod", "w").write("module bench\ngo 1.22\n")
        open(f"{gmod}/hello.go", "w").write('package main\nimport "fmt"\nfunc main(){fmt.Println("hello")}\n')
        g5 = ['package main\nimport "fmt"\n']
        for k in range(625):
            g5.append(
                f"func fn_{k}(x uint64) uint64 {{\n a:=x+{k}; b:=a*3+1; c:=b^(a>>2)\n"
                f" if c>100 {{ c-=50 }}\n for i:=uint64(0);i<4;i++ {{ c+=i+{k} }}\n return c\n}}\n"
            )
        g5.append("func main(){\n var s uint64\n" + "".join(f" s+=fn_{k}({k})\n" for k in range(625)) + " fmt.Println(s)\n}\n")
        open(f"{gmod}/s5.go", "w").write("".join(g5))

        run(["go", "build", "-o", f"{gmod}/hello_go", "hello.go"], cwd=gmod)
        h_sz = os.path.getsize(f"{gmod}/hello_go")
        run(["go", "build", "-ldflags=-s -w", "-o", f"{gmod}/hello_go_s", "hello.go"], cwd=gmod)
        hs_sz = os.path.getsize(f"{gmod}/hello_go_s")

        # Measure go build with -a? No, standard incremental warm GOCACHE (fair vs rustc/qqc single file) with fresh output name
        def bench_go(src, runs=5):
            base_txt = open(f"{gmod}/{src}").read()
            ts = []
            for i in range(runs + 1):
                cur = f"{gmod}/run_{i}_{src}"
                open(cur, "w").write(f"// iter {i}\n" + base_txt)
                out = f"{gmod}/out_{i}_{src}"
                t0 = time.perf_counter()
                run(["go", "build", "-o", out, cur], cwd=gmod)
                dt = (time.perf_counter() - t0) * 1e3
                if i > 0: ts.append(dt)
            return statistics.median(ts), min(ts)

        if not only:
            gm12, gmn12 = bench_go("hello.go")
            gm5, gmn5 = bench_go("s5.go")
            grss = rss(["go", "build", "-o", f"{gmod}/rss_go", "s5.go"], cwd=gmod)
            print("## 1. Go Compile & Footprint\n")
            print(f"- `go build` hello: **{gm12:.2f} ms** (min {gmn12:.2f} ms) | 5k LOC (625 fns): **{gm5:.2f} ms** (min {gmn5:.2f} ms)")
            print(f"- `go build` 5k LOC peak RSS (driver process): **{grss/(1024*1024):.2f} MiB**")
            print(f"- `hello` binary: **{h_sz:,} B** (`-ldflags=-s -w`: **{hs_sz:,} B**)\n")

            print("## 2. Go Single-Threaded Runtime Baselines (median / min ms)\n")
            for k in ("go_mix_work", "go_fib_rec", "go_quicksort", "go_matmul"):
                p = f"{gmod}/{k}.go"; b = f"{gmod}/{k}"
                open(p, "w").write(EXTRA[k]["go"])
                run(["go", "build", "-o", b, p], cwd=gmod)
                m, mn, o = bench([b])
                print(f"- `{k[3:]}`: **{m:.2f} / {mn:.2f} ms** (`{o}`)")
            print()

        all_names = ("par_mix", "par_mix_dyn", "div_mix", "iface_disp")
        selected = only if only else all_names
        print("## 3. Extended Benchmarks (median / min ms, all checksums matched)\n")
        print("_Note: `par_mix` compares `qq` dynamic `par_for` against static splits in C/Rust/Go (kept for benchmark continuity); `par_mix_dyn` uses identical shared atomic-cursor dynamic chunking across all 5._\n")
        print("| Benchmark | `qq native -O3` | `qq aarch64` | `clang -O3` | `rustc -O` | `go build` | Checksum |")
        print("|---|---:|---:|---:|---:|---:|---:|")
        for name in selected:
            spec = EXTRA[name]
            pq, pr, pc, pg = (f"{tmp}/{name}.{e}" for e in ("qq", "rs", "c", "go"))
            open(pq, "w").write(spec["qq"]); open(pr, "w").write(spec["rs"])
            open(pc, "w").write(spec["c"]); open(pg, "w").write(spec["go"])
            bn, ba, br, bc, bg = (f"{tmp}/{name}_{s}" for s in ("n", "a", "r", "c", "g"))
            run([QQ, "build", "-t", "native", "-O3", "--release", "-o", bn, pq])
            run([QQ, "build", "-t", "aarch64", "--release", "-o", ba, pq])
            run(["clang", "-O3", "-pthread", pc, "-o", bc])
            run(["rustc", "-O", pr, "-o", br])
            run(["go", "build", "-o", bg, pg], cwd=gmod)
            res, outs = {}, {}
            for lbl, bp in (("n", bn), ("a", ba), ("c", bc), ("r", br), ("g", bg)):
                m, mn, o = bench([bp])
                res[lbl] = f"{m:.2f} / {mn:.2f}"
                outs[lbl] = o
            uniq = set(outs.values())
            assert len(uniq) == 1, f"Mismatch on {name}: {outs}"
            print(f"| `{name}` | {res['n']} | {res['a']} | {res['c']} | {res['r']} | {res['g']} | `{next(iter(uniq))}` |")
        print()


if __name__ == "__main__":
    main()
