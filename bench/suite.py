#!/usr/bin/env python3
"""Fair, high-iteration benchmark suite comparing qqc against clang and rustc."""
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
QQC = os.environ.get("QQ_BIN", os.path.join(ROOT, "target", "release", "qqc"))
BENCH_QQ = os.path.join(ROOT, "examples", "bench.qq")

HELLO = {
    "qq": 'main() uses io:\n puts("hello")\n',
    "c": '#include <stdio.h>\nint main(void) {\n    puts("hello");\n    return 0;\n}\n',
    "rs": 'fn main() {\n    println!("hello");\n}\n',
}

# Small compile-time counterparts to examples/bench.qq (~13 LOC).
BENCH_SMALL_C = """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
static uint64_t mix_work(uint64_t iters) {
    uint64_t acc = 0xcbf29ce484222325ULL;
    for (uint64_t i = 0; i < iters; i++) {
        acc ^= i * 0x9e3779b97f4a7c15ULL;
        acc *= 0x100000001b3ULL;
        acc ^= acc >> 33;
    }
    return acc;
}
int main(void) { printf("%" PRIu64 "\\n", mix_work(2000000)); return 0; }
"""

BENCH_SMALL_RS = """\
fn mix_work(iters: u64) -> u64 {
    let mut acc: u64 = 0xcbf29ce484222325;
    for i in 0..iters {
        acc ^= i.wrapping_mul(0x9e3779b97f4a7c15);
        acc = acc.wrapping_mul(0x100000001b3);
        acc ^= acc >> 33;
    }
    acc
}
fn main() {
    println!("{}", mix_work(2_000_000));
}
"""

PROGS = {
    "mix_work": {
        "qq": """\
mix_work(iters):
 acc=0xcbf29ce484222325
 for i..iters:
  acc^=i*0x9e3779b97f4a7c15
  acc*=0x100000001b3
  acc^=acc>>33
 acc

main() uses io:
 n=100_000_000+(args_len()>>20)
 print_u(mix_work(n))
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
static uint64_t mix_work(uint64_t iters) {
    uint64_t acc = 0xcbf29ce484222325ULL;
    for (uint64_t i = 0; i < iters; i++) {
        acc ^= i * 0x9e3779b97f4a7c15ULL;
        acc *= 0x100000001b3ULL;
        acc ^= acc >> 33;
    }
    return acc;
}
int main(void) {
    volatile uint64_t n = 100000000ULL;
    printf("%" PRIu64 "\\n", mix_work(n));
    return 0;
}
""",
        "rs": """\
use std::hint::black_box;
fn mix_work(iters: u64) -> u64 {
    let mut acc: u64 = 0xcbf29ce484222325;
    for i in 0..iters {
        acc ^= i.wrapping_mul(0x9e3779b97f4a7c15);
        acc = acc.wrapping_mul(0x100000001b3);
        acc ^= acc >> 33;
    }
    acc
}
fn main() {
    println!("{}", mix_work(black_box(100_000_000)));
}
""",
    },
    "fib_rec": {
        "qq": """\
fib(n):
 if n<2: return n
 fib(n-1)+fib(n-2)

main() uses io:
 n=38+(args_len()>>20)
 print_u(fib(n))
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
static uint64_t fib(uint64_t n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}
int main(void) {
    volatile uint64_t n = 38;
    printf("%" PRIu64 "\\n", fib(n));
    return 0;
}
""",
        "rs": """\
use std::hint::black_box;
fn fib(n: u64) -> u64 {
    if n < 2 { return n; }
    fib(n - 1) + fib(n - 2)
}
fn main() {
    println!("{}", fib(black_box(38)));
}
""",
    },
    "sieve": {
        "qq": """\
main() uses io alloc mem:
 n=10_000_000+(args_len()>>20)
 comp=alloc(n+1)
 memzero(comp,n+1)
 i=2
 while i*i<=n:
  if comp[i]==0:
   j=i*i
   while j<=n:
    comp[j]=1
    j+=i
  i++
 cnt=0
 for k in 2..n+1:
  if comp[k]==0: cnt++
 free(comp)
 print_u(cnt)
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    volatile uint64_t vn = 10000000ULL;
    size_t n = (size_t)vn;
    uint8_t *comp = (uint8_t *)calloc(n + 1, 1);
    for (size_t i = 2; i * i <= n; i++) {
        if (!comp[i]) {
            for (size_t j = i * i; j <= n; j += i) comp[j] = 1;
        }
    }
    uint64_t cnt = 0;
    for (size_t k = 2; k <= n; k++) cnt += (comp[k] == 0);
    free(comp);
    printf("%" PRIu64 "\\n", cnt);
    return 0;
}
""",
        "rs": """\
use std::hint::black_box;
fn main() {
    let n = black_box(10_000_000usize);
    let mut comp = vec![0u8; n + 1];
    let mut i = 2usize;
    while i * i <= n {
        if comp[i] == 0 {
            let mut j = i * i;
            while j <= n {
                comp[j] = 1;
                j += i;
            }
        }
        i += 1;
    }
    let cnt = comp[2..=n].iter().filter(|&&b| b == 0).count() as u64;
    println!("{}", cnt);
}
""",
    },
    "quicksort": {
        "qq": """\
main() uses io alloc mem:
 n=2_000_000+(args_len()>>20)
 a=alloc(n*8) as *uint
 x=0x123456789abcdef
 for i..n:
  x=x*6364136223846793005+1442695040888963407
  a[i]=x
 sort.sort_u64(a,n)
 print_u(a[0]^a[n>>1]^a[n-1])
 free(a)
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static void ins_u64(uint64_t *a, size_t lo, size_t hi) {
    for (size_t i = lo + 1; i < hi; i++) {
        uint64_t key = a[i];
        size_t j = i;
        while (j > lo && a[j - 1] > key) { a[j] = a[j - 1]; j--; }
        a[j] = key;
    }
}
static void qs_u64(uint64_t *a, size_t lo, size_t hi) {
    size_t l = lo, h = hi;
    while (h - l > 16) {
        size_t mid = l + ((h - l) >> 1);
        uint64_t t;
        if (a[mid] < a[l]) { t = a[l]; a[l] = a[mid]; a[mid] = t; }
        if (a[h - 1] < a[l]) { t = a[l]; a[l] = a[h - 1]; a[h - 1] = t; }
        if (a[h - 1] < a[mid]) { t = a[mid]; a[mid] = a[h - 1]; a[h - 1] = t; }
        uint64_t pivot = a[mid];
        size_t i = l, j = h - 1;
        for (;;) {
            while (a[i] < pivot) i++;
            while (a[j] > pivot) j--;
            if (i >= j) break;
            t = a[i]; a[i] = a[j]; a[j] = t;
            i++; j--;
        }
        size_t p = j + 1;
        if (p - l < h - p) { qs_u64(a, l, p); l = p; }
        else { qs_u64(a, p, h); h = p; }
    }
    ins_u64(a, l, h);
}
int main(void) {
    size_t n = 2000000;
    uint64_t *a = (uint64_t *)malloc(n * sizeof(uint64_t));
    uint64_t x = 0x123456789abcdefULL;
    for (size_t i = 0; i < n; i++) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        a[i] = x;
    }
    qs_u64(a, 0, n);
    printf("%" PRIu64 "\\n", a[0] ^ a[n >> 1] ^ a[n - 1]);
    free(a);
    return 0;
}
""",
        "rs": """\
fn main() {
    let n = 2_000_000usize;
    let mut a = Vec::with_capacity(n);
    let mut x: u64 = 0x123456789abcdef;
    for _ in 0..n {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        a.push(x);
    }
    a.sort_unstable();
    println!("{}", a[0] ^ a[n >> 1] ^ a[n - 1]);
}
""",
    },
    "matmul": {
        "qq": """\
main() uses io alloc mem:
 n=256+(args_len()>>20)
 nn=n*n; sz=nn*8
 a=alloc(sz) as *f64
 b=alloc(sz) as *f64
 c=alloc(sz) as *f64
 memzero(c,sz)
 for i..n:
  for j..n:
   a[i*n+j]=(((i*17+j*31)&255) as f64)*0.00390625
   b[i*n+j]=(((i*13+j*7+5)&255) as f64)*0.00390625
 for i..n:
  row=i*n
  for k..n:
   aik=a[row+k]
   brow=k*n
   for j..n:
    c[row+j]+=aik*b[brow+j]
 sum=0.0
 for i..nn: sum+=c[i]
 print_u((sum*1000.0) as uint)
 free(a); free(b); free(c)
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    volatile size_t vn = 256;
    size_t n = vn, nn = n * n;
    double *a = (double *)malloc(nn * sizeof(double));
    double *b = (double *)malloc(nn * sizeof(double));
    double *c = (double *)calloc(nn, sizeof(double));
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            a[i * n + j] = (double)((i * 17 + j * 31) & 255) * 0.00390625;
            b[i * n + j] = (double)((i * 13 + j * 7 + 5) & 255) * 0.00390625;
        }
    }
    for (size_t i = 0; i < n; i++) {
        size_t row = i * n;
        for (size_t k = 0; k < n; k++) {
            double aik = a[row + k];
            size_t brow = k * n;
            for (size_t j = 0; j < n; j++) c[row + j] += aik * b[brow + j];
        }
    }
    double sum = 0.0;
    for (size_t i = 0; i < nn; i++) sum += c[i];
    printf("%" PRIu64 "\\n", (uint64_t)(sum * 1000.0));
    free(a); free(b); free(c);
    return 0;
}
""",
        "rs": """\
use std::hint::black_box;
fn main() {
    let n = black_box(256usize);
    let nn = n * n;
    let mut a = vec![0.0f64; nn];
    let mut b = vec![0.0f64; nn];
    let mut c = vec![0.0f64; nn];
    for i in 0..n {
        for j in 0..n {
            a[i * n + j] = ((i * 17 + j * 31) & 255) as f64 * 0.00390625;
            b[i * n + j] = ((i * 13 + j * 7 + 5) & 255) as f64 * 0.00390625;
        }
    }
    for i in 0..n {
        let row = i * n;
        for k in 0..n {
            let aik = a[row + k];
            let brow = k * n;
            for j in 0..n {
                c[row + j] += aik * b[brow + j];
            }
        }
    }
    let sum: f64 = c.iter().sum();
    println!("{}", (sum * 1000.0) as u64);
}
""",
    },
    "hashmap": {
        "qq": """\
main() uses io alloc mem:
 n=500_000+(args_len()>>20)
 use m=map.u64_new()
 for i..n: m.set(i*0x9e3779b97f4a7c15+1,i^0x5a5a5a5a)
 sum=0
 for i..n: sum+=m.get((i+125_000)*0x9e3779b97f4a7c15+1) ?? 0
 print_u(sum)
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static inline uint64_t mix64(uint64_t x) {
    uint64_t v = x ^ 0x9e3779b97f4a7c15ULL;
    v = (v ^ (v >> 30)) * 0xbf58476d1ce4e5b9ULL;
    v = (v ^ (v >> 27)) * 0x94d049bb133111ebULL;
    return v ^ (v >> 31);
}
typedef struct { uint8_t *used; uint64_t *keys, *vals; size_t len, cap; } U64Map;
static void map_grow(U64Map *m, size_t nc) {
    uint8_t *nu = (uint8_t *)calloc(nc, 1);
    uint64_t *nk = (uint64_t *)malloc(nc * 8);
    uint64_t *nv = (uint64_t *)malloc(nc * 8);
    size_t mask = nc - 1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->used[i]) continue;
        size_t idx = (size_t)mix64(m->keys[i]) & mask;
        while (nu[idx]) idx = (idx + 1) & mask;
        nu[idx] = 1; nk[idx] = m->keys[i]; nv[idx] = m->vals[i];
    }
    free(m->used); free(m->keys); free(m->vals);
    m->used = nu; m->keys = nk; m->vals = nv; m->cap = nc;
}
static inline void map_set(U64Map *m, uint64_t k, uint64_t v) {
    if ((m->len + 1) * 10 >= m->cap * 7) map_grow(m, m->cap < 16 ? 16 : m->cap * 2);
    size_t mask = m->cap - 1, idx = (size_t)mix64(k) & mask;
    while (m->used[idx]) {
        if (m->keys[idx] == k) { m->vals[idx] = v; return; }
        idx = (idx + 1) & mask;
    }
    m->used[idx] = 1; m->keys[idx] = k; m->vals[idx] = v; m->len++;
}
static inline uint64_t map_get(const U64Map *m, uint64_t k) {
    if (!m->cap) return 0;
    size_t mask = m->cap - 1, idx = (size_t)mix64(k) & mask;
    while (m->used[idx]) {
        if (m->keys[idx] == k) return m->vals[idx];
        idx = (idx + 1) & mask;
    }
    return 0;
}
int main(void) {
    size_t n = 500000;
    U64Map m = {0};
    for (size_t i = 0; i < n; i++) map_set(&m, (uint64_t)i * 0x9e3779b97f4a7c15ULL + 1, i ^ 0x5a5a5a5aULL);
    uint64_t sum = 0;
    for (size_t i = 0; i < n; i++) sum += map_get(&m, (uint64_t)(i + 125000) * 0x9e3779b97f4a7c15ULL + 1);
    free(m.used); free(m.keys); free(m.vals);
    printf("%" PRIu64 "\\n", sum);
    return 0;
}
""",
        "rs": """\
use std::collections::HashMap;
fn main() {
    let n = 500_000u64;
    let mut m: HashMap<u64, u64> = HashMap::new();
    for i in 0..n {
        let k = i.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1);
        m.insert(k, i ^ 0x5a5a5a5a);
    }
    let mut sum = 0u64;
    for i in 0..n {
        let k = (i + 125_000).wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1);
        sum = sum.wrapping_add(*m.get(&k).unwrap_or(&0));
    }
    println!("{}", sum);
}
""",
    },
    "byte_scan": {
        "qq": """\
main() uses io alloc mem:
 n=16_777_216+(args_len()>>20)
 buf=alloc(n)
 x=0x9e3779b97f4a7c15
 for i..n:
  x=x*6364136223846793005+1442695040888963407
  buf[i]=((x>>56)&127) as byte
 d=0; sp=0; lo=0
 for i..n:
  c=buf[i]
  if '0'<=c<='9': d++
  elif c==' ': sp++
  elif 'a'<=c<='z': lo++
 free(buf)
 print_u(d|(sp<<22)|(lo<<40))
""",
        "c": """\
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    size_t n = 16777216;
    uint8_t *buf = (uint8_t *)malloc(n);
    uint64_t x = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < n; i++) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)((x >> 56) & 127);
    }
    uint64_t d = 0, sp = 0, lo = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = buf[i];
        if (c >= '0' && c <= '9') d++;
        else if (c == ' ') sp++;
        else if (c >= 'a' && c <= 'z') lo++;
    }
    free(buf);
    printf("%" PRIu64 "\\n", d | (sp << 22) | (lo << 40));
    return 0;
}
""",
        "rs": """\
fn main() {
    let n = 16_777_216usize;
    let mut buf = vec![0u8; n];
    let mut x: u64 = 0x9e3779b97f4a7c15;
    for b in &mut buf {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = ((x >> 56) & 127) as u8;
    }
    let (mut d, mut sp, mut lo) = (0u64, 0u64, 0u64);
    for &c in &buf {
        if c >= b'0' && c <= b'9' { d += 1; }
        else if c == b' ' { sp += 1; }
        else if c >= b'a' && c <= b'z' { lo += 1; }
    }
    println!("{}", d | (sp << 22) | (lo << 40));
}
""",
    },
}


def gen_synthetic(tmp, n_fns, tag):
    qq, c, rs = [], ["#include <inttypes.h>\n#include <stdint.h>\n#include <stdio.h>\n"], []
    for k in range(n_fns):
        qq.append(f"fn_{k}(x):\n a=x+{k}\n b=a*3+1\n c=b^(a>>2)\n if c>100: c-=50\n for i..4: c+=i+{k}\n c\n")
        c.append(
            f"static uint64_t fn_{k}(uint64_t x){{\n uint64_t a=x+{k};\n uint64_t b=a*3+1;\n"
            f" uint64_t c=b^(a>>2);\n if(c>100) c-=50;\n for(uint64_t i=0;i<4;i++) c+=i+{k};\n return c;\n}}\n"
        )
        rs.append(
            f"fn fn_{k}(x:u64)->u64{{\n let a=x.wrapping_add({k});\n let b=a.wrapping_mul(3).wrapping_add(1);\n"
            f" let mut c=b^(a>>2);\n if c>100{{c=c.wrapping_sub(50);}}\n for i in 0..4{{c=c.wrapping_add(i+{k});}}\n c\n}}\n"
        )
    qq.append("main() uses io:\n s=0\n" + "".join(f" s+=fn_{k}({k})\n" for k in range(n_fns)) + " print_u(s)\n")
    c.append("int main(void){\n uint64_t s=0;\n" + "".join(f" s+=fn_{k}({k});\n" for k in range(n_fns)) + ' printf("%" PRIu64 "\\n",s);\n return 0;\n}\n')
    rs.append("fn main(){\n let mut s:u64=0;\n" + "".join(f" s=s.wrapping_add(fn_{k}({k}));\n" for k in range(n_fns)) + ' println!("{}",s);\n}\n')
    paths = {}
    for ext, parts in (("qq", qq), ("c", c), ("rs", rs)):
        text = "".join(parts)
        p = os.path.join(tmp, f"{tag}.{ext}")
        with open(p, "w") as f:
            f.write(text)
        paths[ext] = (p, text.count("\n"))
    return paths


def run_cmd(cmd, cwd=ROOT):
    try:
        return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as e:
        sys.stderr.write(f"CMD FAILED ({e.returncode}): {' '.join(cmd)}\n{e.stderr}{e.stdout}\n")
        raise


def bench_cmd(cmd, runs, warmup, cwd=ROOT):
    for _ in range(warmup):
        run_cmd(cmd, cwd=cwd)
    times, out = [], ""
    for _ in range(runs):
        t0 = time.perf_counter()
        p = run_cmd(cmd, cwd=cwd)
        times.append((time.perf_counter() - t0) * 1e3)
        out = p.stdout.strip()
    return statistics.median(times), min(times), out


def measure_rss(cmd, cwd=ROOT):
    p = subprocess.run(["/usr/bin/time", "-l", *cmd], cwd=cwd, check=True, capture_output=True, text=True)
    m = re.search(r"(\d+)\s+maximum resident set size", p.stderr)
    return int(m.group(1)) if m else 0


def bench_wasm_v8(wasm_path, runs=7, warmup=2):
    js = (
        f"const fs=require('fs'),m=new WebAssembly.Module(fs.readFileSync({wasm_path!r}));"
        "const times=[];let out='';"
        f"for(let k=0;k<{runs+warmup};k++){{"
        "let o='';const i=new WebAssembly.Instance(m,{env:{"
        "trap(c){throw new Error('trap '+c)},exit(){},args_len(){return 0;},arg_ptr(){return 0;},arg_len(){return 0;},"
        "clock_ns(){return 0n;},print_str(){},eprint_str(){},print_i64(){},print_f64(){},"
        "print_u64(v){o=BigInt.asUintN(64,v).toString();},"
        "write_fd(){return -1;},read_fd(){return -1;},open_fd(){return -1;},close_fd(){return -1;},"
        "file_size(){return -1n;},file_exists(){return 0;},remove_file(){return -1;},mkdir(){return -1;},"
        "chmod_exec(){return -1;},run_proc(){return -1;},getenv(){return 0;}}});"
        "if(i.exports.__qq_init)i.exports.__qq_init();"
        "const t=performance.now();i.exports.main();const d=performance.now()-t;"
        f"out=o;if(k>={warmup})times.push(d);}}"
        "console.log(JSON.stringify({times,out}));"
    )
    data = json.loads(run_cmd(["node", "-e", js]).stdout)
    return statistics.median(data["times"]), min(data["times"]), data["out"]


def count_tokens():
    module = os.environ.get("QQ_TIKTOKEN_PATH", os.path.join(ROOT, "node_modules", "js-tiktoken"))
    if not os.path.isdir(module):
        return None
    js = (
        "const {getEncoding}=require(process.argv[1]);"
        "const fs=require('fs'),enc=getEncoding('o200k_base');"
        "const inp=JSON.parse(fs.readFileSync(0,'utf8')),out={};"
        "for(const [k,v] of Object.entries(inp)){"
        "out[k]={qq:enc.encode(v.qq).length,c:enc.encode(v.c).length,rs:enc.encode(v.rs).length};}"
        "console.log(JSON.stringify(out));"
    )
    p = subprocess.run(["node", "-e", js, os.path.abspath(module)], input=json.dumps(PROGS), check=True, capture_output=True, text=True)
    return json.loads(p.stdout)


def main():
    global QQC
    if "--qq" in sys.argv:
        QQC = os.path.abspath(sys.argv[sys.argv.index("--qq") + 1])
    save_disasm = "--keep-dir" in sys.argv
    keep_dir = sys.argv[sys.argv.index("--keep-dir") + 1] if save_disasm else None
    if keep_dir:
        os.makedirs(keep_dir, exist_ok=True)

    cpu = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"]).stdout.strip()
    qqc_v = run_cmd([QQC, "--help"]).stderr.splitlines()[0]
    clang_v = run_cmd(["clang", "--version"]).stdout.splitlines()[0]
    rustc_v = run_cmd(["rustc", "--version"]).stdout.strip()
    print(f"# qq Benchmark Suite\n- Host: {cpu} (macOS {platform.mac_ver()[0]}, {os.cpu_count()} cores)")
    print(f"- Compilers: `{qqc_v}` | `{clang_v}` | `{rustc_v}`\n")

    with tempfile.TemporaryDirectory(prefix="qq_suite_") as tmp:
        # 1. Compile time
        bc = os.path.join(tmp, "bench.c")
        brs = os.path.join(tmp, "bench.rs")
        open(bc, "w").write(BENCH_SMALL_C)
        open(brs, "w").write(BENCH_SMALL_RS)
        bench_loc = len(open(BENCH_QQ).read().splitlines())
        s1 = gen_synthetic(tmp, 125, "syn1k")
        s5 = gen_synthetic(tmp, 625, "syn5k")

        workloads = [
            (f"bench ({bench_loc} LOC)", BENCH_QQ, bc, brs, "sb", 7),
            (f"1k LOC (125 fns: qq {s1['qq'][1]}, c {s1['c'][1]}, rs {s1['rs'][1]})", s1["qq"][0], s1["c"][0], s1["rs"][0], "s1", 5),
            (f"5k LOC (625 fns: qq {s5['qq'][1]}, c {s5['c'][1]}, rs {s5['rs'][1]})", s5["qq"][0], s5["c"][0], s5["rs"][0], "s5", 5),
        ]
        print("## 1. Compile Time (ms)\n")
        for title, pq, pc, pr, tag, runs in workloads:
            print(f"### {title} (1 warmup + {runs} runs)\n")
            print("| Compiler | Median (ms) | Min (ms) |")
            print("|---|---:|---:|")
            cmds = [
                ("qqc check", [QQC, "check", pq]),
                ("qqc build -t aarch64", [QQC, "build", "-t", "aarch64", "-o", f"{tmp}/{tag}_a64", pq]),
                ("qqc build -t wasm32", [QQC, "build", "-t", "wasm32", "-o", f"{tmp}/{tag}.wasm", pq]),
                ("qqc build -t native -O3", [QQC, "build", "-t", "native", "-O3", "-o", f"{tmp}/{tag}_nat", pq]),
                ("clang -O0", ["clang", "-O0", pc, "-o", f"{tmp}/{tag}_c0"]),
                ("clang -O3", ["clang", "-O3", pc, "-o", f"{tmp}/{tag}_c3"]),
                ("rustc -C opt-level=0", ["rustc", "-C", "opt-level=0", pr, "-o", f"{tmp}/{tag}_r0"]),
                ("rustc -O", ["rustc", "-O", pr, "-o", f"{tmp}/{tag}_r3"]),
            ]
            for label, cmd in cmds:
                med, mn, _ = bench_cmd(cmd, runs=runs, warmup=1)
                print(f"| `{label}` | {med:.2f} | {mn:.2f} |")
            print()

        # 2. Peak RSS on 5k LOC
        print("## 2. Peak RSS During Compilation (5k LOC, `/usr/bin/time -l`)\n")
        print("| Compiler | Peak RSS (bytes) | Peak RSS (MiB) |")
        print("|---|---:|---:|")
        rss_cmds = [
            ("qqc -t aarch64", [QQC, "build", "-t", "aarch64", "-o", f"{tmp}/rss_a64", s5["qq"][0]]),
            ("qqc -t wasm32", [QQC, "build", "-t", "wasm32", "-o", f"{tmp}/rss.wasm", s5["qq"][0]]),
            ("qqc -t native -O3", [QQC, "build", "-t", "native", "-O3", "-o", f"{tmp}/rss_nat", s5["qq"][0]]),
            ("clang -O3", ["clang", "-O3", s5["c"][0], "-o", f"{tmp}/rss_c3"]),
            ("rustc -O", ["rustc", "-O", s5["rs"][0], "-o", f"{tmp}/rss_r3"]),
        ]
        for label, cmd in rss_cmds:
            b = measure_rss(cmd)
            print(f"| `{label}` | {b:,} | {b / (1024 * 1024):.2f} |")
        print()

        # 3. Runtime benchmarks
        print("## 3. Runtime (2 warmups + 7 runs, median / min ms)\n")
        print("| Benchmark | `qqc native -O3` | `qqc aarch64` | `clang -O3` | `rustc -O` | Checksum (all matched) |")
        print("|---|---:|---:|---:|---:|---:|")
        wasm_rows = []
        for name, srcs in PROGS.items():
            pq, pc, pr = (os.path.join(tmp, f"{name}.{e}") for e in ("qq", "c", "rs"))
            open(pq, "w").write(srcs["qq"])
            open(pc, "w").write(srcs["c"])
            open(pr, "w").write(srcs["rs"])
            b_nat, b_a64, b_c, b_r = (os.path.join(tmp, f"{name}_{s}") for s in ("nat", "a64", "c", "r"))
            run_cmd([QQC, "build", "-t", "native", "-O3", "--release", "-o", b_nat, pq])
            run_cmd([QQC, "build", "-t", "aarch64", "--release", "-o", b_a64, pq])
            run_cmd(["clang", "-O3", pc, "-o", b_c])
            run_cmd(["rustc", "-O", pr, "-o", b_r])
            if keep_dir and name in ("mix_work", "fib_rec", "sieve"):
                for tag, path in (("a64", b_a64), ("nat", b_nat), ("c", b_c)):
                    open(os.path.join(keep_dir, f"{name}_{tag}"), "wb").write(open(path, "rb").read())
                run_cmd([QQC, "build", "-t", "c11", "--release", "-o", os.path.join(keep_dir, f"{name}.c"), pq])

            res, outs = {}, {}
            for lbl, bpath in (("nat", b_nat), ("a64", b_a64), ("c", b_c), ("r", b_r)):
                med, mn, out = bench_cmd([bpath], runs=7, warmup=2)
                res[lbl] = f"{med:.2f} / {mn:.2f}"
                outs[lbl] = out
            uniq = set(outs.values())
            if len(uniq) != 1:
                raise AssertionError(f"Checksum mismatch on {name}: {outs}")
            chk = next(iter(uniq))
            print(f"| `{name}` | {res['nat']} | {res['a64']} | {res['c']} | {res['r']} | `{chk}` |")

            if name in ("mix_work", "sieve"):
                bw = os.path.join(tmp, f"{name}.wasm")
                run_cmd([QQC, "build", "-t", "wasm32", "--release", "-o", bw, pq])
                wm, wmn, wo = bench_wasm_v8(bw, runs=7, warmup=2)
                assert wo == chk, f"wasm32 checksum mismatch on {name}: {wo} != {chk}"
                wasm_rows.append((name, wm, wmn, wo))
        print(
            "\n_Notes: `quicksort` compares `std/sort.qq` (256-way in-place zero-alloc MSB Ska Sort + 4x-unrolled "
            "prefix-sum branchless two-sided fulcrum introsort + sorting networks + heapsort fallback) against a C11 Hoare "
            "quicksort (+ cutoff 16) and Rust's `slice::sort_unstable` (ipnsort, branchless). `hashmap` compares `std/map.qq` "
            "`U64Map` (7-bit SwissTable-style `h2` ctrl tags + contiguous entry array + unkeyed 1-mul mix; opt-in keyed via "
            "`new_keyed`) against a C11 open-addressing table (splitmix64 + linear probing) and Rust's `std::collections::HashMap` "
            "(hashbrown + default SipHash)._\n"
        )
        if wasm_rows:
            print("### Optional: `qqc -t wasm32` hot in V8 (Node, excluding startup)\n")
            print("| Benchmark | Median (ms) | Min (ms) | Checksum |")
            print("|---|---:|---:|---:|")
            for name, wm, wmn, wo in wasm_rows:
                print(f"| `{name}` | {wm:.2f} | {wmn:.2f} | `{wo}` |")
            print()

        # 4. Binary sizes
        print("## 4. Binary Sizes (bytes)\n")
        print("| Program | `qqc aarch64` | `qqc native -O3` | `qqc wasm32` | `clang -O3` | `rustc -O` | `rustc -O strip+lto` |")
        print("|---|---:|---:|---:|---:|---:|---:|")
        for name, srcs in (("hello", HELLO), ("mix_work", PROGS["mix_work"])):
            pq, pc, pr = (os.path.join(tmp, f"sz_{name}.{e}") for e in ("qq", "c", "rs"))
            open(pq, "w").write(srcs["qq"])
            open(pc, "w").write(srcs["c"])
            open(pr, "w").write(srcs["rs"])
            outs = [
                (f"{tmp}/sz_{name}_a64", [QQC, "build", "-t", "aarch64", "-o", f"{tmp}/sz_{name}_a64", pq]),
                (f"{tmp}/sz_{name}_nat", [QQC, "build", "-t", "native", "-O3", "-o", f"{tmp}/sz_{name}_nat", pq]),
                (f"{tmp}/sz_{name}.wasm", [QQC, "build", "-t", "wasm32", "-o", f"{tmp}/sz_{name}.wasm", pq]),
                (f"{tmp}/sz_{name}_c", ["clang", "-O3", pc, "-o", f"{tmp}/sz_{name}_c"]),
                (f"{tmp}/sz_{name}_r", ["rustc", "-O", pr, "-o", f"{tmp}/sz_{name}_r"]),
                (f"{tmp}/sz_{name}_rs", ["rustc", "-O", "-C", "strip=symbols", "-C", "lto", pr, "-o", f"{tmp}/sz_{name}_rs"]),
            ]
            sizes = []
            for p, cmd in outs:
                run_cmd(cmd)
                sizes.append(f"{os.path.getsize(p):,}")
            print(f"| `{name}` | " + " | ".join(sizes) + " |")
        sysroot = run_cmd(["rustc", "--print", "sysroot"]).stdout.strip()
        qqc_sz = os.path.getsize(QQC)
        rustc_bin = os.path.getsize(os.path.join(sysroot, "bin", "rustc"))
        drv = [f for f in os.listdir(os.path.join(sysroot, "lib")) if f.startswith("librustc_driver")][0]
        drv_sz = os.path.getsize(os.path.join(sysroot, "lib", drv))
        llvm = [f for f in os.listdir(os.path.join(sysroot, "lib")) if f.startswith("libLLVM")][0]
        llvm_sz = os.path.getsize(os.path.join(sysroot, "lib", llvm))
        mib = 1024 * 1024
        print(
            f"\n- Compiler footprint: `qqc` = {qqc_sz:,} B ({qqc_sz/mib:.2f} MiB); "
            f"`rustc` = {rustc_bin:,} B + `{drv}` = {drv_sz:,} B ({(rustc_bin+drv_sz)/mib:.2f} MiB); "
            f"`{llvm}` = {llvm_sz:,} B ({llvm_sz/mib:.2f} MiB; total rustc+driver+LLVM = {(rustc_bin+drv_sz+llvm_sz)/mib:.2f} MiB)\n"
        )

        # 5. BPE o200k_base token count
        print("## 5. BPE `o200k_base` Token Count\n")
        toks = count_tokens()
        if toks is None:
            print("_Skipped (`js-tiktoken` not found)._\n")
        else:
            print("| Benchmark | `qq` | `Rust` | `C` | `qq` vs `Rust` | `qq` vs `C` |")
            print("|---|---:|---:|---:|---:|---:|")
            tq = tr = tc = 0
            for name in PROGS:
                t = toks[name]
                tq += t["qq"]; tr += t["rs"]; tc += t["c"]
                print(
                    f"| `{name}` | {t['qq']} | {t['rs']} | {t['c']} "
                    f"| {(t['qq']/t['rs']-1)*100:+.1f}% | {(t['qq']/t['c']-1)*100:+.1f}% |"
                )
            print(f"| **Total** | **{tq}** | **{tr}** | **{tc}** | **{(tq/tr-1)*100:+.1f}%** | **{(tq/tc-1)*100:+.1f}%** |\n")


if __name__ == "__main__":
    main()
