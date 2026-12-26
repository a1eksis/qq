#!/usr/bin/env python3
"""Exercise both emitted C runtimes with a held mutex, a condition waiter and ordinary atomic words."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = """
extern watch_release(m uint) uint uses mem
struct Job: mu,cv,phase,n uint

_worker(p uint) uses sync mem:
 j=p as *Job
 mutex_lock(j.mu)
 atomic_store(&j.phase,1)
 while atomic_load(&j.phase)==1: _=0
 while atomic_load(&j.phase)==2: cond_wait(j.cv,j.mu)
 _=atomic_add(&j.n,2)
 mutex_unlock(j.mu)

main() int uses sync mem alloc:
 j=Job{mu=mutex_new() cv=cond_new()}
 _=watch_release(j.mu)
 h=thread_spawn(_worker,(&j) as uint)
 if h==0: return 1
 while atomic_load(&j.phase)==0: _=0
 mutex_free(j.mu)
 atomic_store(&j.phase,2)
 // Acquisition proves the worker entered cond_wait. It still needs the mutex.
 mutex_lock(j.mu)
 mutex_free(j.mu)
 mutex_free(j.mu)
 mutex_lock(j.mu)
 atomic_store(&j.phase,3)
 cond_signal(j.cv)
 mutex_unlock(j.mu)
 if thread_join(h)!=0: return 2
 if atomic_cas(&j.n,2,41)!=2 || atomic_cas(&j.n,2,5)!=41: return 3
 if atomic_sub(&j.n,4)!=41 || atomic_xchg(&j.n,7)!=37 || atomic_load(&j.n)!=7: return 4
 cond_free(j.cv)
 _=watch_release(0)
 mutex_free(j.mu)
 if watch_release(0)!=1: return 5
 0
"""

# Stop at an early release, before another thread could reuse the handle.
OBSERVER = """
static uintptr_t watched;
static unsigned allow, released;
uint64_t watch_release(uint64_t m){
    if(m) watched=(uintptr_t)m;
    else allow=1;
    return released;
}
static void checked_free(void *p){
    if((uintptr_t)p==watched){
        if(!allow || ++released!=1) _Exit(81);
    }
    free(p);
}
#define free checked_free
"""


def check(cc, compiler, tmp):
    src, out, exe = tmp / "sync.qq", tmp / "sync.c", tmp / "sync"
    src.write_text(PROGRAM)
    subprocess.run([compiler, "build", "-t", "c11", "--release", "-o", out, src],
                   env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
    code = out.read_text()
    helpers = code.index("static inline uint64_t qq_at_ld(")
    branch = code.rindex("#if", 0, helpers)
    rest = code[code.index("\n", branch):]
    for label, condition in (("native", code[branch:code.index("\n", branch)]), ("portable", "#if 0")):
        out.write_text(code[:branch] + OBSERVER + condition + rest)
        subprocess.run([cc, "-std=c11", "-O2", "-pthread", "-Werror=address-of-packed-member",
                        out, "-lm", "-o", exe], check=True, timeout=30)
        subprocess.run([exe], check=True, timeout=10)
        print("PASS", compiler, label, "owner, condition and atomic operations")


def affinity(cc, compiler, tmp):
    if not sys.platform.startswith("linux") or not hasattr(os, "sched_getaffinity"):
        return
    src, out, exe = tmp / "cpus.qq", tmp / "cpus.c", tmp / "cpus"
    src.write_text("main() uses io: print_u(cpu_count())\n")
    subprocess.run([compiler, "build", "-t", "c11", "--release", "-o", out, src],
                   env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
    subprocess.run([cc, "-std=c11", "-O2", out, "-o", exe], check=True, timeout=30)
    allowed = os.sched_getaffinity(0)
    try:
        for mask in ({max(allowed)}, {min(allowed), max(allowed)}):
            os.sched_setaffinity(0, mask)
            got = int(subprocess.check_output([exe], timeout=10))
            assert got == len(mask), (compiler, mask, got)
    finally:
        os.sched_setaffinity(0, allowed)
    print("PASS", compiler, "cpu_count follows Linux thread affinity")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    p.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    p.add_argument("--cc", default="clang")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for compiler in (args.qq, args.qqc):
            check(args.cc, compiler.resolve(), Path(tmp))
            affinity(args.cc, compiler.resolve(), Path(tmp))


if __name__ == "__main__":
    main()
