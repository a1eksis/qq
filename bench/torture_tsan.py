#!/usr/bin/env python3
"""ThreadSanitizer (TSan) Concurrency Race & ABA Stress Gate for `qq` (`bench/torture_tsan.py`).

Compiles focused concurrency, memory-ordering, and ABA stress programs emitted
via BOTH Selfhost (`./bin/qq`) and Stage 0 (`./target/release/qqc`) C11 backends
under Clang ThreadSanitizer:

  clang -std=c11 -O1 -gline-tables-only -fno-omit-frame-pointer -fno-strict-aliasing \
        -ffp-contract=off -fsanitize=thread -fno-sanitize-recover=all -pthread \
        <src.c> -lm -o <bin>

Runs with:
  TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:exitcode=66

Usage:
  QQ_STD=std python3 -B bench/torture_tsan.py [-v] [--compiler both|selfhost|stage0] \
      [--filter SUBSTR] [--timeout 30] [--keep-repros [DIR]]
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
STD_DIR = ROOT / "std"
CLANG_BIN = os.environ.get("CC") or shutil.which("clang") or "/usr/bin/clang"

CLANG_TSAN_FLAGS = [
    "-std=c11",
    "-O1",
    "-gline-tables-only",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=thread",
    "-fno-sanitize-recover=all",
    "-pthread",
]

TSAN_OPTIONS = "halt_on_error=1:second_deadlock_stack=1:exitcode=66"


@dataclass(frozen=True)
class TsanCase:
    name: str
    description: str
    code: str
    expect_tsan_race: bool = False
    timeout_s: float = 30.0


@dataclass
class RunResult:
    case_name: str
    compiler: str
    status: str  # PASS | EMIT_ERR | CLANG_ERR | TSAN_RACE | TSAN_LOCK_ORDER | TSAN_ERR | SELFTEST_MISS | TIMEOUT | CRASH | WRONG_OUT
    elapsed_s: float = 0.0
    warnings: int = 0
    detail: str = ""
    full_log: str = ""
    repro_qq: str = ""
    repro_c: str = ""


CASES: List[TsanCase] = [
    TsanCase(
        name="tsan_selftest_race",
        description="Intentional cross-thread heap data race probe (MUST trigger TSan)",
        expect_tsan_race=True,
        code="""import std/sync

struct RaceCtx:
 cell *uint
 ready sync.Atomic
 go sync.Atomic

racer_write(raw uint) uses mem sync:
 ctx = raw as *RaceCtx
 ctx.ready.store(1)
 while ctx.go.load() == 0: _ = 0
 for r in 1..=20000:
  *(ctx.cell) = r

main() uses alloc io mem sync panic:
 cell = trust { alloc(8) as *uint }
 trust { *cell = 0 }
 ctx = RaceCtx{cell=cell ready=sync.atomic(0) go=sync.atomic(0)}
 t = trust { sync.spawn(racer_write, (&ctx) as uint) !_: trap() }
 while ctx.ready.load() == 0: _ = 0
 ctx.go.store(1)
 acc uint = 0
 for r in 1..=20000:
  acc += trust { *cell }
  trust { *cell = r ^ 1 }
 _ = t.join()
 final = trust { *cell }
 trust { free(cell as *byte) }
 if acc == 0xffffffff_ffffffff && final == 0xffffffff_ffffffff: puts("NO")
 puts("OK")
""",
    ),
    TsanCase(
        name="atomic_ordering_cas",
        description="4-thread CAS storm (4x20k) + acq/rel visibility handoff + Once",
        code="""import std/sync

struct CasArg:
 ctr *sync.Atomic
 delta *sync.Atomic
 once *sync.Once
 inits *sync.Atomic
 init_val *uint

cas_worker(raw uint) uses mem sync panic:
 a = raw as *CasArg
 if a.once.begin():
  *(a.init_val) = 0x1234_5678
  _ = a.inits.inc()
  a.once.finish()
 assert(*(a.init_val) == 0x1234_5678)
 for _..20000:
  while true:
   cur = a.ctr.load()
   if a.ctr.cas(cur, cur + 1) == cur: break
 for _..250:
  _ = a.delta.add(3)
  _ = a.delta.sub(3)

struct Handoff:
 flag sync.Atomic
 ack sync.Atomic
 payload uint[8]
 reply uint[4]

handoff_consumer(raw uint) uses mem sync panic:
 h = raw as *Handoff
 for r in 1..=2000:
  while h.flag.load() != r: _ = 0
  s uint = 0
  for i..8:
   want = r * 17 + i * 31
   assert(h.payload[i] == want)
   s += want
  for j..4:
   h.reply[j] = s + j * 13
  h.ack.store(r)

main() uses alloc io mem sync panic:
 // 1. 4-thread x 20k lock-free CAS increment storm + Once visibility
 ctr = sync.atomic(0)
 delta = sync.atomic(100000)
 on = sync.once()
 inits = sync.atomic(0)
 init_val uint = 0
 ca = CasArg{ctr=&ctr delta=&delta once=&on inits=&inits init_val=&init_val}
 trust:
  t0 = sync.spawn(cas_worker, (&ca) as uint) !_: trap()
  t1 = sync.spawn(cas_worker, (&ca) as uint) !_: trap()
  t2 = sync.spawn(cas_worker, (&ca) as uint) !_: trap()
  t3 = sync.spawn(cas_worker, (&ca) as uint) !_: trap()
  _ = t0.join(); _ = t1.join(); _ = t2.join(); _ = t3.join()
 assert(ctr.load() == 80000)
 assert(delta.load() == 100000)
 assert(inits.load() == 1 && init_val == 0x1234_5678)
 assert(ctr.xchg(99) == 80000 && ctr.load() == 99)

 // 2. Acquire/Release non-atomic payload handoff ping-pong (2000 rounds)
 h = Handoff{flag=sync.atomic(0) ack=sync.atomic(0)}
 tc = trust { sync.spawn(handoff_consumer, (&h) as uint) !_: trap() }
 for r in 1..=2000:
  s uint = 0
  for i..8:
   v = r * 17 + i * 31
   h.payload[i] = v
   s += v
  h.flag.store(r)
  while h.ack.load() != r: _ = 0
  for j..4:
   assert(h.reply[j] == s + j * 13)
 _ = tc.join()
 puts("OK")
""",
    ),
    TsanCase(
        name="spinlock_mutex_cond_wg",
        description="SpinLock contention + Mutex/Cond ring ping-pong + WaitGroup + LockGuard<T>",
        code="""import std/sync
import std/par

struct SpinShared:
 lock sync.SpinLock
 a uint
 b uint

spin_worker(raw uint) uses mem sync panic:
 s = raw as *SpinShared
 for _..5000:
  s.lock.lock()
  s.a += 1
  s.b += 3
  assert(s.b == s.a * 3)
  s.lock.unlock()

struct Ring:
 mu sync.Mutex
 not_empty sync.Cond
 not_full sync.Cond
 buf uint[4]
 head uint
 tail uint
 count uint
 prod_done uint
 sum uint

struct ProdArg:
 r *Ring
 base uint
 n uint

ring_prod(raw uint) uses mem sync panic:
 a = raw as *ProdArg
 r = a.r
 for i..a.n:
  r.mu.lock()
  while r.count == 4: r.not_full.wait(&r.mu)
  r.buf[r.tail] = a.base + i
  r.tail = (r.tail + 1) & 3
  r.count += 1
  r.not_empty.signal()
  r.mu.unlock()
 r.mu.lock()
 r.prod_done += 1
 r.not_empty.broadcast()
 r.mu.unlock()

ring_cons(raw uint) uses mem sync panic:
 r = raw as *Ring
 local_sum uint = 0
 while true:
  r.mu.lock()
  while r.count == 0 && r.prod_done < 2: r.not_empty.wait(&r.mu)
  if r.count == 0:
   r.mu.unlock()
   break
  v = r.buf[r.head]
  r.head = (r.head + 1) & 3
  r.count -= 1
  r.not_full.signal()
  r.mu.unlock()
  local_sum += v
 r.mu.lock()
 r.sum += local_sum
 r.mu.unlock()

struct GuardShared:
 mu *sync.Mutex
 total *uint

guard_worker(raw uint) uses mem sync:
 s = raw as *GuardShared
 mu = s.mu
 tot = s.total
 for _..500:
  _g = mu.guard()
  *tot += 1

struct WgTask:
 wg *sync.WaitGroup
 slot *uint
 val uint

wg_worker(raw uint) uses mem sync:
 t = raw as *WgTask
 *(t.slot) = t.val
 t.wg.done()

struct Pair:
 x uint
 y uint

lockguard_worker(raw uint) uses mem sync panic:
 lk = raw as *par.Locked<Pair>
 for _..1000:
  g = lk.lock()
  cur = g.get()
  assert(cur.y == cur.x * 2)
  g.set(Pair{x=cur.x + 1 y=cur.y + 2})

main() uses alloc io mem sync panic:
 // 1. SpinLock contention (4 threads x 5000)
 sp = SpinShared{lock=sync.spinlock() a=0 b=0}
 trust:
  s0 = sync.spawn(spin_worker, (&sp) as uint) !_: trap()
  s1 = sync.spawn(spin_worker, (&sp) as uint) !_: trap()
  s2 = sync.spawn(spin_worker, (&sp) as uint) !_: trap()
  s3 = sync.spawn(spin_worker, (&sp) as uint) !_: trap()
  _ = s0.join(); _ = s1.join(); _ = s2.join(); _ = s3.join()
 assert(sp.a == 20000 && sp.b == 60000)

 // 2. Mutex + Cond bounded ring ping-pong (2 prod x 1000, 2 cons, cap=4) + MutexGuard
 ring = Ring{mu=sync.mutex() not_empty=sync.cond() not_full=sync.cond()}
 p0 = ProdArg{r=&ring base=1 n=1000}
 p1 = ProdArg{r=&ring base=1001 n=1000}
 trust:
  c0 = sync.spawn(ring_cons, (&ring) as uint) !_: trap()
  c1 = sync.spawn(ring_cons, (&ring) as uint) !_: trap()
  pr0 = sync.spawn(ring_prod, (&p0) as uint) !_: trap()
  pr1 = sync.spawn(ring_prod, (&p1) as uint) !_: trap()
  _ = pr0.join(); _ = pr1.join(); _ = c0.join(); _ = c1.join()
 assert(ring.sum == 2001000 && ring.count == 0)

 gmu = sync.mutex()
 gtot uint = 0
 gs = GuardShared{mu=&gmu total=&gtot}
 trust:
  gm0 = sync.spawn(guard_worker, (&gs) as uint) !_: trap()
  gm1 = sync.spawn(guard_worker, (&gs) as uint) !_: trap()
  _ = gm0.join(); _ = gm1.join()
 assert(gtot == 1000)

 // 3. WaitGroup fan-out/fan-in (3 rounds x 4 workers)
 wg = sync.waitgroup()
 for rnd in 1..=3:
  slots uint[4]
  wg.add(4)
  t0 = WgTask{wg=&wg slot=&slots[0] val=rnd * 100 + 1}
  t1 = WgTask{wg=&wg slot=&slots[1] val=rnd * 100 + 2}
  t2 = WgTask{wg=&wg slot=&slots[2] val=rnd * 100 + 3}
  t3 = WgTask{wg=&wg slot=&slots[3] val=rnd * 100 + 4}
  trust:
   w0 = sync.spawn(wg_worker, (&t0) as uint) !_: trap()
   w1 = sync.spawn(wg_worker, (&t1) as uint) !_: trap()
   w2 = sync.spawn(wg_worker, (&t2) as uint) !_: trap()
   w3 = sync.spawn(wg_worker, (&t3) as uint) !_: trap()
   wg.wait()
   _ = w0.join(); _ = w1.join(); _ = w2.join(); _ = w3.join()
  assert(slots[0] == rnd * 100 + 1 && slots[1] == rnd * 100 + 2)
  assert(slots[2] == rnd * 100 + 3 && slots[3] == rnd * 100 + 4)

 // 4. Locked<T> + LockGuard<T> contention (4 threads x 1000)
 lk = par.locked<Pair>(Pair{x=0 y=0})
 trust:
  l0 = sync.spawn(lockguard_worker, (&lk) as uint) !_: trap()
  l1 = sync.spawn(lockguard_worker, (&lk) as uint) !_: trap()
  l2 = sync.spawn(lockguard_worker, (&lk) as uint) !_: trap()
  l3 = sync.spawn(lockguard_worker, (&lk) as uint) !_: trap()
  _ = l0.join(); _ = l1.join(); _ = l2.join(); _ = l3.join()
 fin = lk.get()
 assert(fin.x == 4000 && fin.y == 8000)
 prev = lk.swap(Pair{x=7 y=14})
 assert(prev.x == 4000 && lk.get().x == 7)
 puts("OK")
""",
    ),
    TsanCase(
        name="chan_mpmc_aba_owning",
        description="Vyukov MPMC Chan<str.Buf> cap=8 ABA storm + try_send/shutdown/close drain",
        code="""import std/sync
import std/str

make_msg(id uint) str.Buf uses alloc:
 b = str.buf_new()
 b.push("aba-msg:")
 b.push_u64(id)
 b.push(":")
 if (id & 3) == 0:
  b.push("heap-growth-padding-0123456789abcdef0123456789abcdef0123456789abcdef")
 else:
  b.push("ok")
 b

parse_msg_id(s str) uint uses panic:
 assert(str.starts_with(s, "aba-msg:"))
 rest = s[8..]
 colon = str.index_of_byte(rest, ':') else trap()
 id = str.parse_u64(rest[..colon]) !_: trap()
 id

struct MpmcArg:
 ch *sync.Chan<str.Buf>
 base uint
 count uint
 recv_cnt *sync.Atomic
 recv_sum *sync.Atomic

mpmc_prod(raw uint) uses alloc mem sync panic:
 a = raw as *MpmcArg
 for i..a.count:
  ok = a.ch.send(make_msg(a.base + i))
  assert(ok)

mpmc_cons(raw uint) uses alloc mem sync panic:
 a = raw as *MpmcArg
 lc uint = 0
 ls uint = 0
 while a.ch.recv() as msg:
  id = parse_msg_id(msg.as_str())
  lc += 1
  ls += id
 _ = a.recv_cnt.add(lc)
 _ = a.recv_sum.add(ls)

blocked_buf_sender(raw uint) uses alloc mem sync panic:
 ch = raw as *sync.Chan<str.Buf>
 assert(!ch.send(make_msg(99999)))

wait_empty_recver(raw uint) uses alloc mem sync panic:
 ch = raw as *sync.Chan<str.Buf>
 msg = ch.recv() else trap()
 assert(parse_msg_id(msg.as_str()) == 4242)

main() uses alloc io mem sync panic:
 // 1. Power-of-2 cap=8 Vyukov MPMC ABA wrap-around storm: 3 producers x 300 = 900 str.Buf owners
 ch = sync.chan<str.Buf>(8)
 cnt = sync.atomic(0)
 sum = sync.atomic(0)
 p0 = MpmcArg{ch=&ch base=1 count=300 recv_cnt=&cnt recv_sum=&sum}
 p1 = MpmcArg{ch=&ch base=301 count=300 recv_cnt=&cnt recv_sum=&sum}
 p2 = MpmcArg{ch=&ch base=601 count=300 recv_cnt=&cnt recv_sum=&sum}
 trust:
  c0 = sync.spawn(mpmc_cons, (&p0) as uint) !_: trap()
  c1 = sync.spawn(mpmc_cons, (&p1) as uint) !_: trap()
  c2 = sync.spawn(mpmc_cons, (&p2) as uint) !_: trap()
  pr0 = sync.spawn(mpmc_prod, (&p0) as uint) !_: trap()
  pr1 = sync.spawn(mpmc_prod, (&p1) as uint) !_: trap()
  pr2 = sync.spawn(mpmc_prod, (&p2) as uint) !_: trap()
  _ = pr0.join(); _ = pr1.join(); _ = pr2.join()
  ch.shutdown()
  _ = c0.join(); _ = c1.join(); _ = c2.join()
 assert(cnt.load() == 900 && sum.load() == 405450 && ch.is_closed())
 ch.close()

 // 2. Non-power-of-2 cap=5 modulo path with 2 producers x 150, 2 consumers
 ch5 = sync.chan<str.Buf>(5)
 cnt5 = sync.atomic(0)
 sum5 = sync.atomic(0)
 q0 = MpmcArg{ch=&ch5 base=1 count=150 recv_cnt=&cnt5 recv_sum=&sum5}
 q1 = MpmcArg{ch=&ch5 base=151 count=150 recv_cnt=&cnt5 recv_sum=&sum5}
 trust:
  rc0 = sync.spawn(mpmc_cons, (&q0) as uint) !_: trap()
  rc1 = sync.spawn(mpmc_cons, (&q1) as uint) !_: trap()
  rp0 = sync.spawn(mpmc_prod, (&q0) as uint) !_: trap()
  rp1 = sync.spawn(mpmc_prod, (&q1) as uint) !_: trap()
  _ = rp0.join(); _ = rp1.join()
  ch5.shutdown()
  _ = rc0.join(); _ = rc1.join()
 assert(cnt5.load() == 300 && sum5.load() == 45150)
 ch5.close()

 // 3. try_send rejection cleanup + blocked senders woken by shutdown + close() unread owner drain
 q = sync.chan<str.Buf>(4)
 for k in 1..=4: assert(q.send(make_msg(k)))
 for k in 10..110: assert(!q.try_send(make_msg(k)))
 trust:
  bs0 = sync.spawn(blocked_buf_sender, (&q) as uint) !_: trap()
  bs1 = sync.spawn(blocked_buf_sender, (&q) as uint) !_: trap()
  while atomic_load(&q.wait_full) < 2: _ = 0
  q.shutdown()
  _ = bs0.join(); _ = bs1.join()
 assert(!q.try_send(make_msg(777)))
 first = q.recv() else trap()
 assert(parse_msg_id(first.as_str()) == 1)
 // Leave 3 unread heap-allocated str.Buf owners for q.close() to drop
 q.close()

 // 4. Forced _wait_empty condvar sleep + wake transferring a heap str.Buf owner
 qe = sync.chan<str.Buf>(2)
 trust:
  er = sync.spawn(wait_empty_recver, (&qe) as uint) !_: trap()
  while atomic_load(&qe.wait_empty) == 0: _ = 0
  assert(qe.send(make_msg(4242)))
  _ = er.join()
 qe.close()
 puts("OK")
""",
    ),
    TsanCase(
        name="pool_par_for_storm",
        description="Pool(4) + repeated & nested par_for + owning Pool move-while-active drain",
        code="""import std/sync
import std/par
import std/vec

struct FillCtx:
 ptr *uint
 round uint
 seen *sync.Atomic

fill_range(lo, hi, raw uint) uses mem sync:
 c = raw as *FillCtx
 for i in lo..hi:
  c.ptr[i] = i * 3 + c.round
 _ = c.seen.add(hi - lo)

struct NestCtx:
 pool *sync.Pool
 grid *uint
 cols uint
 done *sync.Atomic

struct RowCtx:
 row_ptr *uint
 row_idx uint

fill_row(lo, hi, raw uint) uses mem sync:
 r = raw as *RowCtx
 for j in lo..hi:
  r.row_ptr[j] = r.row_idx * 1000 + j

nest_outer(lo, hi, raw uint) uses mem sync:
 nc = raw as *NestCtx
 for row in lo..hi:
  rc = RowCtx{row_ptr=&nc.grid[row * nc.cols] row_idx=row}
  sync.par_for(nc.pool, nc.cols, fill_row, (&rc) as uint)
  _ = nc.done.inc()

struct GateCtx:
 started sync.Atomic
 gate sync.Atomic
 finished sync.Atomic

gate_job(raw uint) uses mem sync:
 g = raw as *GateCtx
 _ = g.started.inc()
 while g.gate.load() == 0: _ = 0
 _ = g.finished.inc()

inc_job(raw uint) uses mem sync:
 a = raw as *sync.Atomic
 _ = a.inc()

move_pool(p sync.Pool) sync.Pool: p

sq(x uint) uint: x * x

slow_sq(x uint) uint uses io sync:
 sleep_ns(2_000_000)
 x * x

main() uses alloc io mem sync panic:
 // 1. Repeated par_for across tiny, unaligned, and large sizes on Pool(4)
 p = sync.pool_new(4) !_: trap()
 sizes uint[8] = [1, 2, 3, 7, 16, 257, 4097, 20000]
 for rnd in 1..=3:
  for s_i..8:
   n = sizes[s_i]
   buf = vec.zeros<uint>(n)
   seen = sync.atomic(0)
   ctx = FillCtx{ptr=trust { buf.ptr } round=rnd seen=&seen}
   sync.par_for(&p, n, fill_range, (&ctx) as uint)
   assert(seen.load() == n)
   for i..n:
    assert(buf[i] == i * 3 + rnd)

 // 2. Nested par_for stress (exercises ParState linked list under contention)
 rows uint = 12
 cols uint = 500
 grid = vec.zeros<uint>(rows * cols)
 done = sync.atomic(0)
 nctx = NestCtx{pool=&p grid=trust { grid.ptr } cols=cols done=&done}
 sync.par_for(&p, rows, nest_outer, (&nctx) as uint)
 assert(done.load() == rows)
 for r..rows:
  for c..cols:
   assert(grid[r * cols + c] == r * 1000 + c)
 p.close()

 // 3. Owning Pool move-while-active + par_for + par.join + scope-exit drain
 gctx = GateCtx{started=sync.atomic(0) gate=sync.atomic(0) finished=sync.atomic(0)}
 normal_done = sync.atomic(0)
 par_seen = sync.atomic(0)
 if true:
  p1 = sync.pool_new(4) !_: trap()
  assert(trust { p1.submit(gate_job, (&gctx) as uint) })
  assert(trust { p1.submit(gate_job, (&gctx) as uint) })
  while gctx.started.load() < 2: _ = 0
  for _..16: assert(trust { p1.submit(inc_job, (&normal_done) as uint) })
  // Move owning Pool twice while 2 workers are actively spinning inside PoolState!
  p2 = p1
  p3 = move_pool(p2)
  assert(p3.size() == 4)
  mbuf = vec.zeros<uint>(1000)
  mctx = FillCtx{ptr=trust { mbuf.ptr } round=9 seen=&par_seen}
  sync.par_for(&p3, 1000, fill_range, (&mctx) as uint)
  assert(par_seen.load() == 1000 && mbuf[999] == 999 * 3 + 9)
  ja, jb = par.join(&p3, slow_sq, 23, sq, 29)
  assert(ja == 529 && jb == 841)
  gctx.gate.store(1)
  // Scope exit drains and joins p3 automatically
 assert(gctx.finished.load() == 2 && normal_done.load() == 16)
 puts("OK")
""",
    ),
    TsanCase(
        name="par_go_scope_map_shared",
        description="std/par: go, go_void, Scope, map(const []T), Shared<T>, SharedLock<T>, OneShot",
        code="""import std/sync
import std/par
import std/str
import std/vec

make_tagged_buf(x uint) str.Buf uses alloc:
 b = str.buf_new()
 b.push("go:")
 b.push_u64(x)
 b

struct VoidArg:
 ctr *sync.Atomic
 out par.OneShot<uint>

void_worker(a VoidArg) uses alloc mem sync panic:
 _ = a.ctr.add(7)
 _ = a.out.send(42)

struct ScopeArg:
 ctr *sync.Atomic
 n uint

scope_worker(a ScopeArg) uses mem sync:
 for _..a.n: _ = a.ctr.inc()

struct ShReadArg:
 sh par.Shared<vec.Vec<uint>>
 sum *sync.Atomic

sh_read_worker(a ShReadArg) uses alloc mem sync panic:
 acc uint = 0
 for i..600:
  c1 = a.sh.clone()
  c2 = c1.clone()
  acc += c1.as_ref().get(i & 31)
  acc += c2.as_ref().get((i + 7) & 31)
 _ = a.sum.add(acc)

struct TakeArg:
 bar *sync.Barrier
 sh par.Shared<str.Buf>
 winners *sync.Atomic

take_last_worker(a TakeArg) uses alloc mem sync panic:
 a.bar.wait()
 if v = a.sh.take_last():
  assert(v.as_str() == "last-owner-payload")
  _ = a.winners.inc()

struct ShLockArg:
 buf_lk par.SharedLock<str.Buf>
 num_lk par.SharedLock<uint>
 swap_lk par.SharedLock<str.Buf>
 tid uint

shlock_worker(a ShLockArg) uses alloc sync panic:
 for _..300:
  g = a.buf_lk.lock()
  g.as_mut().push("abcd")
  g.close()
  gn = a.num_lk.lock()
  gn.set(gn.get() + 1)
  gn.close()
 for k..80:
  b = str.buf_new()
  b.push("tid:")
  b.push_u64(a.tid)
  b.push(":")
  b.push_u64(k)
  a.swap_lk.set(b)

struct OsRecvArg:
 os par.OneShot<str.Buf>
 wins *sync.Atomic
 nones *sync.Atomic

os_recv_worker(a OsRecvArg) uses alloc mem sync panic:
 if msg = a.os.recv():
  assert(msg.as_str() == "oneshot-winner")
  _ = a.wins.inc()
 else:
  _ = a.nones.inc()

os_send_worker(os par.OneShot<str.Buf>) uses alloc sync panic:
 b = str.buf_new()
 b.push("oneshot-winner")
 assert(os.send(b))

sq_plus1(x uint) uint: x * x + 1

main() uses alloc io mem sync panic:
 // 1. par.go (claimed + unclaimed owner drop) and par.go_void
 f = par.go(make_tagged_buf, 1234) !_: trap()
 res = f.join()
 assert(res.as_str() == "go:1234")
 if true:
  _unclaimed = par.go(make_tagged_buf, 5678) !_: trap()
 vctr = sync.atomic(0)
 vos = par.oneshot<uint>()
 tv = par.go_void(void_worker, VoidArg{ctr=&vctr out=vos.clone()}) !_: trap()
 assert((vos.recv() ?? 0) == 42)
 _ = tv.join()
 assert(vctr.load() == 7)

 // 2. Scope.go + Scope.wait + reuse + scope-exit join
 sctr = sync.atomic(0)
 if true:
  sc = par.scope()
  for _..4: sc.go(scope_worker, ScopeArg{ctr=&sctr n=250}) !_: trap()
  sc.wait()
  assert(sctr.load() == 1000)
  for _..4: sc.go(scope_worker, ScopeArg{ctr=&sctr n=250}) !_: trap()
 assert(sctr.load() == 2000)

 // 3. par.map over const []T (scalar + owning str.Buf overwrite)
 p = sync.pool_new(4) !_: trap()
 src = vec.with_cap<uint>(512)
 dst = vec.zeros<uint>(512)
 for i..512: src.push(i + 1)
 ro const []uint = src.as_slice()
 par.map<uint, uint>(&p, ro, dst.as_slice(), sq_plus1)
 assert(dst[0] == 2 && dst[511] == 512 * 512 + 1)

 obufs = vec.with_cap<str.Buf>(128)
 for i..128:
  old = str.buf_new()
  old.push("stale-")
  old.push_u64(i)
  obufs.push(old)
 ro_small const []uint = src[..128]
 par.map<uint, str.Buf>(&p, ro_small, obufs.as_slice(), make_tagged_buf)
 assert(obufs[0].as_str() == "go:1" && obufs[127].as_str() == "go:128")
 p.close()

 // 4. Shared<T> concurrent clone/read/drop refcount stress + take_last race
 v = vec.with_cap<uint>(32)
 for i..32: v.push(i + 1)
 sh = par.shared(v)
 rsum = sync.atomic(0)
 if true:
  sc = par.scope()
  for _..4: sc.go(sh_read_worker, ShReadArg{sh=sh.clone() sum=&rsum}) !_: trap()
 assert(sh.strong_count() == 1 && rsum.load() > 0)

 lb = str.buf_new()
 lb.push("last-owner-payload")
 sh_last = par.shared(lb)
 bar = sync.barrier(4)
 lwins = sync.atomic(0)
 if true:
  sc = par.scope()
  for _..3: sc.go(take_last_worker, TakeArg{bar=&bar sh=sh_last.clone() winners=&lwins}) !_: trap()
  bar.wait()
  if last = sh_last.take_last():
   assert(last.as_str() == "last-owner-payload")
   _ = lwins.inc()
 assert(lwins.load() == 1 && sh_last.strong_count() == 0)

 // 5. SharedLock<T> concurrent writes & owning set() swaps
 blk = par.shared_lock(str.buf_new())
 nlk = par.shared_lock<uint>(0)
 slk = par.shared_lock(str.buf_new())
 if true:
  sc = par.scope()
  for tid..4: sc.go(shlock_worker, ShLockArg{buf_lk=blk.clone() num_lk=nlk.clone() swap_lk=slk.clone() tid=tid}) !_: trap()
 assert(blk.strong_count() == 1 && nlk.strong_count() == 1 && slk.strong_count() == 1)
 bg = blk.lock()
 assert(bg.as_mut().len == 4 * 300 * 4)
 bg.close()
 assert(nlk.get() == 1200)
 sg = slk.lock()
 assert(str.starts_with(sg.as_mut().as_str(), "tid:"))
 sg.close()

 // 6. OneShot<str.Buf> multi-receiver wake/transfer + multi-receiver close wakeup
 for _..20:
  os = par.oneshot<str.Buf>()
  wins = sync.atomic(0)
  nones = sync.atomic(0)
  if true:
   sc = par.scope()
   for _..3: sc.go(os_recv_worker, OsRecvArg{os=os.clone() wins=&wins nones=&nones}) !_: trap()
   sc.go(os_send_worker, os) !_: trap()
  assert(wins.load() == 1 && nones.load() == 2)

 for _..20:
  os = par.oneshot<str.Buf>()
  wins = sync.atomic(0)
  nones = sync.atomic(0)
  if true:
   sc = par.scope()
   for _..3: sc.go(os_recv_worker, OsRecvArg{os=os.clone() wins=&wins nones=&nones}) !_: trap()
   os.close()
  assert(wins.load() == 0 && nones.load() == 3)
 puts("OK")
""",
    ),
    TsanCase(
        name="net_loopback_mt",
        description="Multi-threaded std/net TcpListener + 4 concurrent clients loopback echo",
        code="""import std/net
import std/par
import std/sync

const N_CLIENTS = 4
const N_FRAMES = 8

handle_client(conn net.TcpStream) uses alloc io net sync panic:
 buf byte[16]
 resp byte[16]
 for _..N_FRAMES:
  assert(conn.poll_read(5000))
  conn.read_exact(buf[..]) !_: trap()
  for i..16:
   resp[i] = buf[i] ^ 0x20
  w = conn.write_str(resp[..] as str) !_: trap()
  assert(w == 16)

struct ClientArg:
 port uint
 cid uint
 ok_frames *sync.Atomic

client_worker(a ClientArg) uses alloc io mem net sync panic:
 c = if a.cid == 0:
  net.connect("127.0.0.1", a.port) !_: trap()
 elif a.cid == 1:
  net.connect_for_write("127.0.0.1", a.port) !_: trap()
 else:
  net.connect_timeout("127.0.0.1", a.port, 5000) !_: trap()
 req byte[16]
 rep byte[16]
 for f..N_FRAMES:
  for i..16:
   req[i] = ('a' as uint + ((a.cid * 7 + f * 3 + i) % 26)) as byte
  w = c.write_str(req[..] as str) !_: trap()
  assert(w == 16)
  ev = c.poll_events(net.POLL_IN, 5000) !_: trap()
  assert((ev & net.POLL_IN) != 0)
  c.read_exact(rep[..]) !_: trap()
  for i..16:
   assert(rep[i] == (req[i] ^ 0x20))
  _ = a.ok_frames.inc()

main() uses alloc io mem net sync panic:
 ln = net.listen("127.0.0.1", 0) !_: trap()
 port = ln.port() !_: trap()
 assert(port > 0)
 ok_frames = sync.atomic(0)
 // 4 concurrent client threads + 2 server worker threads = 6 worker threads total
 if true:
  srv_pool = sync.pool_new(2) !_: trap()
  clients = par.scope()
  for cid..N_CLIENTS:
   clients.go(client_worker, ClientArg{port=port cid=cid ok_frames=&ok_frames}) !_: trap()
  pl = net.poller()
  pl.add(ln.fd, net.POLL_IN)
  for _..N_CLIENTS:
   ready = pl.wait(5000) !_: trap()
   assert(ready == 1 && (pl.revents(0) & net.POLL_IN) != 0)
   conn = ln.accept() !_: trap()
   assert(par.pool_submit(&srv_pool, handle_client, conn))
  clients.wait()
  srv_pool.wait()
 ln.close()
 assert(ok_frames.load() == N_CLIENTS * N_FRAMES)
 puts("OK")
""",
    ),
    TsanCase(
        name="mutex_lifecycle_guard",
        description="Safe sync.Mutex unlock/close and sync.Cond.wait edge cases stay free of POSIX mutex UB under TSan",
        code=r"""
import std/par
import std/sync

_wrong_unlock(m sync.Mutex) uses alloc sync:
 m.unlock()

_wrong_free(m sync.Mutex) uses alloc sync:
 _ = m

main() uses alloc io sync panic:
 // 1. Unlocking an unlocked mutex and closing a locked mutex must stay TSan-clean.
 m1 = sync.mutex()
 m1.unlock()
 m1.lock()
 // 2. Unlocking a mutex from a non-owner thread must stay TSan-clean.
 m2 = sync.mutex()
 m2.lock()
 f1 = par.go_void(_wrong_unlock, m2) !_ { trap() }
 _ = f1.join()
 // 3. Moving a locked mutex to another thread and closing it there must stay TSan-clean.
 m3 = sync.mutex()
 m3.lock()
 f2 = par.go_void(_wrong_free, m3) !_ { trap() }
 _ = f2.join()
 // 4. Waiting on a condvar with an unlocked mutex must not trigger pthread UB.
 m4 = sync.mutex()
 cv = sync.cond()
 cv.wait(&m4)
 puts("OK")
""",
    ),
    TsanCase(
        name="issue41_waitgroup_close_during_work",
        description="WaitGroup.close waits for active work and blocked waiters before destroying sync state",
        code="""import std/sync
import std/time

struct WgCloseArg:
 wg *sync.WaitGroup
 finished *sync.Atomic

_wg_wait(raw uint) uses mem sync:
 a = raw as *WgCloseArg
 a.wg.wait()
 _ = a.finished.inc()

_wg_done(raw uint) uses mem sync:
 a = raw as *WgCloseArg
 time.sleep_ms(2)
 a.wg.done()

_wg_close(raw uint) uses mem alloc sync:
 a = raw as *WgCloseArg
 a.wg.close()
 _ = a.finished.inc()

main() uses alloc io mem sync panic:
 for _..20:
  wg = sync.waitgroup()
  wg.add(1)
  finished = sync.atomic(0)
  wa = WgCloseArg{wg=&wg finished=&finished}
  wt = sync.spawn(_wg_wait, (&wa) as uint) !_: trap()
  registered = false
  for _..1000:
   wg.mu.lock()
   registered = wg.waiters == 1
   wg.mu.unlock()
   if registered: break
   time.sleep_ms(1)
  assert(registered)
  ca = WgCloseArg{wg=&wg finished=&finished}
  ct = sync.spawn(_wg_close, (&ca) as uint) !_: trap()
  da = WgCloseArg{wg=&wg finished=&finished}
  dt = sync.spawn(_wg_done, (&da) as uint) !_: trap()
  _ = wt.join(); _ = dt.join(); _ = ct.join()
  assert(finished.load() == 2)
 puts("OK")
""",
    ),
    TsanCase(
        name="issue41_pool_close_late_waiters",
        description="Pool.close coordinates waiters that observed pending work before teardown",
        code="""import std/sync
import std/time
import std/vec

struct PoolCloseJob:
 gate, entered *sync.Atomic

struct PoolCloseArg:
 pool *sync.Pool
 entered, finished *sync.Atomic

pool_close_job(raw uint) uses mem sync:
 a = raw as *PoolCloseJob
 _ = a.entered.inc()
 while a.gate.load() == 0: _ = 0

pool_close_wait(raw uint) uses mem sync:
 a = raw as *PoolCloseArg
 _ = a.entered.inc()
 a.pool.wait()
 _ = a.finished.inc()

pool_close_pool(raw uint) uses alloc mem sync:
 a = raw as *PoolCloseArg
 _ = a.entered.inc()
 a.pool.close()
 _ = a.finished.inc()

main() uses alloc io mem sync panic:
 for _..5:
  pool = sync.pool_new(8) !_: trap()
  gate = sync.atomic(0)
  job_entered = sync.atomic(0)
  job = PoolCloseJob{gate=&gate entered=&job_entered}
  assert(trust { pool.submit(pool_close_job, (&job) as uint) })
  while job_entered.load() == 0: _ = 0
  pool.state.pmu.lock()
  entered = sync.atomic(0)
  finished = sync.atomic(0)
  arg = PoolCloseArg{pool=&pool entered=&entered finished=&finished}
  ct = sync.spawn(pool_close_pool, (&arg) as uint) !_: trap()
  closing = false
  for _..1000:
   closing = pool.state.closing_f.load() != 0
   if closing: break
   time.sleep_ms(1)
  assert(closing)
  waits = vec.with_cap<sync.Thread>(8)
  for _..8: waits.push(sync.spawn(pool_close_wait, (&arg) as uint) !_: trap())
  registered = false
  for _..1000:
   registered = entered.load() >= 9
   if registered: break
   time.sleep_ms(1)
  assert(registered)
  time.sleep_ms(2)
  gate.store(1)
  while pool.state.pending.load() != 0: _ = 0
  pool.state.pmu.unlock()
  for i..waits.len: _ = waits[i].join()
  waits.close()
  _ = ct.join()
  assert(finished.load() == 9)
 puts("OK")
""",
    ),
    TsanCase(
        name="issue41_chan_close_inflight_send",
        description="Chan.close waits for a sender that reserved a tail position before publishing its slot",
        code="""import std/sync

struct ClosePayload:
 bytes byte[65536]

struct ChanCloseArg:
 ch *sync.Chan<ClosePayload>
 ready, finished *sync.Atomic

chan_close_send(raw uint) uses mem sync:
 a = raw as *ChanCloseArg
 msg = ClosePayload{}
 msg.bytes[65535] = 1
 _ = a.ready.store(1)
 ok = a.ch.send(msg)
 _ = a.finished.store(if ok: 1 else: 2)

main() uses alloc io mem sync panic:
 for _..20:
  ch = sync.chan<ClosePayload>(1)
  ready = sync.atomic(0)
  finished = sync.atomic(0)
  arg = ChanCloseArg{ch=&ch ready=&ready finished=&finished}
  th = sync.spawn(chan_close_send, (&arg) as uint) !_: trap()
  while ready.load() == 0: _ = 0
  while (ch.tail.load() & 0x7fff_ffff_ffff_ffff) == 0: _ = 0
  ch.close()
  _ = th.join()
  assert(finished.load() == 1)
 puts("OK")
""",
    ),
    TsanCase(
        name="issue41_barrier_close_incomplete_round",
        description="Barrier.close releases and drains participants from an incomplete round",
        timeout_s=5.0,
        code="""import std/sync
import std/time

struct BarrierCloseArg:
 bar *sync.Barrier
 entered, finished *sync.Atomic

barrier_close_wait(raw uint) uses mem sync:
 a = raw as *BarrierCloseArg
 _ = a.entered.inc()
 a.bar.wait()
 _ = a.finished.inc()

main() uses alloc io mem sync panic:
 for _..20:
  bar = sync.barrier(3)
  entered = sync.atomic(0)
  finished = sync.atomic(0)
  arg = BarrierCloseArg{bar=&bar entered=&entered finished=&finished}
  wt0 = sync.spawn(barrier_close_wait, (&arg) as uint) !_: trap()
  wt1 = sync.spawn(barrier_close_wait, (&arg) as uint) !_: trap()
  ready = false
  for _..1000:
   bar.mu.lock()
   ready = bar.waiters == 2
   bar.mu.unlock()
   if ready: break
   time.sleep_ms(1)
  assert(ready && entered.load() == 2)
  bar.close()
  _ = wt0.join(); _ = wt1.join()
  assert(finished.load() == 2)
 puts("OK")
""",
    ),
    TsanCase(
        name="hash_seed_concurrent_init",
        description="Barrier-synchronized first-use hash seed calls and counter mixing",
        code="""import std/sync

struct SeedBatch:
 start *sync.Barrier
 seeds uint[64]

seed_worker(raw uint) uses mem sync panic:
 batch = raw as *SeedBatch
 batch.start.wait()
 for i..64:
  batch.seeds[i] = sys_hash_seed()

main() uses alloc io mem sync panic:
 start = sync.barrier(4)
 a = SeedBatch{start=&start}
 b = SeedBatch{start=&start}
 c = SeedBatch{start=&start}
 d = SeedBatch{start=&start}
 trust:
  ta = sync.spawn(seed_worker, (&a) as uint) !_: trap()
  tb = sync.spawn(seed_worker, (&b) as uint) !_: trap()
  tc = sync.spawn(seed_worker, (&c) as uint) !_: trap()
  td = sync.spawn(seed_worker, (&d) as uint) !_: trap()
  _ = ta.join(); _ = tb.join(); _ = tc.join(); _ = td.join()
 start.close()
 for i..64:
  assert(a.seeds[i] != 0 && b.seeds[i] != 0 && c.seeds[i] != 0 && d.seeds[i] != 0)
 puts("OK")
""",
    ),

]




def _base_env() -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("QQ_STD", str(STD_DIR))
    env["TSAN_OPTIONS"] = TSAN_OPTIONS
    env["DEBUGINFOD_URLS"] = ""
    return env


def _run_cmd(
    cmd: Sequence[str],
    timeout_s: float,
    cwd: str,
    env: Dict[str, str],
) -> Tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        list(cmd),
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, out, err, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=2.0)
        except Exception:
            out, err = "", ""
        return -9, out, err, True


def _count_clang_warnings(stderr: str) -> int:
    return sum(1 for ln in stderr.splitlines() if ": warning:" in ln)


def _classify_tsan(out: str, err: str) -> Optional[str]:
    blob = f"{err}\n{out}"
    if "ThreadSanitizer: data race" in blob:
        return "TSAN_RACE"
    if "ThreadSanitizer: lock-order-inversion" in blob:
        return "TSAN_LOCK_ORDER"
    if "ThreadSanitizer:" in blob or "SUMMARY: ThreadSanitizer" in blob:
        return "TSAN_ERR"
    return None


def _first_meaningful_line(err: str, out: str) -> str:
    for blob in (err, out):
        for ln in blob.splitlines():
            s = ln.strip()
            if not s or s.startswith("==="):
                continue
            if (
                "ThreadSanitizer:" in s
                or "SUMMARY:" in s
                or "ERROR:" in s
                or "error:" in s
                or "BUG:" in s
            ):
                return s[:220]
    for blob in (err, out):
        for ln in blob.splitlines():
            s = ln.strip()
            if s:
                return s[:220]
    return ""


def _save_repro(
    keep_dir: Optional[Path],
    case_name: str,
    compiler: str,
    src_qq: Path,
    src_c: Optional[Path],
    log_text: str,
) -> Tuple[str, str]:
    if keep_dir is None:
        return "", ""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{case_name}_{compiler}")
    out_dir = keep_dir / safe
    out_dir.mkdir(parents=True, exist_ok=True)
    qq_dst = out_dir / "repro.qq"
    shutil.copy2(src_qq, qq_dst)
    c_dst = ""
    if src_c is not None and src_c.is_file():
        dst = out_dir / "repro.c"
        shutil.copy2(src_c, dst)
        c_dst = str(dst)
    (out_dir / "log.txt").write_text(log_text, encoding="utf-8", errors="replace")
    return str(qq_dst), c_dst


def run_case(
    case: TsanCase,
    compiler_name: str,
    compiler_bin: Path,
    workdir: Path,
    timeout_s: float,
    keep_dir: Optional[Path],
    run_sem: Optional[threading.Semaphore] = None,
) -> RunResult:
    t0 = time.monotonic()
    env = _base_env()
    cdir = workdir / f"{case.name}_{compiler_name}"
    cdir.mkdir(parents=True, exist_ok=True)
    src_qq = cdir / f"{case.name}.qq"
    src_c = cdir / f"{case.name}.c"
    bin_path = cdir / f"{case.name}.bin"
    src_qq.write_text(case.code, encoding="utf-8")

    # 1. Emit C11 via `qq build -t c11` / `qqc build -t c11`
    emit_cmd = [str(compiler_bin), "build", "-t", "c11", "-o", str(src_c), str(src_qq)]
    rc, out, err, to = _run_cmd(emit_cmd, timeout_s=max(25.0, timeout_s), cwd=str(ROOT), env=env)
    if to or rc != 0 or not src_c.is_file():
        status = "TIMEOUT" if to else "EMIT_ERR"
        log = f"CMD: {' '.join(emit_cmd)}\nRC: {rc}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c if src_c.is_file() else None, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status=status,
            elapsed_s=time.monotonic() - t0,
            detail=f"emit rc={rc}: {_first_meaningful_line(err, out)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    # 2. Compile emitted C11 with ThreadSanitizer
    clang_cmd = [CLANG_BIN, *CLANG_TSAN_FLAGS, str(src_c), "-lm", "-o", str(bin_path)]
    rc, cout, cerr, to = _run_cmd(clang_cmd, timeout_s=max(30.0, timeout_s), cwd=str(ROOT), env=env)
    nwarn = _count_clang_warnings(cerr)
    if to or rc != 0:
        status = "TIMEOUT" if to else "CLANG_ERR"
        log = f"CMD: {' '.join(clang_cmd)}\nRC: {rc}\nSTDOUT:\n{cout}\nSTDERR:\n{cerr}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status=status,
            elapsed_s=time.monotonic() - t0,
            warnings=nwarn,
            detail=f"clang rc={rc}: {_first_meaningful_line(cerr, cout)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    # 3. Execute under strict TSAN_OPTIONS (bounded concurrency avoids thread oversubscription on small runners)
    eff_to = max(timeout_s, case.timeout_s)
    with (run_sem or nullcontext()):
        rc, rout, rerr, to = _run_cmd([str(bin_path)], timeout_s=eff_to, cwd=str(ROOT), env=env)
    elapsed = time.monotonic() - t0

    if to:
        log = f"RUN TIMEOUT ({eff_to}s): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status="TIMEOUT",
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"timed out after {eff_to:.1f}s (possible deadlock)",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    tsan_kind = _classify_tsan(rout, rerr)

    if case.expect_tsan_race:
        if rc != 0 and "ThreadSanitizer: data race" in rerr:
            return RunResult(
                case_name=case.name,
                compiler=compiler_name,
                status="PASS",
                elapsed_s=elapsed,
                warnings=nwarn,
                detail=f"TSan detected intentional race (rc={rc})",
            )
        log = f"SELFTEST MISS (expected TSan data race, rc={rc}): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status="SELFTEST_MISS",
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"expected TSan data race (rc!=0), got rc={rc}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    if tsan_kind is not None:
        log = f"RUN {tsan_kind} (rc={rc}): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status=tsan_kind,
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"rc={rc}: {_first_meaningful_line(rerr, rout)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    if rc != 0:
        sig = f"SIG{-rc}" if rc < 0 else f"rc={rc}"
        log = f"RUN CRASH ({sig}): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status="CRASH",
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"{sig}: {_first_meaningful_line(rerr, rout)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    if rout.strip() != "OK":
        log = f"RUN WRONG_OUT (rc={rc}): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, case.name, compiler_name, src_qq, src_c, log)
        return RunResult(
            case_name=case.name,
            compiler=compiler_name,
            status="WRONG_OUT",
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"expected 'OK', got {rout.strip()[:160]!r}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    return RunResult(
        case_name=case.name,
        compiler=compiler_name,
        status="PASS",
        elapsed_s=elapsed,
        warnings=nwarn,
    )


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="ThreadSanitizer Concurrency Race & ABA Stress Gate for qq")
    ap.add_argument("--qq", default="./bin/qq", help="Path to selfhost qq binary (default: ./bin/qq)")
    ap.add_argument("--qqc", default="./target/release/qqc", help="Path to Stage 0 qqc binary (default: ./target/release/qqc)")
    ap.add_argument(
        "--compiler",
        default="both",
        choices=("both", "selfhost", "stage0"),
        help="Which C11 emitter(s) to test (default: both)",
    )
    ap.add_argument("--filter", default="", help="Optional substring filter on case names")
    ap.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Parallel worker count (default: min(cpu_count, 8))",
    )
    ap.add_argument("--timeout", type=float, default=30.0, help="Per-run timeout in seconds (default: 30)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print PASS runs as well as failures")
    ap.add_argument(
        "--keep-repros",
        nargs="?",
        const="/tmp/qq_tsan_repros",
        default="",
        help="Directory to preserve failing .qq/.c/log repros (default if flag given without path: /tmp/qq_tsan_repros)",
    )
    args = ap.parse_args(argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    return args


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    selfhost_bin = (ROOT / args.qq).resolve() if not os.path.isabs(args.qq) else Path(args.qq).resolve()
    stage0_bin = (ROOT / args.qqc).resolve() if not os.path.isabs(args.qqc) else Path(args.qqc).resolve()

    compilers: List[Tuple[str, Path]] = []
    if args.compiler in ("both", "selfhost"):
        if not selfhost_bin.is_file():
            print(f"error: selfhost binary not found: {selfhost_bin}", file=sys.stderr)
            return 2
        compilers.append(("selfhost", selfhost_bin))
    if args.compiler in ("both", "stage0"):
        if not stage0_bin.is_file():
            print(f"error: stage0 binary not found: {stage0_bin}", file=sys.stderr)
            return 2
        compilers.append(("stage0", stage0_bin))

    selected = [c for c in CASES if not args.filter or args.filter in c.name]
    if not selected:
        print(f"error: no cases matched --filter {args.filter!r}", file=sys.stderr)
        return 2

    keep_dir = Path(args.keep_repros).resolve() if args.keep_repros else None
    t_start = time.monotonic()
    results: List[RunResult] = []

    print("=== qq ThreadSanitizer (TSan) Concurrency & ABA Stress Gate ===", flush=True)
    print(f"Compilers    : {', '.join(f'{n}={p}' for n, p in compilers)}", flush=True)
    _, cv_out, _, _ = _run_cmd([CLANG_BIN, "--version"], timeout_s=10.0, cwd=str(ROOT), env=_base_env())
    cv_line = (cv_out.splitlines()[0].strip() if cv_out.strip() else "unknown")
    print(f"Clang        : {CLANG_BIN} ({cv_line}) {' '.join(CLANG_TSAN_FLAGS)}", flush=True)
    print(f"TSAN_OPTIONS : {TSAN_OPTIONS}", flush=True)
    print(f"Cases        : {len(selected)} ({', '.join(c.name for c in selected)}) [jobs={args.jobs}]\n", flush=True)

    pairs = [(case, cname, cbin) for case in selected for cname, cbin in compilers]
    print_lock = threading.Lock()
    run_sem = threading.Semaphore(max(1, min(args.jobs, (os.cpu_count() or 2) // 2, 4)))

    def _emit_row(res: RunResult) -> None:
        if args.verbose or res.status != "PASS":
            extra = f"  {res.detail}" if res.detail else ""
            with print_lock:
                print(
                    f"  [{res.status:<15}] {res.case_name:<26} ({res.compiler:<8}) {res.elapsed_s:5.2f}s{extra}",
                    flush=True,
                )

    with tempfile.TemporaryDirectory(prefix="qq_tsan_gate_") as td:
        workdir = Path(td)
        if args.jobs <= 1 or len(pairs) <= 1:
            for case, cname, cbin in pairs:
                res = run_case(case, cname, cbin, workdir, args.timeout, keep_dir)
                results.append(res)
                _emit_row(res)
        else:
            ordered: List[Optional[RunResult]] = [None] * len(pairs)
            # Submit largest cases first (LPT) while preserving canonical output ordering.
            submit_order = sorted(range(len(pairs)), key=lambda i: (-len(pairs[i][0].code), i))
            with ThreadPoolExecutor(max_workers=min(args.jobs, len(pairs))) as pool:
                futs = {
                    pool.submit(run_case, pairs[idx][0], pairs[idx][1], pairs[idx][2], workdir, args.timeout, keep_dir, run_sem): idx
                    for idx in submit_order
                }
                for fut in as_completed(futs):
                    idx = futs[fut]
                    res = fut.result()
                    ordered[idx] = res
                    _emit_row(res)
            results.extend(r for r in ordered if r is not None)

    elapsed = time.monotonic() - t_start
    print(f"\n=== Summary ({len(results)} runs in {elapsed:.2f}s) ===")
    print("| Compiler | Runs | PASS | TSAN_RACE | LOCK_ORDER | TSAN_ERR | OTHER | Warnings |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for cname, _ in compilers:
        rs = [r for r in results if r.compiler == cname]
        n_pass = sum(1 for r in rs if r.status == "PASS")
        n_race = sum(1 for r in rs if r.status == "TSAN_RACE")
        n_lo = sum(1 for r in rs if r.status == "TSAN_LOCK_ORDER")
        n_te = sum(1 for r in rs if r.status == "TSAN_ERR")
        n_oth = len(rs) - n_pass - n_race - n_lo - n_te
        n_warn = sum(r.warnings for r in rs)
        print(f"| `{cname}` | {len(rs)} | {n_pass} | {n_race} | {n_lo} | {n_te} | {n_oth} | {n_warn} |")

    failures = [r for r in results if r.status != "PASS"]
    print(f"\nTotal: {len(results) - len(failures)}/{len(results)} runs PASS, {len(failures)} findings.")

    if failures:
        print("\n=== Failure Details ===")
        for idx, f in enumerate(failures, 1):
            print(f"\n--- [{idx}/{len(failures)}] {f.status} | {f.case_name} ({f.compiler}) ---")
            print(f"Detail: {f.detail}")
            if f.repro_qq:
                print(f"Repro .qq: {f.repro_qq}")
            if f.repro_c:
                print(f"Repro .c : {f.repro_c}")
            lines = f.full_log.splitlines()
            if len(lines) > 80:
                print("\n".join(lines[:60] + [f"... ({len(lines) - 75} lines omitted) ..."] + lines[-15:]))
            else:
                print(f.full_log.rstrip())

    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
