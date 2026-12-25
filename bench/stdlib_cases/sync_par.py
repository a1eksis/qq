from . import TortureCase


def cases_sync_par() -> list[TortureCase]:
    return [
        TortureCase(
            group="sync_par",
            name="sync_chan_spsc_mpmc_shutdown",
            single_threaded=False,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/sync

struct ChanArg:
 ch *sync.Chan<uint>
 base uint
 count uint
 sum *sync.Atomic

producer(raw uint) uses mem sync panic:
 a = raw as *ChanArg
 for i..a.count:
  if !a.ch.send(a.base + i): return

consumer(raw uint) uses mem sync panic:
 a = raw as *ChanArg
 acc = 0
 while a.ch.recv() as v:
  acc += v
 _ = a.sum.add(acc)

blocked_sender(raw uint) uses mem sync panic:
 a = raw as *ChanArg
 if a.ch.send(999): _ = a.sum.store(1)

blocked_receiver(raw uint) uses mem sync panic:
 a = raw as *ChanArg
 if _ = a.ch.recv(): _ = a.sum.store(1)

main() uses alloc io mem sync panic:
 // 1) SPSC small-capacity stress (cap=2, 2000 msgs)
 c1 = sync.chan<uint>(2)
 s1 = sync.atomic(0)
 a1 = ChanArg{ch=&c1 base=1 count=2000 sum=&s1}
 trust:
  t1 = sync.spawn(consumer, (&a1) as uint) !_: { puts("BUG:spawn"); return }
  for i in 1..=2000:
   if !c1.send(i) { puts("BUG:spsc_send_fail"); return }
  c1.shutdown()
  _ = t1.join()
 c1.close()
 if s1.load() != 2001000 { puts("BUG:spsc_sum"); return }

 // 2) MPMC (2 producers x 1000, 2 consumers, cap=4)
 c2 = sync.chan<uint>(4)
 s2 = sync.atomic(0)
 p0 = ChanArg{ch=&c2 base=1 count=1000 sum=&s2}
 p1 = ChanArg{ch=&c2 base=1001 count=1000 sum=&s2}
 trust:
  tc0 = sync.spawn(consumer, (&p0) as uint) !_: return
  tc1 = sync.spawn(consumer, (&p1) as uint) !_: return
  tp0 = sync.spawn(producer, (&p0) as uint) !_: return
  tp1 = sync.spawn(producer, (&p1) as uint) !_: return
  _ = tp0.join(); _ = tp1.join()
  c2.shutdown()
  _ = tc0.join(); _ = tc1.join()
 c2.close()
 if s2.load() != 2001000 { puts("BUG:mpmc_sum"); return }

 // 3) Shutdown while sender is blocked on full channel (must wake & return false)
 c3 = sync.chan<uint>(1)
 _ = c3.send(1)
 sr = sync.atomic(0)
 a3 = ChanArg{ch=&c3 sum=&sr}
 trust:
  ts = sync.spawn(blocked_sender, (&a3) as uint) !_: return
  while c3.wait_full.load() == 0: _ = 0
  c3.shutdown()
  _ = ts.join()
 c3.close()
 if sr.load() != 0 { puts("BUG:blocked_sender_succeeded_after_shutdown"); return }

 // 4) Shutdown while receiver is blocked on empty channel (must wake & return none)
 c4 = sync.chan<uint>(1)
 rr = sync.atomic(0)
 a4 = ChanArg{ch=&c4 sum=&rr}
 trust:
  tr = sync.spawn(blocked_receiver, (&a4) as uint) !_: return
  while c4.wait_empty.load() == 0: _ = 0
  c4.shutdown()
  _ = tr.join()
 c4.close()
 if rr.load() != 0 { puts("BUG:blocked_receiver_got_val"); return }

 puts("OK")
""",
        ),
        TortureCase(
            group="sync_par",
            name="sync_pool_rwlock_wg_stress",
            single_threaded=False,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/sync

inc_job(raw uint) uses mem sync:
 cnt = raw as *sync.Atomic
 for _..10: _ = cnt.inc()

struct RwArg:
 rw *sync.RwLock
 val *uint
 mode uint

rw_worker(raw uint) uses mem sync panic:
 a = raw as *RwArg
 acc = 0
 for _..400:
  if a.mode == 0:
   a.rw.wlock()
   *(a.val) += 1
   a.rw.wunlock()
  else:
   a.rw.rlock()
   acc += *(a.val)
   a.rw.runlock()
 _ = acc

struct WgArg:
 wg *sync.WaitGroup
 cnt *sync.Atomic

wg_worker(raw uint) uses mem sync panic:
 a = raw as *WgArg
 _ = a.cnt.inc()
 a.wg.done()

main() uses alloc io mem sync panic:
 // 1) Empty pool create + wait + close
 p0 = sync.pool_new(2) !_: return
 p0.wait()
 p0.close()

 // 2) 1-worker pool rapid create + submit + wait + close x15
 for _..15:
  p1 = sync.pool_new(1) !_: return
  cnt = sync.atomic(0)
  for _..16: _ = trust { p1.submit(inc_job, (&cnt) as uint) }
  p1.wait()
  p1.close()
  if cnt.load() != 160 { puts("BUG:pool1_sum"); return }

 // 3) WaitGroup zero-wait + concurrent add/done
 wg = sync.waitgroup()
 wg.wait()
 wc = sync.atomic(0)
 wg.add(4)
 wa = WgArg{wg=&wg cnt=&wc}
 trust:
  t0 = sync.spawn(wg_worker, (&wa) as uint) !_: return
  t1 = sync.spawn(wg_worker, (&wa) as uint) !_: return
  t2 = sync.spawn(wg_worker, (&wa) as uint) !_: return
  t3 = sync.spawn(wg_worker, (&wa) as uint) !_: return
  wg.wait()
  _ = t0.join(); _ = t1.join(); _ = t2.join(); _ = t3.join()
 wg.close()
 if wc.load() != 4 { puts("BUG:wg_count"); return }

 // 4) RwLock 2 writers + 2 readers contention
 rw = sync.rwlock()
 v = 0
 aw = RwArg{rw=&rw val=&v mode=0}
 ar = RwArg{rw=&rw val=&v mode=1}
 trust:
  f1 = sync.spawn(rw_worker, (&aw) as uint) !_: return
  f2 = sync.spawn(rw_worker, (&aw) as uint) !_: return
  f3 = sync.spawn(rw_worker, (&ar) as uint) !_: return
  f4 = sync.spawn(rw_worker, (&ar) as uint) !_: return
  _ = f1.join(); _ = f2.join(); _ = f3.join(); _ = f4.join()
 rw.close()
 if v != 800 { puts("BUG:rwlock_sum"); return }

 puts("OK")
""",
        ),
        TortureCase(
            group="sync_par",
            name="par_algorithms_stress",
            single_threaded=False,
            expected_severity="P1_CORRUPTION",
            code="""import std/sync
import std/par
import std/vec

sq(x uint) uint: x * x
add_u(a, b uint) uint: a + b
struct ScaleCtx: scale uint
chunk_sum(lo, hi uint, c const *ScaleCtx) uint:
 acc = 0
 for i in lo..hi: acc += i * c.scale
 acc

main() uses alloc io sync panic:
 p = sync.pool_new(4) !_: return
 ctx = ScaleCtx{scale=1}

 // Empty slices (n = 0)
 use v0 = vec.new<uint>()
 use o0 = vec.new<uint>()
 par.map<uint, uint>(&p, v0.as_slice(), o0.as_slice(), sq)
 r0 = par.reduce(&p, 0, ctx, chunk_sum, add_u, 0)
 if r0 != 0 { p.close(); puts("BUG:empty_reduce"); return }

 // Single element (n = 1)
 a1 uint[1] = [7]
 o1 uint[1]
 par.map<uint, uint>(&p, a1[..], o1[..], sq)
 if o1[0] != 49 { p.close(); puts("BUG:single_map"); return }
 r1 = par.reduce(&p, 1, ctx, chunk_sum, add_u, 0)
 if r1 != 0 { p.close(); puts("BUG:single_reduce"); return }

 // Large slice (n = 10000)
 use big = vec.with_cap<uint>(10000)
 use dst = vec.with_cap<uint>(10000)
 for i..10000 { big.push(i); dst.push(0) }
 par.map<uint, uint>(&p, big.as_slice(), dst.as_slice(), sq)
 sum = par.reduce(&p, 10000, ctx, chunk_sum, add_u, 0)
 if sum != 49995000 { p.close(); puts("BUG:big_reduce"); return }
 if dst[9999] != 9999 * 9999 { p.close(); puts("BUG:big_map"); return }

 // join2 & join
 r_a = 0; r_b = 0
 par.join2(&p, sq, 11, sq, 13, &r_a, &r_b)
 if r_a != 121 || r_b != 169 { p.close(); puts("BUG:join2"); return }
 ja, jb = par.join(&p, sq, 17, sq, 19)
 if ja != 289 || jb != 361 { p.close(); puts("BUG:join"); return }

 p.close()
 puts("OK")
""",
        ),
        TortureCase(
            group="sync_par",
            name="par_oneshot_two_receivers_deadlock",
            single_threaded=False,
            timeout_s=3.0,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/par
import std/sync

rx_wait(os par.OneShot<uint>) uint uses alloc sync panic:
 v = os.recv()
 os.close()
 if x = v: x else: 0

main() uses alloc io sync panic:
 // Two receivers wait in recv() while the sender closes without sending.
 // BUG in std/par.qq:118,129-130: close() only broadcasts when rc == 1
 // (here rc drops 3 -> 2), and recv() loops while p.state == 0 && p.rc > 1 -> PERMANENT DEADLOCK!
 tx = par.oneshot<uint>()
 f1 = par.go(rx_wait, tx.clone()) !_: return
 f2 = par.go(rx_wait, tx.clone()) !_: return
 tx.close()
 _ = f1.join()
 _ = f2.join()
 puts("OK")
""",
        ),
        TortureCase(
            group="sync_par",
            name="par_map_join2_owner_leak",
            single_threaded=False,
            expected_severity="P0_SOUNDNESS",
            code="""import std/par
import std/sync
import std/str

make_s(x par.Shared<uint>) par.Shared<uint>: x
make_u(x uint) par.Shared<uint> uses alloc sync: par.shared(x)

main() uses alloc io sync panic:
 // 100% safe (zero trust, zero uses mem): par.join2 & par.map overwrite destination owning
 // values without calling drop_val (std/par.qq:143, 184-196) -> SILENT OWNER LEAK!
 p = sync.pool_new(2) !_: return
 orig1 = par.shared(1)
 orig2 = par.shared(2)
 f1 = par.shared(99)
 f2 = par.shared(100)
 if true:
  r1 = orig1.clone()
  r2 = orig2.clone()
  par.join2(&p, make_s, f1.clone(), make_s, f2.clone(), &r1, &r2)
 orig3 = par.shared(3)
 orig4 = par.shared(4)
 if true:
  src uint[2] = [10, 20]
  dst = [orig3.clone(), orig4.clone()]
  par.map<uint, par.Shared<uint>>(&p, src[..], dst[..], make_u)
 p.close()
 // After inner blocks exit, r1/r2/dst were dropped, so orig1..orig4 MUST have strong_count == 1!
 // Bug leaks all 4 overwritten clones -> strong_count == 2!
 leaked = (orig1.strong_count() - 1) + (orig2.strong_count() - 1) + (orig3.strong_count() - 1) + (orig4.strong_count() - 1)
 if leaked > 0:
  use m = str.buf_new()
  m.push("BUG:par_map_join2_leaked_shared_owners="); m.push_u64(leaked)
  puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="sync_par",
            name="sync_rwlock_sem_barrier_stress",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/sync

main() uses alloc io sync panic:
 rw = sync.rwlock()
 rw.wlock()
 rw.wunlock()
 sem = sync.semaphore(2)
 if !sem.try_acquire() || !sem.try_acquire() || sem.try_acquire() { sem.close(); rw.close(); puts("BUG:sem_cap"); return }
 sem.release(); sem.release(); sem.close()
 bar = sync.barrier(1)
 bar.wait(); bar.close()
 rw.close()
 puts("OK")
""",
        ),
    ]
