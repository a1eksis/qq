#!/usr/bin/env python3
"""Adversarial Stdlib Torture Auditor for qq (`bench/torture_stdlib.py`).

Systematically torture-tests high-risk stdlib modules (sync, par, kv, tls13,
tls, x25519, ed25519, pq, aead, h2, hpack, ws, png, gzip, gzip_enc, tar, json,
json_ext, html, regex, toml, url, path, serde, map, vec, str) under strict
per-test timeouts on aarch64 (`./bin/qq`) and c11/interp (`./target/release/qq`).

All temporary build artifacts live inside `tempfile.TemporaryDirectory()` and
are removed automatically on exit.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple


@dataclass
class TortureCase:
    group: str
    name: str
    code: str
    single_threaded: bool = True
    timeout_s: float = 10.0
    expected_severity: str = "P1_CORRUPTION"
    skip_interp: bool = False  # True for heavy loops that are slow in interp


@dataclass
class BackendResult:
    backend: str
    status: str  # PASS | BUG | HANG | CRASH | BUILD_FAIL
    severity: str = ""
    detail: str = ""
    elapsed_s: float = 0.0


@dataclass
class CaseReport:
    group: str
    name: str
    results: List[BackendResult] = field(default_factory=list)


def run_cmd(cmd: List[str], timeout_s: float, cwd: str) -> Tuple[int, str, str, bool]:
    """Run subprocess in its own process group with strict timeout cleanup."""
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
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


# =============================================================================
# Group 1: std/sync.qq & std/par.qq
# =============================================================================

def cases_sync_par() -> List[TortureCase]:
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
  while atomic_load(&c3.wait_full) == 0: _ = 0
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
  while atomic_load(&c4.wait_empty) == 0: _ = 0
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
 // Two receivers block in recv(); sender closes without sending.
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


# =============================================================================
# Group 2: std/kv.qq
# =============================================================================

def cases_kv() -> List[TortureCase]:
    return [
        TortureCase(
            group="kv",
            name="kv_wal_truncate_every_offset",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/kv
import std/fs
import std/str

try_open(p str) bool uses alloc io:
 d = kv.open(p) !_: return false
 d.close()
 true

try_open_strict(p str) bool uses alloc io:
 d = kv.open_strict(p) !_: return false
 d.close()
 true

main() uses alloc io:
 base = "/tmp/qq_torture_kv_trunc_base.wal"
 tmp  = "/tmp/qq_torture_kv_trunc_sub.wal"
 _ = fs.remove(base) !_: _ = 0
 _ = fs.remove(tmp) !_: _ = 0
 db = kv.open(base) !_: { puts("BUG:open_base"); return }
 db.put("k1", "val1") !_: { db.close(); return }
 db.put("k2", "val2_longer_payload") !_: { db.close(); return }
 db.put("k1", "val1_updated") !_: { db.close(); return }
 _ = db.del("k2") !_: { db.close(); return }
 db.put("k3", "") !_: { db.close(); return }
 db.close()

 raw = fs.read_buf(base) !_: { puts("BUG:read_base"); return }
 n = raw.len
 bugs = 0
 zero_strict_accepted = false

 // Truncate at EVERY byte offset 0..n
 // Exact frame boundaries (8,27,61,88,103) are valid prefixes; ALL other offsets (and cut==0) are truncated!
 for cut..n:
  sub = raw.as_str()[..cut]
  fs.write_all(tmp, sub) !_: { raw.close(); return }
  // Test open_strict FIRST (before kv.open mutates/repairs the file!)
  if try_open_strict(tmp):
   if cut == 0: zero_strict_accepted = true
   elif !(cut in 8, 27, 61, 88, 103): bugs++
  // Now test non-strict crash recovery (must recover valid prefix without crash/hang)
  _ = try_open(tmp)

 raw.close()
 _ = fs.remove(base) !_: _ = 0
 _ = fs.remove(tmp) !_: _ = 0
 if bugs > 0:
  use m = str.buf_new(); m.push("BUG:open_strict_accepted_truncated_mid="); m.push_u64(bugs); puts(m.as_str())
 elif zero_strict_accepted:
  puts("BUG:open_strict_accepted_0byte_truncated_file")
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="kv",
            name="kv_wal_bitflip_every_byte",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/kv
import std/fs
import std/str

try_open_strict(p str) bool uses alloc io:
 d = kv.open_strict(p) !_: return false
 d.close()
 true

main() uses alloc io:
 base = "/tmp/qq_torture_kv_flip_base.wal"
 tmp  = "/tmp/qq_torture_kv_flip_sub.wal"
 _ = fs.remove(base) !_: _ = 0
 _ = fs.remove(tmp) !_: _ = 0
 db = kv.open(base) !_: return
 db.put("alpha", "hello_world") !_: { db.close(); return }
 db.put("beta", "second_value") !_: { db.close(); return }
 _ = db.del("alpha") !_: { db.close(); return }
 db.close()

 raw = fs.read_buf(base) !_: return
 n = raw.len
 accepted = 0
 for pos..n:
  use copy = str.buf_with_cap(n)
  copy.push(raw.as_str())
  s = copy[..]
  s[pos] = s[pos] ^ 1
  fs.write_all(tmp, copy.as_str()) !_: { raw.close(); return }
  if try_open_strict(tmp): accepted++

 raw.close()
 _ = fs.remove(base) !_: _ = 0
 _ = fs.remove(tmp) !_: _ = 0
 if accepted > 0:
  use m = str.buf_new(); m.push("BUG:open_strict_accepted_bitflip_count="); m.push_u64(accepted); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="kv",
            name="kv_edge_ops_compact_garbage",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/kv
import std/fs
import std/str

try_open(p str) bool uses alloc io:
 d = kv.open(p) !_: return false
 d.close()
 true

main() uses alloc io:
 p = "/tmp/qq_torture_kv_edge.wal"
 _ = fs.remove(p) !_: _ = 0

 // Garbage header must fail
 fs.write_all(p, "NOT_A_WAL_HEADER_12345678") !_: return
 if try_open(p) { _ = fs.remove(p) !_: _ = 0; puts("BUG:accepted_garbage_hdr"); return }
 _ = fs.remove(p) !_: _ = 0

 db = kv.open(p) !_: { puts("BUG:open_fresh"); return }
 // Empty key must fail
 empty_k_ok = true
 db.put("", "x") !_: { empty_k_ok = false }
 if empty_k_ok { db.close(); _ = fs.remove(p) !_: _ = 0; puts("BUG:accepted_empty_key"); return }

 // Empty value must succeed
 db.put("emptyv", "") !_: { db.close(); puts("BUG:empty_val_fail"); return }

 // Large 64 KiB value + duplicate overwrites
 use big = str.repeat("ABCD1234", 8192)
 db.put("big", big.as_str()) !_: { db.close(); puts("BUG:big_put"); return }
 for _..50:
  db.put("dup", "v") !_: { db.close(); return }
 db.compact() !_: { db.close(); puts("BUG:compact1"); return }
 db.close()

 // Reopen & verify
 db2 = kv.open_strict(p) !_: { puts("BUG:reopen_after_compact"); return }
 ev = db2.get("emptyv") else { db2.close(); puts("BUG:missing_emptyv"); return }
 if ev.len != 0 { db2.close(); puts("BUG:bad_emptyv"); return }
 bv = db2.get("big") else { db2.close(); puts("BUG:missing_big"); return }
 if bv.len != 65536 { db2.close(); puts("BUG:bad_big_len"); return }

 // Delete all + compact + reopen
 _ = db2.del("emptyv") !_: { db2.close(); return }
 _ = db2.del("big") !_: { db2.close(); return }
 _ = db2.del("dup") !_: { db2.close(); return }
 db2.compact() !_: { db2.close(); puts("BUG:compact_empty"); return }
 db2.close()

 db3 = kv.open_strict(p) !_: { puts("BUG:reopen_empty"); return }
 cnt = db3.len()
 db3.close()
 _ = fs.remove(p) !_: _ = 0
 if cnt != 0 { puts("BUG:nonempty_after_del_all"); return }
 puts("OK")
""",
        ),
    ]


# =============================================================================
# Group 3: std/tls13.qq, std/tls.qq, std/x25519.qq, std/ed25519.qq, std/pq.qq, std/aead.qq
# =============================================================================

def cases_crypto_tls() -> List[TortureCase]:
    return [
        TortureCase(
            group="crypto_tls",
            name="tls13_handshake_truncate_every_byte",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/tls13
import std/str

try_accept(ch str) bool uses alloc io:
 use s = tls13.server_new()
 r = s.accept(ch) !_: return false
 r.close()
 true

try_cli_fin(sf str) bool uses alloc io:
 use c = tls13.client_new("example.com", 29)
 use _ch = c.start() !_: return false
 r = c.finish(sf) !_: return false
 r.close()
 true

try_srv_fin(cut uint) bool uses alloc io:
 use c = tls13.client_new("example.com", 29)
 use ch = c.start() !_: return false
 use s = tls13.server_new()
 use sf = s.accept(ch.as_str()) !_: return false
 use cf = c.finish(sf.as_str()) !_: return false
 if cut >= cf.len: return false
 s.finish(cf.as_str()[..cut]) !_: return false
 true

main() uses alloc io:
 use cli = tls13.client_new("example.com", 29)
 use ch = cli.start() !_: { puts("BUG:cli_start"); return }
 use srv = tls13.server_new()
 use sf = srv.accept(ch.as_str()) !_: { puts("BUG:srv_accept"); return }
 use cf = cli.finish(sf.as_str()) !_: { puts("BUG:cli_finish"); return }
 srv.finish(cf.as_str()) !_: { puts("BUG:srv_finish"); return }

 accepted = 0
 for cut..ch.len:
  if try_accept(ch.as_str()[..cut]): accepted++
 for cut..sf.len:
  if cut + 40 < sf.len && (cut & 7) != 0: continue
  if try_cli_fin(sf.as_str()[..cut]): accepted++
 for cut..cf.len:
  if try_srv_fin(cut): accepted++

 if accepted > 0:
  use m = str.buf_new(); m.push("BUG:accepted_truncated_tls13="); m.push_u64(accepted); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="crypto_tls",
            name="tls_wire_record_cert_decrypt_bugs",
            single_threaded=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/tls
import std/tls13
import std/str

try_decrypt_empty_hs() bool uses alloc:
 sec byte[32]
 for i..32: sec[i] = (i + 1) as byte
 st_e = tls13.traffic_state(sec[..] as str) !_: return false
 st_d = tls13.traffic_state(sec[..] as str) !_: return false
 wire byte[64]
 empty byte[0]
 wn = tls13.encrypt_record(&st_e, 22, empty[..], wire[..]) !_: return false
 pt byte[64]
 ct, plen = tls13.decrypt_record(&st_d, wire[..wn], pt[..]) !_: return false
 ct == 22 && plen == 0

try_bad_cert_ext() bool:
 // TLS 1.3 Certificate (0x0b) with 1-byte cert (0xaa) and 1-byte INVALID extension length (0x0001, 0xff)
 // An extension MUST be >= 4 bytes (2B type + 2B len), so el=1 is impossible per RFC 8446 §4.2!
 cert byte[15] = [0x0b, 0, 0, 11, 0, 0, 0, 7, 0, 0, 1, 0xaa, 0, 1, 0xff]
 _ = tls.parse_cert_list(cert[..] as str, true) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Valid TLS 1.3 ciphertext record of 16384 + 1 + 16 = 16401 bytes (RFC 8446 allows up to 16640)
 use big_rec = str.buf_with_cap(5 + 16401)
 big_rec.push_byte(23); big_rec.push_byte(3); big_rec.push_byte(3)
 big_rec.push_byte((16401 >> 8) as byte); big_rec.push_byte((16401 & 255) as byte)
 for _..16401: big_rec.push_byte(0)
 if _ = tls.parse_record(big_rec.as_str()): _ = 0
 else: out.push("tls_parse_record_rejects_16401B_tls13;")

 // 2) Zero-length Handshake record with bogus version 0x0000 (RFC 8446 §5.1 forbids 0-len Handshake)
 zrec byte[5] = [22, 0, 0, 0, 0]
 if _ = tls.parse_record(zrec[..] as str):
  out.push("tls_parse_record_accepts_0len_hs_ver0000;")

 // 3) tls13.decrypt_record accepts 0-byte inner Handshake record (RFC 8446 §5.1 violation)
 if try_decrypt_empty_hs():
  out.push("tls13_decrypt_accepts_0byte_inner_hs;")

 // 4) tls13.encode_server_hello must reject rnd32.len != 32 (empty buf, never malformed wire record)
 use bad_sh = tls13.encode_server_hello("short", "", 29, "1234")
 if bad_sh.len != 0:
  out.push("encode_server_hello_no_len_check;")

 // 5) tls.parse_cert_list accepts unframed 1-byte garbage TLS 1.3 extension (std/tls.qq:266)
 if try_bad_cert_ext():
  out.push("tls_parse_cert_list_accepts_garbage_1B_ext;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="crypto_tls",
            name="tls13_finish_retry_state_corrupt",
            single_threaded=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/tls13
import std/str

try_finish(cli *tls13.ClientHand, sf str) bool uses alloc:
 r = cli.finish(sf) !_: return false
 r.close()
 true

main() uses alloc io:
 // Call ClientHand.finish() once with a corrupted flight (fails), then with the REAL valid flight.
 // BUG in std/tls13.qq:283-310: wipes dk and mutates transcript BEFORE validation while leaving state==1!
 use cli = tls13.client_new("example.com", 29)
 use ch = cli.start() !_: return
 use srv = tls13.server_new()
 use sf = srv.accept(ch.as_str()) !_: return

 use bad_sf = str.buf_with_cap(sf.len)
 bad_sf.push(sf.as_str())
 bs = bad_sf[..]
 bs[bs.len - 1] = bs[bs.len - 1] ^ 1

 if try_finish(&cli, bad_sf.as_str()) { puts("BUG:accepted_corrupt_sf"); return }

 if cli.state == 1:
  if !try_finish(&cli, sf.as_str()):
   puts("BUG:client_hand_state_corrupted_on_failed_finish_left_state1")
   return
 puts("OK")
""",
        ),
        TortureCase(
            group="crypto_tls",
            name="x25519_ed25519_pq_aead_adversarial",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/x25519
import std/ed25519
import std/pq
import std/aead
import std/str

try_x25519(sk, pk, out []byte) bool:
 x25519.x25519(sk, pk, out) !_: return false
 true

try_encaps(ek, m, ct, ss []byte) bool:
 pq.mlkem768_encaps_derand(ek, m, ct, ss) !_: return false
 true

try_aead_open(k, n, aad, ct, tag, pt []byte) bool:
 aead.open(k, n, aad, ct, tag, pt) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) X25519 low-order points must ALL fail with loworder
 sk byte[32]
 for i..32: sk[i] = (i + 7) as byte
 ss byte[32]
 lo0 byte[32]
 if try_x25519(sk[..], lo0[..], ss[..]): out.push("x25519_zero;")
 lo1 byte[32]; lo1[0] = 1
 if try_x25519(sk[..], lo1[..], ss[..]): out.push("x25519_one;")
 lop byte[32]; lop[0] = 0xed
 for i in 1..31: lop[i] = 0xff
 lop[31] = 0x7f
 if try_x25519(sk[..], lop[..], ss[..]): out.push("x25519_p;")
 lop1 byte[32]; lop1[0] = 0xee
 for i in 1..31: lop1[i] = 0xff
 lop1[31] = 0x7f
 if try_x25519(sk[..], lop1[..], ss[..]): out.push("x25519_p1;")
 lo8 byte[32] = [0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00]
 if try_x25519(sk[..], lo8[..], ss[..]): out.push("x25519_ord8;")

 // 2) Ed25519 adversarial checks
 seed byte[32]; pk byte[32]; sig byte[64]
 for i..32: seed[i] = (i * 3 + 1) as byte
 ed25519.pk_from_seed(seed[..], pk[..]) !_: return
 msg byte[11] = [104,101,108,108,111,32,119,111,114,108,100]
 ed25519.sign(seed[..], pk[..], msg[..], sig[..]) !_: return
 if !ed25519.verify(pk[..], msg[..], sig[..]): out.push("ed25519_valid_fail;")

 // 2a) Non-canonical S = L (must reject!)
 bad_s byte[64]
 for i..32: bad_s[i] = sig[i]
 l_bytes byte[32] = [0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10]
 for i..32: bad_s[32 + i] = l_bytes[i]
 if ed25519.verify(pk[..], msg[..], bad_s[..]): out.push("ed25519_accepts_S_eq_L;")

 // 2b) Small-order A = (0, 1) & R = (0, 1) with S = 0
 id_pt byte[32]; id_pt[0] = 1
 z_sig byte[64]; z_sig[0] = 1
 if ed25519.verify(id_pt[..], msg[..], z_sig[..]): out.push("ed25519_accepts_small_order_A_R;")

 // 2c) ed25519.sign with mismatched pk (nonce-reuse secret-key-recovery footgun, std/ed25519.qq:364)
 wrong_pk byte[32]
 for i..32: wrong_pk[i] = pk[i] ^ 0x55
 bad_pk_sig byte[64]
 sign_ok = true
 ed25519.sign(seed[..], wrong_pk[..], msg[..], bad_pk_sig[..]) !_: { sign_ok = false }
 if sign_ok && bad_pk_sig[0] == sig[0] && bad_pk_sig[1] == sig[1] && bad_pk_sig[32] != sig[32]:
  out.push("ed25519_sign_mismatched_pk_reuses_nonce_R;")

 // 3) ML-KEM-768: bad ek (>= 3329) rejected; corrupted ct triggers implicit rejection
 d byte[32]; z byte[32]; m byte[32]
 for i..32 { d[i] = (i + 1) as byte; z[i] = (i + 2) as byte; m[i] = (i + 3) as byte }
 ek byte[1184]; dk byte[2400]; ct byte[1088]; ss1 byte[32]; ss2 byte[32]; ss3 byte[32]
 pq.mlkem768_keygen_derand(d[..], z[..], ek[..], dk[..]) !_: return
 pq.mlkem768_encaps_derand(ek[..], m[..], ct[..], ss1[..]) !_: return
 pq.mlkem768_decaps(dk[..], ct[..], ss2[..]) !_: return
 same = true
 for i..32: if ss1[i] != ss2[i]: same = false
 if !same: out.push("mlkem_roundtrip;")
 ct[0] = ct[0] ^ 0x80
 pq.mlkem768_decaps(dk[..], ct[..], ss3[..]) !_: { out.push("mlkem_implicit_rej_err;") }
 eq_bad = true
 for i..32: if ss1[i] != ss3[i]: eq_bad = false
 if eq_bad: out.push("mlkem_corrupt_ct_same_ss;")
 ek[0] = 0xff; ek[1] = 0xff
 if try_encaps(ek[..], m[..], ct[..], ss1[..]): out.push("mlkem_accepted_noncanon_ek;")

 // 4) AEAD empty plaintext/AAD + tag bit-flips
 key byte[32]; nonce byte[12]; tag byte[16]; ept byte[0]; ect byte[0]
 for i..32: key[i] = (i + 11) as byte
 for i..12: nonce[i] = (i + 5) as byte
 aead.seal(key[..], nonce[..], ept[..], ept[..], ect[..], tag[..]) !_: return
 if !try_aead_open(key[..], nonce[..], ept[..], ect[..], tag[..], ept[..]): out.push("aead_empty_open;")
 for i..16:
  tag[i] = tag[i] ^ 1
  if try_aead_open(key[..], nonce[..], ept[..], ect[..], tag[..], ept[..]): out.push("aead_tag_flip;")
  tag[i] = tag[i] ^ 1

 if out.len > 0:
  use res = str.buf_new(); res.push("BUG:"); res.push(out.as_str()); puts(res.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Group 4: std/h2.qq, std/hpack.qq, std/ws.qq
# =============================================================================

def cases_h2_hpack_ws() -> List[TortureCase]:
    return [
        TortureCase(
            group="h2_hpack_ws",
            name="hpack_varint_dyntable_huffman_adversarial",
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/hpack
import std/str
import std/vec

try_decode(s str) bool uses alloc:
 use out_b = str.buf_new()
 use out_h = vec.new<hpack.Hdr>()
 hpack.decode_block(s, 64, &out_b, &out_h) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) 100-byte 0xff varint chain -> must return none cleanly (no infinite loop / u64 overflow)
 use chain = str.buf_with_cap(101)
 for _..100: chain.push_byte(0xff)
 chain.push_byte(0x01)
 pos = 0
 if _ = hpack.dec_int(chain.as_str(), &pos, 7):
  out.push("hpack_accepted_100byte_varint;")

 // 2) Dynamic table size thrashing: 0 -> 4096 -> 0 -> 128 -> 0 + exceed hard_max
 use dt = hpack.dyn_table(4096)
 for _..40:
  dt.add("x-custom-header", "value-0123456789")
  _ = dt.set_max(0)
  if dt.size != 0: out.push("dyntable_not_empty_after_0;")
  _ = dt.set_max(4096)
  dt.add("k", "v")
  _ = dt.set_max(64)
 if dt.set_max(4097): out.push("dyntable_exceeded_hard_max;")

 // 3) Invalid Huffman padding (non-1 bits), explicit EOS, and indexed header 0
 bad_huf1 byte[3] = [0x01, 0x81, 0x00]
 if try_decode(bad_huf1[..] as str): out.push("hpack_accepted_bad_huf_pad;")
 bad_eos byte[6] = [0x01, 0x84, 0xff, 0xff, 0xff, 0xff]
 if try_decode(bad_eos[..] as str): out.push("hpack_accepted_huf_eos;")
 bad_idx0 byte[1] = [0x80]
 if try_decode(bad_idx0[..] as str): out.push("hpack_accepted_idx0;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="h2_hpack_ws",
            name="h2_frame_and_window_adversarial",
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/h2
import std/str

main() uses alloc io:
 use out = str.buf_new()
 // 1) parse_frame with oversized frame length (16385 > max_frame=16384)
 hdr byte[9] = [0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
 if _ = h2.parse_frame(hdr[..] as str, 16384):
  out.push("h2_parsed_oversized_frame;")

 // 2) Window update 0x7fffffff must not overflow
 use cfg = h2.default_config()
 cfg.set_window_update(0x7fff_ffff as word)
 if cfg.conn_window_update != (0x7fff_ffff as word):
  out.push("h2_win_mask;")

 // 3) Encode frame with stream ID having reserved MSB set -> must clear MSB per RFC 9113 §4.1
 use fb = str.buf_new()
 h2.encode_frame(&fb, 0, 0, 0x8000_0001 as word, "hi") !_: { out.push("encode_frame_fail;") }
 if fb.len == 11 && (fb[5] & 0x80) != 0:
  out.push("h2_encode_kept_reserved_sid_msb;")

 // 4) Valid DATA frame decode check
 d0 byte[11] = [0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x68, 0x69]
 if parsed = h2.parse_frame(d0[..] as str, 16384):
  ft, _fl, sid, pl, used = parsed
  if ft != 0 || sid != 1 || pl != "hi" || used != 11: out.push("h2_valid_parse_mismatch;")
 else: out.push("h2_valid_parse_none;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="h2_hpack_ws",
            name="ws_frame_close_utf8_and_crlf_adversarial",
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/ws
import std/str

try_ws_decode(data []byte) bool uses alloc:
 f, _ = ws.decode_frame(data) !_: return false
 f.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Fragmented control frame (FIN=0, PING=9) -> must fail bad_frame
 frag_ping byte[2] = [0x09, 0x00]
 if try_ws_decode(frag_ping[..]): out.push("ws_accepted_frag_ping;")

 // 2) Non-zero RSV1 bit (0xc1 = FIN|RSV1|TEXT) -> must fail bad_frame
 rsv_f byte[2] = [0xc1, 0x00]
 if try_ws_decode(rsv_f[..]): out.push("ws_accepted_rsv1;")

 // 3) 64-bit length with MSB=1 (0x8000_0000_0000_0000) -> must fail (no OOM/hang!)
 msb1 byte[10] = [0x82, 0x7f, 0x80, 0, 0, 0, 0, 0, 0, 0]
 if try_ws_decode(msb1[..]): out.push("ws_accepted_64bit_msb1;")

 // 4) 64-bit length = 0x7fff_ffff_ffff_ffff -> must fail too_big (no OOM/hang!)
 huge byte[10] = [0x82, 0x7f, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
 if try_ws_decode(huge[..]): out.push("ws_accepted_huge_len;")

 // 5) RFC 6455 §5.5.1: 1-byte Close frame is INVALID (must be 0 or >= 2 bytes)
 close1 byte[3] = [0x88, 0x01, 0x41]
 if try_ws_decode(close1[..]): out.push("ws_accepted_1byte_close;")

 // 6) RFC 6455 §5.5.1 / §7.4: Close frame with invalid UTF-8 reason (\xff\xfe) & invalid code 0
 close_bad byte[6] = [0x88, 0x04, 0x00, 0x00, 0xff, 0xfe]
 if try_ws_decode(close_bad[..]): out.push("ws_accepted_close_code0_bad_utf8;")

 // 7) ws.client_handshake_req CRLF header injection (std/ws.qq:85)
 use req = str.buf_new()
 ws.client_handshake_req("evil.com\\r\\nX-Injected: 1", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", &req)
 if str.contains(req.as_str(), "X-Injected:"): out.push("ws_handshake_crlf_injection;")

 // 8) ws.build_close splits multi-byte UTF-8 at byte 123 (std/ws.qq:201)
 use long_utf8 = str.repeat("é", 70)
 use cbuf = str.buf_new()
 m byte[4] = [0, 0, 0, 0]
 ws.build_close(1000, long_utf8.as_str(), false, m, &cbuf)
 if cbuf.len >= 4 && !str.is_utf8(cbuf.as_str()[4..]): out.push("ws_build_close_splits_utf8;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Group 5: std/png.qq, std/gzip.qq, std/gzip_enc.qq, std/tar.qq
# =============================================================================

def cases_png_gzip_tar() -> List[TortureCase]:
    return [
        TortureCase(
            group="png_gzip_tar",
            name="gzip_deflate_bomb_malformed_and_trailing",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/gzip
import std/str

try_decomp(s str, lim uint) bool uses alloc:
 d = gzip.decompress_str(s, lim) !_: return false
 d.close()
 true

try_inflate_b(b []byte, lim uint) bool uses alloc:
 d = gzip.inflate(b, lim) !_: return false
 d.close()
 true

try_inflate_s(s str, lim uint) bool uses alloc:
 d = gzip.inflate_str(s, lim) !_: return false
 d.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Zip-bomb max_out enforcement: 1 MiB of zeros compresses tiny, must fail bomb at max_out=4096
 use big = str.repeat("0000000000000000", 65536)
 use gz = gzip.compress_str(big.as_str())
 if try_decomp(gz.as_str(), 4096): out.push("gzip_bomb_not_rejected;")

 // 2) Malformed DEFLATE streams: btype=3, bad stored ~nlen, distance > out
 bad1 byte[2] = [0x07, 0x00]
 if try_inflate_b(bad1[..], 1024): out.push("inflate_btype3;")
 bad2 byte[6] = [0x01, 0x05, 0x00, 0x00, 0x00, 0x41]
 if try_inflate_b(bad2[..], 1024): out.push("inflate_bad_nlen;")
 bad_dist byte[3] = [0x03, 0x02, 0x00]
 if try_inflate_b(bad_dist[..], 1024): out.push("inflate_dist_gt_out;")

 // 3) Truncate compressed stream at every byte boundary
 use small_raw = str.repeat("hello world 12345 ", 20)
 use small_gz = gzip.compress_str(small_raw.as_str())
 for cut..small_gz.len:
  if try_decomp(small_gz.as_str()[..cut], 65536):
   out.push("gzip_accepted_truncated;"); break

 // 4) Trailing garbage bytes after bfinal=1 in raw DEFLATE (std/gzip.qq:348-355)
 use def = gzip.deflate_str("abc")
 use def_junk = str.buf_with_cap(def.len + 4)
 def_junk.push(def.as_str())
 def_junk.push("JUNK")
 if try_inflate_s(def_junk.as_str(), 1024):
  out.push("inflate_accepts_trailing_garbage;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="png_gzip_tar",
            name="png_overflow_truncate_crc_and_trailing",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/png
import std/str
import std/bytes

put_be32(b *str.Buf, v uint) uses alloc:
 b.push_byte(((v >> 24) & 255) as byte)
 b.push_byte(((v >> 16) & 255) as byte)
 b.push_byte(((v >> 8) & 255) as byte)
 b.push_byte((v & 255) as byte)

push_chunk(out *str.Buf, tag str, body str) uses alloc:
 put_be32(out, body.len)
 start = out.len
 out.push(tag)
 out.push(body)
 crc = bytes.crc32(out.as_str()[start..]) as uint
 put_be32(out, crc)

try_png(b []byte) bool uses alloc:
 im = png.decode(b) !_: return false
 im.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Valid 2x2 RGBA PNG roundtrip + truncate at every byte offset + CRC bit-flip
 px byte[16]
 for i..16: px[i] = (i * 15) as byte
 use valid = str.buf_new()
 png.encode_rgba(2, 2, px[..], &valid) !_: { puts("BUG:encode_valid"); return }
 if !try_png(valid[..]) { puts("BUG:decode_valid"); return }

 for cut..valid.len:
  if try_png(valid[..cut]) { out.push("png_accepted_truncated;"); break }

 use bad_crc = str.buf_with_cap(valid.len)
 bad_crc.push(valid.as_str())
 bc = bad_crc[..]
 bc[29] = bc[29] ^ 1
 if try_png(bad_crc[..]): out.push("png_accepted_bad_crc;")

 // 2) Huge dimensions 0x7fffffff x 0x7fffffff -> must fail cleanly (no u64 overflow / OOM)
 use huge_png = str.buf_new()
 sig byte[8] = [137, 80, 78, 71, 13, 10, 26, 10]
 huge_png.push(sig[..] as str)
 use ihdr = str.buf_new()
 put_be32(&ihdr, 0x7fff_ffff); put_be32(&ihdr, 0x7fff_ffff)
 ihdr.push_byte(8); ihdr.push_byte(6); ihdr.push_byte(0); ihdr.push_byte(0); ihdr.push_byte(0)
 push_chunk(&huge_png, "IHDR", ihdr.as_str())
 push_chunk(&huge_png, "IEND", "")
 if try_png(huge_png[..]): out.push("png_accepted_huge_dims;")

 // 3) Duplicate PLTE chunk on RGB/RGBA PNG (RFC 2083 forbids >1 PLTE, std/png.qq:254-255)
 //    AND trailing junk between DEFLATE end and Adler-32 inside IDAT (std/png.qq:264 + std/gzip.qq:348)
 use ihdr_rgba = str.buf_new()
 put_be32(&ihdr_rgba, 1); put_be32(&ihdr_rgba, 1)
 ihdr_rgba.push_byte(8); ihdr_rgba.push_byte(6); ihdr_rgba.push_byte(0); ihdr_rgba.push_byte(0); ihdr_rgba.push_byte(0)
 pal byte[3] = [255, 0, 0]
 // 1x1 RGBA scanline = [filter=0, R=0, G=0, B=0, A=0] (5 zero bytes), Adler-32 = (5<<16)|1 = 0x00050001
 zraw byte[16] = [0x78, 0x01, 0x01, 0x05, 0x00, 0xfa, 0xff, 0, 0, 0, 0, 0, 0x00, 0x05, 0x00, 0x01]
 use dup_plte = str.buf_new()
 dup_plte.push(sig[..] as str)
 push_chunk(&dup_plte, "IHDR", ihdr_rgba.as_str())
 push_chunk(&dup_plte, "PLTE", pal[..] as str)
 push_chunk(&dup_plte, "PLTE", pal[..] as str)
 push_chunk(&dup_plte, "IDAT", zraw[..] as str)
 push_chunk(&dup_plte, "IEND", "")
 if try_png(dup_plte[..]): out.push("png_accepts_duplicate_PLTE;")

 use junk_png = str.buf_new()
 junk_png.push(sig[..] as str)
 push_chunk(&junk_png, "IHDR", ihdr_rgba.as_str())
 zjunk byte[20] = [0x78, 0x01, 0x01, 0x05, 0x00, 0xfa, 0xff, 0, 0, 0, 0, 0, 0x4a, 0x55, 0x4e, 0x4b, 0x00, 0x05, 0x00, 0x01]
 push_chunk(&junk_png, "IDAT", zjunk[..] as str)
 push_chunk(&junk_png, "IEND", "")
 if try_png(junk_png[..]): out.push("png_accepts_trailing_junk_in_idat;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="png_gzip_tar",
            name="tar_traversal_overflow_and_smuggling",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/tar
import std/str

fix_cksum(h []byte):
 for i in 148..156: h[i] = ' '
 sum = 0
 for i..512: sum += h[i] as uint
 v = sum
 for k..6:
  h[153 - k] = ('0' as uint + (v & 7)) as byte
  v >>= 3
 h[154] = 0
 h[155] = ' '

make_hdr(name str, size_oct str, tf byte) str.Buf uses alloc:
 b = str.buf_with_cap(512)
 for _..512: b.push_byte(0)
 sl = b[..]
 for i..name.len: sl[i] = name[i]
 mode = "0000644"
 for i..mode.len: sl[100 + i] = mode[i]
 z7 = "0000000"
 for i..7 { sl[108 + i] = z7[i]; sl[116 + i] = z7[i] }
 for i..size_oct.len: sl[124 + i] = size_oct[i]
 sl[156] = tf
 magic = "ustar"
 for i..5: sl[257 + i] = magic[i]
 sl[263] = '0'; sl[264] = '0'
 fix_cksum(sl)
 b

try_tar(s str) bool uses alloc:
 a = tar.parse_str(s, 16, 4096) !_: return false
 a.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Path traversal ../evil must fail unsafe
 use h_trav = make_hdr("../evil.txt", "00000000000", '0')
 for _..1024: h_trav.push_byte(0)
 if try_tar(h_trav.as_str()): out.push("tar_accepted_dotdot;")

 // 2) Negative / non-octal size must fail badtar
 use h_neg = make_hdr("a.txt", "-0000000001", '0')
 for _..1024: h_neg.push_byte(0)
 if try_tar(h_neg.as_str()): out.push("tar_accepted_neg_size;")

 // 3) PAX 0-length must fail
 use pax_hdr = make_hdr("pax", "00000000005", 'x')
 pax_hdr.push("0 k=v")
 for _..507: pax_hdr.push_byte(0)
 use f_hdr = make_hdr("ok.txt", "00000000000", '0')
 pax_hdr.push(f_hdr.as_str())
 for _..1024: pax_hdr.push_byte(0)
 if try_tar(pax_hdr.as_str()): out.push("tar_accepted_pax_len0;")

 // 4) Truncated valid archive must fail
 use w = tar.writer_new()
 w.add_file("dir/hello.txt", "hello world") !_: return
 use valid = w.finish()
 for cut in 1..valid.len:
  if (cut & 31) != 0 && cut + 16 < valid.len: continue
  if try_tar(valid.as_str()[..cut]) { out.push("tar_accepted_truncated;"); break }

 // 5) Tar smuggling: non-zero entry appended AFTER 2 zero EOF blocks (std/tar.qq:141-144)
 use smug = str.buf_with_cap(valid.len + 1024)
 smug.push(valid.as_str())
 use evil = make_hdr("smuggled.txt", "00000000000", '0')
 smug.push(evil.as_str())
 if try_tar(smug.as_str()): out.push("tar_ignores_smuggled_entries_after_eof_zeros;")

 // 6) Unnormalized dot segment a/./b accepted by tar.is_safe_rel_path (std/path.qq:183)
 use dot_hdr = make_hdr("a/./b.txt", "00000000000", '0')
 for _..1024: dot_hdr.push_byte(0)
 if try_tar(dot_hdr.as_str()): out.push("tar_accepts_unnormalized_dot_segment;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Group 6: std/json, std/json_ext, std/html, std/regex, std/toml, std/url, std/path
# =============================================================================

def cases_parsers() -> List[TortureCase]:
    return [
        TortureCase(
            group="parsers",
            name="json_depth_surrogates_exponents",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_CRASH_OOM",
            code="""import std/json
import std/json_ext as jx
import std/str

try_pretty(s str) bool uses alloc:
 b = json.pretty(s, 2) !_: return false
 b.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) 10,000-deep nested arrays & objects -> must fail cleanly (depth cap 128, zero stack overflow!)
 use deep_arr = str.buf_with_cap(20002)
 for _..10000: deep_arr.push_byte('[')
 for _..10000: deep_arr.push_byte(']')
 if json.validate(deep_arr.as_str()): out.push("json_accepted_10k_depth;")
 if try_pretty(deep_arr.as_str()): out.push("pretty_accepted_10k_depth;")

 use deep_obj = str.buf_with_cap(50005)
 for _..5000: deep_obj.push("{\\"a\\":")
 deep_obj.push("1")
 for _..5000: deep_obj.push_byte('}')
 if json.validate(deep_obj.as_str()): out.push("json_accepted_5k_obj;")

 // 2) Lone high/low surrogates must be rejected; valid surrogate pair + \u0000 must succeed
 if json.validate("\\"\\\\uD800\\""): out.push("lone_hi_surr;")
 if json.validate("\\"\\\\uDC00\\""): out.push("lone_lo_surr;")
 if json.validate("\\"\\\\uD800\\\\u0041\\""): out.push("bad_surr_pair;")
 if !json.validate("\\"\\\\uD83D\\\\uDE00\\""): out.push("valid_surr_rejected;")
 if !json.validate("\\"\\\\u0000\\""): out.push("u0000_rejected;")
 use u0_out = str.buf_new()
 p0 = json.parser("\\"\\\\u0000\\"")
 if !p0.parse_str(&u0_out) || u0_out.len != 1 || u0_out[0] != 0: out.push("u0000_decode;")

 // 3) Huge exponents: 1e999999 overflows f64 -> parse_f64 returns none; 1e-999999 underflows to 0.0
 p1 = json.parser("1e999999")
 if _ = p1.parse_f64(): out.push("1e999999_parsed_as_f64;")
 p2 = json.parser("-1e999999")
 if _ = p2.parse_f64(): out.push("neg_1e999999_parsed;")
 p3 = json.parser("1e-999999")
 if v = p3.parse_f64():
  if v != 0.0: out.push("1e-999999_not_zero;")
 else: out.push("1e-999999_failed;")
 if _ = jx.parse_f64_str("1.7976931348623159e308"): out.push("f64_inf_accepted;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="parsers",
            name="regex_redos_zerowidth_and_quantifiers",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/regex
import std/str

try_compile(pat str) bool uses alloc:
 r = regex.compile(pat) !_: return false
 r.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Classic ReDoS backtracking killers (must complete in linear time, zero hang!)
 use evil = str.repeat("a", 45)
 evil.push_byte('!')
 killers = ["(a+)+b", "a*a*a*a*a*a*a*a*b", "((a|a)*)*b", "^([a-zA-Z]+)*$", "(a|aa)+b"]
 for pat in killers:
  use r = regex.compile(pat) !_: { out.push("compile_killer;"); continue }
  if r.is_match(evil.as_str()): out.push("killer_false_match;")
  if _ = r.find(evil.as_str()): out.push("killer_false_find;")

 // 2) Zero-width loop patterns -> find_all / replace_all / split must NOT infinite-loop!
 zw = ["(a*)*", "(|a)*", "(a?)*", "a*"]
 for pat in zw:
  use r = regex.compile(pat) !_: { out.push("compile_zw;"); continue }
  use ms = r.find_all("aba")
  if ms.len == 0 || ms.len > 10: out.push("zw_find_all_len;")
  use rep = r.replace_all("aba", "X")
  if rep.len == 0: out.push("zw_replace_empty;")
  use sp = r.split("aba")
  if sp.len == 0 || sp.len > 10: out.push("zw_split_len;")

 // 3) Huge / invalid quantifiers & syntax -> must cleanly reject with badregex
 bads = ["a{999999999}", "a{256,255}", "[", "(", "*", "+", "?", "\\\\", "[z-a]", "a{1,2}{3,4}"]
 for pat in bads:
  if try_compile(pat): out.push("regex_accepted_bad;")

 // 4) regex.glob backtracking test (*a*a*a*a*a*a*b on 500x 'a')
 use ga = str.repeat("a", 500)
 if regex.glob("*a*a*a*a*a*a*b", ga.as_str()): out.push("glob_false_match;")

 // 5) Overlapping bitmask edge case: (a.)+c on "aaac" (must find 1..4 "aac")
 use ov = regex.compile("(a.)+c") !_: return
 if m = ov.find("aaac"):
  if m.start != 1 || m.end != 4: out.push("bm_overlap_span;")
 else: out.push("bm_overlap_missed;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="parsers",
            name="html_toml_url_path_adversarial",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/html
import std/toml
import std/url
import std/path
import std/str

try_toml(s str) bool uses alloc:
 d = toml.parse(s) !_: return false
 d.close()
 true

try_url(s str) bool:
 _ = url.parse(s) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) HTML: unclosed tags, comments, scripts, 10k-char entity, huge numeric entity
 use ent = str.buf_with_cap(10010)
 ent.push_byte('&')
 for _..10000: ent.push_byte('a')
 ent.push_byte(';')
 use scr = str.buf_new()
 dec = html.decode(ent.as_str(), &scr)
 if dec.len != 10002: out.push("html_10k_ent;")
 dec2 = html.decode("&#99999999999999999999;&#x110000;&#0;&#xd800;", &scr)
 if !str.is_utf8(dec2): out.push("html_bad_utf8_ent;")
 mal_html = ["<", "<div", "<div a='unclosed", "<!-- unclosed", "<script>unclosed</scripted>", "<style>x", "<<<<<<"]
 for mh in mal_html:
  pg = html.parse(mh)
  pos = 0
  iters = 0
  while pg.next(&pos) as _t:
   iters++
   if iters > 100 { out.push("html_loop;"); break }

 // 2) TOML: 500-deep nested array & inline table -> must cleanly fail badtoml (depth cap 64)
 use ta = str.buf_with_cap(1010)
 ta.push("x = ")
 for _..500: ta.push_byte('[')
 for _..500: ta.push_byte(']')
 if try_toml(ta.as_str()): out.push("toml_500_arr;")
 use tt = str.buf_with_cap(3010)
 tt.push("x = ")
 for _..200: tt.push("{a=")
 tt.push("1")
 for _..200: tt.push_byte('}')
 if try_toml(tt.as_str()): out.push("toml_200_tbl;")
 if try_toml("a = 1\\na = 2\\n"): out.push("toml_dup_key;")

 // 3) URL: malformed schemes, userinfo @, bad %XX, unclosed IPv6, port 0/65536/overflow, backslash
 bad_urls = ["http://", "https://", "http://a@b/", "http://ex/%", "http://ex/%2", "http://ex/%00", "http://[::1/", "http://ex:0/", "http://ex:65536/", "http://ex:999999/", "http://ex\\\\a", "http://ex/a b"]
 for bu in bad_urls:
  if try_url(bu): out.push("url_accepted_bad;")
 use np = url.normalize_path("/a/b/../../..")
 if np.as_str() != "/": out.push("url_norm_root;")

 // 4) Path: traversal & normalization checks
 if path.is_safe_rel("") || path.is_safe_rel("..") || path.is_safe_rel("../a") || path.is_safe_rel("a/../b") || path.is_safe_rel("/abs"):
  out.push("path_unsafe_accepted;")
 use pn = path.norm("/a/b/../../c/./d")
 if pn.as_str() != "/c/d": out.push("path_norm;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Group 7: std/serde.qq, std/map.qq, std/vec.qq, std/str.qq
# =============================================================================

def cases_serde_containers() -> List[TortureCase]:
    f65 = "\n ".join([f"f{i} uint" for i in range(65)])
    return [
        TortureCase(
            group="serde_containers",
            name="serde_bin_oom_and_json_bugs",
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code=f"""import std/serde
import std/str

struct Rec:
 s str.Buf
 n uint
Rec.close() uses alloc: s.close()

struct OptBuf:
 s ?str.Buf

struct Big65:
 {f65}

try_from_bin(data []byte) bool uses alloc:
 r = serde.from_bin<Rec>(data) !_: return false
 r.close()
 true

try_big65(s str) bool uses alloc:
 _ = serde.from_json<Big65>(s) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Binary serde huge length prefix (0xffffffff) -> must fail eof (zero OOM!)
 huge_bin byte[8] = [0xff, 0xff, 0xff, 0xff, 0x41, 0x42, 0x43, 0x44]
 if try_from_bin(huge_bin[..]): out.push("serde_bin_huge_len;")

 // 2) Truncate valid binary payload at every offset
 use orig = Rec{{s=str.repeat("hi", 2) n=42}}
 use enc = serde.to_bin_buf(&orig)
 for cut..enc.len:
  if try_from_bin(enc[..cut]) {{ out.push("serde_bin_accepted_truncated;"); break }}

 // 3) Strict from_json on 65-field struct skips missing-field validation (std/serde.qq:269-271)
 if try_big65("{{}}"):
  out.push("serde_from_json_65fields_accepts_empty_object;")

 // 4) serde.eq on ?str.Buf returns false even when both are none (std/serde.qq:393)
 use o1 = OptBuf{{s=none}}
 use o2 = OptBuf{{s=none}}
 if !serde.eq(&o1, &o2):
  out.push("serde_eq_opt_strbuf_none_returns_false;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="serde_containers",
            name="map_tombstone_saturation_10k",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/map
import std/str
import std/vec

main() uses alloc io:
 // 1) U64Map tombstone churn: keep live set 12 keys while inserting & deleting 20,000 distinct keys!
 use um = map.u64_new()
 for i..12: um.set(i, i * 10)
 for step in 100..20100:
  um.set(step, step)
  if !um.remove(step) { puts("BUG:u64_remove_fail"); return }
 if um.len != 12 { puts("BUG:u64_len"); return }
 for i..12:
  v = um.get(i) else { puts("BUG:u64_missing"); return }
  if v != i * 10 { puts("BUG:u64_val"); return }
 for m in 50000..51000:
  if _ = um.get(m) { puts("BUG:u64_ghost"); return }

 // 2) StrMap tombstone churn: 10,000 insert + remove cycles
 use pool = vec.with_cap<str.Buf>(200)
 for i..200:
  b = str.buf_new(); b.push("key_"); b.push_u64(i); pool.push(b)
 use sm = map.str_new()
 trust:
  for i..10: sm.set(pool[i].as_str(), i)
  for round..50:
   for i in 10..200:
    sm.set(pool[i].as_str(), round * 1000 + i)
    if !sm.remove(pool[i].as_str()) { puts("BUG:str_remove_fail"); return }
  if sm.len != 10 { puts("BUG:str_len"); return }
  for i..10:
   v = sm.get(pool[i].as_str()) else { puts("BUG:str_missing"); return }
   if v != i { puts("BUG:str_val"); return }
  for i in 10..200:
   if _ = sm.get(pool[i].as_str()) { puts("BUG:str_ghost"); return }

 puts("OK")
""",
        ),
        TortureCase(
            group="serde_containers",
            name="vec_sort_by_non_swo_oob",
            single_threaded=True,
            timeout_s=2.0,
            expected_severity="P0_SOUNDNESS",
            code="""import std/vec
import std/str

main() uses alloc io:
 // 100% safe non-strict-weak-order comparator on len > 16 triggers unbounded
 // `while cmp(...) < 0: i++` inside trust block in std/vec.qq:157-163 -> OOB heap walk / infinite loop / trap:0xff!
 use v = vec.with_cap<uint>(32)
 for i..32: v.push(32 - i)
 v.sort_by(|_a, _b| -1)
 sum = 0
 for i..32: sum += v[i]
 if sum != 528:
  use m = str.buf_new(); m.push("BUG:vec_sort_by_oob_corrupted_sum="); m.push_u64(sum); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="serde_containers",
            name="vec_owner_lifecycle_stress",
            single_threaded=True,
            expected_severity="P0_SOUNDNESS",
            code="""import std/vec
import std/str

mut g_drops = 0
struct Probe:
 tag uint
Probe.close() uses mem:
 g_drops++

main() uses alloc io mem:
 // Exercise push, growth, set, swap_remove, pop, truncate, clear, retain on owning Probe
 if true:
  use v = vec.new<Probe>()
  for i..20: v.push(Probe{tag=i})
  v.set(0, Probe{tag=99})        // must drop old tag=0 (+1)
  p = v.swap_remove(1); p.close() // +1
  if q = v.pop(): q.close()       // +1
  v.truncate(10)                  // drops 8 (+8)
  v.retain(|x| (x.tag & 1) == 0)  // drops odd tags
  v.clear()                       // drops remaining
 // Total created = 21 -> g_drops MUST equal 21 (no leak, no double-close)
 if g_drops != 21:
  use m = str.buf_new(); m.push("BUG:vec_owner_drops="); m.push_u64(g_drops); m.push("_expected_21"); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="serde_containers",
            name="vec_zst_owner_leak",
            single_threaded=True,
            expected_severity="P0_SOUNDNESS",
            code="""import std/vec
import std/str

mut g_zst_drops = 0
struct ZstProbe:
 _dummy uint[0]
ZstProbe.close() uses mem:
 g_zst_drops++

main() uses alloc io mem:
 // For zero-sized owning types (T.size == 0), Vec.ptr stays NULL (std/vec.qq:13,73-77)
 // and Vec.close() skips the entire drop loop when (ptr as uint) == 0 -> SILENT LEAK!
 v = vec.new<ZstProbe>()
 v.push(ZstProbe{})
 v.push(ZstProbe{})
 v.push(ZstProbe{})
 v.close()
 if g_zst_drops != 3:
  use m = str.buf_new(); m.push("BUG:vec_zst_owner_leak_drops="); m.push_u64(g_zst_drops); m.push("_expected_3"); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="serde_containers",
            name="str_push_int_fmt_radix_and_utf8",
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/str

try_u64(s str) bool:
 _ = str.parse_u64(s) !_: return false
 true

try_i64(s str) bool:
 _ = str.parse_i64(s) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) str.Buf.push_int_fmt(42, 256) forwards width=256 raw into spec where kind = spec >> 8 (std/str.qq:297-313)
 // Silently formats decimal 42 as lowercase hex "2a" instead of decimal "42"!
 use b = str.buf_new()
 b.push_int_fmt(42, 256)
 if !str.ends_with(b.as_str(), "42"):
  out.push("push_int_fmt_width256_formatted_as="); out.push(str.trim(b.as_str())); out.push(";")

 // 2) Invalid UTF-8 sequences must ALL be rejected by str.is_utf8
 b_ff byte[1] = [0xff]
 b_ov byte[2] = [0xc0, 0xaf]
 b_sr byte[3] = [0xed, 0xa0, 0x80]
 b_tr byte[2] = [0xe2, 0x82]
 b_hi byte[4] = [0xf4, 0x90, 0x80, 0x80]
 if str.is_utf8(b_ff[..] as str) || str.is_utf8(b_ov[..] as str) || str.is_utf8(b_sr[..] as str) || str.is_utf8(b_tr[..] as str) || str.is_utf8(b_hi[..] as str):
  out.push("str_is_utf8_accepted_invalid;")

 // 3) parse_u64 / parse_i64 overflow & edge cases
 if try_u64("18446744073709551616"): out.push("u64_ovf;")
 if try_i64("-9223372036854775809"): out.push("i64_min_ovf;")
 if try_i64("9223372036854775808"): out.push("i64_max_ovf;")
 if try_u64(""): out.push("u64_empty;")
 if try_i64("-"): out.push("i64_dash;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
    ]


ALL_GROUPS = {
    "sync_par": cases_sync_par,
    "kv": cases_kv,
    "crypto_tls": cases_crypto_tls,
    "h2_hpack_ws": cases_h2_hpack_ws,
    "png_gzip_tar": cases_png_gzip_tar,
    "parsers": cases_parsers,
    "serde_containers": cases_serde_containers,
}


def classify_run(
    backend: str,
    rc: int,
    out: str,
    err: str,
    timed_out: bool,
    elapsed_s: float,
    expected_sev: str,
) -> BackendResult:
    if timed_out:
        return BackendResult(
            backend=backend,
            status="HANG",
            severity="P0_HANG_DEADLOCK",
            detail=f"timed out after {elapsed_s:.2f}s (deadlock/infinite loop)",
            elapsed_s=elapsed_s,
        )
    text = (out or "").strip()
    etext = (err or "").strip()
    if rc != 0:
        sig = f"SIG{-rc}" if rc < 0 else (f"rc={rc} (SIG{rc - 128})" if rc > 128 else f"rc={rc}")
        msg = etext.splitlines()[0] if etext else (text.splitlines()[0] if text else sig)
        sev = "P0_SOUNDNESS" if expected_sev == "P0_SOUNDNESS" else "P0_CRASH_OOM"
        return BackendResult(
            backend=backend,
            status="CRASH",
            severity=sev,
            detail=f"{sig}: {msg[:140]}",
            elapsed_s=elapsed_s,
        )
    if text == "OK":
        return BackendResult(backend=backend, status="PASS", elapsed_s=elapsed_s)
    if "BUG:" in text:
        return BackendResult(
            backend=backend,
            status="BUG",
            severity=expected_sev,
            detail=text[:180],
            elapsed_s=elapsed_s,
        )
    return BackendResult(
        backend=backend,
        status="BUG",
        severity=expected_sev,
        detail=f"unexpected output: {text[:140]!r}",
        elapsed_s=elapsed_s,
    )


def run_case(
    case: TortureCase,
    workdir: Path,
    selfhost: str,
    stage0: str,
    backends: List[str],
    default_timeout: float,
    repo_root: str,
) -> CaseReport:
    report = CaseReport(group=case.group, name=case.name)
    src = workdir / f"{case.name}.qq"
    src.write_text(case.code)
    timeout_s = min(case.timeout_s, default_timeout)

    for be in backends:
        if be == "interp" and (not case.single_threaded or case.skip_interp):
            continue
        t0 = time.monotonic()
        if be == "aarch64":
            bin_path = workdir / f"{case.name}.a64"
            rc, out, err, to = run_cmd(
                [selfhost, "build", "-t", "aarch64", "-o", str(bin_path), str(src)],
                timeout_s=max(15.0, timeout_s),
                cwd=repo_root,
            )
            if to or rc != 0:
                msg = (err or out).strip().splitlines()[0] if (err or out).strip() else f"rc={rc}"
                report.results.append(BackendResult("aarch64", "BUILD_FAIL", "P1_PARITY", msg[:140], time.monotonic() - t0))
                continue
            t1 = time.monotonic()
            rc, out, err, to = run_cmd([str(bin_path)], timeout_s=timeout_s, cwd=repo_root)
            report.results.append(classify_run("aarch64", rc, out, err, to, time.monotonic() - t1, case.expected_severity))

        elif be == "c11":
            bin_path = workdir / f"{case.name}.c11"
            rc, out, err, to = run_cmd(
                [stage0, "build", "-t", "native", "-o", str(bin_path), str(src)],
                timeout_s=max(20.0, timeout_s),
                cwd=repo_root,
            )
            if to or rc != 0:
                msg = (err or out).strip().splitlines()[0] if (err or out).strip() else f"rc={rc}"
                report.results.append(BackendResult("c11", "BUILD_FAIL", "P1_PARITY", msg[:140], time.monotonic() - t0))
                continue
            t1 = time.monotonic()
            rc, out, err, to = run_cmd([str(bin_path)], timeout_s=timeout_s, cwd=repo_root)
            report.results.append(classify_run("c11", rc, out, err, to, time.monotonic() - t1, case.expected_severity))

        elif be == "interp":
            t1 = time.monotonic()
            rc, out, err, to = run_cmd(
                [stage0, "run", "-t", "interp", str(src)],
                timeout_s=timeout_s,
                cwd=repo_root,
            )
            report.results.append(classify_run("interp", rc, out, err, to, time.monotonic() - t1, case.expected_severity))

    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Adversarial Stdlib Torture Auditor for qq")
    ap.add_argument("--selfhost", default="./bin/qq", help="Path to selfhost qq binary (aarch64)")
    ap.add_argument("--qq", default="./target/release/qq", help="Path to Stage 0 qq binary (c11/interp)")
    ap.add_argument(
        "--group",
        default="all",
        choices=["all"] + list(ALL_GROUPS.keys()),
        help="Stdlib group to torture-test",
    )
    ap.add_argument(
        "--backends",
        default="aarch64,c11,interp",
        help="Comma-separated backends to run (aarch64,c11,interp)",
    )
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-test timeout in seconds")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON results")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print PASS cases too")
    args = ap.parse_args()

    repo_root = str(Path(__file__).resolve().parent.parent)
    selfhost = str((Path(repo_root) / args.selfhost).resolve())
    stage0 = str((Path(repo_root) / args.qq).resolve())
    backends = [b.strip() for b in args.backends.split(",") if b.strip()]

    cases: List[TortureCase] = []
    if args.group == "all":
        for fn in ALL_GROUPS.values():
            cases.extend(fn())
    else:
        cases.extend(ALL_GROUPS[args.group]())

    t_start = time.monotonic()
    reports: List[CaseReport] = []
    with tempfile.TemporaryDirectory(prefix="qq_torture_") as td:
        workdir = Path(td)
        for c in cases:
            reports.append(run_case(c, workdir, selfhost, stage0, backends, args.timeout, repo_root))

    elapsed = time.monotonic() - t_start
    total_runs = sum(len(r.results) for r in reports)
    pass_runs = sum(1 for r in reports for b in r.results if b.status == "PASS")
    findings = [(r, b) for r in reports for b in r.results if b.status != "PASS"]
    unique_bug_cases = sorted({(r.group, r.name) for r, _ in findings})

    print(f"=== qq Adversarial Stdlib Torture ({len(cases)} cases, {total_runs} runs, {elapsed:.2f}s) ===")
    print(f"Compilers : aarch64={selfhost}")
    print(f"            c11/interp={stage0}")
    print(f"Results   : {pass_runs}/{total_runs} backend runs PASS | {len(unique_bug_cases)}/{len(cases)} cases surfaced bugs ({len(findings)} backend hits)")
    print()

    if args.verbose:
        print("| Group | Case | Backend | Status | Time | Detail |")
        print("|---|---|---|---|---|---|")
        for r in reports:
            for b in r.results:
                print(f"| `{r.group}` | `{r.name}` | `{b.backend}` | `{b.status}` | {b.elapsed_s:.2f}s | {b.detail} |")
        print()

    if findings:
        sev_order = {"P0_SOUNDNESS": 0, "P0_HANG_DEADLOCK": 1, "P0_CRASH_OOM": 2, "P1_CRYPTO_WIRE": 3, "P1_CORRUPTION": 4, "P1_PARITY": 5}
        findings.sort(key=lambda x: (sev_order.get(x[1].severity, 9), x[0].group, x[0].name, x[1].backend))
        print("| Severity | Group | Case | Backend | Status | Summary |")
        print("|---|---|---|---|---|---|")
        for r, b in findings:
            print(f"| `{b.severity}` | `{r.group}` | `{r.name}` | `{b.backend}` | `{b.status}` | {b.detail} |")
    else:
        print("All torture cases passed across all backends!")

    if args.json_out:
        payload = {
            "elapsed_s": elapsed,
            "cases": len(cases),
            "runs": total_runs,
            "pass_runs": pass_runs,
            "findings": [
                {
                    "severity": b.severity,
                    "group": r.group,
                    "name": r.name,
                    "backend": b.backend,
                    "status": b.status,
                    "detail": b.detail,
                    "elapsed_s": b.elapsed_s,
                }
                for r, b in findings
            ],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2))

    for p in ("/tmp/qq_torture_kv_trunc_base.wal", "/tmp/qq_torture_kv_trunc_sub.wal",
              "/tmp/qq_torture_kv_flip_base.wal", "/tmp/qq_torture_kv_flip_sub.wal",
              "/tmp/qq_torture_kv_edge.wal"):
        try:
            os.unlink(p)
        except OSError:
            pass

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
