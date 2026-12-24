#!/usr/bin/env python3
"""Adversarial Stdlib Torture Auditor for qq (`bench/torture_stdlib.py`).

Systematically torture-tests high-risk stdlib modules (sync, par, kv, tls13,
tls, x25519, ed25519, pq, aead, h2, hpack, ws, png, gzip, gzip_enc, tar, zip, json,
json_ext, html, regex, toml, url, path, serde, map, vec, str) under strict
per-test timeouts on direct native targets, C11 and the interpreter.

All temporary build artifacts live inside `tempfile.TemporaryDirectory()` and
are removed automatically on exit.
"""

from __future__ import annotations

import argparse
import io
import json
import math
import os
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple

from direct_host import direct_runner
from torture_output import run_cmd

ROOT = Path(__file__).resolve().parent.parent
DIRECT = ("aarch64", "x86_64-linux", "aarch64-linux", "riscv64-linux")


@dataclass
class TortureCase:
    group: str
    name: str
    code: str
    single_threaded: bool = True
    timeout_s: float = 10.0
    expected_severity: str = "P1_CORRUPTION"
    skip_interp: bool = False  # True for heavy loops that are slow in interp
    wave: int = 1
    args: Tuple[str, ...] = ()

    def source(self, sandbox: Path) -> str:
        path = str(sandbox).replace("\\", "\\\\").replace('"', '\\"')
        return self.code.replace("{SANDBOX_DIR}", path.replace("\n", "\\n").replace("\r", "\\r"))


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
 base = "{SANDBOX_DIR}.base.wal"
 tmp  = "{SANDBOX_DIR}.sub.wal"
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
 base = "{SANDBOX_DIR}.base.wal"
 tmp  = "{SANDBOX_DIR}.sub.wal"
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
 p = "{SANDBOX_DIR}.edge.wal"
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
# Group 5: std/png.qq, std/gzip.qq, std/gzip_enc.qq, std/tar.qq, std/zip.qq
# =============================================================================

def cases_png_gzip_tar() -> List[TortureCase]:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", allowZip64=False) as archive:
        archive.comment = b"zip32"
        archive.writestr(zipfile.ZipInfo("d/"), b"")
        archive.writestr(zipfile.ZipInfo("d/raw"), bytes(range(256)))
        archive.writestr(zipfile.ZipInfo("雪"), b"QQ" * 512, zipfile.ZIP_DEFLATED)
    fixture = "".join(f"\\x{v:02x}" for v in buf.getvalue())
    return [
        TortureCase(
            group="png_gzip_tar",
            name="zip_python_interop",
            wave=3,
            code="""import std/zip
import std/str

main() uses alloc io:
 raw = "{FIXTURE}"
 a = zip.parse_str(raw, 3, 1280) !_: { puts("BUG:read"); return }
 if a.len() != 3 || !a.entries[0].is_dir || a.entry_name(0) != "d" { puts("BUG:dir"); return }
 data = a.entry_data(1)
 if a.entry_name(1) != "d/raw" || data.len != 256 { puts("BUG:store"); return }
 for i..256: if data[i] != i as byte { puts("BUG:bytes"); return }
 body = str.repeat("QQ", 512)
 if a.entry_name(2) != "雪" || a.entry_data(2) != body.as_str() { puts("BUG:deflate"); return }
 _ = zip.parse_str(raw, 3, 1279) !limit: { puts("OK"); return } !_: return
 puts("BUG:limit")
""".replace("{FIXTURE}", fixture),
        ),
        TortureCase(
            group="png_gzip_tar",
            name="gzip_deflate_bomb_malformed_and_trailing",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/gzip
import std/gzip_enc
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
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str()); return

 // 5) Drain a block with one pending bit, then finish its single-byte tail.
 use enc = gzip_enc.encoder(); use dst = str.buf_new()
 enc.write(big.as_str()[..65534], &dst); enc.write("\\xa0Z", &dst)
 if dst.len <= 10 { puts("BUG:gzip_no_drain"); return }
 out.push(dst.as_str()); dst.clear(); enc.finish(&dst); out.push(dst.as_str())
 use decoded = gzip.decompress_str(out.as_str(), 65536) !_: { puts("BUG:gzip_stream"); return }
 if decoded.len != 65536 || decoded.as_str()[..65534] != big.as_str()[..65534] || decoded.as_str()[65534..] != "\\xa0Z":
  puts("BUG:gzip_stream_content"); return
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
Probe.close() uses state:
 g_drops++

main() uses alloc io state:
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
ZstProbe.close() uses state:
 g_zst_drops++

main() uses alloc io state:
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


# =============================================================================
# Wave 2 — Group 8: std/http, std/http_wire, std/net, std/tls_net, std/async, std/cookies, std/multipart, std/iter
# =============================================================================

def _upload_case() -> TortureCase:
    def literal(data: bytes) -> str:
        return '"' + ''.join(f"\\x{c:02x}" for c in data) + '"'

    # Cookie-octet ranges and a quoted 70-byte MIME boundary.
    value = bytes(c for lo, hi in [(33, 34), (35, 44), (45, 59), (60, 92), (93, 127)] for c in range(lo, hi))
    boundary = b'a:' + b'q' * 68
    data = bytes(range(256)) * 2 + b'\r\n--' + boundary + b'X\r\n'
    body = (b'--' + boundary + b'\r\nContent-Disposition: form-data; name=f; filename="a;\\"b"\r\n\r\n'
            + data + b'\r\n--' + boundary + b'--')
    # Split CRLF, quoted pairs and delimiters without changing the decoded bytes.
    cuts = sorted({0, 1, 71, 511, 512, 513, len(body), *(i+1 for i, c in enumerate(body) if c in b'\r\\')})
    wire = (b'POST /upload HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n'
            b'Cookie: ID=x; id="' + value + b'"\r\nContent-Type: multipart/form-data; boundary="' + boundary + b'"\r\n\r\n')
    for lo, hi in zip(cuts, cuts[1:]):
        wire += b'%x\r\n' % (hi-lo) + body[lo:hi] + b'\r\n'
    frames = ','.join(literal(data[i:i+257]) for i in range(0, len(data), 257))
    return TortureCase(
        group="http_net", name="chunked_form_cookie_w2", wave=2,
        code=r"""import std/http
import std/cookies
import std/multipart
import std/iter
import std/str

upload() str!badhttp|limit|badcookie|duplicate|badmultipart uses alloc:
 raw = str.buf_new(); raw.push({WIRE})
 use rq = http.parse_req_buf(raw, {LIMIT})?
 h = rq.header("cookie") else return "BUG:header"
 if (cookies.get(h, "id")? ?? "") != {VALUE}: return "BUG:cookie"
 form = multipart.reader(rq.body(), rq.header("content-type"))?
 p = form.next()? else return "BUG:missing"
 if p.name != "f" || (p.filename ?? "") != "a;\\\"b": return "BUG:part"
 chunks = iter.chunks(p.data, 257)
 for expected in [{FRAMES}]:
  if (chunks.next() ?? "") != expected: return "BUG:frame"
 if chunks.next() != none || form.next()? != none: return "BUG:extra"
 "OK"

main() uses alloc io: puts(upload() catch "BUG:parse")
""".replace("{WIRE}", literal(wire + b'0\r\n\r\n')).replace("{LIMIT}", str(len(body)))
   .replace("{VALUE}", literal(value)).replace("{FRAMES}", frames),
    )


def cases_http_net() -> List[TortureCase]:
    return [
        _upload_case(),
        TortureCase(
            group="http_net",
            name="http_smuggling_chunked_crlf_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P0_SECURITY",
            code="""import std/http
import std/http_wire
import std/str

try_resp(s str, lim uint) bool uses alloc:
 b = str.buf_new(); b.push(s)
 r = http.parse_resp_buf(b, lim) !_: return false
 r.close()
 true

try_req(s str, lim uint) bool uses alloc:
 b = str.buf_new(); b.push(s)
 r = http.parse_req_buf(b, lim) !_: return false
 r.close()
 true

try_client_req(method, host str, port uint, path, eh, body str) uint uses alloc io net:
 r = http.request(method, host, port, path, eh, body, 64) !badhttp: return 1 !_: return 2
 r.close()
 0

main() uses alloc io net:
 use out = str.buf_new()

 // 1) Smuggling: duplicate Content-Length (matching & conflicting), CL + TE (both orders),
 //    negative/overflow/non-decimal CL, malformed/overflow/negative chunk sizes,
 //    missing CRLF after chunk, trailing garbage, obs-fold, whitespace before colon,
 //    bare LF, empty input, HTTP/1.0 + TE:chunked, bad chunk extensions.
 bad_resps = [
  "",
  "HTTP/1.1 200 OK\\n\\n",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 1\\r\\nContent-Length: 1\\r\\n\\r\\na",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 1\\r\\nContent-Length: 2\\r\\n\\r\\na",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\nContent-Length: 0\\r\\n\\r\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nContent-Length: -1\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nContent-Length: +1\\r\\n\\r\\na",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 18446744073709551616\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 1a\\r\\n\\r\\na",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 1, 1\\r\\n\\r\\na",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n-1\\r\\na\\r\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n+1\\r\\na\\r\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n10000000000000000\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n1\\r\\na0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n1\\r\\na\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0;x=\\"open\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n5 extra\\r\\nhello\\r\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\nSMUGGLED",
  "HTTP/1.1 200 OK\\r\\nX-Fold: a\\r\\n cont\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nBad : 1\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\n: emptyname\\r\\n\\r\\n",
  "HTTP/1.0 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nX-Nul: a\\x00b\\r\\n\\r\\n",
  "HTTP/1.1 200 OK\\r\\nContent-Length: 5\\r\\n\\r\\nhi"
 ]
 for br in bad_resps:
  if try_resp(br, 4096): out.push("http_accepted_bad_resp;")

 bad_reqs = [
  "",
  "GET / HTTP/1.1\\r\\n\\r\\n",
  "GET / HTTP/1.1\\r\\nHost: a\\r\\nHost: b\\r\\n\\r\\n",
  "POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 1\\r\\nContent-Length: 1\\r\\n\\r\\na",
  "POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 1\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\n",
  "POST / HTTP/1.0\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\n",
  "GET /a\\r\\nEvil: 1 HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n",
  "GET / HTTP/1.1\\nHost: a\\n\\n",
  "G ET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n"
 ]
 for bq in bad_reqs:
  if try_req(bq, 4096): out.push("http_accepted_bad_req;")

 // 2) Huge unterminated header > 64 KiB must fail cleanly
 use huge_hdr = str.buf_with_cap(70000)
 huge_hdr.push("HTTP/1.1 200 OK\\r\\nX-Big: ")
 for _..66000: huge_hdr.push_byte('a')
 huge_hdr.push("\\r\\n\\r\\n")
 if try_resp(huge_hdr.as_str(), 4096): out.push("http_accepted_66k_hdr;")

 // 3) Large chunked body (compaction overlap > chunk header size: 512B + 300B)
 use big_body = str.repeat("0123456789abcdef", 32)
 ch_wire = str.buf_new()
 ch_wire.push("HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n200;ext=\\"a\\\\\\"b\\"\\r\\n")
 ch_wire.push(big_body.as_str())
 ch_wire.push("\\r\\n10\\r\\n0123456789abcdef\\r\\n0\\r\\nX-Trail: ok\\r\\n\\r\\n")
 cr = http.parse_resp_buf(ch_wire, 4096) !_: { out.push("http_chunk_512_fail;"); http.Resp{} }
 if cr.status == 200:
  if cr.body().len != 528 || !str.starts_with(cr.body(), big_body.as_str()) || !str.ends_with(cr.body(), "0123456789abcdef"):
   out.push("http_chunk_512_corrupt;")
 cr.close()

 // 4) HTTP/1.0 close-delimited body (no CL, no TE)
 b10 = str.buf_new(); b10.push("HTTP/1.0 200 OK\\r\\n\\r\\nclose-body")
 r10 = http.parse_resp_buf(b10, 64) !_: { out.push("http10_close_fail;"); http.Resp{} }
 if r10.status == 200 && r10.body() != "close-body": out.push("http10_close_body;")
 r10.close()

 // 5) Outbound header/method/path/host CRLF & NUL injection must fail badhttp before any socket I/O
 if try_client_req("GET", "127.0.0.1", 80, "/\\r\\nEvil: 1", "", "") != 1: out.push("http_req_path_crlf;")
 if try_client_req("GET\\r\\nX: 1", "127.0.0.1", 80, "/", "", "") != 1: out.push("http_req_method_crlf;")
 if try_client_req("GET", "evil\\r\\nX: 1", 80, "/", "", "") != 1: out.push("http_req_host_crlf;")
 if try_client_req("GET", "127.0.0.1", 80, "/", "X-A: 1\\r\\nEvil: 2\\nBad: 3", "") != 1: out.push("http_req_hdr_lf;")
 if try_client_req("GET", "127.0.0.1", 80, "/", "X-A: a\\x00b\\r\\n", "") != 1: out.push("http_req_hdr_nul;")
 if try_client_req("GET", "127.0.0.1", 0, "/", "", "") != 1: out.push("http_req_port0;")
 if try_client_req("GET", "127.0.0.1", 65536, "/", "", "") != 1: out.push("http_req_port65536;")

 // 6) Direct http_wire adversarial checks
 if http_wire.decimal("") != none || http_wire.decimal("18446744073709551616") != none || http_wire.decimal("-0") != none:
  out.push("wire_decimal;")
 if http_wire.chunk_size("10000000000000000", 0, 17) != none || http_wire.chunk_size("5", 0, 2) != none:
  out.push("wire_chunk_size;")
 if http_wire.token("ok", 0, 3) != none || http_wire.value_end("a\\nb", 0, 3) != none:
  out.push("wire_token_val;")
 bad_flag = false
 if http_wire.crlf("abc\\ndef", 0, 7, &bad_flag) != none || !bad_flag: out.push("wire_crlf_lf;")
 bad_flag = false
 if http_wire.crlf("abc\\rX", 0, 5, &bad_flag) != none || !bad_flag: out.push("wire_crlf_crx;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="http_net",
            name="net_tls_net_adversarial_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/net
import std/tls_net
import std/tls13
import std/ed25519
import std/str

bad_listen(h str, p uint) bool uses io net:
 l = net.listen(h, p) !net: return true
 l.close()
 false

bad_conn(h str, p uint) bool uses io net:
 c = net.connect(h, p) !net: return true
 c.close()
 false

main() uses alloc io mem net:
 use out = str.buf_new()
 // 1) net argument validation & closed-handle safety
 if !bad_listen("127.0.0.1\\x00x", 0) || !bad_listen("127.0.0.1", 65536): out.push("net_bad_listen;")
 if !bad_conn("", 80) || !bad_conn("127.0.0.1\\x00x", 80) || !bad_conn("127.0.0.1", 0) || !bad_conn("127.0.0.1", 65536):
  out.push("net_bad_conn;")
 sc = net.TcpStream{fd=-1}; lc = net.TcpListener{fd=-1}
 if sc.poll_read(0): out.push("net_closed_poll;")
 buf byte[8]
 r_ok = true; _ = sc.read_into(buf[..]) !net { r_ok = false; 0 }
 if r_ok: out.push("net_closed_read;")
 w_ok = true; _ = sc.write_str("hi") !net { w_ok = false; 0 }
 if w_ok: out.push("net_closed_write;")
 a_ok = true; _a = lc.accept() !net { a_ok = false; net.TcpStream{fd=-1} }
 if a_ok: out.push("net_closed_accept;")
 use pl = net.poller()
 if (pl.wait(0) !_: 99) != 0 || pl.revents(0) != 0 || pl.revents(999) != 0: out.push("net_empty_poller;")

 // 2) tls_net cert_verify_input badlen & closed TlsStream
 h31 byte[31]; cv_out byte[130]
 cvi_ok = true; tls_net.cert_verify_input(h31[..] as str, cv_out[..]) !badlen: cvi_ok = false
 if cvi_ok: out.push("tls_net_cvi_short;")
 use cts = tls_net.TlsStream{conn=net.TcpStream{fd=-1} closed=true}
 tw_ok = true; cts.write_all("x") catch { closed: tw_ok = false _: {} }
 use rb = str.buf_new()
 tr_ok = true; _ = cts.read_record(&rb) catch { closed: { tr_ok = false; 0 } _: 0 }
 if tw_ok || tr_ok: out.push("tls_net_closed_ops;")

 // 3) Real loopback PQ TLS 1.3 auth + wrong pinned key + downgrade rejection
 use ln = net.listen("127.0.0.1", 0) !_: { puts("BUG:listen"); return }
 port = ln.port() !_: { puts("BUG:port"); return }
 seed byte[32]; pk byte[32]
 ed25519.keygen(seed[..], pk[..]) !_: { puts("BUG:keygen"); return }

 c1 = net.connect("127.0.0.1", port) !_: { puts("BUG:c1"); return }
 s1 = ln.accept() !_: { c1.close(); puts("BUG:s1"); return }
 use ch1 = tls_net.client_start(&c1, "pq.local", tls13.GROUP_X25519_MLKEM768) !_: { c1.close(); s1.close(); puts("BUG:ch1"); return }
 use sh1 = tls_net.server_start(&s1, seed[..] as str, pk[..] as str, tls13.GROUP_X25519_MLKEM768) !_: { c1.close(); s1.close(); puts("BUG:sh1"); return }
 cli1 = tls_net.client_finish(c1, &ch1, pk[..] as str) !_: { s1.close(); puts("BUG:cf1"); return }
 srv1 = tls_net.server_finish(s1, &sh1) !_: { puts("BUG:sf1"); return }
 cli1.write_all("pq-hello") !_: { out.push("tls_net_write;") }
 rb.clear()
 rn = srv1.read_record(&rb) !_: 0
 if rn != 8 || rb.as_str() != "pq-hello": out.push("tls_net_echo;")
 srv1.shutdown()
 if (cli1.read_record(&rb) !_: 99) != 0 || !cli1.peer_eof: out.push("tls_net_eof;")
 cli1.shutdown()

 // Wrong pinned pubkey must fail badcert
 bad_pk byte[32]; for i..32: bad_pk[i] = pk[i]
 bad_pk[0] ^= 1
 c2 = net.connect("127.0.0.1", port) !_: return
 s2 = ln.accept() !_: { c2.close(); return }
 use ch2 = tls_net.client_start(&c2, "bad.local", tls13.GROUP_X25519) !_: { c2.close(); s2.close(); return }
 use _sh2 = tls_net.server_start(&s2, seed[..] as str, pk[..] as str, tls13.GROUP_X25519) !_: { c2.close(); s2.close(); return }
 rej = false
 use _t2 = tls_net.client_finish(c2, &ch2, bad_pk[..] as str) catch {
  badcert: { rej = true; tls_net.TlsStream{conn=net.TcpStream{fd=-1} closed=true} }
  _: tls_net.TlsStream{conn=net.TcpStream{fd=-1} closed=true}
 }
 s2.close()
 if !rej: out.push("tls_net_accepted_wrong_pk;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="http_net",
            name="async_reactor_edge_cases_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/async
import std/net
import std/str

struct SpawnCtx:
 rt *async.Runtime
 log_mask *uint
 step uint

child_poll(raw uint) async.Step uses mem:
 p = raw as *uint
 *p = (*p) * 10 + 2
 async.done()

parent_poll(raw uint) async.Step uses alloc mem:
 c = raw as *SpawnCtx
 c.step++
 if c.step == 1:
  *(c.log_mask) = (*(c.log_mask)) * 10 + 1
  _ = c.rt.spawn(child_poll, c.log_mask as uint)
  return async.ready()
 *(c.log_mask) = (*(c.log_mask)) * 10 + 3
 async.done()

bad_state_poll(raw uint) async.Step uses mem:
 p = raw as *uint
 *p += 1
 if *p == 1: async.Step{state=99 fd=-1}
 elif *p == 2: async.wait_read(-1)
 else: async.Step{state=async.PENDING_IO fd=0 events=net.POLL_ERR}

timer0_poll(raw uint) async.Step uses io mem:
 p = raw as *uint
 *p += 1
 if *p == 1: async.wait_ns(0)
 else: async.done()

main() uses alloc io mem net sync:
 use out = str.buf_new()
 use rt = async.runtime()
 // 1) Empty poll (zero tasks) must return immediately
 rt.run() !_: { out.push("async_empty_err;") }
 if rt.active_count() != 0: out.push("async_empty_active;")

 // 2) Nested spawn + completion ordering
 log_m = 0
 sctx = SpawnCtx{rt=&rt log_mask=&log_m}
 trust { _ = rt.spawn(parent_poll, (&sctx) as uint) }
 rt.run() !_: { out.push("async_nested_err;") }
 // Turn 1: parent runs (1), spawns child; Turn 2: parent finishes (3), child runs (2) -> 132
 if log_m != 132 || rt.active_count() != 0: out.push("async_order_mismatch;")

 // 3) Invalid states & invalid FDs must cleanly become DONE (no hang/error)
 bh = 0
 trust:
  _ = rt.spawn(bad_state_poll, (&bh) as uint)
  _ = rt.spawn(bad_state_poll, (&bh) as uint)
  _ = rt.spawn(bad_state_poll, (&bh) as uint)
 rt.run() !_: { out.push("async_bad_state_err;") }
 if bh != 3 || rt.active_count() != 0: out.push("async_bad_state_cnt;")

 // 4) Cancel OOB / already-done + wait_ns(0) + wait_ns(UMAX) saturation
 rt.cancel(0); rt.cancel(99999)
 th = 0
 trust { _ = rt.spawn(timer0_poll, (&th) as uint) }
 rt.run() !_: { out.push("async_timer0_err;") }
 if th != 2: out.push("async_timer0_hits;")
 sat = async.wait_ns(0xffff_ffff_ffff_ffff)
 if sat.state != async.PENDING_TIMER || sat.wake_ns != 0xffff_ffff_ffff_ffff: out.push("async_wait_sat;")

 // 5) Waker closed-fd safety + wake/drain loop
 use wc = async.Waker{rx=net.TcpStream{fd=-1} tx=net.TcpStream{fd=-1}}
 if wc.wake(): out.push("async_closed_waker_ok;")
 wc.drain()
 use w = async.waker() !_: { out.push("async_waker_new;"); async.Waker{rx=net.TcpStream{fd=-1} tx=net.TcpStream{fd=-1}} }
 if w.fd() >= 0:
  for _..10: _ = w.wake()
  w.drain()

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Wave 2 — Group 9: Text Formats (url, html, json/json_ext, toml, csv, regex_ext)
# =============================================================================

def cases_text_formats_w2() -> List[TortureCase]:
    return [
        TortureCase(
            group="text_formats_w2",
            name="url_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P0_SECURITY",
            code="""import std/url
import std/str

try_parse(s str) bool:
 _ = url.parse(s) !_: return false
 true

try_dec(s str) bool uses alloc:
 b = url.decode(s) !_: return false
 b.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Invalid % sequences, CRLF/NUL injection, missing ], userinfo confusion,
 //    port 0/65536/overflow, empty scheme, ://, backslash
 bads = [
  "", "://", "://host", "ftp://host/", "http://", "https://", "http:///path",
  "http://user:pass@host/", "http://@host/", "http://a@b@c/",
  "http://ex/%", "http://ex/%A", "http://ex/%GG", "http://ex/%00",
  "http://ex/?q=%", "http://ex/?q=%00", "http://ex/#%GG",
  "http://ex\\r\\nEvil: 1/", "http://ex/a\\r\\nb", "http://ex/?a=1\\n", "http://ex/a\\x00b",
  "http://[::1:8080/", "http://[]/", "http://[:::]", "http://[1::2::3]/",
  "http://[::ffff:01.2.3.4]/", "http://[12345::1]/", "http://[::1]junk/",
  "http://ex:0/", "http://ex:000000/", "http://ex:65536/", "http://ex:99999999999999999999/",
  "http://ex:ab/", "http://ex:00065536/"
 ]
 for b in bads:
  if try_parse(b): out.push("url_accepted_bad;")

 // 2) Valid boundaries: IPv6, empty/zero-padded ports, port 1 & 65535, # before ?, ? before #, empty query
 u0 = url.parse("http://ex:/") !_: { out.push("url_empty_port_fail;"); url.Url{} }
 if u0.host != "ex" || u0.port != 80: out.push("url_empty_port_fields;")
 uz = url.parse("http://ex:000080/") !_: { out.push("url_padded_port_fail;"); url.Url{} }
 if uz.host != "ex" || uz.port != 80: out.push("url_padded_port_fields;")
 u1 = url.parse("http://[::1]:8080/a?b=1#c") !_: { out.push("url_ipv6_fail;"); url.Url{} }
 if u1.host != "::1" || u1.port != 8080 || u1.path != "/a" || u1.query != "b=1": out.push("url_ipv6_fields;")
 u2 = url.parse("https://ex.com:65535#frag?notq") !_: { out.push("url_65535_fail;"); url.Url{} }
 if u2.port != 65535 || u2.path != "/" || u2.query != "": out.push("url_frag_before_q;")
 u3 = url.parse("http://ex.com:1/?a=1#b?c=2") !_: { out.push("url_p1_fail;"); url.Url{} }
 if u3.port != 1 || u3.query != "a=1": out.push("url_q_before_frag;")

 // 3) Percent decode errors & full 256-byte roundtrip
 for bd in ["%", "%A", "%GG", "abc%2", "abc%2g"]:
  if try_dec(bd): out.push("url_dec_accepted_bad;")
 all byte[256]; for i..256: all[i] = i as byte
 use enc = url.encode(all[..] as str)
 use dec = url.decode(enc.as_str()) !_: { out.push("url_rt_dec_fail;"); str.buf_new() }
 if dec.as_str() != (all[..] as str): out.push("url_256_rt_mismatch;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="html_adversarial_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/html
import std/str

main() uses alloc io:
 use out = str.buf_new()
 use scr = str.buf_new()

 // 1) Unterminated tags/attrs/comments, bogus comments, script/style/title raw text, NUL bytes
 cases = [
  "", "<", "<div", "<a href=\\"abc", "<a href='abc", "<!--", "<!-- a --",
  "<!foo>", "<!>", "<!-->", "<!--->", "<?xml version=\\"1.0\\"?>",
  "<script><div></scriptx></script><p>ok</p>",
  "<style><div></stylex></style><p>ok</p>",
  "<div\\x00a=1>hi\\x00there</div>",
  "</>"
 ]
 for s in cases:
  pg = html.parse(s); pos = 0; steps = 0
  while pg.next(&pos, &scr) as t:
   steps++
   _ = t.attr("href")
   if steps > 64 { out.push("html_excess_steps;"); break }
  if pos != s.len: out.push("html_did_not_reach_eof;")

 // 2) Malformed/huge/overflow/zero/surrogate entities
 ent_in = "&#99999999999999999;&#xFFFFFFFF;&#0;&#xD800;&#xDFFF;&#x110000;&nonexistent;&amp;&amp&&&#;&#x;&#12g;"
 dec = html.decode(ent_in, &scr)
 if !str.is_utf8(dec): out.push("html_ent_bad_utf8;")
 if !str.contains(dec, "&nonexistent;"): out.push("html_ent_lost_unknown;")

 // 3) Adversarial 8KB quadratic-blowup probes MUST each complete in < 100ms!
 use b_lt = str.repeat("<", 8192)
 use b_open = str.repeat("<a ", 2730)
 use b_cmt = str.repeat("<!--", 2048)
 use b_amp = str.repeat("&", 8192)
 use b_ent = str.repeat("&#", 4096)
 use b_attr = str.buf_with_cap(8300)
 b_attr.push("<div ")
 for _..2000: b_attr.push("a=1 ")
 b_attr.push(">")

 t0 = clock_ns()
 for adv in [b_lt.as_str(), b_open.as_str(), b_cmt.as_str(), b_amp.as_str(), b_ent.as_str(), b_attr.as_str()]:
  pg = html.parse(adv); pos = 0; scr.clear()
  while pg.next(&pos, &scr) as t:
   use it = html.attrs()
   while t.next_attr(&it) as _a: _ = 0
  _ = html.decode(adv, &scr)
 elapsed_ms = (clock_ns() - t0) / 1_000_000
 if elapsed_ms > 100:
  out.push("html_quadratic_slow_ms="); out.push_u64(elapsed_ms); out.push(";")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="json_ext_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/json
import std/json_ext as jx
import std/math
import std/str

main() uses alloc io:
 use out = str.buf_new()
 // 1) Deep nesting (500 arrays & 500 objects) -> clean false, zero stack overflow
 use da = str.buf_with_cap(1004)
 for _..500: da.push_byte('[')
 for _..500: da.push_byte(']')
 if json.validate(da.as_str()): out.push("json_500_arr;")
 use do_ = str.buf_with_cap(3010)
 for _..500: do_.push("{\\"a\\":")
 do_.push("1")
 for _..500: do_.push_byte('}')
 if json.validate(do_.as_str()): out.push("json_500_obj;")

 // 2) Trailing garbage, leading zeros, unescaped controls, invalid UTF-8, lone surrogates, truncated escapes, empty
 bads = [
  "", "   ", "123abc", "{}{}", "[1] 2", "true false",
  "01", "-01", "00", "+1", ".5", "1.", "1e", "1e+",
  "\\"a\\x00b\\"", "\\"a\\nb\\"", "\\"a\\tb\\"", "\\"\\\\", "\\"\\\\u12\\"",
  "\\"\\\\uD800\\"", "\\"\\\\uDC00\\"", "\\"\\\\uD800\\\\u0041\\"", "\\"\\\\uDFFF\\\\uD800\\"",
  "\\"\\x80\\"", "\\"\\xc0\\xaf\\"", "\\"\\xed\\xa0\\x80\\"", "\\"\\xf4\\x90\\x80\\x80\\""
 ]
 for b in bads:
  if json.validate(b): out.push("json_accepted_bad;")

 // 3) Extreme exponents & NaN/Inf rollback in write_f64 / parse_f64
 if jx.parse_f64_str("1e99999") != none || jx.parse_f64_str("-1e99999") != none: out.push("json_exp_ovf;")
 if v = jx.parse_f64_str("1e-99999"):
  if v != 0.0: out.push("json_exp_unf;")
 else: out.push("json_exp_unf_none;")
 use fb = str.buf_new(); fb.push("[")
 if json.push_f64(&fb, math.nan()) || json.push_f64(&fb, math.inf()) || json.push_f64(&fb, -math.inf()):
  out.push("json_pushed_nonfinite;")
 if fb.as_str() != "[": out.push("json_nonfinite_mutated_buf;")

 // 4) Escape roundtrip for all bytes 0..128 + UTF-8 multi-byte
 all128 byte[128]; for i..128: all128[i] = i as byte
 use enc = str.buf_new(); json.push_str(&enc, all128[..] as str)
 if !json.validate(enc.as_str()): out.push("json_esc128_invalid;")
 p = json.parser(enc.as_str()); use dec = str.buf_new()
 if !p.parse_str(&dec) || dec.as_str() != (all128[..] as str): out.push("json_esc128_rt;")

 // 5) Duplicate keys deterministic first-match + malformed tail check
 if (json.obj_get("{\\"a\\":1,\\"a\\":2}", "a") ?? "") != "1": out.push("json_dup_key;")
 if json.obj_get("{\\"a\\":1} trailing", "a") != none: out.push("json_obj_trailing;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="toml_csv_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/toml
import std/csv
import std/str
import std/vec

try_toml(s str) bool uses alloc:
 d = toml.parse(s) !_: return false
 d.close()
 true

try_csv(s str, delim byte = ',') bool uses alloc:
 t = csv.parse_all(s, delim) !_: return false
 t.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) TOML adversarial: unterminated basic/literal/multiline, dup keys/tables,
 //    invalid numbers, bare CR, NUL bytes, bad comments, deep nesting
 bad_tomls = [
  "k = \\"unterm", "k = 'unterm", "k = \\"\\"\\"multi", "k = '''multi",
  "a = 1\\na = 2\\n", "[a]\\nx=1\\n[a]\\ny=2\\n", "a = { x = 1, x = 2 }",
  "x = 1__2", "x = 0x", "x = 1_", "x = _1", "x = 01", "x = -01", "x = 1.",
  "x = 9223372036854775808", "x = -9223372036854775809",
  "k = 1\\r", "k = 1\\rk2 = 2\\n", "k = \\"a\\x00b\\"", "k = 'a\\x00b'",
  "# comment\\x00\\nk = 1\\n", "# bad\\x7f\\nk = 1\\n"
 ]
 for bt in bad_tomls:
  if try_toml(bt): out.push("toml_accepted_bad;")

 // 1b) TOML RFC 3339 calendar date validation (Feb 29 non-leap, Feb 30, Apr 31)
 if try_toml("d = 2025-02-29\\n") || try_toml("d = 2025-02-30\\n") || try_toml("d = 2025-04-31\\n"):
  out.push("toml_accepted_invalid_calendar_date;")

 // 2) CSV adversarial: unterminated quotes, unescaped quote mid-field, invalid delim,
 //    empty input, single-column empty fields, roundtrip with commas/quotes/newlines/CR
 bad_csvs = [
  "\\"unterm", "a,\\"unterm", "a\\"b", " \\"a\\"", "\\"a\\"b", "\\"a\\"\\rx", "a,b\\"c\\n"
 ]
 for bc in bad_csvs:
  if try_csv(bc): out.push("csv_accepted_bad;")
 if try_csv("a", '"') || try_csv("a", '\\n') || try_csv("a", '\\r'): out.push("csv_bad_delim;")

 use t_empty = csv.parse_all("") !_: { out.push("csv_empty;"); csv.Table{} }
 if t_empty.rows() != 0: out.push("csv_empty_rows;")
 use t_nl = csv.parse_all("\\n") !_: { out.push("csv_nl;"); csv.Table{} }
 if t_nl.rows() != 1 || t_nl.row_len(0) != 1 || t_nl.get(0, 0) != "": out.push("csv_nl_cell;")
 use t_crlf = csv.parse_all("a,b\\r\\nc,d\\r\\n") !_: { out.push("csv_crlf;"); csv.Table{} }
 if t_crlf.rows() != 2 || t_crlf.get(0, 1) != "b" || t_crlf.get(1, 0) != "c": out.push("csv_crlf_cells;")

 // Roundtrip with commas, quotes, newlines, CR, empty, and >64B long field
 use long_f = str.repeat("abc,\\"def\\"\\n", 8)
 use wbuf = str.buf_new()
 csv.write_row(&wbuf, ["plain", "a,b", "c\\"d", "e\\nf", "g\\rh", "", long_f.as_str()])
 csv.write_row(&wbuf, [""])
 use rt = csv.parse_all(wbuf.as_str()) !_: { out.push("csv_rt_fail;"); csv.Table{} }
 if rt.rows() != 2 || rt.row_len(0) != 7 || rt.get(0, 2) != "c\\"d" || rt.get(0, 3) != "e\\nf" || rt.get(0, 4) != "g\\rh" || rt.get(0, 6) != long_f.as_str() || rt.row_len(1) != 1 || rt.get(1, 0) != "":
  out.push("csv_rt_mismatch;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="regex_ext_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/regex_ext as rx
import std/str
import std/vec

main() uses alloc io:
 use out = str.buf_new()
 // 1) escape + glob backtracking killer
 use esc = rx.escape("a+b*(c)?[d]{1,2}^$.|\\\\")
 if esc.as_str() != "a\\\\+b\\\\*\\\\(c\\\\)\\\\?\\\\[d\\\\]\\\\{1,2\\\\}\\\\^\\\\$\\\\.\\\\|\\\\\\\\":
  out.push("rx_escape;")
 use ga = str.repeat("a", 500)
 if rx.glob("*a*a*a*a*a*a*b", ga.as_str()) || !rx.glob("*a*a*", ga.as_str()):
  out.push("rx_glob;")

 // 2) scan_range boundaries: lo=0 (NUL), hi=127 (DEL), and invalid lo>hi or hi>=128
 hay = "zzzzzzzz\\x00zzzzzzz\\x7f"
 if rx.scan_range(hay, 0, 0, 31) != 8: out.push("rx_scan_range_lo0;")
 if rx.scan_range(hay, 9, 127, 127) != 16: out.push("rx_scan_range_hi127;")
 // Guard check on out-of-range lo/hi (>= 128) or inverted lo > hi
 hay2 = "0123456789abcdef"
 if rx.scan_range(hay2, 0, 'z', 'a') != hay2.len: out.push("rx_scan_range_inverted_matched;")
 if rx.scan_range(hay2, 0, 200, 250) != hay2.len: out.push("rx_scan_range_highbyte_underflow;")

 // 3) expand_rep edge cases ($$, $0, $9 OOB, trailing $)
 use rb = str.buf_new()
 slots uint[4] = [1, 4, 2, 3]
 rx.expand_rep(&rb, "abcdef", "$$-$0-$1-$9-$", slots[..])
 if rb.as_str() != "$-bcd-c--$": out.push("rx_expand_rep;")

 // 4) verify_ops & pike_run on empty/invalid ops
 use ops = vec.new<rx.Op>()
 use cls = vec.new<uint>()
 caps uint[2]
 if rx.pike_run(&ops, &cls, "abc", 0, 2, caps[..]): out.push("rx_empty_ops_matched;")
 ops.push(rx.Op{kind=rx.OP_JMP a=99})
 if rx.verify_ops(&ops, 0): out.push("rx_verify_oob_jmp;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Wave 2 — Group 10: std/fs, std/path, std/time, std/os, std/io
# =============================================================================

def cases_fs_path_time() -> List[TortureCase]:
    return [
        TortureCase(
            group="fs_path_time",
            name="os_argument_presence_w2",
            wave=2,
            args=("", "two words", 'quote"slash\\', "λ🚀", "--looks-like-flag", ""),
            code='''import std/os

check(i uint,s str) uses io:
 if value=os.arg_at(i): assert(value==s)
 else: assert(false)

main() uses io:
 expected=["", "two words", "quote\\"slash\\\\", "λ🚀", "--looks-like-flag", ""]
 assert(os.argc()==expected.len+1)
 check(0,arg(0))
 for i,s in expected:
  check(i+1,s)
  assert(arg(i+1)==s&&os.argv(i+1)==s)
 assert(os.arg_at(os.argc())==none&&os.arg_at(0xffff_ffff_ffff_ffff)==none)
 assert(arg(os.argc())==""&&os.argv(os.argc())=="")
 puts("OK")
''',
        ),
        TortureCase(
            group="fs_path_time",
            name="fs_path_os_io_adversarial_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/fs
import std/path
import std/os
import std/io
import std/str

try_fs_open(p str) bool uses io:
 f = fs.open(p) !open: return false
 f.close()
 true

try_fs_excl(p str) bool uses io:
 f = fs.create_excl(p) !open: return false
 f.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) std/path normalization & edge cases
 use n_empty = path.norm(""); use n_root = path.norm("/"); use n_r3 = path.norm("///")
 use n_dot = path.norm("."); use n_dd = path.norm(".."); use n_ab = path.norm("a/../b")
 use n_esc = path.norm("../../etc/passwd"); use n_aesc = path.norm("/../../etc/passwd")
 if n_empty.as_str() != "." || n_root.as_str() != "/" || n_r3.as_str() != "/" || n_dot.as_str() != "." || n_dd.as_str() != ".." || n_ab.as_str() != "b" || n_esc.as_str() != "../../etc/passwd" || n_aesc.as_str() != "/etc/passwd":
  out.push("path_norm_basic;")

 use j_abs = path.join("a/b", "/c/d"); use j_e1 = path.join("", "x"); use j_e2 = path.join("x", "")
 use j3 = path.join3("a", "/b", "c")
 if j_abs.as_str() != "/c/d" || j_e1.as_str() != "x" || j_e2.as_str() != "x" || j3.as_str() != "/b/c":
  out.push("path_join;")

 if path.ext(".gitignore") != "" || path.stem(".gitignore") != ".gitignore": out.push("path_dotfile;")
 if path.ext("a.b.c") != ".c" || path.stem("a.b.c") != "a.b": out.push("path_multi_ext;")
 if path.ext("foo.") != "." || path.stem("foo.") != "foo": out.push("path_trailing_dot;")
 if path.dir("") != "." || path.dir("///") != "/" || path.base("///") != "/" || path.base("") != "": out.push("path_dir_base;")
 if path.is_safe_rel("a\\x00b") || path.is_safe_rel("../../etc/passwd") || path.is_safe_rel("/a"): out.push("path_safe_rel;")

 // 2) std/fs operations strictly inside sandbox dir
 root = "{SANDBOX_DIR}"
 fs.mkdir_all(root) !_: { puts("BUG:mkdir_sandbox"); return }
 use missing = path.join(root, "does_not_exist.txt")
 use sub = path.join(root, "subdir")
 fs.mkdir_all(sub.as_str()) !_: { out.push("fs_mkdir_sub;") }

 // Missing file operations must fail cleanly (never trap!)
 if try_fs_open(missing.as_str()): out.push("fs_open_missing;")
 m_rb = true; _mb = fs.read_buf(missing.as_str()) !_: { m_rb = false; str.buf_new() }
 if m_rb: out.push("fs_read_missing;")
 m_sz = true; _ = fs.size(missing.as_str()) !io { m_sz = false; 0 }
 if m_sz: out.push("fs_size_missing;")
 m_rm = true; fs.remove(missing.as_str()) !io: m_rm = false
 if m_rm: out.push("fs_remove_missing;")

 // Opening/reading/writing a directory as a file must fail cleanly (never trap!)
 d_rb = true; _db = fs.read_buf(sub.as_str()) !_: { d_rb = false; str.buf_new() }
 if d_rb: out.push("fs_read_dir_succeeded;")
 d_wr = true; fs.write_all(sub.as_str(), "x") !_: d_wr = false
 if d_wr: out.push("fs_write_dir_succeeded;")
 d_wa = true; fs.write_atomic(sub.as_str(), "x") !_: d_wa = false
 if d_wa: out.push("fs_write_atomic_dir_succeeded;")

 // 0-byte read/write + atomic overwrite + create_excl collision
 use f0 = path.join(root, "zero.bin")
 fs.write_all(f0.as_str(), "") !_: { out.push("fs_write0;") }
 use r0 = fs.read_buf(f0.as_str()) !_: { out.push("fs_read0;"); str.buf_new() }
 if r0.len != 0: out.push("fs_read0_len;")
 fs.write_atomic(f0.as_str(), "v1") !_: { out.push("fs_atomic1;") }
 fs.write_atomic(f0.as_str(), "v2_longer") !_: { out.push("fs_atomic2;") }
 use r2 = fs.read_buf(f0.as_str()) !_: { out.push("fs_read2;"); str.buf_new() }
 if r2.as_str() != "v2_longer": out.push("fs_atomic_val;")
 if try_fs_excl(f0.as_str()): out.push("fs_excl_overwrote;")

 np = f"{f0.as_str()}\\x00x"
 if fs.exists(np.as_str()): out.push("fs_nul_exists;")
 // A rejected directory target must leave its contents intact.
 dot = f"{root}/."
 refused = false; fs.remove_all(dot.as_str()) !io: refused = true
 if !refused || !fs.is_file(f0.as_str()): out.push("fs_rm_dot;")

 // 3) std/os & std/io guards
 if os.env("") != none || os.env("PATH\\x00x") != none: out.push("os_env_nul;")
 bad_av str[1] = ["/bin/echo\\x00bad"]
 if os.exec(bad_av[..]) != -1 || os.exec(bad_av[..0]) != -1: out.push("os_exec_nul;")
 if io.write_all_fd(-1, "x") || !io.write_all_fd(1, ""): out.push("io_fd_guard;")

 _ = fs.remove_all(root) !_: _ = 0
 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="fs_path_time",
            name="time_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/time
import std/str

try_rfc(s str) bool:
 _ = time.parse_rfc3339(s) !_: return false
 true

try_unix(dt time.DateTime) bool:
 _ = dt.to_unix_sec() !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Leap years: 1900 non-leap, 2000 leap, 2100 non-leap, 2400 leap, 0 leap
 if time.is_leap_year(1900) || !time.is_leap_year(2000) || time.is_leap_year(2100) || !time.is_leap_year(2400) || !time.is_leap_year(0):
  out.push("time_leap;")
 if time.days_in_month(1900, 2) != 28 || time.days_in_month(2000, 2) != 29 || time.days_in_month(2100, 2) != 28 || time.days_in_month(2400, 2) != 29 || time.days_in_month(2024, 0) != 0 || time.days_in_month(2024, 13) != 0:
  out.push("time_days_in_month;")

 // 2) Invalid dates/times & malformed RFC 3339 strings
 bads = [
  "", "not-a-date", "2025-02-29T00:00:00Z", "2024-02-30T00:00:00Z", "2024-04-31T00:00:00Z",
  "1900-02-29T00:00:00Z", "2100-02-29T00:00:00Z",
  "2024-00-01T00:00:00Z", "2024-13-01T00:00:00Z", "2024-01-00T00:00:00Z", "2024-01-32T00:00:00Z",
  "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T23:59:60Z", "2024-01-01T23:59:61Z",
  "2024-01-01T00:00:00+24:00", "2024-01-01T00:00:00-24:00", "2024-01-01T00:00:00+00:00:30",
  "2024-01-01T00:00:00+00:60", "2024-01-01T00:00:00Z\\x00", "2024-01-01T00:00:00.Z"
 ]
 for b in bads:
  if try_rfc(b): out.push("time_accepted_bad_rfc;")

 // 3) Valid extreme offsets (+23:59, -23:59), negative/epoch-0/year-9999, i64::MIN/MAX roundtrip
 use buf = str.buf_new()
 dt_p = time.parse_rfc3339("2000-02-29T23:59:59.999999999+23:59") !_: { out.push("time_p2359;"); time.DateTime{} }
 dt_p.fmt_rfc3339(&buf)
 if buf.as_str() != "2000-02-29T23:59:59.999999999+23:59": out.push("time_p2359_fmt;")
 buf.clear()
 dt_m = time.parse_rfc3339("1969-12-31T00:01:00-23:59") !_: { out.push("time_m2359;"); time.DateTime{} }
 if (dt_m.to_unix_sec() !_: 1) != 0: out.push("time_m2359_unix;")

 imin = (0x8000_0000_0000_0000) as int; imax = (0x7fff_ffff_ffff_ffff) as int
 for ts in [imin, -2208988800, -1, 0, 253402300799, imax]:
  dt = time.from_unix_sec(ts)
  back = dt.to_unix_sec() !_: { out.push("time_unix_rt_err;"); 0 }
  if back != ts: out.push("time_unix_rt_val;")
 if try_unix(time.DateTime{year=300_000_000_000 month=1 day=1}): out.push("time_unix_ovf;")

 // 4) fmt_rfc3339 on malformed/extreme off_sec = i64::MIN must NOT trap on -off_sec!
 bad_dt = time.DateTime{year=2024 month=1 day=1 hour=0 min=0 sec=0 off_sec=imin}
 buf.clear()
 bad_dt.fmt_rfc3339(&buf)
 if buf.len == 0: out.push("time_fmt_imin_off_empty;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Wave 2 — Group 11: Crypto & Encodings (crypto, sha3, sha512, aead, x25519, pq, utf8)
# =============================================================================

def cases_crypto_encodings_w2() -> List[TortureCase]:
    return [
        TortureCase(
            group="crypto_encodings_w2",
            name="crypto_sha_hmac_hkdf_sha3_sha512_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/crypto
import std/sha3
import std/sha512
import std/str

main() uses alloc io mem:
 use out = str.buf_new()
 // 1) SHA-256 empty + block boundaries 55/56/63/64/65/128 + 1-byte streaming parity
 aa byte[128]; for i..128: aa[i] = 'a'
 use h0 = crypto.sha256_hex_buf("")
 if h0.as_str() != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": out.push("sha256_empty;")
 use h55 = crypto.sha256_hex_buf(aa[..55] as str)
 use h56 = crypto.sha256_hex_buf(aa[..56] as str)
 use h63 = crypto.sha256_hex_buf(aa[..63] as str)
 use h64 = crypto.sha256_hex_buf(aa[..64] as str)
 use h65 = crypto.sha256_hex_buf(aa[..65] as str)
 if h55.as_str() != "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318": out.push("sha256_55;")
 if h56.as_str() != "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a": out.push("sha256_56;")
 if h63.as_str() != "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34": out.push("sha256_63;")
 if h64.as_str() != "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb": out.push("sha256_64;")
 if h65.as_str() != "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0": out.push("sha256_65;")
 use h128 = crypto.sha256_hex_buf(aa[..] as str)
 st = crypto.sha256_init()
 trust:
  for i..128: st.update((aa.ptr as uint + i) as const *byte, 1)
  d128 byte[32]; st.finish(d128.ptr)
  hx128 byte[64]; crypto.hex_encode(d128.ptr, 32, hx128.ptr)
  if (hx128[..] as str) != h128.as_str(): out.push("sha256_128_stream;")

 // 2) HMAC-SHA256 & HKDF-SHA256 (0B, max 8160B, >8160B badlen)
 use hm0 = crypto.hmac_sha256_hex_buf("", "")
 if hm0.as_str() != "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad": out.push("hmac_empty;")
 okm byte[8161]
 crypto.hkdf_sha256("a", "", "", okm[..0]) !_: { out.push("hkdf_0;"); }
 crypto.hkdf_sha256("a", "", "", okm[..8160]) !_: { out.push("hkdf_8160;"); }
 hk_ovf = true; crypto.hkdf_sha256("a", "", "", okm[..]) !badlen: hk_ovf = false
 if hk_ovf: out.push("hkdf_8161_accepted;")

 // 3) SHA-512 & SHA-384 & HMAC-SHA512 block boundaries (111/112/127/128/129) + badlen
 a129 byte[129]; for i..129: a129[i] = 'a'
 d64 byte[64]; d48 byte[48]; d64s byte[64]
 sha512.sha512(a129[..112], d64[..]) !_: { out.push("sha512_112;"); }
 st5 = sha512.init()
 for i..112: st5.update(a129[i..i+1])
 st5.finish(d64s[..]) !_: { out.push("sha512_stream;"); }
 for i..64: if d64[i] != d64s[i] { out.push("sha512_parity;"); break }
 sha512.sha384(a129[..0], d48[..]) !_: { out.push("sha384_0;"); }
 s5_bad = true; sha512.sha512(a129[..0], d64[..63]) !badlen: s5_bad = false
 if s5_bad: out.push("sha512_badlen;")
 hm5 byte[64]; k129 byte[129]; for i..129: k129[i] = 'k'
 sha512.hmac_sha512(k129[..], a129[..], hm5[..]) !_: { out.push("hmac512;"); }

 // 4) SHA3-256, SHA3-512, Keccak-256, SHAKE128/256 rate boundaries & bad sponge no-op
 a169 byte[169]; for i..169: a169[i] = 'a'
 s3_136 = sha3.sha3_256(a169[..136])
 use s3h = crypto.hex_encode_str(s3_136[..] as str)
 if s3h.as_str() != "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1": out.push("sha3_136;")
 k0 = sha3.keccak256_str("")
 use k0h = crypto.hex_encode_str(k0[..] as str)
 if k0h.as_str() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470": out.push("keccak_empty;")
 x1 byte[200]; x2 byte[200]
 sha3.shake128(a169[..], x1[..])
 sp = sha3.shake128_new(); sp.absorb(a169[..]); sp.finalize(sha3.PAD_SHAKE)
 sp.squeeze(x2[..13]); sp.squeeze(x2[13..168]); sp.squeeze(x2[168..200])
 for i..200: if x1[i] != x2[i] { out.push("shake128_multi;"); break }
 bad_sp = sha3.Sponge{rate=135}; bad_sp.absorb_str("x"); bad_sp.finalize(sha3.PAD_SHA3); bad_sp.squeeze(x2[..32])

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="crypto_encodings_w2",
            name="crypto_aead_x25519_mlkem_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_SECURITY",
            code="""import std/aead
import std/x25519
import std/pq
import std/crypto
import std/str

try_open(k, n, aad, ct, tag, pt []byte) bool:
 aead.open(k, n, aad, ct, tag, pt) !_: return false
 true

try_open_ip(k, n, aad, buf, tag []byte) bool:
 aead.open_inplace(k, n, aad, buf, tag) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) X25519 RFC 7748 §5.2 test vector + low-order rejection vs raw zero
 use sk_b = str.buf_new(); _ = crypto.hex_decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", &sk_b)
 use pk_b = str.buf_new(); _ = crypto.hex_decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", &pk_b)
 ss byte[32]
 x25519.x25519(sk_b[..], pk_b[..], ss[..]) !_: { out.push("x25519_rfc_err;"); }
 use ssh = crypto.hex_encode_str(ss[..] as str)
 if ssh.as_str() != "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552": out.push("x25519_rfc_vec;")
 zero32 byte[32]; ss_raw byte[32]
 x25519.x25519_raw(sk_b[..], zero32[..], ss_raw[..]) !_: { out.push("x25519_raw_err;"); }
 raw_nz = false; for i..32: if ss_raw[i] != 0: raw_nz = true
 if raw_nz: out.push("x25519_raw_zero_nz;")
 lo_ok = true; x25519.x25519(sk_b[..], zero32[..], ss[..]) !_: lo_ok = false
 if lo_ok: out.push("x25519_accepted_zero;")

 // 2) ChaCha20-Poly1305: 1-bit flip in tag, ct, aad, nonce MUST reject AND wipe plaintext buffer!
 key byte[32]; nonce byte[12]; aad byte[16]; pt byte[73]; ct byte[73]; tag byte[16]; dec byte[73]
 for i..32: key[i] = (i + 3) as byte
 for i..12: nonce[i] = (i + 17) as byte
 for i..16: aad[i] = (i + 41) as byte
 for i..73: pt[i] = (i + 65) as byte
 aead.seal(key[..], nonce[..], aad[..], pt[..], ct[..], tag[..]) !_: { out.push("aead_seal;"); }
 if !try_open(key[..], nonce[..], aad[..], ct[..], tag[..], dec[..]): out.push("aead_open_valid;")
 for i..73: if dec[i] != pt[i] { out.push("aead_rt;"); break }

 // Pre-fill dec with 0xaa; 1-bit flip in ct -> MUST fail AND wipe dec to all 0!
 for i..73: dec[i] = 0xaa
 ct[37] ^= 1
 if try_open(key[..], nonce[..], aad[..], ct[..], tag[..], dec[..]): out.push("aead_ct_flip;")
 leaked = false; for i..73: if dec[i] != 0: leaked = true
 if leaked: out.push("aead_open_did_not_wipe_pt;")
 ct[37] ^= 1

 // 1-bit flip in AAD and nonce
 aad[5] ^= 1
 if try_open(key[..], nonce[..], aad[..], ct[..], tag[..], dec[..]): out.push("aead_aad_flip;")
 aad[5] ^= 1
 nonce[11] ^= 0x80
 if try_open(key[..], nonce[..], aad[..], ct[..], tag[..], dec[..]): out.push("aead_nonce_flip;")
 nonce[11] ^= 0x80

 // In-place open with bad tag must reject AND wipe buf!
 ip byte[73]; for i..73: ip[i] = ct[i]
 tag[0] ^= 1
 if try_open_ip(key[..], nonce[..], aad[..], ip[..], tag[..]): out.push("aead_ip_flip;")
 ip_nz = false; for i..73: if ip[i] != 0: ip_nz = true
 if ip_nz: out.push("aead_open_inplace_did_not_wipe;")
 tag[0] ^= 1

 // 3) ML-KEM-768: deterministic implicit rejection + truncated/bad ek/dk/ct
 d byte[32]; z byte[32]; m byte[32]
 for i..32 { d[i] = (i + 9) as byte; z[i] = (i + 19) as byte; m[i] = (i + 29) as byte }
 ek byte[1184]; dk byte[2400]; kct byte[1088]; ss1 byte[32]; ss2 byte[32]; ss3 byte[32]
 pq.mlkem768_keygen_derand(d[..], z[..], ek[..], dk[..]) !_: { out.push("mlkem_kg;"); }
 pq.mlkem768_encaps_derand(ek[..], m[..], kct[..], ss1[..]) !_: { out.push("mlkem_enc;"); }
 kct[500] ^= 0x04
 pq.mlkem768_decaps(dk[..], kct[..], ss2[..]) !_: { out.push("mlkem_dec1;"); }
 pq.mlkem768_decaps(dk[..], kct[..], ss3[..]) !_: { out.push("mlkem_dec2;"); }
 for i..32: if ss2[i] != ss3[i] { out.push("mlkem_rej_nondet;"); break }
 same_as_ss1 = true; for i..32: if ss1[i] != ss2[i]: same_as_ss1 = false
 if same_as_ss1: out.push("mlkem_rej_eq_real;")
 trunc_ok = true; pq.mlkem768_decaps(dk[..2399], kct[..], ss2[..]) !_: trunc_ok = false
 if trunc_ok: out.push("mlkem_trunc_dk;")
 trunc_ct = true; pq.mlkem768_decaps(dk[..], kct[..1087], ss2[..]) !_: trunc_ct = false
 if trunc_ct: out.push("mlkem_trunc_ct;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="crypto_encodings_w2",
            name="base64_hex_utf8_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/crypto
import std/str

main() uses alloc io:
 use out = str.buf_new()
 use dst = str.buf_new()
 dst.push_byte('!')

 // 1) Base64 & Base64URL: invalid chars, bad padding, non-zero trailing unused bits, whitespace
 bad_b64 = ["=", "===", "A===", "Zg=", "Zg=A", "Zg==Zg==", "Zh==", "Zm9=", " Zm9v", "Zm9v\\n", "Zm 9v", "Zm!v", "AA\\x00A", "AA\\x80A"]
 for b in bad_b64:
  if crypto.b64_decode(b, &dst) || dst.len != 1: out.push("b64_bad;")
 bad_u = ["Z", "Zg==", "+/+/", "Zh", "Zm9", "AAAAA", "AA\\x00", "Zm\\n9"]
 for b in bad_u:
  if crypto.b64url_decode(b, &dst) || dst.len != 1: out.push("b64url_bad;")
 if !crypto.b64_decode("", &dst) || !crypto.b64url_decode("", &dst) || dst.len != 1: out.push("b64_empty;")

 // 2) Hex: odd length, boundary non-hex chars ('/', ':', '@', '`', 'G', 'g', NUL, high byte)
 //    tested on BOTH short scalar path AND >=4096B SWAR path!
 bad_hex = ["0", "zz", "/0", ":@", "`0", "@0", "G0", "g0", "00\\x000", "00 0", "00\\x800"]
 for bh in bad_hex:
  if crypto.hex_decode(bh, &dst) || dst.len != 1: out.push("hex_bad_short;")
 use h4k = str.repeat("0", 4096)
 for ch in 0..256:
  c = ch as byte
  h4k[1000] = c
  use td = str.buf_new()
  got = crypto.hex_decode(h4k.as_str(), &td)
  if got != str.is_hex(c) { out.push("hex_swar_4k_mismatch;"); break }
 h4k[1000] = '0'

 // 3) UTF-8 strict RFC 3629: overlongs, surrogates, >U+10FFFF, truncated, valid boundaries
 u_ov2 byte[2] = [0xc0, 0xaf]
 u_ov3 byte[3] = [0xe0, 0x80, 0xaf]
 u_ov4 byte[4] = [0xf0, 0x80, 0x80, 0xaf]
 u_s1 byte[3] = [0xed, 0xa0, 0x80]
 u_s2 byte[3] = [0xed, 0xbf, 0xbf]
 u_hi byte[4] = [0xf4, 0x90, 0x80, 0x80]
 u_ff byte[1] = [0xff]
 u_t2 byte[1] = [0xc2]
 u_t3 byte[2] = [0xe2, 0x82]
 u_t4 byte[3] = [0xf0, 0x9f, 0x98]
 if str.is_utf8(u_ov2[..] as str) || str.is_utf8(u_ov3[..] as str) || str.is_utf8(u_ov4[..] as str): out.push("utf8_overlong;")
 if str.is_utf8(u_s1[..] as str) || str.is_utf8(u_s2[..] as str): out.push("utf8_surrogate;")
 if str.is_utf8(u_hi[..] as str) || str.is_utf8(u_ff[..] as str): out.push("utf8_out_of_range;")
 if str.is_utf8(u_t2[..] as str) || str.is_utf8(u_t3[..] as str) || str.is_utf8(u_t4[..] as str): out.push("utf8_truncated;")

 // Valid 1/2/3/4-byte boundary codepoints: U+0000, U+007F, U+0080, U+07FF, U+0800, U+FFFF, U+10000, U+10FFFF
 v_all byte[22] = [
  0x00, 0x7f,
  0xc2, 0x80, 0xdf, 0xbf,
  0xe0, 0xa0, 0x80, 0xef, 0xbf, 0xbf,
  0xf0, 0x90, 0x80, 0x80, 0xf4, 0x8f, 0xbf, 0xbf,
  0x41, 0x42
 ]
 if !str.is_utf8(v_all[..] as str): out.push("utf8_valid_boundaries_rejected;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Wave 2 — Group 12: Core Data, Math, Sort, Rand, GFX, UI, Web, CLI, Log, GzipEnc
# =============================================================================

def cases_core_data_gfx_ui() -> List[TortureCase]:
    return [
        TortureCase(
            group="core_data_gfx_ui",
            name="bytes_short_slice_read_trap_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P0_CRASH_OOM",
            code="""import std/bytes
import std/iter
import std/str

main() uses alloc io:
 // std/bytes.qq:20-31 writes `b = s[o..o+2]; if b.len < 2: return 0` intending
 // safe 0-return on short buffers / OOB offset, but `s[o..o+2]` TRAPS before `if b.len < 2`!
 b0 byte[0]
 b1 byte[1] = [0x42]
 b3 byte[3] = [1, 2, 3]
 b7 byte[7] = [1, 2, 3, 4, 5, 6, 7]
 // Decode 0102, 0304, 0506 and a short frame (zero), then sum adjacent samples.
 frames = iter.chunks(b7, 2)
 samples uint[4]; n = 0
 while frames.next() as frame:
  if n >= samples.len || frame.len != (if n == 3: 1 else: 2) { puts("BUG:frame_size"); return }
  samples[n] = bytes.read_u16_be(frame, 0); n++
 pairs = iter.windows(samples, 2)
 want = [0x0406, 0x080a, 0x0506]; i = 0
 while pairs.next() as pair:
  if i >= want.len || pair.len != 2 || pair[0]+pair[1] != want[i] { puts("BUG:window_sum"); return }
  i++
 if n != samples.len || i != want.len { puts("BUG:frame_or_window_count"); return }
 r16 = bytes.read_u16_le(b0[..], 0) + bytes.read_u16_le(b1[..], 0)
 r32 = bytes.read_u32_le(b3[..], 0) + bytes.read_u32_be(b3[..], 0)
 r64 = bytes.read_u64_le(b7[..], 0) + bytes.read_u64_be(b7[..], 0)
 rovf = bytes.read_u64_le(b7[..], 0xffff_ffff_ffff_ffff)
 bytes.write_u16_le(b1[..], 0, 0x1234)
 bytes.write_u32_le(b3[..], 0, 0x12345678)
 bytes.write_u64_le(b7[..], 0, 0x123456789abcdef0)
 if r16 != 0 || r32 != 0 || r64 != 0 || rovf != 0:
  puts("BUG:bytes_short_read_nonzero")
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="core_data_gfx_ui",
            name="mem_arena_and_bytes_ops_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/mem
import std/bytes
import std/str

main() uses alloc io mem:
 use out = str.buf_new()
 // 1) mem.Arena: 0-byte alloc, huge/overflow size, bad alignments, reset+reuse, dup
 use a0 = mem.arena_new(0)
 if (a0.push(0, 8) as uint) != 0 || (a0.push(1, 8) as uint) != 0 || (a0.dup("") ?? "x") != "":
  out.push("arena_cap0;")

 use a = mem.arena_new(256)
 p0 = a.push(0, 8) as uint
 p1 = a.push(16, 8) as uint
 if p0 == 0 || p0 != p1 || (p1 & 7) != 0: out.push("arena_zero_alloc;")
 if (a.push(1 << 62, 8) as uint) != 0 || (a.push(0xffff_ffff_ffff_ffff, 8) as uint) != 0:
  out.push("arena_huge_size;")
 if (a.push(8, 0) as uint) != 0 || (a.push(8, 3) as uint) != 0 || (a.push(8, 6) as uint) != 0 || (a.push(8, 1 << 62) as uint) != 0 || (a.push(8, 1 << 63) as uint) != 0:
  out.push("arena_bad_align;")
 a.reset()
 if a.used != 0 || (a.push(16, 8) as uint) != p1: out.push("arena_reset;")

 // 2) bytes overlap copy_within, reverse, fill, Writer align/zeros, crc32
 ov byte[80]
 for i..80: ov[i] = i as byte
 bytes.copy_within(ov[..], 10, 2, 40)
 for i..40: if ov[10 + i] != (2 + i) as byte { out.push("bytes_copy_fwd;"); break }
 for i..80: ov[i] = i as byte
 bytes.copy_within(ov[..], 2, 10, 40)
 for i..40: if ov[2 + i] != (10 + i) as byte { out.push("bytes_copy_bwd;"); break }
 use w = bytes.writer()
 w.u8(1); w.align(0); w.align(1); w.align(8); w.zeros(70)
 if w.len() != 78: out.push("bytes_writer_align;")
 if bytes.crc32("123456789") != 0xcbf43926: out.push("bytes_crc32;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="core_data_gfx_ui",
            name="sort_math_rand_adversarial_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/sort
import std/math
import std/rand
import std/str

cmp_always_lt(_a, _b uint) int: -1
cmp_always_gt(_a, _b uint) int: 1
cmp_rps(a, b uint) int:
 d = ((a % 3) + 3 - (b % 3)) % 3
 if d == 0: 0 elif d == 1: 1 else: -1

main() uses alloc io:
 use out = str.buf_new()
 // 1) sort.sort_by with non-strict-weak-order comparators (must terminate fast & preserve multiset!)
 for n in [32, 64, 100]:
  arr uint[100]; want_sum = 0
  for i..n { arr[i] = i + 1; want_sum += i + 1 }
  sort.sort_by(arr[..n], cmp_always_lt)
  s1 = 0; for i..n: s1 += arr[i]
  sort.sort_by(arr[..n], cmp_always_gt)
  s2 = 0; for i..n: s2 += arr[i]
  sort.sort_by(arr[..n], cmp_rps)
  s3 = 0; for i..n: s3 += arr[i]
  if s1 != want_sum || s2 != want_sum || s3 != want_sum: out.push("sort_by_corrupted_multiset;")

 // 1b) sort_u64 / sort_i64 boundaries (0, 1, 8, 65, 193, 2049) & bsearch/bounds at UMAX
 big uint[2049]
 for i..2049: big[i] = (2049 - i) * 6364136223846793005
 sort.slice_u64(big[..])
 for i in 1..2049: if big[i-1] > big[i] { out.push("sort_u64_unsorted;"); break }
 imin = (0x8000_0000_0000_0000) as int; imax = (0x7fff_ffff_ffff_ffff) as int
 si int[5] = [imax, 0, imin, -1, 1]
 sort.slice_i64(si[..])
 if si[0] != imin || si[4] != imax: out.push("sort_i64_bounds;")

 // 2) math IEEE-754 special values parity across backends
 nz = math.f64_from_bits(0x8000_0000_0000_0000)
 qn = math.nan(); pi = math.inf(); ni = -math.inf(); sub = math.f64_from_bits(1)
 if !math.is_nan(math.sqrt(-1.0)) || math.f64_bits(math.sqrt(nz)) != 0x8000_0000_0000_0000: out.push("math_sqrt;")
 if math.pow(qn, 0.0) != 1.0 || math.pow(1.0, qn) != 1.0 || math.pow(-1.0, pi) != 1.0: out.push("math_pow;")
 if math.hypot(pi, qn) != pi || math.hypot(qn, ni) != pi: out.push("math_hypot;")
 if !math.is_nan(math.sin(pi)) || !math.is_nan(math.cos(ni)) || !math.is_nan(math.tan(pi)): out.push("math_trig_inf;")
 if math.abs_i(imin) != 0x8000_0000_0000_0000: out.push("math_abs_imin;")
 if math.next_pow2(0) != 1 || math.next_pow2(0x8000_0000_0000_0001) != 0: out.push("math_pow2;")
 if math.rotl(1, 0) != 1 || math.rotl(1, 64) != 1 || math.rotr(1, 0) != 1 || math.rotr(1, 64) != 1: out.push("math_rot;")
 if math.gcd(0, 0) != 0 || math.lcm(0, 5) != 0 || math.sin(sub) != sub: out.push("math_misc;")

 // 3) rand zero-init auto-reseed, boundary ranges, fill, shuffle
 rz = rand.Rng{}
 if rz.next() == 0 && rz.next() == 0: out.push("rand_zero_stuck;")
 if rz.below(0) != 0 || rz.below(1) != 0 || rz.range(5, 5) != 5 || rz.range(9, 2) != 9: out.push("rand_range;")
 _ = rz.range(imin, imax)
 rb byte[17]; rz.fill(rb[..0]); rz.fill(rb[..])

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="core_data_gfx_ui",
            name="gfx_nan_inf_extreme_coords_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P0_CRASH_OOM",
            code="""import std/gfx
import std/math
import std/str

main() uses alloc io:
 use out = str.buf_new()
 nan32 = math.nan() as f32
 inf32 = math.inf() as f32
 ninf32 = (-math.inf()) as f32

 // 1) 0x0 framebuffer + empty draw list + unbalanced pop_clip + >16 nested clips
 use fb0 = gfx.fb_new(0, 0)
 use dl0 = gfx.draw_list_new(4)
 fb0.clear(gfx.rgb(1, 2, 3))
 fb0.rasterize(&dl0)
 use ppm0 = str.buf_new(); fb0.encode_ppm(&ppm0)
 if ppm0.as_str() != "P6\\n0 0\\n255\\n": out.push("gfx_0x0_ppm;")

 // 2) Negative, zero, inverted, NaN, +-Inf, and 1e20 coords/dims/radius/soft/scale
 //    MUST NOT trap, hang, OOB, or corrupt pixels for off-screen / NaN primitives!
 use fb = gfx.fb_new(16, 16)
 fb.clear(gfx.rgb(10, 20, 30))
 c_clean = fb.checksum()

 use dl = gfx.draw_list_new(32)
 dl.pop_clip(); dl.pop_clip()
 for _..24: dl.push_clip(0, 0, 16, 16)
 for _..24: dl.pop_clip()
 // NaN & Inf clips must not crash or poison clip state
 dl.push_clip(nan32, nan32, nan32, nan32)
 dl.pop_clip()
 // NaN / Inf / negative / zero / huge off-screen primitives should NOT draw anything on [0..16)x[0..16)
 dl.rect(nan32, 0, 10, 10, gfx.rgb(255, 0, 0))
 dl.rect(0, 0, nan32, 10, gfx.rgb(255, 0, 0))
 dl.rect(0, 0, -5, 10, gfx.rgb(255, 0, 0))
 dl.rect(0, 0, 0, 10, gfx.rgb(255, 0, 0))
 dl.rrect(100000000.0, 100000000.0, 100.0, 100.0, 10.0, gfx.rgb(255, 0, 0), gfx.rgb(0, 255, 0), 2.0)
 dl.shadow(0, 0, 10, 10, 2, inf32, gfx.rgba(255, 0, 0, 128))
 dl.shadow(0, 0, 10, 10, 2, nan32, gfx.rgba(255, 0, 0, 128))
 dl.shadow(0, 0, 10, 10, 2, 1e20, gfx.rgba(255, 0, 0, 128))
 dl.text(0, 0, "HI", gfx.rgb(255, 255, 255), nan32)
 dl.text(0, 0, "HI", gfx.rgb(255, 255, 255), -1.0)
 dl.text(ninf32, ninf32, "HI", gfx.rgb(255, 255, 255), inf32)
 fb.rasterize(&dl)

 // Now check if NaN rect / NaN text / huge shadow silently painted onto the clean framebuffer!
 // Note: shadow(0,0,10,10, 2, 1e20) DOES cover (0..10), so test NaN-only primitives separately first!
 fb.clear(gfx.rgb(10, 20, 30))
 use dl_nan = gfx.draw_list_new(16)
 dl_nan.rect(nan32, 0, 10, 10, gfx.rgb(255, 0, 0))
 dl_nan.rect(0, 0, nan32, 10, gfx.rgb(255, 0, 0))
 dl_nan.rrect(0, 0, 10, nan32, nan32, gfx.rgb(255, 0, 0), gfx.rgb(0, 255, 0), nan32)
 dl_nan.text(0, 0, "A", gfx.rgb(255, 0, 0), nan32)
 fb.rasterize(&dl_nan)
 if fb.checksum() != c_clean: out.push("gfx_nan_primitive_painted_pixels;")

 // Huge finite shadow softness (1e16 -> soft_q*256 signed overflow) & huge rect covering viewport
 fb.clear(gfx.rgb(10, 20, 30))
 use dl_big = gfx.draw_list_new(8)
 dl_big.rrect(-1e20, -1e20, 2e20, 2e20, 1e19, gfx.rgb(255, 0, 0), gfx.rgb(0, 255, 0), 2.0)
 dl_big.shadow(0, 0, 10, 10, 2, 1e16, gfx.rgba(255, 0, 0, 128))
 dl_big.rrect(0, 0, 10, 10, nan32, gfx.rgb(255, 0, 0), gfx.rgb(0, 255, 0), nan32)
 fb.rasterize(&dl_big)
 // A rect at (-1e20, -1e20) with w=2e20, h=2e20 CONTAINS [0..16)x[0..16),
 // so center pixel (8,8) MUST be painted red (R=255), NOT left untouched (R=10) due to i64 overflow!
 fb.clear(gfx.rgb(10, 20, 30))
 use dl_cov = gfx.draw_list_new(4)
 dl_cov.rect(-1e20, -1e20, 2e20, 2e20, gfx.rgb(255, 0, 0))
 fb.rasterize(&dl_cov)
 px_cov = fb.as_bytes()
 if px_cov[(8 * 16 + 8) * 4] != 255: out.push("gfx_huge_covering_rect_overflowed_i64;")

 // Huge off-screen rounded rect far outside viewport MUST NOT overflow _sdf_q8 and paint screen!
 fb.clear(gfx.rgb(10, 20, 30))
 use dl_out = gfx.draw_list_new(4)
 dl_out.rrect(-20000000.0, -20000000.0, 19000000.0, 19000000.0, 5.0, gfx.rgb(255, 0, 0), 0, 0)
 fb.rasterize(&dl_out)
 if fb.checksum() != c_clean: out.push("gfx_offscreen_rrect_painted;")

 // Huge shadow softness (2^54 -> soft_q = 2^62 -> soft_q*2 overflows i64 in _shadow_alpha)
 fb.clear(gfx.rgb(10, 20, 30))
 use dl_sh = gfx.draw_list_new(4)
 dl_sh.shadow(0, 0, 16, 16, 0, 18014398509481984.0, gfx.rgba(255, 0, 0, 255))
 fb.rasterize(&dl_sh)
 if fb.as_bytes()[(8 * 16 + 8) * 4] == 10: out.push("gfx_shadow_soft_i64_overflow;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="core_data_gfx_ui",
            name="ui_web_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/ui
import std/web
import std/math
import std/str

struct TinyState: a uint, b bool
struct BigState: arr uint[65]

main() uses alloc io mem state:
 use out = str.buf_new()
 nan64 = math.nan(); inf64 = math.inf(); nan32 = nan64 as f32

 // 1) UI adversarial: 0x0, negative, NaN frames; extra end_*; >32 nested panels;
 //    slider with NaN/Inf/lo>hi; stepper with step<=0/lo>hi
 use u = ui.new(32)
 u.end_col(); u.end_panel(); u.end_frame()
 u.begin_frame(ui.Input{}, 0, 0)
 _ = u.button("Zero")
 u.end_frame()

 u.begin_frame(ui.Input{}, -10, -20)
 _ = u.button("Neg")
 u.end_frame()

 // NaN / Inf values in slider_f64: _push_f2 must NOT format bogus huge ints or UB!
 u.begin_frame(ui.Input{}, 320, 240)
 vn = nan64; vi = inf64; vni = -inf64; vbig = 1e25
 _ = u.slider_f64("nan", &vn, 0.0, 1.0)
 if !str.contains(u.scratch.as_str(), "nan") && !str.contains(u.scratch.as_str(), "NaN"):
  out.push("ui_slider_nan_fmt="); out.push(u.scratch.as_str()); out.push(";")
 _ = u.slider_f64("inf", &vi, 0.0, 1.0)
 if !str.contains(u.scratch.as_str(), "inf") && !str.contains(u.scratch.as_str(), "Inf"):
  out.push("ui_slider_inf_fmt="); out.push(u.scratch.as_str()); out.push(";")
 _ = u.slider_f64("ninf", &vni, 0.0, 1.0)
 _ = u.slider_f64("big", &vbig, 0.0, 1.0)
 vinv = 0.5
 _ = u.slider_f64("inv", &vinv, 10.0, 0.0)
 si int = 5
 _ = u.stepper_int("s0", &si, 0, 10, 0)
 _ = u.stepper_int("sn", &si, 0, 10, -1)
 _ = u.stepper_int("si", &si, 10, 0, 1)
 // >32 nested panels
 for _..40: u.begin_panel("P")
 for _..40: u.end_panel()
 u.end_frame()

 // NaN frame size must not produce NaN/garbage rects or crash
 u.begin_frame(ui.Input{mx=nan32 my=nan32}, nan32, nan32)
 u.label_kv("long_key_name_here", "val")
 u.end_frame()

 // 2) std/web pure host helpers: save/load overflow & mismatch, slot OOB
 ts = TinyState{a=42 b=true}
 bs = BigState{}
 if !web.save(&ts) || web.save(&bs): out.push("web_save;")
 if loaded = web.load<TinyState>():
  if loaded.a != 42 || !loaded.b: out.push("web_load_val;")
 else: out.push("web_load_none;")
 if web.load<BigState>() != none: out.push("web_load_mismatch;")
 web.slot_set(99, 123)
 if web.slot_get(99) != 0: out.push("web_slot_oob;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="core_data_gfx_ui",
            name="cli_log_gzip_enc_testing_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/cli
import std/log
import std/json
import std/gzip
import std/gzip_enc
import std/testing
import std/math
import std/str

mut g_fz_cnt uint = 0
fz_cb(s []byte) uses state:
 g_fz_cnt += s.len + 1

main() uses alloc io mem state:
 use out = str.buf_new()
 // 1) std/cli adversarial edge cases
 av str[11] = ["qq", "-o", "--", "--u=18446744073709551616", "--i=-9223372036854775809", "-5", "-=bad", "--=bad", "-k=1", "-k=2", "--"]
 use a = cli.parse(av[..], 1, "o")
 if !a.has("o") || a.get("o") != none || a.rest.len != 8: out.push("cli_stop_at_dd;")
 av2 str[7] = ["qq", "--u=18446744073709551616", "--i=-9223372036854775809", "-5", "-=bad", "-k=1", "-k=2"]
 use a2 = cli.parse(av2[..], 1, "")
 if a2.get_u64("u") != none || a2.get_i64("i") != none || (a2.get_u64("k") ?? 0) != 2 || a2.pos_len() != 2:
  out.push("cli_ovf_neg;")
 use a_empty = cli.parse(av[..0], 0, "o")
 use a_oob = cli.parse(av[..], 999, "o")
 if a_empty.pos_len() != 0 || a_oob.pos_len() != 0: out.push("cli_empty_oob;")

 // 2) std/log control-byte & NaN/Inf & i64::MIN NDJSON validation
 ctl byte[32]; for i..32: ctl[i] = i as byte
 use ev = log.event("warn\\r\\n{\\"x\\":1}", ctl[..] as str)
 ev.ks(ctl[..] as str, "v\\x00\\r\\n")
 ev.ki("min", (0x8000_0000_0000_0000) as int)
 ev.kf("nan", math.nan()); ev.kf("inf", math.inf())
 ev.buf.push_byte('}')
 if !json.validate(ev.buf.as_str()): out.push("log_invalid_json;")
 for c in ev.buf.as_str(): if c < 0x20 { out.push("log_raw_ctrl;"); break }
 ev.emit_fd(-1)
 ev.ks("after", "close")
 if ev.buf.len != 0: out.push("log_post_close_mut;")

 // 3) std/gzip_enc multi-chunk (>65535B) + incompressible stored fallback + tiny 0..5B roundtrip
 for sz in [0, 1, 2, 3, 4, 5, 64, 4096]:
  use raw = str.buf_with_cap(sz)
  for i..sz: raw.push_byte(((i * 31 + 7) & 255) as byte)
  use gz = gzip_enc.compress_str(raw.as_str())
  use dec = gzip.decompress_str(gz.as_str(), 100000) !_: { out.push("gzip_enc_rt_err;"); str.buf_new() }
  if dec.as_str() != raw.as_str(): out.push("gzip_enc_rt_val;")
 // > 65535B multi-chunk compressible + incompressible mix
 use big = str.buf_with_cap(70000)
 x = 0x1234_5678_9abc_def0
 for i..70000:
  if i < 35000: big.push_byte(((i & 15) + 65) as byte)
  else { x ^= x << 13; x ^= x >> 7; x ^= x << 17; big.push_byte((x & 255) as byte) }
 use gz_big = gzip_enc.compress_str(big.as_str())
 use dec_big = gzip.decompress_str(gz_big.as_str(), 100000) !_: { out.push("gzip_enc_70k_err;"); str.buf_new() }
 if dec_big.as_str() != big.as_str(): out.push("gzip_enc_70k_val;")

 // 4) std/testing fuzz_bytes determinism & 0-len
 g_fz_cnt = 0
 testing.fuzz_bytes(7, 0, 16, fz_cb)
 if g_fz_cnt != 0: out.push("testing_fuzz_0iters;")
 testing.fuzz_bytes(7, 20, 0, fz_cb)
 if g_fz_cnt != 20: out.push("testing_fuzz_0len;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]


# =============================================================================
# Wave 3 — Everyday Safe Stdlib (collections, bufio, uuid, decimal, glob)
# =============================================================================

def _math3d_case() -> TortureCase:
    # Powers of two keep the integer transforms exact in f32, even for subnormals.
    values = []
    for xyz in [(3, 4, 12), (-5, 9, -3), (1, -7, -1)]:
        for exponent in (-149, -126, -90, 0, 80, 122):
            x, y, z = (math.ldexp(c, exponent) for c in xyz)
            direction = (2 * (x + z), 3 * (x - y), y - z)
            length = math.hypot(*direction)
            values.extend((x, y, z, length, *(c / length for c in direction)))
    return TortureCase(
        group="wave3", name="math3d_affine_norm_w3", wave=3,
        code="""import std/math
import std/math3d
const V f64[_] = [{VALUES}]
main() uses io:
 basis = math3d.Mat4{m=[1,-1,0,0, 0,1,1,0, 1,0,-1,0, 0,0,0,1]}
 m = math3d.scaling(math3d.Vec3{2,-3,1}).mul(basis)
 for i..(V.len/7):
  k = i*7
  v = m.transform_vector(math3d.Vec3{V[k] as f32, V[k+1] as f32, V[k+2] as f32})
  if !(math.abs(v.length() - V[k+3]) <= 4e-16 * V[k+3]) { puts("BUG:length"); return }
  u = v.normalized() !bad_vector: { puts("BUG:rejected"); return }
  if u.x != (V[k+4] as f32) || u.y != (V[k+5] as f32) || u.z != (V[k+6] as f32) { puts("BUG:direction"); return }
 puts("OK")
""".replace("{VALUES}", ",".join(map(repr, values))),
    )


def cases_wave3() -> List[TortureCase]:
    return [
        _math3d_case(),
        TortureCase(
            group="wave3",
            name="encoding_rollback_w3",
            wave=3,
            code="""import std/encoding
import std/str

main() uses alloc io:
 out = str.buf_new()
 for mode in [encoding.Base64.Standard, encoding.Base64.Raw, encoding.Base64.Url, encoding.Base64.UrlPad]:
  dec = encoding.b64_decoder(mode)
  text = "YWJjYWJj!!!!"
  for split..9:
   out.clear(); out.push("~")
   dec.write(text[..split], &out) !_: { puts("BUG:prefix"); return }
   mark = out.len
   rejected = false
   dec.write(text[split..], &out) !bad_base64: rejected = true
   if !rejected || out.len != mark { puts("BUG:rollback"); return }
   dec.write(text[split..8], &out) !_: { puts("BUG:retry"); return }
   dec.finish(&out) !_: { puts("BUG:finish"); return }
   if out.as_str() != "~abcabc" { puts("BUG:data"); return }
 hex = encoding.HexDec{}
 out.clear()
 for _..32:
  hex.write("4", &out) !_: { puts("BUG:hex_prefix"); return }
  rejected = false
  hex.write("1424g", &out) !bad_hex: rejected = true
  if !rejected { puts("BUG:hex_accepted"); return }
  hex.write("1", &out) !_: { puts("BUG:hex_retry"); return }
 hex.finish() !_: { puts("BUG:hex_tail"); return }
 if out.as_str() != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" { puts("BUG:hex_rollback"); return }
 puts("OK")
""",
        ),
        TortureCase(
            group="wave3",
            name="context_chain_w3",
            wave=3,
            code="""import std/context
import std/sync
import std/time

chain(parent *context.Context, depth uint, expect_canceled bool) bool uses io sync:
 child = context.with_deadline(parent, time.Instant{ns=depth})
 if depth > 0: return chain(&child, depth-1, expect_canceled)
 if expect_canceled:
  child.err() !canceled: return true !deadline: return false
  return false
 if child.is_canceled() || !child.is_expired(): return false
 true

main() uses io sync:
 token = sync.cancel()
 root = context.with_cancel(none, &token)
 if !chain(&root, 96, false) { puts("BUG:ancestor"); return }
 root.cancel()
 if !chain(&root, 96, true) { puts("BUG:cancel"); return }
 a = context.background()
 b = context.with_deadline(&a, time.Instant{ns=1})
 c = context.with_deadline(&b, time.Instant{ns=2})
 a = context.with_deadline(&c, time.Instant{ns=3})
 if !a.is_canceled() { puts("BUG:cycle"); return }
 puts("OK")
""",
        ),
        TortureCase(
            group="wave3",
            name="collections_adversarial_w3",
            wave=3,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/collections
import std/str

struct Task: prio uint, id uint
task_less(a, b Task) bool: a.prio < b.prio || (a.prio == b.prio && a.id < b.id)

main() uses alloc io:
 out = str.buf_new()
 // 1) Deque empty ops, alternating front/back growth across doublings, wraparound, and to_vec
 d = collections.deque_new<uint>()
 if !d.is_empty() || d.front() != none || d.back() != none || d.pop_front() != none || d.pop_back() != none || d.set(0, 1):
  out.push("deque_empty;")
 for i..100:
  d.push_front(1000 - i)
  d.push_back(2000 + i)
 if d.len() != 200 || (d.front() ?? 0) != 901 || (d.back() ?? 0) != 2099 || (d.get(99) ?? 0) != 1000 || (d.get(100) ?? 0) != 2000:
  out.push("deque_order;")
 v = d.to_vec()
 if v.len != 200 || v[0] != 901 || v[99] != 1000 || v[100] != 2000 || v[199] != 2099:
  out.push("deque_tovec;")
 // Sliding-window steady-state wraparound without growth
 dw = collections.deque_with_cap<uint>(8)
 for i..80:
  dw.push_back(i)
  if i >= 6 && (dw.pop_front() ?? 9999) != i - 6: out.push("deque_slide;")
 if dw.len() != 6 || dw.cap() != 8: out.push("deque_slide_cap;")

 // 2) Heap: min_heap_u64, max_heap_i64 with i64::MIN/MAX, Floyd heapify, and custom structs
 h = collections.min_heap_u64()
 for i..150: h.push((i * 53 + 17) % 37)
 prev = 0
 for _..150:
  cur = h.pop() else { out.push("heap_u64_short;"); break }
  if cur < prev { out.push("heap_u64_order;"); break }
  prev = cur
 if !h.is_empty() || h.pop() != none: out.push("heap_u64_end;")
 imin = (0x8000_0000_0000_0000) as int; imax = (0x7fff_ffff_ffff_ffff) as int
 mh = collections.max_heap_i64()
 for x in [imin, imax, 0, -1, 1, imin, imax]: mh.push(x)
 for want in [imax, imax, 1, 0, -1, imin, imin]:
  got = mh.pop() else { out.push("heap_i64_short;"); break }
  if got != want { out.push("heap_i64_ext;"); break }
 e0 uint[0]
 fh0 = collections.heapify<uint>(e0[..], |a, b| a < b)
 if !fh0.is_empty(): out.push("heapify_empty;")
 th = collections.heap_new<Task>(task_less)
 th.push(Task{prio=2 id=9}); th.push(Task{prio=1 id=5}); th.push(Task{prio=1 id=2})
 t0 = th.pop() else { out.push("th0;"); Task{} }
 t1 = th.pop() else { out.push("th1;"); Task{} }
 t2 = th.pop() else { out.push("th2;"); Task{} }
 if t0.id != 2 || t1.id != 5 || t2.id != 9: out.push("heap_struct;")

 // 3) StrSet: NUL-embedded keys, empty key, heavy backward-shift churn, set algebra
 sa = collections.str_set(); sb = collections.str_set()
 s1 = "a\\x00b"; s2 = "a\\x00c"
 if !sa.add("") || sa.add("") || !sa.add(s1) || !sa.add(s2) || !sa.has(s1) || !sa.has(s2):
  out.push("strset_nul;")
 if !sa.remove(s1) || sa.has(s1) || !sa.has(s2):
  out.push("strset_nul_rm;")
 pool = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-"
 sc = collections.str_set_with_cap(4)
 for i..55: if !sc.add(pool[i..i+5]): out.push("sc_add1;")
 for i..40: if !sc.remove(pool[i..i+5]): out.push("sc_rm;")
 for i in 40..55: if !sc.has(pool[i..i+5]): out.push("sc_survive;")
 for i..40: if sc.has(pool[i..i+5]) || !sc.add(pool[i..i+5]): out.push("sc_readd;")
 if sc.len() != 55: out.push("sc_len;")
 _ = sb.add(""); _ = sb.add("only_b")
 su = collections.str_set(); si = collections.str_set(); sd = collections.str_set()
 sa.union_into(&sb, &su); sa.intersect_into(&sb, &si); sa.diff_into(&sb, &sd)
 if su.len() != 3 || si.len() != 1 || sd.len() != 1 || !si.is_subset(&sa) || !si.is_subset(&sb) || sa.is_subset(&sb):
  out.push("strset_alg;")

 // 4) U64Set: 0, u64::MAX, churn, and set algebra
 umax = 0xffff_ffff_ffff_ffff
 ua = collections.u64_set(); ub = collections.u64_set()
 if !ua.add(0) || !ua.add(umax) || ua.add(umax) || !ua.has(0) || !ua.has(umax): out.push("u64set_ext;")
 for i in 1..40: _ = ua.add(i * 7)
 for i in 1..25: _ = ub.add(i * 14)
 uu = collections.u64_set(); ui = collections.u64_set(); ud = collections.u64_set()
 ua.union_into(&ub, &uu); ua.intersect_into(&ub, &ui); ua.diff_into(&ub, &ud)
 if ui.len() != 19 || ud.len() != 22 || uu.len() != 46 || !ui.is_subset(&ua): out.push("u64set_alg;")
 if !ua.remove(0) || !ua.remove(umax) || ua.has(0) || ua.has(umax): out.push("u64set_rm;")

 if out.len > 0:
  m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="wave3",
            name="bufio_adversarial_w3",
            wave=3,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/bufio
import std/fs
import std/path
import std/str

main() uses alloc io:
 out = str.buf_new()
 root = "{SANDBOX_DIR}"
 fs.mkdir_all(root) !_: { puts("BUG:mkdir"); return }
 fp = path.join(root, "stream.dat")

 // 1) Tiny 3-byte Writer buffer + large bypass write + double-close idempotency
 if true:
  f = fs.create(fp.as_str()) !_: { puts("BUG:create"); return }
  w = bufio.writer_file(f, 3)
  w.write_str("ab\\r\\n") !_: out.push("w1;")
  w.write_str("c\\r\\r\\n") !_: out.push("w2;")
  w.write_line("0123456789abcdef") !_: out.push("w3;")
  w.write_byte('Z') !_: out.push("w4;")
  w.flush() !_: out.push("wf;")
  if w.written() != 26 || w.buffered() != 0: out.push("w_counts;")

 // 2) Tiny 1-byte and 2-byte Reader refills splitting CRLF & CR-CRLF + zero-alloc reuse
 for cap in [1, 2, 3, 64]:
  f = fs.open(fp.as_str()) !_: { out.push("open;"); continue }
  r = bufio.reader_file(f, cap)
  ln = str.buf_with_cap(64); cap0 = ln.cap
  if !(r.read_line_into(&ln) !_: false) || ln.as_str() != "ab": out.push("l1;")
  ln.clear()
  if !(r.read_line_into(&ln) !_: false) || ln.as_str() != "c\\r": out.push("l2;")
  ln.clear()
  if !(r.read_line_into(&ln) !_: false) || ln.as_str() != "0123456789abcdef": out.push("l3;")
  ln.clear()
  if !(r.read_line_into(&ln) !_: false) || ln.as_str() != "Z": out.push("l4;")
  ln.clear()
  if (r.read_line_into(&ln) !_: true) || !r.eof(): out.push("l5_eof;")
  if ln.cap != cap0: out.push("realloc_line;")

 // 3) Preserve caller prefix ending in '\\r' when reading LF-only empty line
 pre = str.buf_new(); pre.push("hdr\\r")
 rlf = bufio.reader_str("\\nnext")
 if !(rlf.read_line_into(&pre) !_: false) || pre.as_str() != "hdr\\r": out.push("preserve_cr;")

 // 4) Exact max_bytes boundary + max_bytes=0 + huge read_exact_into without OOM
 rm = bufio.reader_str("1234\\n123456\\n")
 tb = str.buf_new()
 if !(rm.read_line_into(&tb, 4) !_: false) || tb.as_str() != "1234": out.push("max_exact;")
 tb.clear(); tb.push("keep")
 tl = false; _ = rm.read_line_into(&tb, 5) !toolong { tl = true; false } !read { false }
 if !tl || tb.as_str() != "keep": out.push("max_over;")
 r0 = bufio.reader_str(""); if (r0.read_line_into(&tb, 0) !_: true): out.push("max0_eof;")
 r1 = bufio.reader_str("x")
 tl0 = false; _ = r1.read_line_into(&tb, 0) !toolong { tl0 = true; false } !read { false }
 if !tl0: out.push("max0_nonempty;")
 re = bufio.reader_str("short"); tb.clear(); tb.push("ok")
 hit_eof = false; re.read_exact_into(1_000_000_000, &tb) !eof { hit_eof = true } !read { _ = 0 }
 if !hit_eof || tb.as_str() != "ok": out.push("exact_oom_eof;")

 _ = fs.remove_all(root) !_: _ = 0
 if out.len > 0:
  m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="wave3",
            name="uuid_adversarial_w3",
            wave=3,
            single_threaded=True,
            expected_severity="P1_CRYPTO_WIRE",
            code="""import std/uuid
import std/str

fmt_eq(u uuid.Uuid, want str) bool uses alloc { b = u.to_str(); b.as_str() == want }

main() uses alloc io:
 out = str.buf_new()
 // 1) v4 uniqueness, version=4, variant=VAR_RFC
 prev = uuid.v4() !_: { out.push("v4;"); uuid.nil() }
 for _..16:
  u = uuid.v4() !_: { out.push("v4_loop;"); uuid.nil() }
  if u.version() != 4 || u.variant() != uuid.VAR_RFC || u.eq(prev) || u.timestamp_ms() != none:
   out.push("v4_bits;")
  prev = u

 // 2) RFC 9562 Appendix A.6 v7 vector + V7Clock monotonicity, rollback, and 12-bit rollover
 v7v = uuid.v7_at(0x017f_22e2_79b0, 0x0cc3, 0x18c4_dc0c_0c07_398f) !_: uuid.nil()
 if !fmt_eq(v7v, "017f22e2-79b0-7cc3-98c4-dc0c0c07398f") || (v7v.timestamp_ms() ?? 0) != 0x017f_22e2_79b0:
  out.push("v7_rfc;")
 clk = uuid.v7_clock()
 p7 = clk.next_at(1_700_000_000_000) !_: uuid.nil()
 for _..40:
  c7 = clk.next_at(1_700_000_000_000) !_: uuid.nil()
  if c7.version() != 7 || c7.variant() != uuid.VAR_RFC || p7.cmp(c7) >= 0: out.push("v7_mono;")
  p7 = c7
 back7 = clk.next_at(1_000_000_000_000) !_: uuid.nil()
 if p7.cmp(back7) >= 0: out.push("v7_rollback;")
 next7 = clk.next_at(1_700_000_000_001) !_: uuid.nil()
 if back7.cmp(next7) >= 0 || (next7.timestamp_ms() ?? 0) != 1_700_000_000_001: out.push("v7_advance;")

 // 3) RFC 9562 v5 SHA-1 vectors across ALL block padding boundaries (16+n = 16,55,56,63,64,65,128)
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), "www.example.com"), "2ed6657d-e927-568b-95e1-2665a8aea6a2"): out.push("v5_com;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), "www.example.org"), "74738ff5-5367-5958-9aee-98fffdcd1876"): out.push("v5_org;")
 a112 = str.repeat("a", 112); as_ = a112.as_str()
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..0]),   "4ebd0208-8328-5d69-8c44-ec50939c0967"): out.push("v5_0;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..39]),  "5824f981-4282-59d4-9716-acb6d741350e"): out.push("v5_39;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..40]),  "39f39c20-db47-5131-8879-62f8f67f9014"): out.push("v5_40;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..47]),  "660c273c-8a00-5941-b6f4-8d0afed88966"): out.push("v5_47;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..48]),  "7280cc42-274a-5c4a-91fc-ae23f853eeb7"): out.push("v5_48;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..49]),  "69349718-028b-5ff0-a00f-c024ded6e6ee"): out.push("v5_49;")
 if !fmt_eq(uuid.v5_str(uuid.ns_dns(), as_[..112]), "ab683ad5-4de4-5faf-bf37-0788e34176da"): out.push("v5_112;")

 // 4) Variant classification (NCS, RFC, MS, Future) + bytes + malformed parse rejection
 vb byte[16]
 vb[8] = 0x00; if (uuid.from_bytes(vb[..]) ?? uuid.nil()).variant() != uuid.VAR_NCS: out.push("var_ncs;")
 vb[8] = 0x80; if (uuid.from_bytes(vb[..]) ?? uuid.nil()).variant() != uuid.VAR_RFC: out.push("var_rfc;")
 vb[8] = 0xc0; if (uuid.from_bytes(vb[..]) ?? uuid.nil()).variant() != uuid.VAR_MS: out.push("var_ms;")
 vb[8] = 0xe0; if (uuid.from_bytes(vb[..]) ?? uuid.nil()).variant() != uuid.VAR_FUTURE: out.push("var_fut;")
 b17 byte[17]
 if !v7v.to_bytes(b17[..16]) || v7v.to_bytes(b17[..15]) || uuid.from_bytes(b17[..15]) != none || uuid.from_bytes(b17[..]) != none:
  out.push("bytes_guard;")
 for bad in [
  "", "00000000-0000-0000-0000-00000000000", "00000000-0000-0000-0000-0000000000000",
  "0000000-00000-0000-0000-000000000000", "{00000000-0000-0000-0000-000000000000",
  "urn:uuid:{00000000-0000-0000-0000-000000000000}", "00000000-0000-0000-0000-00000000000g",
  "00000000-0000-0000-0000-0000000000\\x000", " 00000000-0000-0000-0000-000000000000"
 ]:
  if uuid.parse(bad) != none: out.push("bad_parse;")

 if out.len > 0:
  m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="wave3",
            name="decimal_adversarial_w3",
            wave=3,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/decimal
import std/str

deq(d decimal.Decimal, want str) bool uses alloc { b = d.to_str(); b.as_str() == want }

main() uses alloc io:
 out = str.buf_new()
 umax = 0xffff_ffff_ffff_ffff
 // 1) u128::MAX exact parse/format round-trip and u128::MAX + 1 rejection
 max_s = "340282366920938463463374607431768211455"
 umax_d = decimal.parse(max_s) else { out.push("parse_u128max;"); decimal.zero() }
 if umax_d.hi != umax || umax_d.lo != umax || !deq(umax_d, max_s): out.push("rt_u128max;")
 if decimal.parse("340282366920938463463374607431768211456") != none: out.push("u128max_p1;")

 // 2) Extreme arithmetic: u128::MAX + (-u128::MAX) == 0, 10^35 + 1.500000, 10^40e-10
 z0 = umax_d.add(umax_d.neg()) else { out.push("cancel_max;"); decimal.from_int(1) }
 if !z0.is_zero() || z0.is_neg(): out.push("cancel_zero;")
 e35 = decimal.parse("1e35") ?? decimal.zero()
 f15 = decimal.parse("1.500000") ?? decimal.zero()
 s35 = e35.add(f15) else { out.push("add_strip;"); decimal.zero() }
 if !deq(s35, "100000000000000000000000000000000001.5"): out.push("add_strip_val;")
 s40 = decimal.parse("10000000000000000000000000000000000000000e-10") else { out.push("sci40;"); decimal.zero() }
 e30 = decimal.parse("1e30") ?? decimal.zero()
 if !s40.eq(e30): out.push("sci40_val;")

 // 3) Division with d == u128::MAX (exercises high-bit restoring division & rounding!)
 q_self = umax_d.div(umax_d, 0, decimal.Round.HalfEven) else { out.push("div_self;"); decimal.zero() }
 if !deq(q_self, "1"): out.push("div_self_val;")
 umax_m1 = umax_d.sub(decimal.from_int(1)) ?? decimal.zero()
 q_he = umax_m1.div(umax_d, 0, decimal.Round.HalfEven) else { out.push("div_m1_he;"); decimal.zero() }
 q_tr = umax_m1.div(umax_d, 0, decimal.Round.Trunc) else { out.push("div_m1_tr;"); decimal.zero() }
 if !deq(q_he, "1") || !deq(q_tr, "0"): out.push("div_m1_round;")
 // Negative shift division (k > 0 and k >= 39) + exact tie vs slightly above tie
 d251 = decimal.parse("2.50000000000000000001") ?? decimal.zero()
 q251 = d251.div(decimal.from_int(1), 0, decimal.Round.HalfEven) ?? decimal.zero()
 if !deq(q251, "3"): out.push("div_above_tie;")
 tiny = decimal.parse("1e-38") ?? decimal.zero()
 qt_fl = tiny.neg().div(decimal.from_int(1), 0, decimal.Round.Floor) ?? decimal.zero()
 qt_he = tiny.div(decimal.from_int(1), 0, decimal.Round.HalfEven) ?? decimal.zero()
 if !deq(qt_fl, "-1") || !deq(qt_he, "0"): out.push("div_tiny;")
 if decimal.from_int(1).div(decimal.zero(), 4) != none: out.push("div_zero;")
 tenth = decimal.parse("0.1") ?? decimal.zero()
 if umax_d.div(tenth, 0) != none: out.push("div_ovf;")

 // 4) Comparison across extreme scale gaps without overflow
 e38 = decimal.parse("1e38") ?? decimal.zero()
 nz0 = decimal.parse("-0.00") ?? decimal.zero()
 if e38.cmp(tiny) != 1 || tiny.cmp(e38) != -1 || !nz0.eq(decimal.zero()):
  out.push("cmp_extreme;")

 // 5) Invalid parse strings never trap
 for bad in ["", "+", "-", ".", "+.", "1..2", "1e", "1e999999", "1e-999999", "1e39", "1e-39", "1\\x002", "1_2"]:
  if decimal.parse(bad) != none: out.push("bad_dec;")

 if out.len > 0:
  m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="wave3",
            name="glob_adversarial_w3",
            wave=3,
            single_threaded=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/glob
import std/fs
import std/path
import std/str
import std/vec

main() uses alloc io:
 out = str.buf_new()
 // 1) ReDoS immunity: 40-star, 30-doublestar, and brace bomb must all terminate in ms!
 p40 = str.buf_new(); for _..40 { p40.push("*a") }; p40.push("*z")
 t160 = str.repeat("a", 160)
 if glob.is_match(p40.as_str(), t160.as_str()): out.push("redos40_miss;")
 t160.push_byte('z')
 if !glob.is_match(p40.as_str(), t160.as_str()): out.push("redos40_hit;")

 ds30 = str.buf_new(); for _..30 { ds30.push("**/a/") }; ds30.push("z")
 ts80 = str.repeat("a/", 80)
 if glob.match_path(ds30.as_str(), ts80.as_str()): out.push("redos_ds;")

 bomb = str.repeat("{a,b}", 20)
 _ = glob.match_path(bomb.as_str(), "aaaaaaaaaaaaaaaaaaaa")

 // 2) Slash isolation, character classes, escapes, invalid patterns, nested & unclosed braces
 if glob.match_path("a*c", "a/c") || glob.match_path("a?c", "a/c") || glob.match_path("a[!x]c", "a/c") || glob.match_path("a[/]c", "a/c"):
  out.push("slash_cross;")
 if !glob.match_path("a/**/b", "a/b") || !glob.match_path("a/**/b", "a/x/y/b") || !glob.match_path("**/b", "b") || !glob.match_path("**/b", "/x/b"):
  out.push("ds_basic;")
 if !glob.match_path("src/{a,{b,c}}.{qq,rs}", "src/c.rs") || glob.match_path("src/{a,{b,c}}.{qq,rs}", "src/d.rs"):
  out.push("brace_nested;")
 if !glob.match_path("{unclosed", "{unclosed") || !glob.is_match("[]a]", "]") || !glob.is_match("[!]]", "x") || glob.is_match("[!]]", "]"):
  out.push("cls_brace_edge;")
 for bad in ["[", "[]", "[!]", "[^]", "abc\\\\", "[a\\\\", "a[b-c"]:
  if glob.validate(bad) || glob.is_match(bad, "a") || glob.match_path(bad, "a"): out.push("bad_pat;")

 // 3) Filesystem walk in sandbox: deterministic sorted order, depth limit, missing/NUL root rejection
 root = "{SANDBOX_DIR}"
 fs.mkdir_all(path.join(root, "d1/d2/d3").as_str()) !_: { out.push("mkdir;"); }
 fs.write_all(path.join(root, "top.qq").as_str(), "1") !_: out.push("w1;")
 fs.write_all(path.join(root, "d1/a.qq").as_str(), "2") !_: out.push("w2;")
 fs.write_all(path.join(root, "d1/b.md").as_str(), "3") !_: out.push("w3;")
 fs.write_all(path.join(root, "d1/d2/c.qq").as_str(), "4") !_: out.push("w4;")
 fs.write_all(path.join(root, "d1/d2/d3/deep.qq").as_str(), "5") !_: out.push("w5;")

 w0 = glob.walk(root, "**/*.qq", 0) !_: { out.push("w0;"); vec.new<str.Buf>() }
 w1 = glob.walk(root, "**/*.qq", 1) !_: { out.push("w1e;"); vec.new<str.Buf>() }
 w2 = glob.walk(root, "**/*.qq", 2) !_: { out.push("w2e;"); vec.new<str.Buf>() }
 wa = glob.walk(root, "**/*.qq") !_: { out.push("wae;"); vec.new<str.Buf>() }
 if w0.len != 0 || w1.len != 1 || w2.len != 2 || wa.len != 4: out.push("walk_counts;")
 if wa.len == 4 && (!str.ends_with(wa[0].as_str(), "/d1/a.qq") || !str.ends_with(wa[1].as_str(), "/d1/d2/c.qq") || !str.ends_with(wa[2].as_str(), "/d1/d2/d3/deep.qq") || !str.ends_with(wa[3].as_str(), "/top.qq")):
  out.push("walk_order;")
 bad_root = true; _ = glob.walk("/nonexistent_qq_glob_9999", "*") !io { bad_root = false; vec.new<str.Buf>() }
 if bad_root: out.push("walk_missing_ok;")
 nul_r = str.buf_new(); nul_r.push(root); nul_r.push_byte(0); nul_r.push("x")
 bad_nul = true; _ = glob.walk(nul_r.as_str(), "*") !io { bad_nul = false; vec.new<str.Buf>() }
 if bad_nul: out.push("walk_nul_ok;")

 _ = fs.remove_all(root) !_: _ = 0
 if out.len > 0:
  m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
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
    # Wave 2 groups
    "http_net": cases_http_net,
    "text_formats_w2": cases_text_formats_w2,
    "fs_path_time": cases_fs_path_time,
    "crypto_encodings_w2": cases_crypto_encodings_w2,
    "core_data_gfx_ui": cases_core_data_gfx_ui,
    # Wave 3 group
    "wave3": cases_wave3,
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
    if rc == -1:
        return BackendResult(
            backend=backend,
            status="RUNNER_FAIL",
            severity="P1_PARITY",
            detail=etext[:140] or "could not start the executable",
            elapsed_s=elapsed_s,
        )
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
    if out in ("OK\n", "OK\r\n"):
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
        detail=f"unexpected output: {out[:140]!r}",
        elapsed_s=elapsed_s,
    )


@dataclass(frozen=True)
class Backend:
    name: str
    compiler: str
    target: str
    runner: Tuple[str, ...] = ()

    def accepts(self, case: TortureCase) -> bool:
        return self.target != "interp" or (case.single_threaded and not case.skip_interp)


def run_case(
    case: TortureCase,
    workdir: Path,
    backends: List[Backend],
    default_timeout: float,
    verify_output: bool,
) -> CaseReport:
    report = CaseReport(group=case.group, name=case.name)
    timeout_s = min(case.timeout_s, default_timeout)
    for be in backends:
        if not be.accepts(case):
            continue
        directory = workdir / be.name
        directory.mkdir(parents=True)
        src = directory / f"{case.name}.qq"
        src.write_text(case.source(directory / "sandbox"), encoding="utf-8")
        if be.target == "interp":
            cmd = [be.compiler, "run", "-t", "interp", str(src), "--", *case.args]
        else:
            binary = directory / "program"
            flags = ["--verify-output"] if verify_output else []
            build = [be.compiler, "build", "-t", be.target, *flags, "-o", str(binary), str(src)]
            start = time.monotonic()
            rc, out, err, to = run_cmd(build, max(20.0, timeout_s), ROOT)
            if to or rc or not binary.is_file() or not binary.stat().st_size:
                detail = (err or out).strip().splitlines()
                msg = "build timed out" if to else (detail[0] if detail else f"missing output or rc={rc}")
                report.results.append(BackendResult(be.name, "BUILD_FAIL", "P1_PARITY", msg[:140], time.monotonic() - start))
                continue
            cmd = [*be.runner, str(binary), *case.args]
        start = time.monotonic()
        rc, out, err, to = run_cmd(cmd, timeout_s, ROOT)
        report.results.append(classify_run(be.name, rc, out, err, to, time.monotonic() - start, case.expected_severity))
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Adversarial Stdlib Torture Auditor for qq")
    ap.add_argument("--selfhost", default="./bin/qq", help="Path to selfhost qq binary")
    ap.add_argument("--qq", default="./target/release/qqc", help="Path to Stage 0 qqc binary")
    ap.add_argument("-j", "--jobs", type=int, default=2, help="Concurrent case workers (default 2)")
    ap.add_argument(
        "--wave",
        default="all",
        choices=["all", "1", "2", "3"],
        help="Torture wave selection: 1, 2, 3, or all (default all)",
    )
    ap.add_argument(
        "--group",
        default="all",
        choices=["all"] + list(ALL_GROUPS.keys()),
        help="Stdlib group to torture-test",
    )
    host = [t for t in DIRECT if direct_runner(t, ROOT) == ()]
    ap.add_argument(
        "--backends",
        default=",".join([*host, "c11", "interp"]),
        help="Comma-separated direct targets, c11, interp, c11-sh or interp-sh (default %(default)s)",
    )
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-test timeout in seconds")
    ap.add_argument("--verify-output", action="store_true", help="Require post-codegen verification for compiled backends")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON results")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print PASS cases too")
    args = ap.parse_args()

    if args.jobs < 1 or not math.isfinite(args.timeout) or args.timeout <= 0:
        ap.error("--jobs and --timeout must be positive, with a finite timeout")

    selfhost = str((ROOT / args.selfhost).resolve())
    stage0 = str((ROOT / args.qq).resolve())
    names = [s.strip() for s in args.backends.split(",") if s.strip()]
    if sys.platform == "linux":
        names = ["aarch64-linux" if n == "aarch64" else n for n in names]
    backends = []
    for name in dict.fromkeys(names):
        if name in DIRECT:
            runner = direct_runner(name, ROOT)
            if runner is None:
                ap.error(f"no executable runner for {name}")
            backends.append(Backend(name, selfhost, name, runner))
        elif name in ("c11", "interp", "c11-sh", "interp-sh"):
            compiler = selfhost if name.endswith("-sh") else stage0
            backends.append(Backend(name, compiler, "native" if name.startswith("c11") else "interp"))
        else:
            ap.error(f"unknown backend {name!r}")
    if not backends:
        ap.error("no backends selected")
    for be in backends:
        if not os.access(be.compiler, os.X_OK):
            ap.error(f"compiler not executable: {be.compiler}")

    cases: List[TortureCase] = []
    if args.group == "all":
        for fn in ALL_GROUPS.values():
            cases.extend(fn())
    else:
        cases.extend(ALL_GROUPS[args.group]())
    if args.wave != "all":
        want_wave = int(args.wave)
        cases = [c for c in cases if c.wave == want_wave]

    cases = [case for case in cases if any(be.accepts(case) for be in backends)]
    if not cases:
        ap.error("no runnable cases for the selected wave, group and backends")

    t_start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qq_torture_") as td, ThreadPoolExecutor(args.jobs) as pool:
        workdir = Path(td)
        # Submit large cases first, then collect results in the original order.
        order = sorted(range(len(cases)), key=lambda i: -len(cases[i].code))
        jobs = {
            i: pool.submit(
                run_case, cases[i], workdir / f"case_{i:03d}_{cases[i].name}",
                backends, args.timeout, args.verify_output,
            )
            for i in order
        }
        reports = [jobs[i].result() for i in range(len(cases))]

    elapsed = time.monotonic() - t_start
    total_runs = sum(len(r.results) for r in reports)
    pass_runs = sum(1 for r in reports for b in r.results if b.status == "PASS")
    findings = [(r, b) for r in reports for b in r.results if b.status != "PASS"]
    unique_bug_cases = sorted({(r.group, r.name) for r, _ in findings})

    print(f"=== qq Adversarial Stdlib Torture ({len(cases)} cases, {total_runs} runs, {elapsed:.2f}s) ===")
    for be in backends:
        via = f" via {' '.join(be.runner)}" if be.runner else ""
        print(f"  {be.name} = {be.compiler}{via}")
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
        sev_order = {"P0_SOUNDNESS": 0, "P0_SECURITY": 1, "P0_HANG_DEADLOCK": 2, "P0_CRASH_OOM": 3, "P1_CRYPTO_WIRE": 4, "P1_CORRUPTION": 5, "P1_PARITY": 6}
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

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
