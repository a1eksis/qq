from . import TortureCase


def cases_kv() -> list[TortureCase]:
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
 // Only exact frame boundaries (8, 27, 61, 88, 103) produce valid prefixes.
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
