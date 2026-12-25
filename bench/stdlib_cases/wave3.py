import math

from . import TortureCase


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


def cases_wave3() -> list[TortureCase]:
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
import std/time

chain(parent *context.Context, depth uint, expect_canceled bool) bool uses alloc io sync:
 child = context.with_deadline(parent, time.Instant{ns=depth})
 if depth > 0: return chain(&child, depth-1, expect_canceled)
 if expect_canceled:
  child.err() !canceled: return true !deadline: return false
  return false
 if child.is_canceled() || !child.is_expired(): return false
 true

main() uses alloc io sync:
 root = context.with_cancel(none)
 if !chain(&root, 96, false) { puts("BUG:ancestor"); return }
 root.cancel()
 if !chain(&root, 96, true) { puts("BUG:cancel"); return }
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
