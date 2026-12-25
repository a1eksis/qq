from . import TortureCase


def cases_core_data_gfx_ui() -> list[TortureCase]:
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
 // Check short buffers and offsets past the end.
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

 // Exercise invalid frame sizes, extra end calls and more than 32 nested panels.
 // Include sliders with nonfinite values or inverted bounds and steppers with nonpositive increments.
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

main() uses alloc io mem state sync:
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
