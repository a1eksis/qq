from . import TortureCase


def cases_h2_hpack_ws() -> list[TortureCase]:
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
