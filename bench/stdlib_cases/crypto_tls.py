from . import TortureCase


def cases_crypto_tls() -> list[TortureCase]:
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

 // Check both key validation and implicit rejection of a corrupt ciphertext.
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
