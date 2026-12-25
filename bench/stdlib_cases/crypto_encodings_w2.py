from . import TortureCase


def cases_crypto_encodings_w2() -> list[TortureCase]:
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

 // Ensure failure clears the prefilled output.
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
