import io
import zipfile

from . import TortureCase


def cases_png_gzip_tar() -> list[TortureCase]:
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
