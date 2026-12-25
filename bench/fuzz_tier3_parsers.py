#!/usr/bin/env python3
"""Permanent Tier 3 stdlib parser and protocol security fuzzer for `qq`.

Compiles one unified C11 driver binary covering all 23 Tier 3 parser and
protocol modules (`xml`, `html`, `yaml`, `json`, `toml`, `csv`, `http`, `url`,
`cookies`, `multipart`, `dns`, `ws`, `hpack`, `h2`, `tls`, `tls13`, `regex`,
`template`, `tar`, `gzip`, `zip`, `png`, `encoding`) via `qq build -t c11` and
Clang with strict AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer:

  clang -std=c11 -O1 -gline-tables-only -fno-omit-frame-pointer \
        -fno-strict-aliasing -ffp-contract=off \
        -fsanitize=address,undefined -fno-sanitize-recover=all

Runtime checks per test case:
  - ASan memory safety violations (heap/stack overflow, UAF, double-free)
  - LSan memory leaks (`ASAN_OPTIONS=detect_leaks=1:abort_on_error=1`)
  - UBSan undefined behavior (`UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`)
  - Runtime traps / panics / aborts on untrusted input
  - Algorithmic DoS / hangs exceeding `--timeout-ms`
  - Memory amplification (child `VmHWM` peak RSS from `/proc/self/status`) and
    output blowup exceeding `--amp-ratio` (and `--max-rss-mb`)

Two input generators run for every selected module:
  1. Structured adversarial corpus (nesting bombs, alias bombs, decompression
     bombs, integer-overflow headers, path traversal, pointer loops, ReDoS,
     glob backtracking, smuggling, and non-canonical framing)
  2. Deterministic mutation fuzzing seeded from realistic valid protocol inputs
     (bit flips, byte flips, truncation, splicing, chunk duplication, boundary
     integers, and control/UTF-8 injection).

Usage:
  python3 -B bench/fuzz_tier3_parsers.py --quick
  python3 -B bench/fuzz_tier3_parsers.py --rounds 300 --seed 1 --module all
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import gzip as pygzip
import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QQ = ROOT / "bin" / "qq"
DEFAULT_STD = ROOT / "std"
CLANG_BIN = shutil.which("clang") or "/usr/bin/clang"

MODULES: Tuple[str, ...] = (
    "xml",
    "html",
    "yaml",
    "json",
    "toml",
    "csv",
    "http",
    "url",
    "cookies",
    "multipart",
    "dns",
    "ws",
    "hpack",
    "h2",
    "tls",
    "tls13",
    "regex",
    "template",
    "tar",
    "gzip",
    "zip",
    "png",
    "encoding",
)

CLANG_SAN_FLAGS = [
    "-std=c11",
    "-O1",
    "-gline-tables-only",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
]

ASAN_OPTIONS = (
    "detect_leaks=1:"
    "detect_stack_use_after_return=1:"
    "strict_string_checks=1:"
    "abort_on_error=1"
)
UBSAN_OPTIONS = "print_stacktrace=1:halt_on_error=1"

# Unified QQ driver invoked as: <bin> <module> <input_file>
# Reads bytes from <input_file>, exercises the target module's public parser
# entrypoints, and prints `OUT_BYTES=<n> RSS_KB=<hwm>` so the harness tracks
# both output blowup and true post-exec child peak RSS without fork pollution.
DRIVER_QQ = r'''import std/bytes
import std/cookies
import std/csv
import std/dns
import std/encoding
import std/fs
import std/gzip
import std/h2
import std/hpack
import std/html
import std/http
import std/io
import std/json
import std/json_ext
import std/multipart
import std/os
import std/png
import std/regex
import std/str
import std/tar
import std/template
import std/tls
import std/tls13
import std/toml
import std/url
import std/vec
import std/ws
import std/xml
import std/yaml
import std/zip

_read_vmhwm_kb() uint uses io alloc:
 b = fs.read_limit("/proc/self/status", 65536) !_: return 0
 s = b.as_str()
 if str.find(s, "VmHWM:") as idx:
  i = idx + 6
  while i < s.len && (s[i] == ' ' || s[i] == '\t'): i++
  v uint = 0
  while i < s.len && s[i] >= '0' && s[i] <= '9':
   v = v * 10 + ((s[i] - '0') as uint)
   i++
  return v
 0

_fuzz_xml(s str) uint uses alloc:
 out_n = 0
 sc = xml.scanner(s, 128)
 steps = 0
 while steps < 8192:
  steps++
  tok = sc.next() !bad_xml: break
  out_n += tok.raw.len
  if tok.kind == xml.TokKind.eof: break
  it = tok.attr_iter()
  asteps = 0
  while asteps < 1024:
   asteps++
   a = it.next() !bad_xml: break
   if a == none: break
 u = xml.unescape(s) !bad_xml: str.buf_new()
 out_n += u.len
 out_n

_fuzz_html(s str) uint uses alloc:
 out_n = 0
 p = html.parse(s)
 pos = 0
 txt = str.buf_new()
 low = str.buf_new()
 dec = str.buf_new()
 ait = html.attrs()
 steps = 0
 while steps < 8192:
  steps++
  t = p.next(&pos, &txt) else break
  ait.clear()
  asteps = 0
  while asteps < 1024:
   asteps++
   if t.next_attr(&ait, &low, &dec) as a:
    out_n += a.key.len + a.value.len
   else:
    break
 out_n += txt.len
 _ = html.decode(s, &dec)
 out_n += dec.len
 out_n

_fuzz_yaml(s str) uint uses alloc:
 out_n = 0
 d = yaml.parse(s, 64) !bad_yaml: return 0
 r = d.root()
 _ = d.kind(r)
 _ = d.get_path("a.b.0")
 y = d.to_yaml() !limit: str.buf_new()
 out_n += y.len
 out_n

_fuzz_json(s str) uint uses alloc:
 out_n = 0
 ok = json.validate(s)
 _ = json.obj_get(s, "a")
 gs = json.obj_get_str(s, "a")
 if gs as b:
  out_n += b.len
 oi = json.obj_iter(s)
 steps = 0
 while steps < 4096:
  steps++
  if oi.next() as kv:
   out_n += kv.0.len
  else:
   break
 ai = json.arr_iter(s)
 steps = 0
 while steps < 4096:
  steps++
  if ai.next() as el:
   out_n += el.len
  else:
   break
 if ok:
  p2 = json.pretty(s, 2) !_: str.buf_new()
  out_n += p2.len
  p16 = json.pretty(s, 16) !_: str.buf_new()
  if p16.len > out_n: out_n = p16.len
 u = str.buf_new()
 json.unescape_str(s, &u) !badjson: _ = 0
 out_n += u.len
 _ = json_ext.parse_f64_str(s)
 pr = json.parser(s)
 _ = pr.parse_i64()
 pr2 = json.parser(s)
 _ = pr2.parse_u64()
 pr3 = json.parser(s)
 _ = pr3.parse_f64()
 out_n

_fuzz_toml(s str) uint uses alloc:
 out_n = 0
 d = toml.parse(s) !_: {
  pool = str.buf_new()
  _ = toml.unquote(s, &pool) !badtoml: ""
  arr = vec.new<str>()
  toml.parse_str_array(s, &arr, &pool) !badtoml: _ = 0
  kvs = vec.new<toml.Kv>()
  toml.parse_inline_table(s, &kvs, &pool) !badtoml: _ = 0
  return pool.len
 }
 n = d.len()
 i = 0
 while i < n && i < 256:
  out_n += d.section(i).len + d.key(i).len + d.val(i).len
  i++
 d.close()
 out_n

_fuzz_csv(s str) uint uses alloc:
 out_n = 0
 fields = csv.reader(s, ',')
 scratch = str.buf_new()
 steps = 0
 while steps < 8192:
  steps++
  got = fields.next_field(&scratch) !badquote: break
  if field = got: out_n += field.val.len
  else: break
 scratch.close()
 rd = csv.reader(s, ',')
 row = csv.row_new()
 steps = 0
 while steps < 256:
  steps++
  got = rd.next_row(&row) !badquote: break
  if !got: break
 row.close()
 t = csv.parse_all(s) !_: return out_n
 nr = t.rows()
 r = 0
 while r < nr && r < 256:
  nc = t.row_len(r)
  c = 0
  while c < nc && c < 64:
   if t.at(r, c) as cell:
    out_n += cell.len
   c++
  r++
 t.close()
 out_n

_fuzz_http(s str) uint uses alloc:
 out_n = 0
 b1 = str.buf_new()
 b1.push(s)
 req = http.parse_req_buf(b1, 1048576) !_: {
  b2 = str.buf_new()
  b2.push(s)
  resp = http.parse_resp_buf(b2, 1048576, false) !_: return 0
  out_n += resp.body().len + resp.upgrade_bytes().len
  _ = resp.header("content-type")
  _ = resp.should_keep_alive()
  resp.close()
  b2h = str.buf_new()
  b2h.push(s)
  resph = http.parse_resp_buf(b2h, 1048576, true) !_: return out_n
  out_n += resph.body().len
  _ = resph.should_keep_alive()
  resph.close()
  return out_n
 }
 out_n += req.method().len + req.path().len + req.body().len
 _ = req.header("host")
 _ = req.should_keep_alive()
 req.close()
 b3 = str.buf_new()
 b3.push(s)
 resp2 = http.parse_resp_buf(b3, 1048576, false) !_: return out_n
 out_n += resp2.body().len + resp2.upgrade_bytes().len
 resp2.close()
 out_n

_fuzz_url(s str) uint uses alloc:
 out_n = 0
 _ = url.parse_target(s) !badurl: (url.Url{}, "")
 np = url.normalize_path(s)
 out_n += np.len
 dc = url.decode(s) !badurl: str.buf_new()
 out_n += dc.len
 _ = url.query_get(s, "k")
 qd = url.query_get_dec(s, "k") !badurl: str.buf_new()
 out_n += qd.len
 out_n

_fuzz_cookies(s str) uint uses alloc:
 out_n = 0
 r = cookies.reader(s)
 steps = 0
 while steps < 4096:
  steps++
  p = r.next() !badcookie: break
  if p as pair:
   out_n += pair.name.len + pair.value.len
  else:
   break
 _ = cookies.get(s, "session") !_: none
 out_n

_fuzz_multipart(s str) uint uses alloc:
 out_n = 0
 ct = "multipart/form-data; boundary=BOUND"
 body = s
 if str.find(s, "\r\n\r\n") as sep:
  if sep < 256 && str.starts_with(s, "CT:"):
   ct = s[3..sep]
   body = s[sep + 4..]
 r = multipart.reader(body, ct) !badmultipart: return 0
 steps = 0
 while steps < 1024:
  steps++
  p = r.next() !badmultipart: break
  if p as part:
   out_n += part.name.len + part.data.len
  else:
   break
 out_n

_fuzz_dns(s str) uint uses alloc:
 out_n = 0
 nm = str.buf_new()
 _ = dns.decode_name(s, 0, &nm) !bad_dns: 0
 out_n += nm.len
 tx = dns.decode_txt(s) !bad_dns: str.buf_new()
 out_n += tx.len
 _ = dns.decode_domain_rdata(s, s, 0) !bad_dns: str.buf_new()
 _ = dns.decode_mx(s, s, 0) !bad_dns: (0, str.buf_new())
 _ = dns.decode_srv(s, s, 0) !bad_dns: dns.Srv{}
 en = str.buf_new()
 dns.encode_name_into(s, &en) !bad_name: _ = 0
 out_n += en.len
 m = dns.decode(s) !bad_dns: return out_n
 qi = 0
 while qi < m.questions.len:
  if m.question(qi) as q:
   out_n += q.name_str().len
  qi++
 ai = 0
 while ai < m.answers.len:
  if m.answer(ai) as rec:
   out_n += rec.name_str().len + rec.rdata_bytes().len
   if rec.rtype == dns.TYPE_TXT:
    _ = dns.decode_txt(rec.rdata_bytes()) !bad_dns: str.buf_new()
   elif rec.rtype == dns.TYPE_MX:
    _ = dns.decode_mx(s, rec.rdata_bytes(), rec.rdata_off) !bad_dns: (0, str.buf_new())
   elif rec.rtype == dns.TYPE_SRV:
    _ = dns.decode_srv(s, rec.rdata_bytes(), rec.rdata_off) !bad_dns: dns.Srv{}
  ai++
 ni = 0
 while ni < m.authorities.len:
  if m.authority(ni) as rec:
   out_n += rec.name_str().len + rec.rdata_bytes().len
  ni++
 ri = 0
 while ri < m.additionals.len:
  if m.additional(ri) as rec:
   out_n += rec.name_str().len + rec.rdata_bytes().len
  ri++
 out_n

_fuzz_ws(s str) uint uses alloc:
 out_n = 0
 b = str.buf_new()
 b.push(s)
 pos = 0
 steps = 0
 while pos < b.len && steps < 64:
  steps++
  fr, used = ws.decode_frame(b[pos..], 1048576) !_: break
  out_n += fr.payload.len
  fr.close()
  if used == 0: break
  pos += used
 _ = ws.verify_accept(s, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
 out_n

_fuzz_hpack(s str) uint uses alloc:
 out_n = 0
 pos = 0
 _ = hpack.dec_int(s, &pos, 5)
 dt = hpack.dyn_table(4096)
 ob = str.buf_new()
 oh = vec.new<hpack.Hdr>()
 hpack.decode_block_dyn_lim(&dt, s, 512, 65536, &ob, &oh) !badhpack: _ = 0
 out_n += ob.len
 ob2 = str.buf_new()
 oh2 = vec.new<hpack.Hdr>()
 hpack.decode_block(s, 512, &ob2, &oh2) !badhpack: _ = 0
 out_n += ob2.len
 dt.close()
 out_n

_fuzz_h2(s str) uint uses alloc:
 out_n = 0
 pos = 0
 steps = 0
 dt = hpack.dyn_table(4096)
 while pos < s.len && steps < 64:
  steps++
  if h2.parse_frame(s[pos..], 16384) as tup:
   ft, _fl, _sid, pl, used = tup
   out_n += pl.len
   if ft == 1 || ft == 9:
    ob = str.buf_new()
    oh = vec.new<hpack.Hdr>()
    hpack.decode_block_dyn_lim(&dt, pl, 256, 65536, &ob, &oh) !badhpack: _ = 0
    _ = h2.validate_req_headers(ob.as_str(), &oh)
    out_n += ob.len
   if used == 0: break
   pos += used
  else:
   break
 ob2 = str.buf_new()
 oh2 = vec.new<hpack.Hdr>()
 hpack.decode_block_dyn_lim(&dt, s, 256, 65536, &ob2, &oh2) !badhpack: _ = 0
 _ = h2.validate_req_headers(ob2.as_str(), &oh2)
 dt.close()
 cfg = h2.default_config()
 cfg.set_pseudo_order(s) !badh2: _ = 0
 cfg.close()
 out_n

_fuzz_tls(s str) uint uses alloc:
 out_n = 0
 _ = tls.parse_record(s)
 _ = tls.parse_alert(s)
 _ = tls.parse_server_hello(s) !badtls: tls.ServerHello{}
 _ = tls.parse_cert_list(s, true) !badtls: 0
 _ = tls.parse_cert_list(s, false) !badtls: 0
 cfg = tls.parse_client_hello(s) !badtls: return 0
 j3 = tls.ja3_str(&cfg)
 j4 = tls.ja4_str(&cfg, false, false)
 out_n += j3.len + j4.len
 cfg.close()
 out_n

_fuzz_tls13(s str) uint uses alloc io:
 out_n = 0
 _ = tls13.ch_extract(s, tls13.GROUP_X25519)
 _ = tls13.ch_extract(s, tls13.GROUP_X25519_MLKEM768)
 _ = tls13.sh_extract(s, tls13.GROUP_X25519)
 _ = tls13.ee_ok(s)
 sec = "0123456789abcdef0123456789abcdef"
 ts = tls13.traffic_state(sec) !badlen: return 0
 pt byte[16640]
 _, pn = tls13.decrypt_record_str(&ts, s, pt[..]) !_: (0, 0)
 out_n += pn
 sh = tls13.server_new()
 sf = sh.accept(s) !_: str.buf_new()
 out_n += sf.len
 if sf.len > 0:
  sh.finish(s) !_: _ = 0
 ch = tls13.client_new("example.com", tls13.GROUP_X25519)
 _ = ch.start() !_: return out_n
 cf = ch.finish(s) !_: str.buf_new()
 out_n += cf.len
 out_n

_fuzz_regex(s str) uint uses alloc:
 out_n = 0
 pat = s
 hay = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"
 rep_tpl = "[$0]"
 if str.index_of_byte(s, 0) as z:
  pat = s[..z]
  rest = s[z + 1..]
  if str.index_of_byte(rest, 0) as z2:
   hay = rest[..z2]
   rep_tpl = rest[z2 + 1..]
  else:
   hay = rest
 _ = regex.glob(pat, hay)
 rx = regex.compile(pat) !badregex: return 0
 _ = rx.is_match(hay)
 ms = rx.find_all(hay)
 out_n += ms.len * 16
 _ = rx.captures(hay)
 rep = rx.replace_all(hay, rep_tpl)
 out_n += rep.len
 sp = rx.split(hay)
 out_n += sp.len * 8
 rx.close()
 out_n

_fuzz_template(s str) uint uses alloc:
 out_n = 0
 ctx = template.ctx_new()
 ctx.set("name", "<script>alert(1)</script>")
 ctx.set("url", "https://example.com/?a=1&b=2")
 ctx.set_bool("ok", true)
 ctx.set_bool("no", false)
 ctx.set_int("n", 7)
 i = 0
 while i < 8:
  ctx.push_list("items", "item")
  rid = ctx.push_row("rows")
  ctx.row_set(rid, "k", "val")
  i++
 ctx.set_max_output(262144)
 err = template.error_new()
 t = template.compile(s, &err, 65536, 20000) !bad_tmpl: return 0
 rh = t.render_html(&ctx, &err) !bad_tmpl: str.buf_new()
 out_n += rh.len
 rt = t.render_text(&ctx, &err) !bad_tmpl: str.buf_new()
 out_n += rt.len
 out_n

_fuzz_tar(s str) uint uses alloc:
 out_n = 0
 _ = tar.is_safe_rel_path(s)
 a = tar.parse_str(s, 512, 1048576) !_: return 0
 n = a.len()
 i = 0
 while i < n && i < 256:
  out_n += a.entry_name(i).len + a.entry_data(i).len
  i++
 a.close()
 out_n

_fuzz_gzip(s str) uint uses alloc:
 out_n = 0
 b1 = gzip.inflate_str(s, 1048576) !_: str.buf_new()
 out_n += b1.len
 b2 = gzip.decompress_str(s, 1048576) !_: str.buf_new()
 out_n += b2.len
 pfx = str.buf_from("PFX:")
 gzip.inflate_into(s, &pfx, 4096) !_: _ = 0
 pfx2 = str.buf_from("PFX:")
 gzip.decompress_into(s, &pfx2, 4096) !_: _ = 0
 out_n

_fuzz_zip(s str) uint uses alloc:
 out_n = 0
 a = zip.parse_str(s, 512, 1048576) !_: return 0
 n = a.len()
 i = 0
 while i < n && i < 256:
  out_n += a.entry_name(i).len + a.entry_data(i).len
  i++
 a.close()
 out_n

_fuzz_png(s str) uint uses alloc:
 im = png.decode_limited(s, 262144) !_: return 0
 out_n = im.as_bytes().len
 im.close()
 out_n

_fuzz_encoding(s str) uint uses alloc:
 out_n = 0
 h = encoding.hex_decode(s) !bad_hex: str.buf_new()
 out_n += h.len
 b1 = encoding.b64_decode(s) !bad_base64: str.buf_new()
 out_n += b1.len
 b2 = encoding.b64_raw_decode(s) !bad_base64: str.buf_new()
 out_n += b2.len
 b3 = encoding.b64url_decode(s) !bad_base64: str.buf_new()
 out_n += b3.len
 b4 = encoding.b64url_pad_decode(s) !bad_base64: str.buf_new()
 out_n += b4.len
 dec = encoding.b64_decoder(encoding.Base64.Standard)
 sd = str.buf_new()
 pos = 0
 while pos < s.len:
  end = if pos + 3 < s.len: pos + 3 else: s.len
  dec.write(s[pos..end], &sd) !bad_base64: break
  pos = end
 dec.finish(&sd) !bad_base64: _ = 0
 hdec = encoding.HexDec{}
 hd = str.buf_new()
 pos = 0
 while pos < s.len:
  end = if pos + 3 < s.len: pos + 3 else: s.len
  hdec.write(s[pos..end], &hd) !bad_hex: break
  pos = end
 hdec.finish() !bad_hex: _ = 0
 out_n += sd.len + hd.len
 out_n

main() uses io alloc:
 mod = os.arg_at(1) else { io.eprintln("usage: driver <module> <file>"); os.exit(2); return }
 path = os.arg_at(2) else { io.eprintln("usage: driver <module> <file>"); os.exit(2); return }
 raw = fs.read_limit(path, 4194304) !_: { io.eprintln("read_err"); os.exit(2); return }
 s = raw.as_str()
 out_n uint = 0
 if mod == "xml": out_n = _fuzz_xml(s)
 elif mod == "html": out_n = _fuzz_html(s)
 elif mod == "yaml": out_n = _fuzz_yaml(s)
 elif mod == "json": out_n = _fuzz_json(s)
 elif mod == "toml": out_n = _fuzz_toml(s)
 elif mod == "csv": out_n = _fuzz_csv(s)
 elif mod == "http": out_n = _fuzz_http(s)
 elif mod == "url": out_n = _fuzz_url(s)
 elif mod == "cookies": out_n = _fuzz_cookies(s)
 elif mod == "multipart": out_n = _fuzz_multipart(s)
 elif mod == "dns": out_n = _fuzz_dns(s)
 elif mod == "ws": out_n = _fuzz_ws(s)
 elif mod == "hpack": out_n = _fuzz_hpack(s)
 elif mod == "h2": out_n = _fuzz_h2(s)
 elif mod == "tls": out_n = _fuzz_tls(s)
 elif mod == "tls13": out_n = _fuzz_tls13(s)
 elif mod == "regex": out_n = _fuzz_regex(s)
 elif mod == "template": out_n = _fuzz_template(s)
 elif mod == "tar": out_n = _fuzz_tar(s)
 elif mod == "gzip": out_n = _fuzz_gzip(s)
 elif mod == "zip": out_n = _fuzz_zip(s)
 elif mod == "png": out_n = _fuzz_png(s)
 elif mod == "encoding": out_n = _fuzz_encoding(s)
 else:
  io.eprintln("unknown_module")
  os.exit(2)
 rss_kb = _read_vmhwm_kb()
 io.println(f"OUT_BYTES={out_n} RSS_KB={rss_kb}")
'''


# ---------------------------------------------------------------------------
# Realistic binary seed builders (valid archives, images, packets, records)
# ---------------------------------------------------------------------------

def _make_tar_bytes(entries: Sequence[Tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _make_tar_raw_header(name: bytes, size: int, typeflag: bytes = b"0",
                         prefix: bytes = b"", mode: bytes = b"0000644\x00",
                         size_field: Optional[bytes] = None) -> bytes:
    hdr = bytearray(512)
    hdr[0:len(name[:100])] = name[:100]
    hdr[100:100 + len(mode[:8])] = mode[:8]
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    sf = size_field if size_field is not None else f"{size:011o}\x00".encode("ascii")
    hdr[124:124 + len(sf[:12])] = sf[:12]
    hdr[136:148] = b"00000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag[:1]
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    hdr[345:345 + len(prefix[:155])] = prefix[:155]
    cksum = sum(hdr)
    hdr[148:156] = f"{cksum:06o}\x00 ".encode("ascii")
    return bytes(hdr)


def _make_zip_bytes(entries: Sequence[Tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, comp in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = comp
            zf.writestr(zi, data)
    return buf.getvalue()


def _make_png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _make_png(w: int, h: int, ctype: int = 6, raw_rows: Optional[bytes] = None,
              zlib_override: Optional[bytes] = None,
              extra_chunks: Sequence[Tuple[bytes, bytes]] = ()) -> bytes:
    ihdr = struct.pack(">IIBBBBB", w, h, 8, ctype, 0, 0, 0)
    bpp = {0: 1, 2: 3, 4: 2, 6: 4}.get(ctype, 4)
    if zlib_override is not None:
        zdata = zlib_override
    else:
        if raw_rows is None:
            raw_rows = (b"\x00" + bytes([0x41] * (w * bpp))) * h
        zdata = zlib.compress(raw_rows)
    out = [b"\x89PNG\r\n\x1a\n", _make_png_chunk(b"IHDR", ihdr)]
    for tag, payload in extra_chunks:
        out.append(_make_png_chunk(tag, payload))
    out.append(_make_png_chunk(b"IDAT", zdata))
    out.append(_make_png_chunk(b"IEND", b""))
    return b"".join(out)


def _make_gzip_bomb(raw_size: int) -> bytes:
    return pygzip.compress(b"\x00" * raw_size, compresslevel=9)


def _make_deflate_bomb(raw_size: int) -> bytes:
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    return comp.compress(b"\x00" * raw_size) + comp.flush()


def _make_dns_query(name_labels: Sequence[bytes], qtype: int = 1) -> bytes:
    hdr = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(lb)]) + lb for lb in name_labels) + b"\x00"
    return hdr + q + struct.pack(">HH", qtype, 1)


def _make_dns_ptr_loop() -> bytes:
    # Header with 1 question whose name pointer jumps directly back to itself (offset 12)
    hdr = struct.pack(">HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0)
    return hdr + b"\xc0\x0c" + struct.pack(">HH", 1, 1)


def _make_dns_forward_ptr() -> bytes:
    # Question name jumps forward past the question to a later label
    hdr = struct.pack(">HHHHHH", 0xCAFE, 0x8180, 1, 1, 0, 0)
    q = b"\xc0\x16" + struct.pack(">HH", 1, 1)
    ans = b"\x03www\x07example\x03com\x00" + struct.pack(">HHIH", 1, 1, 60, 4) + b"\x7f\x00\x00\x01"
    return hdr + q + ans


def _make_dns_ptr_amp() -> bytes:
    # One 253-byte name at offset 12 referenced by 650 6-byte questions -> ~164 KiB from ~4.1 KiB
    lbl = b"\x3f" + b"a" * 63
    full_name = lbl * 3 + b"\x3d" + b"b" * 61 + b"\x00"  # 254 wire bytes -> 252 text bytes
    n_extra = 650
    hdr = struct.pack(">HHHHHH", 0xABCD, 0x0100, 1 + n_extra, 0, 0, 0)
    q0 = full_name + struct.pack(">HH", 1, 1)
    q_ptr = (b"\xc0\x0c" + struct.pack(">HH", 1, 1)) * n_extra
    return hdr + q0 + q_ptr


def _make_ws_frame(fin: bool, opcode: int, payload: bytes, masked: bool = True,
                   rsv: int = 0, mask: bytes = b"\x11\x22\x33\x44") -> bytes:
    b0 = (0x80 if fin else 0) | ((rsv & 7) << 4) | (opcode & 0x0F)
    n = len(payload)
    mbit = 0x80 if masked else 0
    if n < 126:
        hdr = bytes([b0, mbit | n])
    elif n < 65536:
        hdr = bytes([b0, mbit | 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([b0, mbit | 127]) + struct.pack(">Q", n)
    if masked:
        body = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        return hdr + mask + body
    return hdr + payload


def _make_h2_frame(ftype: int, flags: int, sid: int, payload: bytes) -> bytes:
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype & 0xFF, flags & 0xFF])
    hdr += struct.pack(">I", sid & 0x7FFFFFFF)
    return hdr + payload


def _make_tls_record(ctype: int, ver: int, payload: bytes) -> bytes:
    return struct.pack(">BHH", ctype, ver, len(payload)) + payload


def _make_tls_client_hello(sni: bytes = b"example.com", dup_ext: bool = False) -> bytes:
    sni_entry = b"\x00" + struct.pack(">H", len(sni)) + sni
    sni_body = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">HH", 0, len(sni_body)) + sni_body
    ext_vers = struct.pack(">HHB", 43, 3, 2) + struct.pack(">H", 0x0304)
    ks_pub = b"\x42" * 32
    ks_entry = struct.pack(">HH", 0x001D, len(ks_pub)) + ks_pub
    ks_body = struct.pack(">H", len(ks_entry)) + ks_entry
    ext_ks = struct.pack(">HH", 51, len(ks_body)) + ks_body
    exts = ext_sni + ext_vers + ext_ks + (ext_sni if dup_ext else b"")
    body = (
        struct.pack(">H", 0x0303)
        + (b"\x11" * 32)
        + b"\x20" + (b"\x22" * 32)
        + struct.pack(">HH", 2, 0x1303)
        + b"\x01\x00"
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = bytes([1, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return _make_tls_record(0x16, 0x0301, hs)


def _make_tls_server_hello(legacy_ver: int = 0x0303) -> bytes:
    ks_pub = b"\x55" * 32
    ext_vers = struct.pack(">HHH", 43, 2, 0x0304)
    ext_ks = struct.pack(">HHHH", 51, 4 + len(ks_pub), 0x001D, len(ks_pub)) + ks_pub
    exts = ext_vers + ext_ks
    body = (
        struct.pack(">H", legacy_ver)
        + (b"\x33" * 32)
        + b"\x20" + (b"\x22" * 32)
        + struct.pack(">HB", 0x1303, 0)
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = bytes([2, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return _make_tls_record(0x16, 0x0303, hs)


# ---------------------------------------------------------------------------
# Per-module valid seeds and structured adversarial payloads
# ---------------------------------------------------------------------------

def build_corpus(module: str) -> Tuple[List[bytes], List[Tuple[str, bytes]]]:
    """Return (valid_seeds, named_adversarial_cases) for a Tier 3 module."""
    if module == "xml":
        seeds = [
            b'<r a="&#' + b'0' * 11 + b'65;">&#x' + b'0' * 17 + b'41;</r>',
            b'<r>&#' + b'0' * 4096 + b'1114111;&#x' + b'0' * 4096 + b'10FFFF;</r>',
            b'<?xml version="1.0"?><root a="1" b=\'2\'>hello &amp; <![CDATA[<x>]]><br/></root>',
            b'<!-- comment --><ns:doc xmlns:ns="http://a"><item id="1">&#65;&#x42;</item></ns:doc>',
            b'<?xml version="1.0" encoding="UTF-8" \t\r\n?><root/>',
        ]
        adv = [
            ("deep_nesting_2000", b"<a>" * 2000 + b"</a>" * 2000),
            ("mismatched_tags", b"<a><b></c></a>"),
            ("billion_laughs_doctype", b'<!DOCTYPE l [<!ENTITY a "xxxxxxxxxx"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><r>&b;</r>'),
            ("unclosed_comment", b"<!-- " + b"-" * 1024),
            ("unclosed_cdata", b"<![CDATA[" + b"]]" * 512),
            ("unclosed_pi", b"<?xml " + b"?" * 512),
            ("invalid_entity_overflow", b"<r>&#999999999999999999999999;&#x110000;&#0;&bogus;</r>"),
            ("long_entity_scalar_overflow", b"<r>&#x" + b"0" * 4096 + b"110000;</r>"),
            ("long_entity_zero", b"<r>&#" + b"0" * 4096 + b";</r>"),
            ("long_entity_unterminated", b"<r>&#x" + b"0" * 4096 + b"41</r>"),
            ("huge_attrs", b"<a " + b'k="v" ' * 1500 + b"/>"),
            ("nul_and_c0", b"<a\x00b>\x01\x02\x0b\x0c\x1f</a>"),
            ("bad_utf8_name", b"<\xff\xfe attr=\"\xc0\xaf\">\xed\xa0\x80</\xff\xfe>"),
            ("attr_amp_spam", b'<a x="' + b"&amp;" * 800 + b'"/>'),
        ]
        return seeds, adv

    if module == "html":
        seeds = [
            b'<!DOCTYPE html><html><head><title>T</title><style>a{color:red}</style></head><body><a href="x&amp;y" id=1>Hi</a></body></html>',
            b'<script>if (a < b && c > d) {}</script><div class="a b" hidden>text &#x2603;</div>',
            b'<textarea data="<b>">one &amp; <x>two</x></textarea><p>end</p>',
            b'<textarea data=\'<> " <textarea>\'>literal <x></textarea><p>end</p>',
            b'<title data="<b>">A &amp; <x>B</x></TiTlE ><p>end</p>',
        ]
        adv = [
            ("deep_div_2000", b"<div>" * 2000 + b"</div>" * 2000),
            ("abrupt_comments", b"<!--> <!---> <!-- --!> <script><!--</script>"),
            ("raw_endtag_quoted_gt", b"<title>one</title data='>'><script>one</script data='</script><p>fake</p>'><p>end</p>"),
            ("raw_endtag_unquoted_quote", b'<textarea>one</textarea a=foo"bar><p>end</p>'),
            ("raw_endtag_unterminated_quote", b"<title>one</title a='><p>end</p>"),
            ("raw_endtag_whitespace_scan", b"<title>one</title" + b" \t\n\r\x0c" * 13108 + b"><p>end</p>"),
            ("raw_endtag_unquoted_scan", b"<textarea>one</textarea a=" + b"abcXYZ019/" * 6554 + b"><p>end</p>"),
            ("raw_text_modes", b"<textarea><x></textarea><xmp><b></xmp><iframe src=1><p></iframe><plaintext><a>"),
            ("quoted_angle_scan", b'<textarea data="' + b"<" * 65536 + b'">literal <x></textarea><p>end</p>'),
            ("title_quoted_angle_scan", b'<title data="' + b"<" * 65536 + b'">literal <x></title><p>end</p>'),
            ("dup_attrs_1000", b"<a " + b"x=1 " * 1000 + b">"),
            ("entity_bomb", b"&" * 2000 + b"&#999999999999999999999;&#xdeadbeef;&CounterClockwiseContourIntegral;"),
            ("unclosed_quotes_nul", b'<a href="abc\x00def\'ghi><b\x00c=1>'),
            ("invalid_utf8", b"<div>\xff\xfe\xc0\xaf\xed\xa0\x80</div>"),
        ]
        return seeds, adv

    if module == "yaml":
        seeds = [
            b"---\na: 1\nb: [2, 3, true, null, 3.14]\nc:\n  nested: \"hello\\nworld\"\n...\n",
            b"&a\nkey: value\nlist:\n  - one\n  - two\n",
        ]
        long_str = b"A" * 512
        yaml_str_amp = (
            b's: &s "' + long_str + b'"\n'
            b"a: &a [*s,*s,*s,*s,*s,*s,*s,*s,*s,*s]\n"
            b"b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
            b"c: [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
        )
        big_str = b"B" * 4096
        yaml_str_amp_big = (
            b's: &s "' + big_str + b'"\n'
            b"a: &a [*s,*s,*s,*s,*s,*s,*s,*s,*s,*s]\n"
            b"b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
            b"c: [*b,*b,*b,*b,*b]\n"
        )
        yaml_indent_amp = b"a:\n" + b"".join(b"  " * i + b"k:\n" for i in range(1, 55)) + b"  " * 55 + b"[" + b"1," * 200 + b"1]\n"
        adv = [
            ("deep_flow_seq_1000", b"[" * 1000 + b"]" * 1000),
            ("deep_flow_map_1000", b"{" * 1000 + b"}" * 1000),
            ("deep_block_indent", b"".join(b"  " * i + b"k:\n" for i in range(150))),
            ("alias_bomb_small", b"a: &a [x, x, x, x]\nb: &b [*a, *a, *a, *a]\nc: &c [*b, *b, *b, *b]\nd: [*c, *c, *c, *c]\n"),
            ("alias_string_amp", yaml_str_amp),
            ("alias_string_amp_big", yaml_str_amp_big),
            ("nested_indent_amp", yaml_indent_amp),
            ("c0_controls_and_nul", b"a: \x00\x01\x02\x07\x0b\x0c\x1f\n"),
            ("trailing_after_end", b"---\na: 1\n...\nb: 2\n"),
            ("huge_map_keys", b"".join(f"k{i}: {i}\n".encode() for i in range(3000))),
            ("extreme_numbers", b"a: 99999999999999999999999999999\nb: -9223372036854775808\nc: 1e999999\nd: 0x7fffffffffffffff\n"),
            ("multiline_plain_fold", b"a: >\n  line1\n\n\n  line2\nb: |\n  x\n"),
            ("bad_utf8", b"k: \"\xff\xfe\xed\xa0\x80\"\n"),
        ]
        return seeds, adv

    if module == "json":
        seeds = [
            b'{"a": 1, "b": [true, false, null, -3.14e+2, "hi\\u0041"]}',
            b'[{"k": "v"}, {"nested": {"arr": [1, 2, 3]}}]',
        ]
        adv = [
            ("deep_arr_2000", b"[" * 2000 + b"]" * 2000),
            ("deep_obj_1000", b'{"a":' * 1000 + b"1" + b"}" * 1000),
            ("pretty_indent_amp", b"[" * 120 + b"0," * 500 + b"0" + b"]" * 120),
            ("pretty_indent_amp_max", b"[" * 127 + b"1," * 1500 + b"1" + b"]" * 127),
            ("surrogate_pairs", b'"\\uD800\\uDC00\\uD800\\uD800\\uDC00\\uDFFF\\u0000"'),
            ("extreme_floats", b"[1e308, 1e309, -1e-400, 0e99999999999999999, 1." + b"9" * 500 + b"]"),
            ("extreme_ints", b"[9223372036854775807, -9223372036854775808, 18446744073709551615, 18446744073709551616]"),
            ("dup_keys_bom", b'\xef\xbb\xbf{"a":1,"a":2,"a":3}'),
            ("unterminated_escapes", b'"' + b"\\" * 2000),
            ("nul_c0_utf8", b'{"a": "\x00\x01\x1f\xff\xfe"}'),
            ("swar_str_boundaries", b'{"a":"1234567","b":"12345678","c":"123456789","d":"1234567\\n","e":"12345678\\t","f":"123456789012345\\"","g":"1234567890123456"}'),
            ("swar_trailing_bs", b'"1234567\\'),
            ("swar_bad_utf8_edge", b'"1234567\xc3"'),
            ("float_slow_path_768", b"1." + b"0" * 760 + b"5e-308"),
        ]
        return seeds, adv

    if module == "toml":
        seeds = [
            b'name = "qq"\nver = 123\nok = true\ndt = 2026-01-02T03:04:05Z\n[deps]\na = { v = "1" }\n',
            b'arr = ["a", "b", "c"]\n[[items]]\nk = \'lit\'\n',
        ]
        adv = [
            ("deep_nested_arrays", b"a = " + b"[" * 500 + b"1" + b"]" * 500 + b"\n"),
            ("deep_inline_tables", b"a = " + b"{ k = " * 500 + b"1" + b" }" * 500 + b"\n"),
            ("many_keys_5000", b"".join(f"k{i} = {i}\n".encode() for i in range(5000))),
            ("leap_second_and_dates", b"d1 = 2026-01-01T23:59:60Z\nd2 = 9999-99-99T99:99:99Z\n"),
            ("hex_escape_and_unicode", b's = "\\x41\\uD800\\U00110000\\Uffffffff"\n'),
            ("extreme_ints", b"a = 9223372036854775807\nb = -9223372036854775808\nc = 9223372036854775808\nd = 0x_1_2\n"),
            ("dotted_key_explosion", b".".join(b"a" for _ in range(1000)) + b" = 1\n"),
            ("c0_nul_utf8", b"a = \"hello\x00\x07\x1f\xff\"\n"),
        ]
        return seeds, adv

    if module == "csv":
        seeds = [
            b'a,b,c\r\n1,"hello, ""world""",3\r\n4,5,6\r\n',
            b"x,y\n10,20\n",
        ]
        adv = [
            ("huge_columns", b",".join(b"x" for _ in range(4000)) + b"\n"),
            ("huge_rows", b"a,b\n" * 4000),
            ("unclosed_quote", b'"' + b'""' * 1500),
            ("embedded_nul_crlf", b'"a\x00b\r\nc","d\x00e"\r\n'),
            ("quote_smuggle", b'a,"b"c,d\n"x""y",z\n'),
            ("only_quotes", b'"' * 2048),
            ("mixed_line_endings", b"a,b\rc,d\r\ne,f\n"),
        ]
        return seeds, adv

    if module == "http":
        seeds = [
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n",
            b"POST /api HTTP/1.1\r\nHost: example.com:8080\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Type: text/plain\r\n\r\ntest",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n",
        ]
        adv = [
            ("cl_te_smuggle", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            ("dup_cl", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"),
            ("cl_u64_overflow", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n\r\nx"),
            ("empty_host_and_port", b"GET / HTTP/1.1\r\nHost: \r\n\r\n"),
            ("bad_host_port_overflow", b"GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n"),
            ("host_pct_crlf", b"GET / HTTP/1.1\r\nHost: a%0d%0a.com\r\n\r\n"),
            ("many_headers_2000", b"GET / HTTP/1.1\r\nHost: a\r\n" + b"X-A: 1\r\n" * 2000 + b"\r\n"),
            ("chunk_size_overflow", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n"),
            ("chunk_ext_and_trailers", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=" + b"a" * 2000 + b"\r\nx\r\n0\r\n\r\n"),
            ("pipelined_coalesced", b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n"),
            ("http101_upgrade", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nPAYLOAD"),
            ("nul_in_target", b"GET /\x00admin HTTP/1.1\r\nHost: a\r\n\r\n"),
        ]
        return seeds, adv

    if module == "url":
        seeds = [
            b"https://example.com:8443/v1/items?k=hello%20world&x=1",
            b"http://[::1]:80/a/b/../c?k=v",
        ]
        adv = [
            ("dotdot_escape", b"a/../../../etc/passwd"),
            ("pct_dotdot", b"https://example.com/%2e%2e/%2e%2e/etc/passwd"),
            ("host_pct_nul_crlf", b"http://evil%00%0d%0a.example.com/"),
            ("port_overflow", b"http://example.com:65536/"),
            ("port_u64_max", b"http://example.com:18446744073709551616/"),
            ("userinfo_smuggle", b"http://good.com@evil.com:80/"),
            ("ipv6_malformed", b"http://[2001:db8::1::2]:80/"),
            ("pct_trunc", b"http://example.com/%" + b"%2" * 500),
            ("backslash_host", b"http://evil.com\\@good.com/"),
            ("fragment_in_query", b"k=val#frag&k=2"),
            ("long_slashes", b"/" + b"../" * 1000),
        ]
        return seeds, adv

    if module == "cookies":
        seeds = [
            b'session=abc123; theme="dark"; empty=',
            b"a=1; b=2; c=3",
        ]
        adv = [
            ("many_cookies_3000", b"; ".join(f"c{i}=v{i}".encode() for i in range(3000))),
            ("dup_session", b"session=victim; session=attacker"),
            ("crlf_nul_injection", b"session=abc\r\nSet-Cookie: evil=1; x=\x00"),
            ("unclosed_quote", b'session="abc; evil=1'),
            ("semicolon_spam", b";" * 3000),
            ("equals_spam", b"=" * 3000),
            ("obs_chars", b"a=\"\x7f\x01\xff\"; b=1"),
        ]
        return seeds, adv

    if module == "multipart":
        seeds = [
            b'--BOUND\r\nContent-Disposition: form-data; name="a"\r\n\r\nhello\r\n--BOUND--\r\n',
            b'--BOUND\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\ndata\r\n--BOUND--\r\n',
        ]
        adv = [
            ("many_parts_1500", b"".join(b'--BOUND\r\nContent-Disposition: form-data; name="k"\r\n\r\nv\r\n' for _ in range(1500)) + b"--BOUND--\r\n"),
            ("boundary_prefix_trap", b'--BOUND\r\nContent-Disposition: form-data; name="a"\r\n\r\n' + b"\r\n--BOUNDX" * 500 + b"\r\n--BOUND--\r\n"),
            ("long_boundary_71", b"CT:multipart/form-data; boundary=" + b"A" * 71 + b"\r\n\r\n--" + b"A" * 71 + b"--\r\n"),
            ("bad_boundary_chars", b"CT:multipart/form-data; boundary=a\r\nb\r\n\r\n--a\r\nb--\r\n"),
            ("dup_disposition", b'--BOUND\r\nContent-Disposition: form-data; name="a"\r\nContent-Disposition: form-data; name="b"\r\n\r\nx\r\n--BOUND--\r\n'),
            ("missing_final_dash", b'--BOUND\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n--BOUND\r\n'),
            ("nul_in_headers", b'--BOUND\r\nContent-Disposition: form-data; name="a\x00b"\r\n\r\nx\r\n--BOUND--\r\n'),
        ]
        def quoted_boundary(encoded: bytes, decoded: bytes) -> bytes:
            return (b'CT:multipart/form-data; boundary="' + encoded + b'"\r\n\r\n--'
                    + decoded + b'\r\nContent-Disposition: form-data; name=field\r\n\r\npayload\r\n--'
                    + decoded + b'--\r\n')

        pairs = [(b"\\x", b"x"), (b"a\\:b", b"a:b"),
                 (b"a\\ b", b"a b"), (b"\\ x", b" x"),
                 (b"\\a\\b\\c", b"abc")]
        seeds += [quoted_boundary(encoded, decoded) for encoded, decoded in pairs]
        adv += [(f"quoted_pair_decoded_length_{n}", quoted_boundary(b"\\x" * n, b"x" * n))
                for n in (35, 36, 69, 70, 71)]
        adv += [("quoted_pair_invalid_" + label, quoted_boundary(encoded, decoded))
                for label, encoded, decoded in [
                    ("trailing_space", b"x\\ ", b"x "),
                    ("only_space", b"\\ ", b" "),
                    ("double_quote", b'\\"', b'"'),
                    ("backslash", b"\\\\", b"\\"),
                    ("tab", b"x\\\t", b"x\t"),
                    ("at_sign", b"x\\@", b"x@")]]
        adv.append(("quoted_pair_false_delimiter_prefixes", quoted_boundary(b"\\x", b"x").replace(
            b"payload\r\n--x--", b"payload\r\n--xX\r\n--\\x\r\nstill payload\r\n--x--")))
        adv += [("quoted_pair_" + label, ct + b"\r\n\r\n--x--") for label, ct in [
            ("incomplete", b'CT:multipart/form-data; boundary="\\x'),
            ("escaped_closing_quote", b'CT:multipart/form-data; boundary="x\\"'),
            ("unquoted", b'CT:multipart/form-data; boundary=x\\y')]]
        return seeds, adv

    if module == "dns":
        seeds = [
            _make_dns_query([b"www", b"example", b"com"], 1),
            _make_dns_query([b"mail", b"example", b"org"], 15),
        ]
        adv = [
            ("ptr_self_loop", _make_dns_ptr_loop()),
            ("ptr_mutual_loop", struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0e\xc0\x0c" + struct.pack(">HH", 1, 1)),
            ("forward_ptr", _make_dns_forward_ptr()),
            ("ptr_into_header", struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x00" + struct.pack(">HH", 1, 1)),
            ("ptr_chain_100", struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"".join(struct.pack(">H", 0xC000 | (12 + 2 * i)) for i in range(1, 100)) + b"\x00\x00\x01\x00\x01"),
            ("ptr_name_amp_650", _make_dns_ptr_amp()),
            ("huge_counts_65535", struct.pack(">HHHHHH", 1, 0x8180, 65535, 65535, 65535, 65535) + b"\x00" * 64),
            ("label_len_64_invalid", struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x40" + b"a" * 64 + b"\x00\x00\x01\x00\x01"),
            ("name_len_over_255", struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + (b"\x3f" + b"a" * 63) * 5 + b"\x00\x00\x01\x00\x01"),
            ("opt_bad_owner_dup", struct.pack(">HHHHHH", 1, 0, 0, 0, 0, 2) + b"\x01a\x00" + struct.pack(">HHIH", 41, 4096, 0, 0) + b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)),
            ("truncated_rdata", struct.pack(">HHHHHH", 1, 0x8180, 0, 1, 0, 0) + b"\x01a\x00" + struct.pack(">HHIH", 16, 1, 60, 100) + b"\xffabc"),
            ("label_with_dot_and_nul", struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x05a.b\x00c\x00" + struct.pack(">HH", 1, 1)),
        ]
        return seeds, adv

    if module == "ws":
        seeds = [
            _make_ws_frame(True, 1, b"hello websocket", masked=True),
            _make_ws_frame(True, 2, b"\x00\x01\x02\x03", masked=False),
            _make_ws_frame(True, 8, struct.pack(">H", 1000) + b"bye", masked=True),
        ]
        adv = [
            ("rsv_bits_set", _make_ws_frame(True, 1, b"hi", masked=True, rsv=7)),
            ("ctrl_frame_126", _make_ws_frame(True, 9, b"A" * 126, masked=True)),
            ("fragmented_ctrl", _make_ws_frame(False, 9, b"ping", masked=True)),
            ("invalid_utf8_text", _make_ws_frame(True, 1, b"\xff\xfe\xc0\xaf", masked=True)),
            ("split_utf8_cont", _make_ws_frame(False, 1, b"\xe2\x82", masked=True) + _make_ws_frame(True, 0, b"\xac", masked=True)),
            ("non_canonical_len16", b"\x81\x7e\x00\x05hello"),
            ("non_canonical_len64", b"\x81\x7f\x00\x00\x00\x00\x00\x00\x00\x05hello"),
            ("len64_msb_set", b"\x81\x7f\x80\x00\x00\x00\x00\x00\x00\x01a"),
            ("len64_max", b"\x81\x7f\x7f\xff\xff\xff\xff\xff\xff\xff"),
            ("bad_close_code_1005", _make_ws_frame(True, 8, struct.pack(">H", 1005), masked=True)),
            ("close_len_1", _make_ws_frame(True, 8, b"\x03", masked=True)),
            ("reserved_opcode_3", _make_ws_frame(True, 3, b"x", masked=True)),
        ]
        return seeds, adv

    if module == "hpack":
        seeds = [
            b"\x82\x86\x84\x41\x0fwww.example.com",
            b"\x40\x04test\x05value\xbe",
        ]
        adv = [
            ("int_overflow_varint", b"\xff" + b"\xff" * 20 + b"\x00"),
            ("dyn_table_bomb", b"\x40\x01a\x7f\x80\x01" + b"A" * 256 + b"\xbe" * 400),
            ("dyn_table_amp_512", b"\x40\x01a\x7f\x80\x01" + b"B" * 256 + b"\xbe" * 250),
            ("table_size_update_huge", b"\x3f\xff\xff\xff\xff\x7f"),
            ("table_size_mid_block", b"\x82\x20"),
            ("index_zero", b"\x80"),
            ("index_oob", b"\xff\xff\xff\x01"),
            ("huffman_eos_padding_bad", b"\x00\x01a\x84\xff\xff\xff\xff"),
            ("huffman_invalid_pad", b"\x00\x01a\x81\x00"),
            ("huffman_non_eos_zeros", b"\x00\x01a\x82\xff\x00"),
            ("empty_table_evict_loop", b"\x20" * 500 + b"\x82"),
        ]
        return seeds, adv

    if module == "h2":
        seeds = [
            _make_h2_frame(1, 0x05, 1, b"\x82\x86\x84\x41\x0bexample.com"),
            _make_h2_frame(4, 0x00, 0, struct.pack(">HI", 1, 4096)),
        ]
        adv = [
            ("oversized_frame_len", b"\xff\xff\xff\x00\x00\x00\x00\x00\x01AAAA"),
            ("dup_pseudo_headers", _make_h2_frame(1, 0x05, 1, b"\x82\x82\x86\x84")),
            ("pseudo_after_regular", _make_h2_frame(1, 0x05, 1, b"\x00\x01x\x011\x82\x86\x84")),
            ("uppercase_header", _make_h2_frame(1, 0x05, 1, b"\x82\x86\x84\x00\x04Host\x01a")),
            ("conn_header_forbidden", _make_h2_frame(1, 0x05, 1, b"\x82\x86\x84\x00\x0aconnection\x05close")),
            ("hpack_bomb_in_headers", _make_h2_frame(1, 0x05, 1, b"\x40\x01a\x40" + b"A" * 64 + b"\xbe" * 300)),
            ("connect_with_path", _make_h2_frame(1, 0x05, 1, b"\x00\x07:method\x07CONNECT\x84\x86")),
            ("empty_path", _make_h2_frame(1, 0x05, 1, b"\x82\x86\x00\x05:path\x00")),
            ("crlf_in_val", _make_h2_frame(1, 0x05, 1, b"\x82\x86\x84\x00\x01x\x04a\r\nb")),
        ]
        return seeds, adv

    if module == "tls":
        seeds = [
            _make_tls_client_hello(),
            _make_tls_server_hello(),
            _make_tls_record(0x15, 0x0303, b"\x02\x28"),
        ]
        adv = [
            ("dup_ext_ch", _make_tls_client_hello(dup_ext=True)),
            ("oversized_record_len", b"\x16\x03\x01\xff\xff" + b"\x00" * 64),
            ("zero_len_record", b"\x16\x03\x01\x00\x00"),
            ("truncated_ch", _make_tls_client_hello()[:45]),
            ("bad_comp_methods", _make_tls_client_hello().replace(b"\x01\x00", b"\x01\x01", 1)),
            ("bad_sh_legacy_ver", _make_tls_server_hello(legacy_ver=0x0304)),
            ("many_ciphers", _make_tls_record(0x16, 0x0301, b"\x01\x00\x04\x2b\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 1000) + b"\x13\x03" * 500 + b"\x01\x00\x00\x00")),
            ("cert_list_overflow", _make_tls_record(0x16, 0x0303, b"\x0b\x00\x00\x10\x00\xff\xff\xff" + b"\x00" * 12)),
            ("ext_len_mismatch", _make_tls_client_hello() + b"\x00\x00"),
        ]
        return seeds, adv

    if module == "tls13":
        seeds = [
            _make_tls_client_hello(),
            _make_tls_server_hello(),
            b"\x08\x00\x00\x02\x00\x00",
        ]
        adv = [
            ("fragmented_ch_records", _make_tls_record(0x16, 0x0301, _make_tls_client_hello()[5:20]) + _make_tls_record(0x16, 0x0301, _make_tls_client_hello()[20:])),
            ("dup_ext_ch", _make_tls_client_hello(dup_ext=True)),
            ("bad_keyshare_len", _make_tls_client_hello()[:-4]),
            ("decrypt_short_rec", _make_tls_record(0x17, 0x0303, b"\x00" * 10)),
            ("decrypt_max_plus_1", _make_tls_record(0x17, 0x0303, b"\x00" * 16641)),
            ("decrypt_bad_tag", _make_tls_record(0x17, 0x0303, b"\xaa" * 32)),
            ("ee_malformed_ext", b"\x08\x00\x00\x06\x00\x04\x00\x00\xff\xff"),
            ("hrr_magic", _make_tls_server_hello()[:11] + bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c") + _make_tls_server_hello()[43:]),
        ]
        return seeds, adv

    if module == "regex":
        seeds = [
            b"a+b\x00aaab",
            b"([0-9]+)-([a-z]+)\x00123-abc",
            b"*.txt\x00dir/file.txt",
        ]
        adv = [
            ("redos_nested_plus", b"(a+)+b\x00" + b"a" * 35 + b"c"),
            ("redos_nested_star", b"(a*)*b\x00" + b"a" * 35 + b"c"),
            ("redos_alt_overlap", b"(a|aa)+b\x00" + b"a" * 35 + b"c"),
            ("redos_quant_chain", b"a*a*a*a*a*a*a*c\x00" + b"a" * 40 + b"b"),
            ("glob_quadratic_bomb", b"*a" * 60 + b"b\x00" + b"a" * 1500),
            ("glob_star_chain_400", b"*a" * 200 + b"b\x00" + b"a" * 2000),
            ("deep_parens_500", b"(" * 500 + b"a" + b")" * 500 + b"\x00a"),
            ("huge_repeat_bounds", b"a{999999999}\x00a"),
            ("repeat_inversion", b"a{10,2}\x00aaaaa"),
            ("nested_repeat_blowup", b"((a{10}){10}){10}\x00" + b"a" * 100),
            ("char_class_edge", b"[z-a][\\d-\\w][^]\x00abc"),
            ("empty_alt_nullable", b"(|a)*\x00aaaa"),
            ("escape_trailing_bs", b"abc\\\x00abc"),
            ("bad_utf8_class", b"[\x80-\xff]+\x00\xff\xfe"),
            ("replace_all_amp", b"a\x00" + b"a" * 512 + b"\x00" + b"X" * 256),
        ]
        return seeds, adv

    if module == "template":
        seeds = [
            b"<h1>{{ name }}</h1>{% if ok %}{% for x in items %}{{ x }}{% end %}{% end %}",
            b"<a href=\"{{ url }}\">{{ n }}</a>{# comment #}",
            b"{% for r in rows %}{{ loop.index }}:{{ r.k }}{% else %}empty{% end %}",
        ]
        adv = [
            ("nested_for_explosion", b"{% for a in items %}{% for b in items %}{% for c in items %}{% for d in items %}{% for e in items %}{{ name }}{% end %}{% end %}{% end %}{% end %}{% end %}"),
            ("deep_if_200", b"{% if ok %}" * 200 + b"x" + b"{% end %}" * 200),
            ("many_ops", b"{{ name }}" * 2000),
            ("unclosed_tag", b"{{ name " + b"a" * 500),
            ("unclosed_comment", b"{# " + b"#" * 500),
            ("html_ctx_script", b"<script>var x = {{ name }};</script>"),
            ("html_ctx_attr_unquoted", b"<div title={{ name }} onclick={{ url }}></div>"),
            ("html_ctx_rcdata_break", b"<textarea>{{ name }}</textarea><title>{{ name }}</title>"),
            ("mismatched_end", b"{% if ok %}{% else %}{% else %}{% end %}"),
            ("nul_in_template", b"{{ name\x00 }} {% if \x00ok %}x{% end %}"),
        ]
        return seeds, adv

    if module == "tar":
        valid_tar = _make_tar_bytes([("hello.txt", b"hello world\n"), ("dir/a.txt", b"abc")])
        seeds = [valid_tar]
        trav_dotdot = _make_tar_raw_header(b"../../etc/passwd", 4) + b"evil" + b"\x00" * 508 + b"\x00" * 1024
        trav_abs = _make_tar_raw_header(b"/etc/passwd", 4) + b"evil" + b"\x00" * 508 + b"\x00" * 1024
        trav_win = _make_tar_raw_header(b"C:\\Windows\\win.ini", 4) + b"evil" + b"\x00" * 508 + b"\x00" * 1024
        symlink_ent = _make_tar_raw_header(b"link", 0, typeflag=b"2") + b"\x00" * 1024
        huge_size = _make_tar_raw_header(b"big", 0, size_field=b"77777777777\x00") + b"\x00" * 1024
        neg_base256 = _make_tar_raw_header(b"neg", 0, size_field=b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff") + b"\x00" * 1024
        pax_body = b"path=../../evil\n"
        pax_rec = f"{len(pax_body) + 3} ".encode() + pax_body
        pax_hdr = _make_tar_raw_header(b"PaxHeader", len(pax_rec), typeflag=b"x") + pax_rec.ljust(512, b"\x00")
        pax_trav = pax_hdr + _make_tar_raw_header(b"safe.txt", 4) + b"data".ljust(512, b"\x00") + b"\x00" * 1024
        pax_size_rec = b"15 size=999999\n"
        pax_size = _make_tar_raw_header(b"PaxHeader", len(pax_size_rec), typeflag=b"x") + pax_size_rec.ljust(512, b"\x00") + _make_tar_raw_header(b"a.txt", 0) + b"\x00" * 1024
        # Prefix + name exceeding 256 bytes (prefix truncation check)
        long_prefix_tar = _make_tar_raw_header(b"a" * 100, 4, prefix=b"p" * 155) + b"data".ljust(512, b"\x00") + b"\x00" * 1024
        adv = [
            ("path_trav_dotdot", trav_dotdot),
            ("path_trav_abs", trav_abs),
            ("path_trav_win", trav_win),
            ("symlink_entry", symlink_ent),
            ("octal_size_max", huge_size),
            ("base256_all_ff", neg_base256),
            ("pax_path_traversal", pax_trav),
            ("pax_size_override", pax_size),
            ("long_prefix_256", long_prefix_tar),
            ("truncated_511", valid_tar[:511]),
            ("all_zeros_4096", b"\x00" * 4096),
        ]
        return seeds, adv

    if module == "gzip":
        raw_comp = zlib.compressobj(6, zlib.DEFLATED, -15)
        raw_seed = raw_comp.compress(b"raw deflate payload" * 10) + raw_comp.flush()
        # Large dynamic-Huffman stream (>= 8192 compressed bytes with short match-length
        # codes <= 4 bits) so `_inflate_fast<uint>` wide pair_table path actually executes.
        wide_rng = random.Random(42)
        wide_vocab = [wide_rng.randbytes(5).hex().encode() for _ in range(180)]
        wide_plain = b"".join(
            b"K=" + wide_vocab[wide_rng.randrange(len(wide_vocab))] + b" "
            + wide_vocab[wide_rng.randrange(len(wide_vocab))] + b"\n"
            for _ in range(2400)
        )
        big_raw_comp = zlib.compressobj(6, zlib.DEFLATED, -15)
        big_raw_seed = big_raw_comp.compress(wide_plain) + big_raw_comp.flush()
        big_gz_seed = pygzip.compress(wide_plain, compresslevel=6)
        seeds = [
            pygzip.compress(b"hello gzip world" * 10),
            raw_seed,
            big_raw_seed,
            big_gz_seed,
        ]
        adv = [
            ("gzip_bomb_8mb", _make_gzip_bomb(8 * 1024 * 1024)),
            ("deflate_bomb_8mb", _make_deflate_bomb(8 * 1024 * 1024)),
            ("gzip_bomb_900kb_under_cap", _make_gzip_bomb(900 * 1024)),
            ("gzip_isize_lie_4gb", pygzip.compress(b"a")[:-4] + struct.pack("<I", 0xFFFFFFFF)),
            ("gzip_concat_members", pygzip.compress(b"a" * 1024) * 32),
            ("gzip_fextra_oob", b"\x1f\x8b\x08\x04\x00\x00\x00\x00\x00\xff\xff\xff"),
            ("gzip_fname_unterminated", b"\x1f\x8b\x08\x08\x00\x00\x00\x00\x00\xff" + b"A" * 512),
            ("gzip_fhdr_crc_bad", b"\x1f\x8b\x08\x02\x00\x00\x00\x00\x00\xff\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            ("deflate_bad_btype3", b"\x07\x00\x00\x00"),
            ("deflate_stored_len_mismatch", b"\x01\x05\x00\x00\x00hello"),
            ("deflate_oversubscribed_huff", b"\x05\xff\xff\xff\xff\xff\xff\xff"),
            ("deflate_backref_oob", b"\x03\x00" + b"\xff" * 16),
            ("deflate_wide_table_valid", big_raw_seed),
            ("deflate_wide_table_corrupt_mid", big_raw_seed[:4096] + b"\xff" * 16 + big_raw_seed[4112:]),
            ("deflate_wide_table_corrupt_tail", big_raw_seed[:-12] + b"\xff" * 12),
            ("gzip_wide_table_valid", big_gz_seed),
        ]
        return seeds, adv

    if module == "zip":
        z_store = _make_zip_bytes([("a.txt", b"hello zip", zipfile.ZIP_STORED)])
        z_defl = _make_zip_bytes([("dir/b.txt", b"compressed data " * 20, zipfile.ZIP_DEFLATED)])
        seeds = [z_store, z_defl]
        z_bomb = _make_zip_bytes([("bomb.bin", b"\x00" * (4 * 1024 * 1024), zipfile.ZIP_DEFLATED)])
        z_bomb_under = _make_zip_bytes([("bomb900k.bin", b"\x00" * (900 * 1024), zipfile.ZIP_DEFLATED)])
        z_trav = _make_zip_bytes([("../../etc/passwd", b"evil", zipfile.ZIP_STORED)])
        z_abs = _make_zip_bytes([("/etc/passwd", b"evil", zipfile.ZIP_STORED)])
        z_win = _make_zip_bytes([("C:\\evil.txt", b"evil", zipfile.ZIP_STORED)])
        z_dot = _make_zip_bytes([("a./b.txt", b"evil", zipfile.ZIP_STORED)])
        bad_eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 65535, 65535, 0xFFFFFFFF, 0xFFFFFFFF, 0)
        bad_crc = bytearray(z_store)
        bad_crc[14] ^= 0xFF
        adv = [
            ("zip_bomb_4mb", z_bomb),
            ("zip_bomb_900kb_under_cap", z_bomb_under),
            ("path_trav_dotdot", z_trav),
            ("path_trav_abs", z_abs),
            ("path_trav_win", z_win),
            ("path_win_trailing_dot", z_dot),
            ("eocd_zip64_sentinels", bad_eocd),
            ("bad_crc_mismatch", bytes(bad_crc)),
            ("truncated_eocd", z_store[:-5]),
            ("overlapping_locals", z_store + z_store),
            ("trailing_junk_eocd", z_store + b"PK\x05\x06" + b"\x00" * 18),
        ]
        return seeds, adv

    if module == "png":
        p_rgba = _make_png(4, 4, 6)
        p_rgb = _make_png(4, 4, 2)
        p_gray = _make_png(4, 4, 0)
        gray_key = (b"tRNS", b"\x00A")
        rgb_key = (b"tRNS", b"\x00A" * 3)
        palette = (b"PLTE", b"ABC")
        seeds = [p_rgba, p_rgb, p_gray,
                 _make_png(4, 4, 0, extra_chunks=(gray_key,)),
                 _make_png(4, 4, 2, extra_chunks=(rgb_key,)),
                 _make_png(4, 4, 2, extra_chunks=(palette, rgb_key))]
        ihdr_max = struct.pack(">IIBBBBB", 0x7FFFFFFF, 0x7FFFFFFF, 8, 6, 0, 0, 0)
        p_dim_ovf = b"\x89PNG\r\n\x1a\n" + _make_png_chunk(b"IHDR", ihdr_max) + _make_png_chunk(b"IDAT", zlib.compress(b"\x00")) + _make_png_chunk(b"IEND", b"")
        ihdr_zero = struct.pack(">IIBBBBB", 0, 10, 8, 6, 0, 0, 0)
        p_dim_zero = b"\x89PNG\r\n\x1a\n" + _make_png_chunk(b"IHDR", ihdr_zero) + _make_png_chunk(b"IEND", b"")
        p_zbomb = _make_png(16, 16, 6, zlib_override=zlib.compress(b"\x00" * (4 * 1024 * 1024), 9))
        # Valid 512x512 solid image (262144 px -> 1 MiB RGBA from ~1 KiB PNG)
        p_pixel_amp = _make_png(512, 512, 0, raw_rows=(b"\x00" + b"\x00" * 512) * 512)
        ihdr_16k = struct.pack(">IIBBBBB", 16384, 16384, 8, 6, 0, 0, 0)
        p_16k = b"\x89PNG\r\n\x1a\n" + _make_png_chunk(b"IHDR", ihdr_16k) + _make_png_chunk(b"IDAT", zlib.compress(b"\x00" * 65536)) + _make_png_chunk(b"IEND", b"")
        p_bad_filter = _make_png(4, 4, 6, raw_rows=(b"\x05" + b"\x00" * 16) * 4)
        p_all_filters = _make_png(4, 5, 6, raw_rows=b"".join(bytes([f]) + b"\x10\x20\x30\x40" * 4 for f in range(5)))
        p_short_z = _make_png(4, 4, 6, zlib_override=b"\x78\x01\x03")
        p_bad_clen = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 0x80000000) + b"IHDR" + b"\x00" * 20
        adv = [
            ("ihdr_dim_overflow", p_dim_ovf),
            ("ihdr_zero_dim", p_dim_zero),
            ("idat_zlib_bomb_4mb", p_zbomb),
            ("pixel_amp_512x512", p_pixel_amp),
            ("ihdr_16k_x_16k", p_16k),
            ("bad_filter_byte", p_bad_filter),
            ("all_filters_mix", p_all_filters),
            ("short_zlib_idat", p_short_z),
            ("chunk_len_msb", p_bad_clen),
            ("dup_ihdr", b"\x89PNG\r\n\x1a\n" + _make_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)) * 2 + _make_png_chunk(b"IEND", b"")),
            ("missing_iend", p_rgba[:-12]),
            ("trns_gray_short", _make_png(1, 1, 0, extra_chunks=((b"tRNS", b"\x00"),))),
            ("trns_rgb_long", _make_png(1, 1, 2, extra_chunks=((b"tRNS", b"\x00A" * 3 + b"\x00"),))),
            ("trns_gray_high_sample", _make_png(1, 1, 0, extra_chunks=((b"tRNS", b"\x01A"),))),
            ("trns_rgb_high_sample", _make_png(1, 1, 2, extra_chunks=((b"tRNS", b"\x01A\x00A\x00A"),))),
            ("trns_gray_alpha", _make_png(1, 1, 4, extra_chunks=(gray_key,))),
            ("trns_rgba", _make_png(1, 1, 6, extra_chunks=(rgb_key,))),
            ("trns_duplicate", _make_png(1, 1, 2, extra_chunks=(rgb_key, rgb_key))),
            ("trns_before_palette", _make_png(1, 1, 2, extra_chunks=(rgb_key, palette))),
            ("trns_after_idat", p_rgb[:-12] + _make_png_chunk(*rgb_key) + p_rgb[-12:]),
        ]
        return seeds, adv

    if module == "encoding":
        seeds = [
            b"48656c6c6f20576f726c64",
            b"SGVsbG8gV29ybGQ=",
            b"SGVsbG8gV29ybGQ",
            b"_-__--AA",
        ]
        adv = [
            ("non_canonical_b64_bits", b"AB=="),
            ("extra_padding", b"AAAA===="),
            ("interior_padding", b"AA==AA=="),
            ("whitespace_in_b64", b"SGVs\r\nbG8="),
            ("odd_hex_len", b"abc"),
            ("bad_hex_chars", b"0g1Z\x00\xff"),
            ("huge_padding_spam", b"=" * 2048),
            ("high_bytes_all", bytes(range(256))),
            ("len_mod_4_eq_1", b"AAAAA"),
        ]
        return seeds, adv

    raise ValueError(f"Unknown module: {module}")


# ---------------------------------------------------------------------------
# Deterministic byte-level mutator
# ---------------------------------------------------------------------------

INTERESTING_BYTES = (
    b"\x00", b"\x01", b"\x0a", b"\x0d", b"\x1f", b"\x20", b"\x7f", b"\x80", b"\xff",
    b"\r\n", b"\r\n\r\n", b"\x00\x00", b"\xff\xff", b"\xff\xff\xff\xff",
    b"\x7f\xff\xff\xff", b"\x80\x00\x00\x00", b"../", b"%00", b"%2e%2e%2f",
    b"<!--", b"<![CDATA[", b"{{", b"{%", b"PK\x05\x06", b"\xc0\x0c",
)


def mutate_bytes(rng: random.Random, pool: Sequence[bytes], max_len: int = 8192) -> bytes:
    base = bytearray(rng.choice(pool))
    if not base:
        base = bytearray(rng.randbytes(rng.randint(1, 32)))
    ops = rng.randint(1, 5)
    for _ in range(ops):
        choice = rng.randint(0, 8)
        n = len(base)
        if choice == 0 and n > 0:
            idx = rng.randrange(n)
            base[idx] ^= 1 << rng.randrange(8)
        elif choice == 1 and n > 0:
            idx = rng.randrange(n)
            base[idx] = rng.randrange(256)
        elif choice == 2 and n > 1:
            cut = rng.randint(0, n - 1)
            del base[cut:]
        elif choice == 3 and n > 2:
            a = rng.randrange(n)
            b = min(n, a + rng.randint(1, min(64, n - a)))
            del base[a:b]
        elif choice == 4 and n < max_len:
            tok = rng.choice(INTERESTING_BYTES)
            idx = rng.randint(0, n)
            base[idx:idx] = tok
        elif choice == 5 and n > 0 and n < max_len:
            a = rng.randrange(n)
            b = min(n, a + rng.randint(1, min(64, n - a)))
            chunk = bytes(base[a:b])
            reps = rng.randint(1, 8)
            idx = rng.randint(0, n)
            base[idx:idx] = (chunk * reps)[: max(0, max_len - n)]
        elif choice == 6 and len(pool) >= 2:
            other = rng.choice(pool)
            if other:
                a = rng.randint(0, n)
                b = rng.randint(0, len(other))
                base = bytearray((bytes(base[:a]) + other[b:])[:max_len])
        elif choice == 7 and n >= 4:
            idx = rng.randrange(n - 3)
            val = rng.choice((0, 1, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF))
            fmt = ">I" if rng.random() < 0.5 else "<I"
            base[idx:idx + 4] = struct.pack(fmt, val)
        else:
            idx = rng.randint(0, n)
            burst = rng.randbytes(rng.randint(1, 16))
            base[idx:idx] = burst[: max(0, max_len - n)]
        if len(base) > max_len:
            del base[max_len:]
    return bytes(base)


# ---------------------------------------------------------------------------
# Classification, execution, and reporting
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    module: str
    case_id: str
    kind: str  # ASAN, LSAN, UBSAN, TRAP, CRASH, TIMEOUT, AMP_RSS, AMP_OUT
    input_len: int
    out_bytes: int
    rss_kb: int
    elapsed_ms: float
    rc: int
    detail: str
    repro_path: str = ""
    log_path: str = ""


@dataclass
class ModuleStats:
    module: str
    cases_run: int = 0
    adversarial_cases: int = 0
    mutated_cases: int = 0
    max_elapsed_ms: float = 0.0
    max_rss_kb: int = 0
    max_out_ratio: float = 0.0
    findings: List[Finding] = field(default_factory=list)


def classify_failure(rc: int, stderr: str) -> Tuple[str, str]:
    if "ERROR: LeakSanitizer" in stderr or "LeakSanitizer:" in stderr:
        line = _extract_line(stderr, ("ERROR: LeakSanitizer", "Direct leak", "Indirect leak"))
        return "LSAN", line
    if "ERROR: AddressSanitizer" in stderr or "AddressSanitizer:" in stderr:
        line = _extract_line(stderr, ("ERROR: AddressSanitizer", "SUMMARY: AddressSanitizer"))
        return "ASAN", line
    if "runtime error:" in stderr or "UndefinedBehaviorSanitizer" in stderr:
        line = _extract_line(stderr, ("runtime error:", "SUMMARY: UndefinedBehaviorSanitizer"))
        return "UBSAN", line
    if rc < 0:
        sig = -rc
        try:
            sname = signal.Signals(sig).name
        except ValueError:
            sname = f"SIG{sig}"
        if sig in (signal.SIGILL, signal.SIGTRAP, signal.SIGABRT, signal.SIGFPE):
            return "TRAP", f"signal {sname} (rc={rc}): {_first_nonempty(stderr)}"
        return "CRASH", f"signal {sname} (rc={rc}): {_first_nonempty(stderr)}"
    return "CRASH", f"exit code {rc}: {_first_nonempty(stderr)}"


def _extract_line(text: str, needles: Sequence[str]) -> str:
    for needle in needles:
        for line in text.splitlines():
            if needle in line:
                return line.strip()[:220]
    return _first_nonempty(text)


def _first_nonempty(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s[:220]
    return "(no stderr)"


def compile_driver(qq_bin: Path, std_dir: Path, workdir: Path) -> Path:
    qq_src = workdir / "tier3_driver.qq"
    c_src = workdir / "tier3_driver.c"
    bin_path = workdir / "tier3_driver"
    qq_src.write_text(DRIVER_QQ, encoding="utf-8")

    env = dict(os.environ)
    env["QQ_STD"] = str(std_dir)

    r1 = subprocess.run(
        [str(qq_bin), "build", "-t", "c11", "-o", str(c_src), str(qq_src)],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    if r1.returncode != 0 or not c_src.is_file():
        raise RuntimeError(f"qq build -t c11 failed (rc={r1.returncode}):\n{r1.stderr}\n{r1.stdout}")

    cmd = [CLANG_BIN, *CLANG_SAN_FLAGS, str(c_src), "-lm", "-lpthread", "-o", str(bin_path)]
    r2 = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r2.returncode != 0 or not bin_path.is_file():
        raise RuntimeError(f"clang ASan+UBSan compile failed (rc={r2.returncode}):\n{r2.stderr}")
    return bin_path


OUT_RE = re.compile(r"OUT_BYTES=(\d+)")
RSS_RE = re.compile(r"RSS_KB=(\d+)")


def run_driver_once(
    bin_path: Path,
    module: str,
    input_path: Path,
    timeout_s: float,
    env: Dict[str, str],
) -> Tuple[int, str, str, bool, float, int]:
    """Run sanitized driver in a fresh child and collect rc, output, elapsed ms, and true child RSS KiB."""
    t0 = time.monotonic()
    try:
        r = subprocess.run(
            [str(bin_path), module, str(input_path)],
            capture_output=True,
            text=False,
            timeout=timeout_s,
            env=env,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        out_s = r.stdout.decode("utf-8", errors="replace")
        err_s = r.stderr.decode("utf-8", errors="replace")
        rss_kb = 0
        mr = RSS_RE.search(out_s)
        if mr:
            rss_kb = int(mr.group(1))
        return r.returncode, out_s, err_s, False, elapsed_ms, rss_kb
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        out_s = (exc.stdout or b"").decode("utf-8", errors="replace")
        err_s = (exc.stderr or b"").decode("utf-8", errors="replace")
        return -signal.SIGKILL, out_s, err_s, True, elapsed_ms, 0


def measure_baseline_rss(bin_path: Path, workdir: Path, env: Dict[str, str]) -> int:
    probe = workdir / "empty.bin"
    probe.write_bytes(b"")
    samples: List[int] = []
    for _ in range(3):
        _, _, _, _, _, rss_kb = run_driver_once(bin_path, "encoding", probe, 5.0, env)
        samples.append(rss_kb)
    return max(samples) if samples else 0


def save_repro(
    repros_dir: Optional[Path],
    module: str,
    kind: str,
    case_id: str,
    data: bytes,
    log_text: str,
) -> Tuple[str, str]:
    if repros_dir is None:
        return "", ""
    mod_dir = repros_dir / module
    mod_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()[:12]
    safe_case = re.sub(r"[^A-Za-z0-9._-]+", "_", case_id)[:48]
    stem = f"{kind.lower()}_{safe_case}_{digest}"
    in_path = mod_dir / f"{stem}.bin"
    log_path = mod_dir / f"{stem}.log"
    in_path.write_bytes(data)
    log_path.write_text(log_text, encoding="utf-8")
    return str(in_path), str(log_path)


# Modules whose decompression can intentionally expand resident memory.
EXPECTED_DECOMPRESS_MODULES = {"gzip", "zip", "png"}
# Modules whose public operation can intentionally expand output.
# Regex replacement text is supplied by the caller and is copied once per match.
EXPECTED_OUTPUT_EXPANSION_MODULES = {"gzip", "zip", "png", "regex"}


def fuzz_module(
    bin_path: Path,
    module: str,
    rounds: int,
    seed: int,
    timeout_ms: int,
    max_rss_mb: int,
    amp_ratio: float,
    baseline_rss_kb: int,
    workdir: Path,
    repros_dir: Optional[Path],
    env: Dict[str, str],
) -> ModuleStats:
    stats = ModuleStats(module=module)
    seeds, adv_cases = build_corpus(module)
    rng = random.Random(f"{seed}:{module}")
    in_file = workdir / f"in_{module}.bin"

    cases: List[Tuple[str, bytes, bool]] = []
    for i, s in enumerate(seeds):
        cases.append((f"seed_{i}", s, False))
    for name, payload in adv_cases:
        cases.append((f"adv_{name}", payload, True))

    pool: List[bytes] = list(seeds) + [p for _, p in adv_cases]
    mut_max_len = 16384 if module == "gzip" else 8192
    for r in range(rounds):
        mutated = mutate_bytes(rng, pool, max_len=mut_max_len)
        cases.append((f"mut_{r}", mutated, False))

    timeout_s = max(0.05, timeout_ms / 1000.0)
    seen_sigs: set[Tuple[str, str]] = set()

    for case_id, payload, is_adv in cases:
        in_file.write_bytes(payload)
        rc, out_s, err_s, timed_out, elapsed_ms, rss_kb = run_driver_once(
            bin_path, module, in_file, timeout_s, env
        )
        stats.cases_run += 1
        if is_adv:
            stats.adversarial_cases += 1
        elif case_id.startswith("mut_"):
            stats.mutated_cases += 1

        if elapsed_ms > stats.max_elapsed_ms:
            stats.max_elapsed_ms = elapsed_ms
        if rss_kb > stats.max_rss_kb:
            stats.max_rss_kb = rss_kb

        out_bytes = 0
        m = OUT_RE.search(out_s)
        if m:
            out_bytes = int(m.group(1))

        in_len = max(1, len(payload))
        ratio = out_bytes / in_len
        if ratio > stats.max_out_ratio:
            stats.max_out_ratio = ratio

        finding_kind: Optional[str] = None
        detail = ""

        if timed_out:
            finding_kind = "TIMEOUT"
            detail = f"timed out after {elapsed_ms:.1f}ms on {len(payload)}B input"
        elif rc != 0:
            finding_kind, detail = classify_failure(rc, err_s)
        else:
            delta_rss_kb = max(0, rss_kb - baseline_rss_kb)
            if rss_kb > max_rss_mb * 1024:
                finding_kind = "AMP_RSS"
                detail = f"peak RSS {rss_kb / 1024.0:.1f} MiB exceeded cap {max_rss_mb} MiB (input={len(payload)}B)"
            elif (
                module not in EXPECTED_DECOMPRESS_MODULES
                and delta_rss_kb >= 8192
                and (delta_rss_kb * 1024) > max(8 * 1024 * 1024, int(in_len * amp_ratio * 256))
            ):
                finding_kind = "AMP_RSS"
                detail = (
                    f"RSS delta {delta_rss_kb / 1024.0:.1f} MiB on {len(payload)}B input "
                    f"(peak={rss_kb / 1024.0:.1f} MiB, base={baseline_rss_kb / 1024.0:.1f} MiB)"
                )
            elif (
                module not in EXPECTED_OUTPUT_EXPANSION_MODULES
                and len(payload) <= 8192
                and out_bytes >= 65536
                and ratio > amp_ratio
            ):
                finding_kind = "AMP_OUT"
                detail = (
                    f"output amplification {ratio:.1f}x ({out_bytes}B out from {len(payload)}B in, "
                    f"limit {amp_ratio:.1f}x)"
                )

        if finding_kind is not None:
            sig = (finding_kind, detail[:100])
            rp, lp = "", ""
            if sig not in seen_sigs or is_adv:
                seen_sigs.add(sig)
                log_text = (
                    f"MODULE: {module}\n"
                    f"CASE: {case_id}\n"
                    f"KIND: {finding_kind}\n"
                    f"RC: {rc}\n"
                    f"INPUT_LEN: {len(payload)}\n"
                    f"OUT_BYTES: {out_bytes}\n"
                    f"ELAPSED_MS: {elapsed_ms:.2f}\n"
                    f"RSS_KB: {rss_kb} (baseline={baseline_rss_kb})\n"
                    f"DETAIL: {detail}\n"
                    f"STDOUT:\n{out_s}\n"
                    f"STDERR:\n{err_s}\n"
                )
                rp, lp = save_repro(repros_dir, module, finding_kind, case_id, payload, log_text)
            stats.findings.append(
                Finding(
                    module=module,
                    case_id=case_id,
                    kind=finding_kind,
                    input_len=len(payload),
                    out_bytes=out_bytes,
                    rss_kb=rss_kb,
                    elapsed_ms=round(elapsed_ms, 2),
                    rc=rc,
                    detail=detail,
                    repro_path=rp,
                    log_path=lp,
                )
            )
    return stats


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Tier 3 stdlib parser/protocol ASan+UBSan+LSan+amplification fuzzer for qq."
    )
    ap.add_argument("--quick", action="store_true", help="Fast CI smoke run (15 rounds per module).")
    ap.add_argument("--jobs", type=int, default=1,
                    help="Modules to fuzz concurrently (default: 1).")
    ap.add_argument("--rounds", type=int, default=100, help="Mutation rounds per module (default: 100).")
    ap.add_argument("--seed", type=int, default=1, help="Deterministic RNG seed (default: 1).")
    ap.add_argument(
        "--module",
        default="all",
        help=f"Module name, comma-separated list, or 'all' ({', '.join(MODULES)}).",
    )
    ap.add_argument(
        "--timeout-ms",
        type=int,
        default=1500,
        help="Per-case timeout in milliseconds for hang / ReDoS detection (default: 1500).",
    )
    ap.add_argument(
        "--max-rss-mb",
        type=int,
        default=256,
        help="Absolute peak child RSS cap in MiB (default: 256).",
    )
    ap.add_argument(
        "--amp-ratio",
        type=float,
        default=20.0,
        help="Output-to-input amplification alert threshold for >=64 KiB outputs (default: 20.0).",
    )
    ap.add_argument("--qq", default=str(DEFAULT_QQ), help="Path to `qq` compiler binary.")
    ap.add_argument("--std", default=str(DEFAULT_STD), help="Path to `std/` directory.")
    ap.add_argument("--repros-dir", default=None, help="Directory to save failing inputs and logs.")
    ap.add_argument("--json-out", default=None, help="Write structured JSON report to this path.")
    ap.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit non-zero if any finding is recorded (default: exit non-zero on ASan/UBSan/LSan/TRAP/CRASH/TIMEOUT).",
    )
    return ap.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    if args.jobs < 1:
        print("error: --jobs must be positive", file=sys.stderr)
        return 2
    rounds = 15 if args.quick else max(0, args.rounds)

    if args.module == "all":
        selected = list(MODULES)
    else:
        selected = [m.strip() for m in args.module.split(",") if m.strip()]
        if not selected:
            print("error: select at least one module", file=sys.stderr)
            return 2
        bad = [m for m in selected if m not in MODULES]
        if bad:
            print(f"error: unknown module(s): {', '.join(bad)}", file=sys.stderr)
            return 2
        if len(selected) != len(set(selected)):
            print("error: duplicate module names", file=sys.stderr)
            return 2

    qq_bin = Path(args.qq).expanduser().resolve()
    if not qq_bin.is_file() or not os.access(qq_bin, os.X_OK):
        print(f"error: qq compiler binary not found or not executable: {qq_bin}", file=sys.stderr)
        return 2
    std_dir = Path(args.std).resolve()
    repros_dir = Path(args.repros_dir).resolve() if args.repros_dir else None

    t_start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qq_tier3_fuzz_") as td:
        workdir = Path(td)
        print(f"[tier3_fuzz] compiling unified ASan+UBSan+LSan driver via {qq_bin} ...", flush=True)
        bin_path = compile_driver(qq_bin, std_dir, workdir)
        compile_s = time.monotonic() - t_start
        print(f"[tier3_fuzz] driver ready in {compile_s:.2f}s ({bin_path.name})", flush=True)

        run_env = dict(os.environ)
        run_env["ASAN_OPTIONS"] = ASAN_OPTIONS
        run_env["UBSAN_OPTIONS"] = UBSAN_OPTIONS

        baseline_rss_kb = measure_baseline_rss(bin_path, workdir, run_env)
        print(
            f"[tier3_fuzz] baseline child VmHWM={baseline_rss_kb / 1024.0:.1f} MiB, "
            f"modules={len(selected)}, rounds={rounds}, seed={args.seed}, timeout={args.timeout_ms}ms",
            flush=True,
        )

        all_stats: List[ModuleStats] = []
        total_cases = 0
        total_findings = 0
        hard_failures = 0

        def run_module(mod: str) -> Tuple[ModuleStats, float]:
            mt0 = time.monotonic()
            st = fuzz_module(
                bin_path=bin_path,
                module=mod,
                rounds=rounds,
                seed=args.seed,
                timeout_ms=args.timeout_ms,
                max_rss_mb=args.max_rss_mb,
                amp_ratio=args.amp_ratio,
                baseline_rss_kb=baseline_rss_kb,
                workdir=workdir,
                repros_dir=repros_dir,
                env=run_env,
            )
            return st, time.monotonic() - mt0

        with ThreadPoolExecutor(max_workers=max(1, min(args.jobs, len(selected)))) as pool:
            results = list(pool.map(run_module, selected))

        for mod, (st, mdt) in zip(selected, results):
            all_stats.append(st)
            total_cases += st.cases_run
            total_findings += len(st.findings)

            kind_counts: Dict[str, int] = {}
            for f in st.findings:
                kind_counts[f.kind] = kind_counts.get(f.kind, 0) + 1
                if f.kind in ("ASAN", "LSAN", "UBSAN", "TRAP", "CRASH", "TIMEOUT"):
                    hard_failures += 1

            summary_tag = "PASS" if not st.findings else "FINDINGS(" + ",".join(
                f"{k}={v}" for k, v in sorted(kind_counts.items())
            ) + ")"
            print(
                f"  [{mod:10s}] cases={st.cases_run:4d} max_ms={st.max_elapsed_ms:6.1f} "
                f"max_rss={st.max_rss_kb / 1024.0:5.1f}MiB max_amp={st.max_out_ratio:6.1f}x "
                f"({mdt:4.1f}s) -> {summary_tag}",
                flush=True,
            )

    total_s = time.monotonic() - t_start
    print(
        f"[tier3_fuzz] done in {total_s:.1f}s: {total_cases} cases across {len(selected)} modules, "
        f"{total_findings} findings ({hard_failures} hard failures).",
        flush=True,
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "seed": args.seed,
            "rounds": rounds,
            "timeout_ms": args.timeout_ms,
            "max_rss_mb": args.max_rss_mb,
            "amp_ratio": args.amp_ratio,
            "baseline_rss_kb": baseline_rss_kb,
            "total_cases": total_cases,
            "total_findings": total_findings,
            "hard_failures": hard_failures,
            "elapsed_s": round(total_s, 2),
            "modules": [
                {
                    "module": st.module,
                    "cases_run": st.cases_run,
                    "adversarial_cases": st.adversarial_cases,
                    "mutated_cases": st.mutated_cases,
                    "max_elapsed_ms": round(st.max_elapsed_ms, 2),
                    "max_rss_kb": st.max_rss_kb,
                    "max_out_ratio": round(st.max_out_ratio, 2),
                    "findings": [f.__dict__ for f in st.findings],
                }
                for st in all_stats
            ],
        }
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.fail_on_findings:
        return 1 if total_findings > 0 else 0
    return 1 if hard_failures > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
