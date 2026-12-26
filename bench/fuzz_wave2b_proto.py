#!/usr/bin/env python3
"""Adversarial Post-Wave-2B Protocol Fuzzer (`bench/fuzz_wave2b_proto.py`).

Compiles pure-`qq` C11 protocol fuzz harnesses under strict Clang ASan + UBSan
with LeakSanitizer enabled, then executes deterministic protocol-compliance,
request-smuggling, authority-differential, framing, and mutational fuzz suites
across:
  - `http_url`: `std/http`, `std/http_frame`, `std/http_host`, `std/http_wire`, `std/url`
  - `proto_all`: `http_url` plus `std/h2`, `std/hpack`, `std/tls`, `std/tls13`, `std/dns`, `std/ws`

Every finding is tagged with its suite, oracle class, and concrete input bytes.

Usage:
  python3 bench/fuzz_wave2b_proto.py --suite http_url --rounds 400 --seed 1
  python3 bench/fuzz_wave2b_proto.py --suite proto_all --rounds 400 --seed 1
  python3 bench/fuzz_wave2b_proto.py --quick
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
STD_DIR = ROOT / "std"
CLANG_BIN = shutil.which("clang") or "/usr/bin/clang"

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

# Binary protocol corpus wire format between Python and qq driver:
# Record stream: repeated [u8 op][u32_le len][payload bytes]
OP_REQ_PARSE = 1
OP_RESP_PARSE = 2
OP_RESP_HEAD = 3
OP_URL_PARSE = 4
OP_URL_NORM = 5
OP_URL_QUERY = 6
OP_HOST_DIFF = 7
OP_CONN_REQ = 8
OP_CONN_RESP = 9
OP_ONESHOT_REQ = 10
OP_OUT_REQ = 11
OP_OUT_ORD = 12

OP_H2_PARSE = 20
OP_H2_REQ_HDRS = 21
OP_HPACK_DEC = 22
OP_TLS_CH = 23
OP_TLS_SH = 24
OP_TLS_CERT12 = 25
OP_TLS_CERT13 = 26
OP_TLS_REC = 27
OP_TLS13_CH_EX = 28
OP_TLS13_SH_EX = 29
OP_TLS13_EE = 30
OP_TLS13_DEC = 31
OP_DNS_DEC = 32
OP_DNS_ENC_NAME = 33
OP_WS_DEC = 34
OP_WS_HANDSHAKE = 35
OP_HPACK_ATOMIC = 36
OP_TLS13_EE_ALPN = 37
OP_TLS13_SRV_ACC = 38
OP_TLS_CH_FRAG_DIFF = 39
OP_WS_ROLE = 40
OP_WS_REASM = 41
OP_WS_KEY = 42
OP_H2_LOOPBACK = 43
OP_H2_OUT_HOST = 44

# Embedded pure-qq driver for HTTP + URL modules.
# Uses zero `trust` and zero `uses mem`. Every input is executed safely and
# emits a single structured status line per record: `RES <idx> <op> <fields...>`.
HTTP_URL_DRIVER_QQ = r'''/// Adversarial protocol fuzz driver for std/http and std/url.
import std/bytes
import std/fs
import std/http
import std/io
import std/net
import std/os
import std/str
import std/url

_u32_le(s str, off uint) uint:
 (s[off] as uint) | ((s[off + 1] as uint) << 8) | ((s[off + 2] as uint) << 16) | ((s[off + 3] as uint) << 24)

_hex_escape(s str, lim uint) str.Buf uses alloc:
 hx = "0123456789abcdef"
 n = if s.len > lim: lim else: s.len
 out = str.buf_with_cap(n * 2)
 for i..n:
  c = s[i] as uint
  if c >= 0x20 && c < 0x7f && c != '\\' && c != '|':
   out.push_byte(c as byte)
  else:
   out.push_byte('\\')
   out.push_byte('x')
   out.push_byte(hx[(c >> 4) & 15])
   out.push_byte(hx[c & 15])
 out

_has_auth_sep(s str) bool:
 for c in s:
  if c == '/' || c == '?' || c == '#': return true
 false

_run_req(idx uint, pay str) uses io alloc:
 lim = if pay.len >= 4: _u32_le(pay, 0) else: 0
 body = if pay.len >= 4: pay[4..] else: ""
 r = http.parse_req_buf(str.buf_from(body), lim) !badhttp {
  io.println(f"RES {idx} 1 BAD")
  return
 } !limit {
  io.println(f"RES {idx} 1 LIM")
  return
 }
 ka = if r.should_keep_alive(): 1 else: 0
 hs = r.header("host") ?? ""
 hs_e = _hex_escape(hs, 64)
 m_e = _hex_escape(r.method(), 32)
 p_e = _hex_escape(r.path(), 128)
 io.println(f"RES {idx} 1 OK|m={m_e.as_str()}|p={p_e.as_str()}|h={r.headers.len}|b={r.body().len}|ka={ka}|host={hs_e.as_str()}")

_run_resp(idx uint, op uint, pay str, is_head bool) uses io alloc:
 lim = if pay.len >= 4: _u32_le(pay, 0) else: 0
 body = if pay.len >= 4: pay[4..] else: ""
 r = http.parse_resp_buf(str.buf_from(body), lim, is_head) !badhttp {
  io.println(f"RES {idx} {op} BAD")
  return
 } !limit {
  io.println(f"RES {idx} {op} LIM")
  return
 }
 ka = if r.should_keep_alive(): 1 else: 0
 io.println(f"RES {idx} {op} OK|st={r.status}|h={r.headers.len}|b={r.body().len}|u={r.upgrade_bytes().len}|hl={r.head_len()}|ka={ka}")

_run_url_parse(idx uint, pay str) uses io alloc:
 u, tgt = url.parse_target(pay) !badurl {
  io.println(f"RES {idx} 4 BAD")
  return
 }
 he = _hex_escape(u.host, 96)
 pe = _hex_escape(u.path, 96)
 qe = _hex_escape(u.query, 96)
 te = _hex_escape(tgt, 96)
 io.println(f"RES {idx} 4 OK|sc={u.scheme}|h={he.as_str()}|pt={u.port}|p={pe.as_str()}|q={qe.as_str()}|t={te.as_str()}")

_run_url_norm(idx uint, pay str) uses io alloc:
 np = url.normalize_path(pay)
 ne = _hex_escape(np.as_str(), 192)
 io.println(f"RES {idx} 5 OK|v={ne.as_str()}")

_run_url_query(idx uint, pay str) uses io alloc:
 b = str.buf_from(pay)
 q = url.query(&b)
 q.add("k", "v 1")
 q.flag("fl")
 be = _hex_escape(b.as_str(), 256)
 io.println(f"RES {idx} 6 OK|v={be.as_str()}")

_run_host_diff(idx uint, closed_port uint, pay str) uses io alloc net:
 req_raw = str.buf_with_cap(pay.len + 32)
 req_raw.push("GET / HTTP/1.1\r\nHost: ")
 req_raw.push(pay)
 req_raw.push("\r\n\r\n")
 req_ok = 1
 _ = http.parse_req_buf(req_raw, 64) !badhttp { req_ok = 0; http.Req{} } !limit { req_ok = 0; http.Req{} }
 url_raw = str.buf_with_cap(pay.len + 12)
 url_raw.push("http://")
 url_raw.push(pay)
 url_raw.push("/")
 url_ok = 0
 if !_has_auth_sep(pay):
  u, tgt = url.parse_target(url_raw.as_str()) !badurl { (url.Url{}, "") }
  if u.host.len > 0 && tgt == "/" && u.path == "/" && u.query.len == 0: url_ok = 1
 // Verify outbound ordered Host validation using an instantly refused loopback port
 ord_hdr = str.buf_with_cap(pay.len + 12)
 ord_hdr.push("Host: ")
 ord_hdr.push(pay)
 ord_hdr.push("\r\n")
 ord_ok = 1
 _ = http.request_ordered("GET", "127.0.0.1", closed_port, "/", ord_hdr.as_str(), "", 0, 50) !badhttp { ord_ok = 0; http.Resp{} } !_ { http.Resp{} }
 io.println(f"RES {idx} 7 OK|req={req_ok}|url={url_ok}|ord={ord_ok}")

_run_conn_req(idx uint, sv *http.Server, port uint, pay str) uses io alloc net:
 lim = if pay.len >= 4: _u32_le(pay, 0) else: 0
 wire = if pay.len >= 4: pay[4..] else: ""
 cli = net.connect("127.0.0.1", port) !_: { io.println(f"RES {idx} 8 ERR"); return }
 srv = sv.accept() !_: { cli.close(); io.println(f"RES {idx} 8 ERR"); return }
 _ = cli.write_str(wire) !_: 0
 cli.close()
 sc = http.conn_new(srv)
 r1 = sc.read_req(lim, 500, 500) !badhttp {
  sc.close(); io.println(f"RES {idx} 8 BAD"); return
 } !limit {
  sc.close(); io.println(f"RES {idx} 8 LIM"); return
 } !eof {
  sc.close(); io.println(f"RES {idx} 8 EOF"); return
 } !_ {
  sc.close(); io.println(f"RES {idx} 8 NET"); return
 }
 b1 = sc.buffered()
 o1 = if sc.is_open(): 1 else: 0
 p1 = _hex_escape(r1.path(), 64)
 r2_st = "NONE"
 if b1 > 0 && sc.is_open():
  r2 = sc.read_req(lim, 200, 200) !badhttp { r2_st = "BAD"; http.Req{} } !limit { r2_st = "LIM"; http.Req{} } !eof { r2_st = "EOF"; http.Req{} } !_ { r2_st = "NET"; http.Req{} }
  if r2_st == "NONE": r2_st = "OK"
 io.println(f"RES {idx} 8 OK|p1={p1.as_str()}|h1={r1.headers.len}|b1={r1.body().len}|rem={b1}|open={o1}|r2={r2_st}")
 sc.close()

_run_conn_resp(idx uint, sv *http.Server, port uint, pay str) uses io alloc net:
 lim = if pay.len >= 5: _u32_le(pay, 0) else: 0
 is_head = if pay.len >= 5: pay[4] != 0 else: false
 wire = if pay.len >= 5: pay[5..] else: ""
 cli = net.connect("127.0.0.1", port) !_: { io.println(f"RES {idx} 9 ERR"); return }
 srv = sv.accept() !_: { cli.close(); io.println(f"RES {idx} 9 ERR"); return }
 _ = srv.write_str(wire) !_: 0
 srv.close()
 cc = http.conn_new(cli)
 r1 = cc.read_resp(lim, is_head, 500) !badhttp {
  cc.close(); io.println(f"RES {idx} 9 BAD"); return
 } !limit {
  cc.close(); io.println(f"RES {idx} 9 LIM"); return
 } !eof {
  cc.close(); io.println(f"RES {idx} 9 EOF"); return
 } !_ {
  cc.close(); io.println(f"RES {idx} 9 NET"); return
 }
 b1 = cc.buffered()
 o1 = if cc.is_open(): 1 else: 0
 ka = if r1.should_keep_alive(): 1 else: 0
 io.println(f"RES {idx} 9 OK|st={r1.status}|h={r1.headers.len}|b={r1.body().len}|u={r1.upgrade_bytes().len}|rem={b1}|open={o1}|ka={ka}")
 cc.close()

_run_oneshot_req(idx uint, sv *http.Server, port uint, pay str) uses io alloc net:
 lim = if pay.len >= 4: _u32_le(pay, 0) else: 0
 wire = if pay.len >= 4: pay[4..] else: ""
 cli = net.connect("127.0.0.1", port) !_: { io.println(f"RES {idx} 10 ERR"); return }
 srv = sv.accept() !_: { cli.close(); io.println(f"RES {idx} 10 ERR"); return }
 _ = cli.write_str(wire) !_: 0
 cli.close()
 r1 = http.read_req_timeout(&srv, lim, 500) !badhttp {
  srv.close(); io.println(f"RES {idx} 10 BAD"); return
 } !limit {
  srv.close(); io.println(f"RES {idx} 10 LIM"); return
 } !_ {
  srv.close(); io.println(f"RES {idx} 10 NET"); return
 }
 p1 = _hex_escape(r1.path(), 64)
 io.println(f"RES {idx} 10 OK|p={p1.as_str()}|h={r1.headers.len}|b={r1.body().len}")
 srv.close()

_run_out_req(idx uint, sv *http.Server, port uint, closed_port uint, pay str, ordered bool) uses io alloc net:
 // Payload format: [u16_le mlen][method][u16_le hlen][host][u16_le plen][path][u16_le ehlen][eh][body]
 if pay.len < 8 { io.println(f"RES {idx} 11 ERR"); return }
 o = 0
 ml = bytes.read_u16_le(pay, o); o += 2
 if ml > pay.len - o { io.println(f"RES {idx} 11 ERR"); return }
 meth = pay[o..o + ml]; o += ml
 if pay.len - o < 2 { io.println(f"RES {idx} 11 ERR"); return }
 hl = bytes.read_u16_le(pay, o); o += 2
 if hl > pay.len - o { io.println(f"RES {idx} 11 ERR"); return }
 host = pay[o..o + hl]; o += hl
 if pay.len - o < 2 { io.println(f"RES {idx} 11 ERR"); return }
 pl = bytes.read_u16_le(pay, o); o += 2
 if pl > pay.len - o { io.println(f"RES {idx} 11 ERR"); return }
 path = pay[o..o + pl]; o += pl
 if pay.len - o < 2 { io.println(f"RES {idx} 11 ERR"); return }
 ehl = bytes.read_u16_le(pay, o); o += 2
 if ehl > pay.len - o { io.println(f"RES {idx} 11 ERR"); return }
 eh = pay[o..o + ehl]; o += ehl
 body = pay[o..]
 op = if ordered: 12 else: 11
 if host == "127.0.0.1":
  if ordered:
   res = "OK"
   _ = http.request_ordered(meth, host, closed_port, path, eh, body, 64, 50) !badhttp { res = "BAD"; http.Resp{} } !_ { res = "NET"; http.Resp{} }
   io.println(f"RES {idx} {op} {res}")
   return
  cli = net.connect("127.0.0.1", port) !_: { io.println(f"RES {idx} {op} ERR"); return }
  srv = sv.accept() !_: { cli.close(); io.println(f"RES {idx} {op} ERR"); return }
  _ = srv.write_str("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") !_: 0
  cc = http.conn_new(cli)
  res = "OK"
  _ = cc.request(meth, host, port, path, eh, body, 64, false, 500) !badhttp { res = "BAD"; http.Resp{} } !limit { res = "LIM"; http.Resp{} } !_ { res = "NET"; http.Resp{} }
  if res == "OK":
   srv_res = "OK"
   rq = http.read_req_timeout(&srv, 65536, 500) !badhttp { srv_res = "BAD"; http.Req{} } !limit { srv_res = "LIM"; http.Req{} } !_ { srv_res = "NET"; http.Req{} }
   io.println(f"RES {idx} {op} OK|srv={srv_res}|hdrs={rq.headers.len}|body={rq.body().len}")
  else:
   io.println(f"RES {idx} {op} {res}")
  cc.close(); srv.close()
  return
 res = "OK"
 if ordered:
  _ = http.request_ordered(meth, host, closed_port, path, eh, body, 0, 50) !badhttp { res = "BAD"; http.Resp{} } !_ { res = "NET"; http.Resp{} }
 else:
  _ = http.request_timeout(meth, host, closed_port, path, eh, body, 0, 50) !badhttp { res = "BAD"; http.Resp{} } !_ { res = "NET"; http.Resp{} }
 io.println(f"RES {idx} {op} {res}")

main() uses io alloc net:
 argv = os.args_all()
 if argv.len < 2 { io.println("ERR no corpus path"); return }
 data = fs.read_buf(argv[1]) !_: { io.println("ERR read corpus"); return }
 s = data.as_str()
 sv = http.serve_listen("127.0.0.1", 0) !_: { io.println("ERR listen"); return }
 port = sv.port() !_: { sv.close(); io.println("ERR port"); return }
 tmp = http.serve_listen("127.0.0.1", 0) !_: { sv.close(); io.println("ERR tmp"); return }
 closed_port = tmp.port() !_: { tmp.close(); sv.close(); io.println("ERR cport"); return }
 tmp.close()
 pos = 0
 idx = 0
 while pos + 5 <= s.len:
  op = s[pos] as uint
  plen = _u32_le(s, pos + 1)
  pos += 5
  if plen > s.len - pos: break
  pay = s[pos..pos + plen]
  pos += plen
  if op == 1: _run_req(idx, pay)
  elif op == 2: _run_resp(idx, 2, pay, false)
  elif op == 3: _run_resp(idx, 3, pay, true)
  elif op == 4: _run_url_parse(idx, pay)
  elif op == 5: _run_url_norm(idx, pay)
  elif op == 6: _run_url_query(idx, pay)
  elif op == 7: _run_host_diff(idx, closed_port, pay)
  elif op == 8: _run_conn_req(idx, &sv, port, pay)
  elif op == 9: _run_conn_resp(idx, &sv, port, pay)
  elif op == 10: _run_oneshot_req(idx, &sv, port, pay)
  elif op == 11: _run_out_req(idx, &sv, port, closed_port, pay, false)
  elif op == 12: _run_out_req(idx, &sv, port, closed_port, pay, true)
  idx++
 sv.close()
 io.println(f"DONE {idx}")
'''

PROTO_ALL_DRIVER_QQ = r'''/// Adversarial protocol fuzz driver for std/h2, std/hpack, std/tls, std/tls13, std/dns, std/ws.
import std/bytes
import std/dns
import std/fs
import std/h2
import std/hpack
import std/http
import std/io
import std/net
import std/os
import std/str
import std/tls
import std/tls13
import std/vec
import std/ws

_u32_le(s str, off uint) uint:
 (s[off] as uint) | ((s[off + 1] as uint) << 8) | ((s[off + 2] as uint) << 16) | ((s[off + 3] as uint) << 24)

_hex_escape(s str, lim uint) str.Buf uses alloc:
 hx = "0123456789abcdef"
 n = if s.len > lim: lim else: s.len
 out = str.buf_with_cap(n * 2)
 for i..n:
  c = s[i] as uint
  if c >= 0x20 && c < 0x7f && c != '\\' && c != '|':
   out.push_byte(c as byte)
  else:
   out.push_byte('\\')
   out.push_byte('x')
   out.push_byte(hx[(c >> 4) & 15])
   out.push_byte(hx[c & 15])
 out

_run_h2_frame(idx uint, pay str) uses io alloc:
 if f = h2.parse_frame(pay, 16384):
  io.println(f"RES {idx} 20 OK|ft={f.0}|fl={f.1}|sid={f.2}|plen={f.3.len}|next={f.4}")
 else:
  io.println(f"RES {idx} 20 NONE")

_run_h2_req_hdrs(idx uint, pay str) uses io alloc:
 ob = str.buf_new()
 oh = vec.new<hpack.Hdr>()
 hpack.decode_block(pay, 128, &ob, &oh) !badhpack {
  io.println(f"RES {idx} 21 BADHPACK")
  return
 }
 ok = if h2.validate_req_headers(ob.as_str(), &oh): 1 else: 0
 io.println(f"RES {idx} 21 OK|cnt={oh.len}|valid={ok}")

_run_hpack_dec(idx uint, pay str, pers_dt *hpack.DynTable) uses io alloc:
 dt = hpack.dyn_table(4096)
 ob = str.buf_new()
 oh = vec.new<hpack.Hdr>()
 hpack.decode_block_dyn_lim(&dt, pay, 128, 8192, &ob, &oh) !badhpack {
  if ob.len != 0 || oh.len != 0 || dt.size != 0 || dt.max_size != 4096 {
   io.println(f"RES {idx} 22 ROLLBACK_BUG|ob={ob.len}|oh={oh.len}|dtsz={dt.size}|dtmx={dt.max_size}")
  } else {
   io.println(f"RES {idx} 22 BAD")
  }
  return
 }
 // Also hammer persistent DynTable lazy copy path on every valid block
 p_ob = str.buf_new()
 p_oh = vec.new<hpack.Hdr>()
 hpack.decode_block_dyn_lim(pers_dt, pay, 128, 8192, &p_ob, &p_oh) !badhpack {
  io.println(f"RES {idx} 22 OK|cnt={oh.len}|bytes={ob.len}|dtsz={dt.size}|pers=BAD")
  return
 }
 io.println(f"RES {idx} 22 OK|cnt={oh.len}|bytes={ob.len}|dtsz={dt.size}|pdtsz={pers_dt.size}")

_run_hpack_atomic(idx uint, pay str) uses io alloc:
 dt = hpack.dyn_table(4096)
 dt.add("x-seed", "keepme")
 dt.add("x-two", "val2")
 orig_sz = dt.size
 orig_mx = dt.max_size
 ob = str.buf_from("pre:")
 oh = vec.new<hpack.Hdr>()
 failed = false
 hpack.decode_block_dyn_lim(&dt, pay, 16, 4096, &ob, &oh) !badhpack { failed = true }
 if !failed {
  io.println(f"RES {idx} 36 UNEXPECTED_OK|cnt={oh.len}|dtsz={dt.size}")
  return
 }
 if ob.as_str() != "pre:" || oh.len != 0 || dt.size != orig_sz || dt.max_size != orig_mx {
  io.println(f"RES {idx} 36 ROLLBACK_BUG|ob={ob.len}|oh={oh.len}|dtsz={dt.size}|dtmx={dt.max_size}")
  return
 }
 // Verify pre-existing entries still resolve identically after rollback
 v_ob = str.buf_new()
 v_oh = vec.new<hpack.Hdr>()
 hpack.decode_block_dyn(&dt, "\xbe\xbf", 4, &v_ob, &v_oh) !badhpack {
  io.println(f"RES {idx} 36 CORRUPT_AFTER_ROLLBACK")
  return
 }
 if v_ob.as_str() != "x-twoval2x-seedkeepme" {
  io.println(f"RES {idx} 36 WRONG_VAL_AFTER_ROLLBACK")
  return
 }
 io.println(f"RES {idx} 36 ATOMIC_OK")

_run_tls_ch(idx uint, pay str) uses io alloc:
 c = tls.parse_client_hello(pay) !badtls {
  io.println(f"RES {idx} 23 BAD")
  return
 }
 j3 = tls.ja3_hash(&c)
 j4 = tls.ja4_str(&c, false, false)
 io.println(f"RES {idx} 23 OK|cs={c.ciphers.len}|ex={c.ext_order.len}|sni={c.sni.len}|alpn={c.alpn.len}|j3={j3.len}|j4={j4.as_str()}")

_run_tls_ch_frag_diff(idx uint, pay str) uses io alloc:
 split_at = if pay.len >= 4: _u32_le(pay, 0) else: 20
 single = if pay.len >= 4: pay[4..] else: ""
 if single.len < 9 || split_at == 0 || split_at >= single.len - 5 {
  io.println(f"RES {idx} 39 ERR")
  return
 }
 hs = single[5..]
 frag = str.buf_with_cap(hs.len + 16)
 frag.push_byte(0x16); bytes.push_u16_be(&frag, 0x0303); bytes.push_u16_be(&frag, split_at)
 frag.push(hs[..split_at])
 rem = hs.len - split_at
 frag.push_byte(0x16); bytes.push_u16_be(&frag, 0x0303); bytes.push_u16_be(&frag, rem)
 frag.push(hs[split_at..])
 c1 = tls.parse_client_hello(single) !badtls { io.println(f"RES {idx} 39 BAD1"); return }
 c2 = tls.parse_client_hello(frag.as_str()) !badtls { io.println(f"RES {idx} 39 BAD2"); return }
 j3a = tls.ja3_hash(&c1); j3b = tls.ja3_hash(&c2)
 j4a = tls.ja4_str(&c1, false, false); j4b = tls.ja4_str(&c2, false, false)
 sni_eq = if c1.sni == c2.sni: 1 else: 0
 alpn_eq = if c1.alpn.len == c2.alpn.len: 1 else: 0
 j3_eq = if j3a.as_str() == j3b.as_str(): 1 else: 0
 j4_eq = if j4a.as_str() == j4b.as_str(): 1 else: 0
 io.println(f"RES {idx} 39 OK|sni_eq={sni_eq}|alpn_eq={alpn_eq}|j3_eq={j3_eq}|j4_eq={j4_eq}|sni1={c1.sni.len}|sni2={c2.sni.len}|j4a={j4a.as_str()}|j4b={j4b.as_str()}")

_run_tls_sh(idx uint, pay str) uses io alloc:
 sh = tls.parse_server_hello(pay) !badtls {
  io.println(f"RES {idx} 24 BAD")
  return
 }
 hrr = if sh.is_hrr: 1 else: 0
 io.println(f"RES {idx} 24 OK|v={sh.version}|sv={sh.selected_ver}|cs={sh.cipher}|ks={sh.key_share_group}|hrr={hrr}")

_run_tls_cert(idx uint, op uint, pay str, t13 bool) uses io:
 cnt = tls.parse_cert_list(pay, t13) !badtls {
  io.println(f"RES {idx} {op} BAD")
  return
 }
 io.println(f"RES {idx} {op} OK|cnt={cnt}")

_run_tls_rec(idx uint, pay str) uses io:
 if r = tls.parse_record(pay):
  io.println(f"RES {idx} 27 OK|ct={r.0}|ver={r.1}|len={r.2.len}")
 else:
  io.println(f"RES {idx} 27 NONE")

_run_tls13_ch_ex(idx uint, pay str) uses io:
 if r = tls13.ch_extract(pay, tls13.GROUP_X25519):
  io.println(f"RES {idx} 28 OK|sid={r.0.len}|ks={r.1.len}")
 elif r2 = tls13.ch_extract(pay, tls13.GROUP_X25519_MLKEM768):
  io.println(f"RES {idx} 28 OK_PQ|sid={r2.0.len}|ks={r2.1.len}")
 else:
  io.println(f"RES {idx} 28 NONE")

_run_tls13_sh_ex(idx uint, pay str) uses io:
 if r = tls13.sh_extract(pay, tls13.GROUP_X25519):
  io.println(f"RES {idx} 29 OK|sid={r.0.len}|ks={r.1.len}")
 else:
  io.println(f"RES {idx} 29 NONE")

_run_tls13_ee(idx uint, pay str) uses io:
 ok = if tls13.ee_ok(pay): 1 else: 0
 io.println(f"RES {idx} 30 OK|v={ok}")

_run_tls13_ee_alpn(idx uint, pay str) uses io:
 offered str[2] = ["h2", "http/1.1"]
 ok0 = if tls13.ee_ok(pay): 1 else: 0
 ok1 = if tls13.ee_ok_with_alpn(pay, offered[..]): 1 else: 0
 io.println(f"RES {idx} 37 OK|empty={ok0}|offered={ok1}")

_run_tls13_srv_accept(idx uint, pay str) uses io alloc:
 srv = tls13.server_new()
 _ = srv.accept(pay) catch {
  badtls: { io.println(f"RES {idx} 38 BADTLS"); return }
  badrec: { io.println(f"RES {idx} 38 BADREC"); return }
  _: { io.println(f"RES {idx} 38 ERR"); return }
 }
 io.println(f"RES {idx} 38 OK|grp={srv.group}")

_run_tls13_dec(idx uint, pay str) uses io alloc:
 sec byte[32]
 for i..32: sec[i] = (i * 7 + 3) as byte
 st = tls13.traffic_state(sec[..] as str) !_: { io.println(f"RES {idx} 31 ERR"); return }
 out byte[256]
 ct, pn = tls13.decrypt_record_str(&st, pay, out[..]) catch {
  badrec: { io.println(f"RES {idx} 31 BADREC"); return }
  badtag: { io.println(f"RES {idx} 31 BADTAG"); return }
  badlen: { io.println(f"RES {idx} 31 BADLEN"); return }
  seqovf: { io.println(f"RES {idx} 31 SEQOVF"); return }
 }
 io.println(f"RES {idx} 31 OK|ct={ct}|pn={pn}")

_run_dns_dec(idx uint, pay str) uses io alloc:
 m = dns.decode(pay) !bad_dns {
  io.println(f"RES {idx} 32 BAD")
  return
 }
 last_ans = ""
 for i..m.answers.len:
  a = m.answer(i) else continue
  if i == m.answers.len - 1: last_ans = a.name_str()
  rd = a.rdata_bytes() as str
  if a.rtype == dns.TYPE_A: _ = dns.format_ipv4(rd) !_: str.Buf{}
  elif a.rtype == dns.TYPE_AAAA: _ = dns.format_ipv6(rd) !_: str.Buf{}
  elif a.rtype == dns.TYPE_TXT: _ = dns.decode_txt(rd) !_: str.Buf{}
  elif a.rtype == dns.TYPE_CNAME || a.rtype == dns.TYPE_NS || a.rtype == dns.TYPE_PTR:
   _ = dns.decode_domain_rdata(pay, rd, a.rdata_off) !_: str.Buf{}
  elif a.rtype == dns.TYPE_MX:
   _, _ = dns.decode_mx(pay, rd, a.rdata_off) !_: (0, str.Buf{})
  elif a.rtype == dns.TYPE_SRV:
   _ = dns.decode_srv(pay, rd, a.rdata_off) !_: dns.Srv{}
 q0 = if m.questions.len > 0: m.questions[0].name.as_str() else: ""
 q0e = _hex_escape(q0, 64)
 lae = _hex_escape(last_ans, 64)
 io.println(f"RES {idx} 32 OK|q={m.questions.len}|a={m.answers.len}|ns={m.authorities.len}|ar={m.additionals.len}|q0={q0e.as_str()}|la={lae.as_str()}")

_run_dns_enc_name(idx uint, pay str) uses io alloc:
 out = str.buf_new()
 dns.encode_name_into(pay, &out) !bad_name {
  if out.len != 0 { io.println(f"RES {idx} 33 ROLLBACK_BUG|len={out.len}") }
  else { io.println(f"RES {idx} 33 BAD") }
  return
 }
 dec = str.buf_new()
 end = dns.decode_name(out.as_str(), 0, &dec) !bad_dns {
  io.println(f"RES {idx} 33 RT_BAD")
  return
 }
 // Re-encode decoded escaped name and confirm wire bytes match identically
 re = str.buf_new()
 dns.encode_name_into(dec.as_str(), &re) !bad_name {
  io.println(f"RES {idx} 33 RT_REENC_BAD")
  return
 }
 if re.as_str() != out.as_str() {
  io.println(f"RES {idx} 33 RT_MISMATCH|w1={out.len}|w2={re.len}")
  return
 }
 io.println(f"RES {idx} 33 OK|w={out.len}|end={end}|d={dec.len}")

_run_ws_dec(idx uint, pay str) uses io alloc:
 buf = str.buf_from(pay)
 fr, used = ws.decode_frame(buf[..], 65536) catch {
  incomplete: { io.println(f"RES {idx} 34 INCOMPLETE"); return }
  badframe: { io.println(f"RES {idx} 34 BADFRAME"); return }
  badopcode: { io.println(f"RES {idx} 34 BADOPCODE"); return }
  badrsv: { io.println(f"RES {idx} 34 BADRSV"); return }
  badlen: { io.println(f"RES {idx} 34 BADLEN"); return }
  badctrl: { io.println(f"RES {idx} 34 BADCTRL"); return }
  toolarge: { io.println(f"RES {idx} 34 TOOLARGE"); return }
  badtext: { io.println(f"RES {idx} 34 BADTEXT"); return }
  badmask: { io.println(f"RES {idx} 34 BADMASK"); return }
 }
 fbit = if fr.fin: 1 else: 0
 mbit = if fr.masked: 1 else: 0
 io.println(f"RES {idx} 34 OK|fin={fbit}|op={fr.opcode}|m={mbit}|plen={fr.payload.len}|used={used}")

_run_ws_role(idx uint, pay str) uses io alloc:
 if pay.len < 1 { io.println(f"RES {idx} 40 ERR"); return }
 role = pay[0]
 buf = str.buf_from(pay[1..])
 _, _ = ws.decode_frame(buf[..], 65536, role) catch {
  badmask: { io.println(f"RES {idx} 40 BADMASK"); return }
  _: { io.println(f"RES {idx} 40 OTHER_ERR"); return }
 }
 io.println(f"RES {idx} 40 OK")

_run_ws_reasm(idx uint, pay str) uses io alloc:
 // Payload: [u32_le max_len] followed by repeated [u16_le frame_len][raw frame bytes]
 if pay.len < 4 { io.println(f"RES {idx} 41 ERR"); return }
 max_len = _u32_le(pay, 0)
 ra = ws.reassembler(max_len)
 o uint = 4
 msgs uint = 0
 last_len uint = 0
 while o + 2 <= pay.len:
  fl = bytes.read_u16_le(pay, o); o += 2
  if fl > pay.len - o: break
  fb = str.buf_from(pay[o..o + fl]); o += fl
  fr, _ = ws.decode_frame(fb[..], 65536) catch {
   _: { io.println(f"RES {idx} 41 DEC_ERR"); return }
  }
  res = ra.push(&fr) catch {
   badframe: { io.println(f"RES {idx} 41 BADFRAME"); return }
   toolarge: { io.println(f"RES {idx} 41 TOOLARGE"); return }
   badtext: { io.println(f"RES {idx} 41 BADTEXT"); return }
   _: { io.println(f"RES {idx} 41 PUSH_ERR"); return }
  }
  if msg = res { msgs++; last_len = msg.1.len }
 io.println(f"RES {idx} 41 OK|msgs={msgs}|len={last_len}|act={if ra.active: 1 else: 0}")

_run_ws_hs(idx uint, pay str) uses io alloc:
 // Payload format: [host]\x00[path]\x00[key]
 p1 = str.index_of_byte(pay, 0) ?? pay.len
 host = pay[..p1]
 rest = if p1 < pay.len: pay[p1 + 1..] else: ""
 p2 = str.index_of_byte(rest, 0) ?? rest.len
 path = rest[..p2]
 key = if p2 < rest.len: rest[p2 + 1..] else: "dGhlIHNhbXBsZSBub25jZQ=="
 out = str.buf_new()
 ws.client_handshake_req(host, path, key, &out)
 if out.len == 0 {
  io.println(f"RES {idx} 35 REJ")
  return
 }
 olen = out.len
 // Self-consistency check: std/http must accept every upgrade request std/ws emits
 http_ok = 1
 _ = http.parse_req_buf(out, 64) !badhttp { http_ok = 0; http.Req{} } !limit { http_ok = 0; http.Req{} }
 io.println(f"RES {idx} 35 OK|len={olen}|http_ok={http_ok}")

_run_ws_key(idx uint, pay str) uses io alloc:
 acc = str.buf_new()
 ws.accept_key(pay, &acc)
 sr = str.buf_new()
 ws.server_handshake_resp(pay, &sr)
 vok = if acc.len > 0 && ws.verify_accept(pay, acc.as_str()): 1 else: 0
 io.println(f"RES {idx} 42 OK|acc={acc.len}|sr={sr.len}|ver={vok}")

_run_h2_loopback(idx uint, pay str) uses io alloc net:
 // Payload: [u32_le max_hdr_list][u16_le set_len][settings_payload][u16_le hdr_len][hdr_block][u8 extra_data_flag]
 if pay.len < 9 { io.println(f"RES {idx} 43 ERR"); return }
 mhl = _u32_le(pay, 0)
 sl = bytes.read_u16_le(pay, 4)
 o uint = 6
 if sl > pay.len - o { io.println(f"RES {idx} 43 ERR"); return }
 spay = pay[o..o + sl]; o += sl
 if pay.len - o < 2 { io.println(f"RES {idx} 43 ERR"); return }
 hl = bytes.read_u16_le(pay, o); o += 2
 if hl > pay.len - o { io.println(f"RES {idx} 43 ERR"); return }
 hblk = pay[o..o + hl]; o += hl
 send_data = if o < pay.len: pay[o] != 0 else: false
 cfg = h2.default_config()
 cfg.clear_settings()
 cfg.add_setting(h2.SET_MAX_HDR_LIST, mhl as word)
 ln = net.listen("127.0.0.1", 0) !_: { io.println(f"RES {idx} 43 ERR"); return }
 port = ln.port() !_: { ln.close(); io.println(f"RES {idx} 43 ERR"); return }
 cli = h2.connect_h2c_timeout("127.0.0.1", port, &cfg, 2000) !_: { ln.close(); io.println(f"RES {idx} 43 ERR"); return }
 srv = ln.accept() !_: { cli.close(); ln.close(); io.println(f"RES {idx} 43 ERR"); return }
 _ = h2.write_frame(&srv, h2.FT_SETTINGS, 0, 0, spay) !_: {}
 fl byte = if send_data: h2.FL_END_HEADERS else: h2.FL_END_HEADERS | h2.FL_END_STREAM
 _ = h2.write_frame(&srv, h2.FT_HEADERS, fl, 1, hblk) !_: {}
 if send_data:
  _ = h2.write_frame(&srv, h2.FT_DATA, h2.FL_END_STREAM, 1, "DATA") !_: {}
 rq = h2.request("GET", "example.test", "http", "/")
 st = "OK"
 resp = cli.send_timeout(&cfg, &rq, 1024, 2000) !badh2 { st = "BADH2"; h2.H2Resp{} } !limit { st = "LIMIT"; h2.H2Resp{} } !_ { st = "NET"; h2.H2Resp{} }
 io.println(f"RES {idx} 43 {st}|status={resp.status}|body={resp.body.len}")
 cli.close(); srv.close(); ln.close()

_run_h2_out_host(idx uint, pay str) uses io alloc net:
 // Payload: [auth]\x00[host_hdr_val]
 p1 = str.index_of_byte(pay, 0) ?? pay.len
 auth = pay[..p1]
 hval = if p1 < pay.len: pay[p1 + 1..] else: ""
 cfg = h2.default_config()
 ln = net.listen("127.0.0.1", 0) !_: { io.println(f"RES {idx} 44 ERR"); return }
 port = ln.port() !_: { ln.close(); io.println(f"RES {idx} 44 ERR"); return }
 cli = h2.connect_h2c_timeout("127.0.0.1", port, &cfg, 2000) !_: { ln.close(); io.println(f"RES {idx} 44 ERR"); return }
 srv = ln.accept() !_: { cli.close(); ln.close(); io.println(f"RES {idx} 44 ERR"); return }
 _ = h2.write_frame(&srv, h2.FT_SETTINGS, 0, 0, "") !_: {}
 _ = h2.write_frame(&srv, h2.FT_HEADERS, h2.FL_END_HEADERS | h2.FL_END_STREAM, 1, "\x88") !_: {}
 rq = h2.request("GET", auth, "https", "/")
 rq.header("Host", hval)
 st = "OK"
 _ = cli.send_timeout(&cfg, &rq, 64, 2000) !badh2 { st = "BADH2"; h2.H2Resp{} } !_ { st = "NET"; h2.H2Resp{} }
 io.println(f"RES {idx} 44 {st}")
 cli.close(); srv.close(); ln.close()

main() uses io alloc net:
 argv = os.args_all()
 if argv.len < 2 { io.println("ERR no corpus path"); return }
 data = fs.read_buf(argv[1]) !_: { io.println("ERR read corpus"); return }
 s = data.as_str()
 pers_dt = hpack.dyn_table(4096)
 pos = 0
 idx = 0
 while pos + 5 <= s.len:
  op = s[pos] as uint
  plen = _u32_le(s, pos + 1)
  pos += 5
  if plen > s.len - pos: break
  pay = s[pos..pos + plen]
  pos += plen
  if op == 20: _run_h2_frame(idx, pay)
  elif op == 21: _run_h2_req_hdrs(idx, pay)
  elif op == 22: _run_hpack_dec(idx, pay, &pers_dt)
  elif op == 23: _run_tls_ch(idx, pay)
  elif op == 24: _run_tls_sh(idx, pay)
  elif op == 25: _run_tls_cert(idx, 25, pay, false)
  elif op == 26: _run_tls_cert(idx, 26, pay, true)
  elif op == 27: _run_tls_rec(idx, pay)
  elif op == 28: _run_tls13_ch_ex(idx, pay)
  elif op == 29: _run_tls13_sh_ex(idx, pay)
  elif op == 30: _run_tls13_ee(idx, pay)
  elif op == 31: _run_tls13_dec(idx, pay)
  elif op == 32: _run_dns_dec(idx, pay)
  elif op == 33: _run_dns_enc_name(idx, pay)
  elif op == 34: _run_ws_dec(idx, pay)
  elif op == 35: _run_ws_hs(idx, pay)
  elif op == 36: _run_hpack_atomic(idx, pay)
  elif op == 37: _run_tls13_ee_alpn(idx, pay)
  elif op == 38: _run_tls13_srv_accept(idx, pay)
  elif op == 39: _run_tls_ch_frag_diff(idx, pay)
  elif op == 40: _run_ws_role(idx, pay)
  elif op == 41: _run_ws_reasm(idx, pay)
  elif op == 42: _run_ws_key(idx, pay)
  elif op == 43: _run_h2_loopback(idx, pay)
  elif op == 44: _run_h2_out_host(idx, pay)
  idx++
 io.println(f"DONE {idx}")
'''


@dataclass
class Case:
    tag: str
    op: int
    payload: bytes
    expect: str = ""
    category: str = ""
    note: str = ""


@dataclass
class Finding:
    suite: str
    category: str
    tag: str
    op: int
    detail: str
    observed: str
    expected: str
    payload_preview: str


def _pack_u32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def _pack_u16(v: int) -> bytes:
    return struct.pack("<H", v & 0xFFFF)


def _pack_out_req(method: bytes, host: bytes, path: bytes, eh: bytes, body: bytes) -> bytes:
    return (
        _pack_u16(len(method)) + method
        + _pack_u16(len(host)) + host
        + _pack_u16(len(path)) + path
        + _pack_u16(len(eh)) + eh
        + body
    )


def _hpack_lit_noidx(name: bytes, val: bytes) -> bytes:
    assert len(name) < 127 and len(val) < 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(val)]) + val


def _hpack_lit_inc(name: bytes, val: bytes) -> bytes:
    assert len(name) < 127 and len(val) < 127
    return b"\x40" + bytes([len(name)]) + name + bytes([len(val)]) + val


def _ws_frame(fin: bool, opcode: int, payload: bytes, masked: bool = False, mask: bytes = b"\x37\xfa\x21\x3d") -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    mbit = 0x80 if masked else 0x00
    n = len(payload)
    if n < 126:
        hdr = bytes([b0, mbit | n])
    elif n <= 65535:
        hdr = bytes([b0, mbit | 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([b0, mbit | 127]) + struct.pack(">Q", n)
    if masked:
        mp = bytes(payload[i] ^ mask[i & 3] for i in range(n))
        return hdr + mask + mp
    return hdr + payload


def _tls_build_ch(
    legacy_ver: int = 0x0303,
    comp_methods: bytes = b"\x00",
    sni: bytes = b"example.com",
    alpn: Sequence[bytes] = (b"h2", b"http/1.1"),
    groups: Sequence[int] = (29, 23),
    ks_group: int = 29,
    ks_bytes: bytes = b"\x42" * 32,
    ciphers: Sequence[int] = (0x1303, 0x1301),
    versions: Sequence[int] = (0x0304,),
) -> bytes:
    exts = bytearray()
    if sni:
        sni_body = struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni
        exts += struct.pack(">HH", 0, len(sni_body)) + sni_body
    if alpn:
        ap = b"".join(bytes([len(a)]) + a for a in alpn)
        ap_body = struct.pack(">H", len(ap)) + ap
        exts += struct.pack(">HH", 16, len(ap_body)) + ap_body
    if groups:
        gp = b"".join(struct.pack(">H", g) for g in groups)
        gp_body = struct.pack(">H", len(gp)) + gp
        exts += struct.pack(">HH", 10, len(gp_body)) + gp_body
    if versions:
        vp = b"".join(struct.pack(">H", v) for v in versions)
        vp_body = bytes([len(vp)]) + vp
        exts += struct.pack(">HH", 43, len(vp_body)) + vp_body
    if ks_group:
        kse = struct.pack(">HH", ks_group, len(ks_bytes)) + ks_bytes
        ks_body = struct.pack(">H", len(kse)) + kse
        exts += struct.pack(">HH", 51, len(ks_body)) + ks_body
    cs_bytes = b"".join(struct.pack(">H", c) for c in ciphers)
    body = (
        struct.pack(">H", legacy_ver)
        + b"\x11" * 32
        + bytes([32]) + b"\x22" * 32
        + struct.pack(">H", len(cs_bytes)) + cs_bytes
        + bytes([len(comp_methods)]) + comp_methods
        + struct.pack(">H", len(exts)) + bytes(exts)
    )
    hs = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x01]) + struct.pack(">H", len(hs)) + hs


def _tls_split_records(hs: bytes, split_at: int) -> bytes:
    p1 = hs[:split_at]
    p2 = hs[split_at:]
    return (
        bytes([0x16, 0x03, 0x03]) + struct.pack(">H", len(p1)) + p1
        + bytes([0x16, 0x03, 0x03]) + struct.pack(">H", len(p2)) + p2
    )


def _write_corpus(path: Path, cases: Sequence[Case]) -> None:
    with path.open("wb") as fh:
        for c in cases:
            fh.write(struct.pack("<BI", c.op, len(c.payload)))
            fh.write(c.payload)


def _parse_kv(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    parts = text.split("|")
    out["_status"] = parts[0]
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            out[k] = v
    return out


def _compile_driver(qq_bin: Path, std_dir: Path, src_text: str, workdir: Path, name: str) -> Path:
    qq_path = workdir / f"{name}.qq"
    c_path = workdir / f"{name}.c"
    bin_path = workdir / name
    qq_path.write_text(src_text, encoding="utf-8")
    env = dict(os.environ)
    env["QQ_STD"] = str(std_dir)
    proc = subprocess.run(
        [str(qq_bin), "build", "-t", "c11", "-o", str(c_path), str(qq_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"qq build failed for {name}:\n{proc.stdout}\n{proc.stderr}")
    cproc = subprocess.run(
        [CLANG_BIN, *CLANG_SAN_FLAGS, str(c_path), "-lm", "-lpthread", "-o", str(bin_path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if cproc.returncode != 0:
        raise RuntimeError(f"clang ASan+UBSan failed for {name}:\n{cproc.stdout}\n{cproc.stderr}")
    return bin_path


def _run_driver(bin_path: Path, corpus_path: Path, timeout_s: int = 120) -> Tuple[int, Dict[int, Tuple[int, str]], str]:
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = ASAN_OPTIONS
    env["UBSAN_OPTIONS"] = UBSAN_OPTIONS
    proc = subprocess.run(
        [str(bin_path), str(corpus_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    results: Dict[int, Tuple[int, str]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("RES "):
            parts = line.split(" ", 3)
            if len(parts) == 4:
                results[int(parts[1])] = (int(parts[2]), parts[3])
    return proc.returncode, results, proc.stderr


# --- Deterministic HTTP/URL adversarial cases ---
def build_http_url_deterministic() -> List[Case]:
    cases: List[Case] = []

    def add_req(tag: str, raw: bytes, expect: str, cat: str, lim: int = 1024, note: str = "") -> None:
        cases.append(Case(tag, OP_REQ_PARSE, _pack_u32(lim) + raw, expect, cat, note))

    def add_resp(tag: str, raw: bytes, expect: str, cat: str, lim: int = 1024, is_head: bool = False, note: str = "") -> None:
        op = OP_RESP_HEAD if is_head else OP_RESP_PARSE
        cases.append(Case(tag, op, _pack_u32(lim) + raw, expect, cat, note))

    # 1. Host and Authority validation and differential probes
    bad_hosts = [
        ("empty", b""),
        ("colon_only", b":"),
        ("port_only", b":80"),
        ("port_zero", b"example.com:0"),
        ("port_65536", b"example.com:65536"),
        ("port_overflow", b"example.com:999999"),
        ("port_alpha", b"example.com:80a"),
        ("port_sign", b"example.com:+80"),
        ("ipv6_port_65536", b"[::1]:65536"),
        ("ipv6_unclosed", b"[::1"),
        ("ipv6_empty_brackets", b"[]"),
        ("ipv6_trailing_junk", b"[::1]x"),
        ("ipv6_bare", b"::1"),
        ("ipv6_zone_id", b"[::1%25eth0]"),
        ("ipv6_bad_groups", b"[1:2:3:4:5:6:7:8:9]"),
        ("ipv6_double_dc", b"[1::2::3]"),
        ("ipv6_bad_v4_oct", b"[::ffff:127.0.0.256]"),
        ("ipv6_leading_zero_v4", b"[::ffff:01.2.3.4]"),
        ("userinfo", b"good.com@evil.com"),
        ("pct_nul", b"a%00b"),
        ("pct_cr", b"a%0db"),
        ("pct_lf", b"a%0Ab"),
        ("pct_sp", b"a%20b"),
        ("pct_tab", b"a%09b"),
        ("pct_slash", b"a%2fb"),
        ("pct_bslash", b"a%5cb"),
        ("pct_del", b"a%7fb"),
        ("pct_qmark", b"a%3fb"),
        ("pct_hash", b"a%23b"),
        ("pct_at", b"a%40b"),
        ("pct_trunc1", b"a%"),
        ("pct_trunc2", b"a%2"),
        ("pct_nonhex", b"a%2g"),
        ("raw_sp", b"a b"),
        ("raw_slash", b"a/b"),
        ("raw_bslash", b"a\\b"),
        ("raw_nonascii", b"a\x80b"),
    ]
    for name, h in bad_hosts:
        add_req(f"bad_host_{name}", b"GET / HTTP/1.1\r\nHost: " + h + b"\r\n\r\n", "BAD", "host_validation")
        cases.append(Case(f"host_diff_bad_{name}", OP_HOST_DIFF, h, "ALL_REJECT", "host_diff"))

    # An optional empty port takes the scheme default (RFC 9110 section 4.2.3).
    good_hosts = [
        ("domain", b"example.com"),
        ("empty_port", b"example.com:"),
        ("domain_port", b"example.com:80"),
        ("padded_port", b"example.com:00000080"),
        ("domain_maxport", b"example.com:65535"),
        ("ipv4", b"127.0.0.1:8080"),
        ("ipv6_lo", b"[::1]"),
        ("ipv6_empty_port", b"[::1]:"),
        ("ipv6_lo_port", b"[::1]:443"),
        ("ipv6_mapped", b"[::ffff:127.0.0.1]"),
        ("ipv6_full", b"[2001:db8::ffff:192.0.2.128]:8443"),
        ("ipvfuture", b"[v1.a:b]"),
        ("pct_alpha", b"a%41.example"),
        ("trailing_dot", b"example.com."),
    ]
    for name, h in good_hosts:
        add_req(f"good_host_{name}", b"GET / HTTP/1.1\r\nHost: " + h + b"\r\n\r\n", "OK", "host_validation")
        cases.append(Case(f"host_diff_good_{name}", OP_HOST_DIFF, h, "ALL_ACCEPT", "host_diff"))

    # Adversarial Host/Port normalization and authority confusion probes
    # CONNECT authority-form requires an explicit, nonempty port (RFC 9110 section 9.3.6).
    add_req("connect_empty_port", b"CONNECT example.com: HTTP/1.1\r\nHost: example.com:\r\n\r\n",
            "BAD", "host_validation")
    add_req("connect_explicit_port", b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            "OK", "host_validation")
    add_req(
        "host_pct_colon",
        b"GET / HTTP/1.1\r\nHost: example.com%3a80\r\n\r\n",
        "PROBE_PCT_COLON",
        "authority_confusion",
        note="Percent-encoded colon %3a in Host reg-name can smuggle port splits downstream",
    )
    add_req(
        "host_pct_high_byte",
        b"GET / HTTP/1.1\r\nHost: a%ff.example\r\n\r\n",
        "PROBE_PCT_HIGH",
        "authority_confusion",
        note="Percent-encoded non-ASCII byte in Host",
    )
    add_req("dup_host_same", b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n", "BAD", "smuggling_host")
    add_req("dup_host_diff", b"GET / HTTP/1.1\r\nHost: good.com\r\nHost: evil.com\r\n\r\n", "BAD", "smuggling_host")
    add_req("v10_dup_host", b"GET / HTTP/1.0\r\nHost: good.com\r\nHost: evil.com\r\n\r\n", "BAD", "smuggling_host")
    add_req("v10_bad_host", b"GET / HTTP/1.0\r\nHost: evil.com@good.com\r\n\r\n", "BAD", "smuggling_host")
    add_req(
        "abs_form_host_mismatch",
        b"GET http://victim.example/admin HTTP/1.1\r\nHost: attacker.example\r\n\r\n",
        "OK_HOST=victim.example",
        "authority_confusion",
        note="RFC 9112 §3.2.2 requires the absolute-form target authority for routing",
    )
    add_req(
        "connect_host_mismatch",
        b"CONNECT victim.example:443 HTTP/1.1\r\nHost: attacker.example:80\r\n\r\n",
        "BAD",
        "authority_confusion",
        note="RFC 9110 section 9.3.6: CONNECT authority-form differs from Host header",
    )
    add_req(
        "abs_form_double_slash_path",
        b"GET http://example.com//evil.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "PROBE_ABS_DSLASH",
        "target_validation",
    )

    # 2. HTTP Request/Response Smuggling (CL.TE, TE.CL, obfuscated TE, malformed CL, obs-fold, bare LF)
    smuggle_reqs = [
        ("cl_and_te", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        ("te_and_cl", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n"),
        ("te_xchunked", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"),
        ("te_gzip_chunked", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"),
        ("te_chunked_gzip", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n"),
        ("te_space_colon", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"),
        ("te_tab_colon", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding\t: chunked\r\n\r\n0\r\n\r\n"),
        ("te_duplicate", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        ("te_v10", b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        ("cl_dup_same", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi"),
        ("cl_dup_diff", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi"),
        ("cl_plus", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: +2\r\n\r\nhi"),
        ("cl_minus", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -2\r\n\r\n"),
        ("cl_hex", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0x2\r\n\r\nhi"),
        ("cl_csv", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2, 2\r\n\r\nhi"),
        ("cl_ovf_u64", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 18446744073709551616\r\n\r\n"),
        ("cl_ovf_huge", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999\r\n\r\n"),
        ("cl_space_mid", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1 0\r\n\r\n"),
        ("obs_fold", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n 2\r\n\r\n"),
        ("obs_fold_tab", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n\t2\r\n\r\n"),
        ("bare_lf_hdr", b"GET / HTTP/1.1\r\nHost: x\nX-B: 1\r\n\r\n"),
        ("bare_cr_hdr", b"GET / HTTP/1.1\r\nHost: x\rX-B: 1\r\n\r\n"),
        ("bare_lf_start", b"GET / HTTP/1.1\nHost: x\r\n\r\n"),
        ("nul_in_hdr", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x00b\r\n\r\n"),
        ("del_in_hdr", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x7fb\r\n\r\n"),
        ("ctl_in_hdr", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x0bb\r\n\r\n"),
        ("missing_host_v11", b"GET / HTTP/1.1\r\n\r\n"),
        ("empty_hdr_name", b"GET / HTTP/1.1\r\nHost: x\r\n: val\r\n\r\n"),
        ("trailing_smuggle_cl", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhiGET /evil HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("trailing_smuggle_ch", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /evil HTTP/1.1\r\nHost: x\r\n\r\n"),
    ]
    for name, raw in smuggle_reqs:
        add_req(f"smuggle_{name}", raw, "BAD", "http_smuggling")

    # 3. Chunked encoding and trailer header cap checks
    chunk_bad = [
        ("size_ovf_17hex", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n", "BAD"),
        ("size_u64max_trunc", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n", "BAD_OR_LIM"),
        ("bare_lf_size", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\na\r\n0\r\n\r\n", "BAD"),
        ("bare_lf_data", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\n0\r\n\r\n", "BAD"),
        ("bare_cr_data", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r0\r\n\r\n", "BAD"),
        ("ext_nul", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0;a=\x00\r\n\r\n", "BAD"),
        ("ext_unclosed_quote", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0;a=\"unclosed\r\n\r\n", "BAD"),
        ("ext_escaped_end_quote", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0;a=\"\\\"\r\n\r\n", "BAD"),
        ("trailer_cl", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 0\r\n\r\n", "BAD"),
        ("trailer_te", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nTransfer-Encoding: chunked\r\n\r\n", "BAD"),
        ("trailer_host", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nHost: evil\r\n\r\n", "BAD"),
        ("trailer_malformed", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Trailer: 1\r\n\r\n", "BAD"),
        ("plus_chunk_size", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\na\r\n0\r\n\r\n", "BAD"),
        ("lead_sp_chunk_size", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n 1\r\na\r\n0\r\n\r\n", "BAD"),
        ("trail_sp_chunk_size", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1 \r\na\r\n0\r\n\r\n", "BAD"),
    ]
    for name, raw, exp in chunk_bad:
        add_req(f"chunk_bad_{name}", raw, exp, "chunked_framing")

    # Trailer header count cap bypass check (300 trailers vs 256 header cap)
    tr_300 = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + b"".join(
        f"X-T{i}: 1\r\n".encode() for i in range(300)
    ) + b"\r\n"
    add_req(
        "trailer_300_cap_bypass",
        tr_300,
        "BAD",
        "header_cap_bypass",
        note="300 chunked trailer fields should respect _MAX_HDR_COUNT=256",
    )
    tr_resp_300 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + b"".join(
        f"X-T{i}: 1\r\n".encode() for i in range(300)
    ) + b"\r\n"
    add_resp(
        "resp_trailer_300_cap_bypass",
        tr_resp_300,
        "BAD",
        "header_cap_bypass",
        note="300 chunked response trailer fields should respect _MAX_HDR_COUNT=256",
    )

    # Header count cap boundary (256 OK, 257 BAD)
    req_256 = b"GET / HTTP/1.1\r\nHost: x\r\n" + b"".join(f"X-H{i}: v\r\n".encode() for i in range(255)) + b"\r\n"
    req_257 = b"GET / HTTP/1.1\r\nHost: x\r\n" + b"".join(f"X-H{i}: v\r\n".encode() for i in range(256)) + b"\r\n"
    add_req("hdr_cap_256_ok", req_256, "OK", "header_cap")
    add_req("hdr_cap_257_bad", req_257, "BAD", "header_cap")

    # 101 Switching Protocols, HEAD, 204/205/304, and keep-alive parity
    add_resp("resp_v11_close_delim_ka", b"HTTP/1.1 200 OK\r\n\r\nhi", "OK_KA=0", "keep_alive")
    add_resp("resp_v11_close_delim_explicit_ka", b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\nhi", "OK_KA=0", "keep_alive")
    add_resp("resp_v10_close_delim_ka", b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\nhi", "OK_KA=0", "keep_alive")
    add_resp("resp_v11_cl_ka", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", "OK_KA=1", "keep_alive")
    add_resp("resp_v11_cl_close_and_ka", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive, close\r\n\r\nhi", "OK_KA=0", "keep_alive")
    add_resp("resp_v10_cl_default_close", b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi", "OK_KA=0", "keep_alive")
    add_resp("resp_v10_cl_ka", b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nhi", "OK_KA=1", "keep_alive")
    add_resp("resp_204_ka", b"HTTP/1.1 204 No Content\r\n\r\n", "OK_KA=1", "keep_alive")
    add_resp("resp_304_ka", b"HTTP/1.1 304 Not Modified\r\n\r\n", "OK_KA=1", "keep_alive")
    add_resp("resp_205_unframed_ka", b"HTTP/1.1 205 Reset Content\r\n\r\n", "OK_KA=0", "keep_alive")
    add_resp("resp_205_cl0_ka", b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n", "OK_KA=1", "keep_alive")
    add_resp("resp_101_ka", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\n\r\nRAW123", "OK_101", "status_101")
    add_resp("resp_101_head_upgrade", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\n\r\nRAW123", "OK_101", "status_101", is_head=True)
    add_resp("resp_head_cl_ka", b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n", "OK_KA=1", "head_framing", is_head=True)
    add_resp("resp_head_te_ka", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "OK_KA=1", "head_framing", is_head=True)
    add_resp("resp_head_no_cl_ka", b"HTTP/1.1 200 OK\r\n\r\n", "OK_KA=1", "head_framing", is_head=True)
    add_resp("resp_head_with_body_bad", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", "BAD", "head_framing", is_head=True)
    add_resp("resp_205_ch_nonempty_bad", b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n", "BAD", "status_205")
    add_resp("resp_101_with_cl_bad", b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 5\r\n\r\nhello", "BAD", "status_101")
    add_resp("resp_101_with_te_bad", b"HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "BAD", "status_101")

    # 4. Connection-level pipelining and one-shot coalesced framing checks
    cases.append(Case(
        "conn_req_pipelined_2",
        OP_CONN_REQ,
        _pack_u32(64) + b"GET /p1 HTTP/1.1\r\nHost: x\r\n\r\nGET /p2 HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONN_PIPE_OK",
        "pipelining",
    ))
    cases.append(Case(
        "conn_req_300_trailers_pipe",
        OP_CONN_REQ,
        _pack_u32(1024) + tr_300 + b"GET /after HTTP/1.1\r\nHost: x\r\n\r\n",
        "BAD",
        "header_cap_bypass",
        note="Streaming keep-alive read_conn_msg with 300 trailers + pipelined request",
    ))
    cases.append(Case(
        "conn_resp_205_chunked_nonempty",
        OP_CONN_RESP,
        _pack_u32(64) + b"\x00" + b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        "BAD",
        "status_205",
    ))
    cases.append(Case(
        "conn_resp_101_upgrade_trailing",
        OP_CONN_RESP,
        _pack_u32(64) + b"\x00" + b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\n\r\nWEBSOCKET_BYTES",
        "CONN_101_OK",
        "status_101",
    ))
    cases.append(Case(
        "oneshot_coalesced_get",
        OP_ONESHOT_REQ,
        _pack_u32(64) + b"GET /first HTTP/1.1\r\nHost: x\r\n\r\nGET /second HTTP/1.1\r\nHost: x\r\n\r\n",
        "ONESHOT_OK",
        "pipelining",
    ))
    cases.append(Case(
        "oneshot_coalesced_chunked",
        OP_ONESHOT_REQ,
        _pack_u32(64) + b"POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\nGET /p2 HTTP/1.1\r\nHost: x\r\n\r\n",
        "ONESHOT_OK",
        "pipelining",
    ))
    # Outbound client header-count self-inconsistency check (255 extra + Host + Connection = 257 > 256)
    eh_255 = b"".join(f"X-H{i}: 1\r\n".encode() for i in range(255))
    cases.append(Case(
        "out_req_255_extra_self_parse",
        OP_OUT_REQ,
        _pack_out_req(b"GET", b"127.0.0.1", b"/", eh_255, b""),
        "OUT_SELF_CONSISTENT",
        "outbound_cap",
        note="Outbound request with 255 extra headers + Host + Connection emits 257 headers",
    ))
    cases.append(Case(
        "out_req_bad_target_double_slash",
        OP_OUT_REQ,
        _pack_out_req(b"GET", b"example.com", b"//evil.com/a", b"", b""),
        "BAD",
        "target_validation",
    ))
    cases.append(Case(
        "out_ord_host_lz",
        OP_OUT_ORD,
        _pack_out_req(b"GET", b"127.0.0.1", b"/", b"Host: evil.com:00080\r\n", b""),
        "PROBE_ORD_HOST",
        "authority_confusion",
    ))

    # 5. URL normalize_path, parse_target, and Query edge cases
    norm_checks = [
        ("empty", b"", "/"),
        ("root", b"/", "/"),
        ("dot", b".", ""),
        ("dotdot", b"..", ""),
        ("root_dot", b"/.", "/"),
        ("root_dotdot", b"/..", "/"),
        ("traverse_root", b"/../../etc/passwd", "/etc/passwd"),
        ("rel_traverse", b"a/../../../secret", "secret"),
        ("pct_dotdot_slash", b"/a/%2e%2e%2fsecret", "/a/%2e%2e%2fsecret"),
        ("pct_mixed_case", b"/a/%2E%2e%2Fb", "/a/%2E%2e%2Fb"),
        ("pct_slash_then_parent", b"/p/q%2Fr/%2E%2e/s", "/p/s"),
        ("pct_mixed_dot1", b"/a/.%2e/b", "/b"),
        ("pct_mixed_dot2", b"/a/%2e./b", "/b"),
        ("pct_double_enc", b"/a/%252e%252e/b", "/a/%252e%252e/b"),
        ("leading_pct_slash", b"%2f%2e%2e%2fsecret", "%2f%2e%2e%2fsecret"),
        ("pct_slash_only", b"%2f", "%2f"),
        ("rel_end_dotdot", b"a/b/..", "a/"),
        ("abs_end_dotdot", b"/a/b/..", "/a/"),
        ("double_slash_prefix", b"//evil.com/path", "//evil.com/path"),
        ("backslash_pct", b"/a/b%5c..%5cc", "PROBE_BSLASH"),
        ("trailing_pct_dotdot", b"/a/b/%2e%2e", "/a/"),
    ]
    for name, p, exp in norm_checks:
        cases.append(Case(f"norm_{name}", OP_URL_NORM, p, exp, "url_normalize"))

    url_bad = [
        ("empty", b""),
        ("ftp", b"ftp://example.com/"),
        ("no_host", b"http:///path"),
        ("userinfo", b"http://user@example.com/"),
        ("backslash_path", b"http://example.com/a\\b"),
        ("backslash_query", b"http://example.com/?a=\\b"),
        ("backslash_frag", b"http://example.com/#\\b"),
        ("pct00_host", b"http://a%00b/"),
        ("pct0d_host", b"http://a%0db/"),
        ("pct0a_host", b"http://a%0ab/"),
        ("pct20_host", b"http://a%20b/"),
        ("pct2f_host", b"http://a%2fb/"),
        ("pct5c_host", b"http://a%5cb/"),
        ("pct7f_host", b"http://a%7fb/"),
        ("pct00_path", b"http://example.com/a%00b"),
        ("pct00_query", b"http://example.com/?a=%00"),
        ("pct00_frag", b"http://example.com/#%00"),
        ("pct_trunc_frag", b"http://example.com/#%2"),
        ("ipv6_bad_8plus", b"http://[1:2:3:4:5:6:7:8::]/"),
        ("ipv6_bad_lead0_v4", b"http://[::ffff:01.2.3.4]/"),
        ("port_0", b"http://example.com:0/"),
        ("port_65536", b"http://example.com:65536/"),
        ("padded_zero", b"http://example.com:000000/"),
        ("padded_overflow", b"http://example.com:00065536/"),
    ]
    for name, u in url_bad:
        cases.append(Case(f"url_bad_{name}", OP_URL_PARSE, u, "BAD", "url_parse"))

    url_probes = [
        ("port_empty", b"http://example.com:/", "OK_PORT=80"),
        ("ipv6_port_empty", b"https://[::1]:/", "OK_PORT=443"),
        ("port_lz", b"http://example.com:00080/a", "OK_PORT=80"),
        ("port_lz_nondefault", b"http://example.com:00000443/a", "OK_PORT=443"),
        ("unsafe_bracket_path", b"http://example.com/a[0]", "PROBE_URL_UNSAFE_CHAR"),
        ("unsafe_quote_path", b"http://example.com/a\"b", "PROBE_URL_UNSAFE_CHAR"),
        ("unsafe_lt_path", b"http://example.com/a<b", "PROBE_URL_UNSAFE_CHAR"),
        ("unsafe_caret_path", b"http://example.com/a^b", "PROBE_URL_UNSAFE_CHAR"),
        ("unsafe_pipe_path", b"http://example.com/a|b", "PROBE_URL_UNSAFE_CHAR"),
        ("unsafe_brace_path", b"http://example.com/a{b}", "PROBE_URL_UNSAFE_CHAR"),
        ("frag_before_q", b"http://example.com/p#f?x=1", "OK_EMPTY_Q"),
        ("q_in_frag", b"http://example.com/p?a=1#f?b=2", "OK_Q=a=1"),
        ("empty_q_before_frag", b"http://example.com/p?#f", "OK_TGT=/p?"),
        ("multi_q", b"http://example.com/p?a=1?b=2", "OK_Q=a=1?b=2"),
    ]
    for name, u, exp in url_probes:
        cases.append(Case(f"url_probe_{name}", OP_URL_PARSE, u, exp, "url_parse"))

    query_checks = [
        ("empty", b"", "k=v%201&fl"),
        ("frag_only", b"#f", "?k=v%201&fl#f"),
        ("url_frag", b"http://h/p#f", "http://h/p?k=v%201&fl#f"),
        ("url_q_frag", b"http://h/p?a=1#f", "http://h/p?a=1&k=v%201&fl#f"),
        ("url_frag_with_q", b"http://h/p#f?x=1", "http://h/p?k=v%201&fl#f?x=1"),
        ("slashless_rel", b"items", "items?k=v%201&fl"),
        ("slashless_rel_frag", b"items#top", "items?k=v%201&fl#top"),
        ("raw_q_frag", b"a=1#f", "a=1&k=v%201&fl#f"),
        ("empty_q_mark", b"items?", "items?k=v%201&fl"),
        ("empty_q_frag", b"?#f", "?k=v%201&fl#f"),
        ("path_with_eq", b"a/b=1", "a/b=1?k=v%201&fl"),
        ("rel_with_eq_no_slash", b"foo=bar", "foo=bar&k=v%201&fl"),
        ("url_with_double_hash", b"http://h/p#a#b", "http://h/p?k=v%201&fl#a#b"),
    ]
    for name, base, exp in query_checks:
        cases.append(Case(f"query_{name}", OP_URL_QUERY, base, exp, "url_query"))

    return cases


# --- Mutational fuzz generator for HTTP + URL ---
def build_http_url_mutations(rounds: int, seed: int) -> List[Case]:
    rng = random.Random(seed)
    cases: List[Case] = []

    req_seeds = [
        b"GET /a/b?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"POST /up HTTP/1.1\r\nHost: [::1]:8080\r\nContent-Length: 5\r\n\r\nhello",
        b"POST /ch HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;a=1\r\nhello\r\n0\r\nX-Tr: 1\r\n\r\n",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://example.com:80/a?b=1 HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
        b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
    ]
    resp_seeds = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: v\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\n\r\nUPG",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\nclose-delim",
    ]
    url_seeds = [
        b"http://example.com:80/a/b/../c?x=1&y=2#frag",
        b"https://[::1]:443/%2e%2e%2fsecret?k=%41#sec",
        b"http://[2001:db8::ffff:192.0.2.128]/p",
        b"http://[v1.a:b]:8080/x",
        b"http://a%41.example:65535/?",
    ]
    path_seeds = [
        b"/a/b/c/./../../g",
        b"a/../../../secret",
        b"/a/%2e%2e%2f%2E%2e/b",
        b"%2f%2e%2e%2fetc/passwd",
        b"mid/content=5/../6",
        b"//evil.com/a/../b",
    ]
    host_seeds = [
        b"example.com",
        b"example.com:80",
        b"[::1]",
        b"[::1]:8080",
        b"[::ffff:127.0.0.1]:443",
        b"[v1.a:b]",
        b"a%41.example",
    ]
    tokens = [
        b"\r\n", b"\n", b"\r", b"\x00", b"\x7f", b"\xff", b" ", b"\t",
        b"%", b"%00", b"%0d", b"%0a", b"%2e", b"%2f", b"%5c", b"%20",
        b"..", b"/", b"//", b"\\", b"#", b"?", b"@", b":", b"[", b"]",
        b"Content-Length: ", b"Transfer-Encoding: chunked", b"Host: ",
        b"Connection: close", b"Connection: keep-alive", b";ext=\"a\\\"b\"",
        b"ffffffffffffffff", b"18446744073709551616", b"00080",
    ]

    def mutate(buf: bytes) -> bytes:
        b = bytearray(buf)
        ops = rng.randint(1, 4)
        for _ in range(ops):
            kind = rng.randint(0, 5)
            if kind == 0 and b:
                idx = rng.randrange(len(b))
                b[idx] ^= 1 << rng.randrange(8)
            elif kind == 1 and b:
                idx = rng.randrange(len(b))
                b[idx] = rng.randrange(256)
            elif kind == 2:
                idx = rng.randrange(len(b) + 1)
                tok = rng.choice(tokens)
                b[idx:idx] = tok
            elif kind == 3 and len(b) > 1:
                i = rng.randrange(len(b))
                j = min(len(b), i + rng.randint(1, min(16, len(b) - i)))
                del b[i:j]
            elif kind == 4 and b:
                i = rng.randrange(len(b))
                j = min(len(b), i + rng.randint(1, min(16, len(b) - i)))
                ins = rng.randrange(len(b) + 1)
                b[ins:ins] = b[i:j]
            else:
                b.extend(rng.randbytes(rng.randint(1, 12)))
        if len(b) > 4096:
            del b[4096:]
        return bytes(b)

    for i in range(rounds):
        r = mutate(rng.choice(req_seeds))
        lim = rng.choice([0, 4, 64, 1024, 65536])
        cases.append(Case(f"mut_req_{i}", OP_REQ_PARSE, _pack_u32(lim) + r, "", "fuzz_req"))

        rp = mutate(rng.choice(resp_seeds))
        op = OP_RESP_HEAD if (i % 5 == 0) else OP_RESP_PARSE
        cases.append(Case(f"mut_resp_{i}", op, _pack_u32(lim) + rp, "", "fuzz_resp"))

        u = mutate(rng.choice(url_seeds))
        cases.append(Case(f"mut_url_{i}", OP_URL_PARSE, u, "", "fuzz_url"))

        p = mutate(rng.choice(path_seeds))
        cases.append(Case(f"mut_norm_{i}", OP_URL_NORM, p, "", "fuzz_norm"))

        qbase = mutate(rng.choice(url_seeds + path_seeds + [b"items#top", b"a=1&b=2#f"]))
        cases.append(Case(f"mut_query_{i}", OP_URL_QUERY, qbase, "", "fuzz_query"))

        h = mutate(rng.choice(host_seeds))
        # Strip outer OWS only for the strict parity oracle (RFC 9110 trims header OWS)
        has_outer_ows = len(h) > 0 and (h[0] in (32, 9) or h[-1] in (32, 9))
        expect = "" if has_outer_ows else "PARITY_IF_OK"
        cases.append(Case(f"mut_host_{i}", OP_HOST_DIFF, h, expect, "fuzz_host_diff"))

        if i % 8 == 0:
            wire = mutate(rng.choice(req_seeds)) + b"\r\n" + mutate(rng.choice(req_seeds))
            cases.append(Case(f"mut_conn_req_{i}", OP_CONN_REQ, _pack_u32(256) + wire, "", "fuzz_conn_req"))
            rwire = mutate(rng.choice(resp_seeds))
            cases.append(Case(f"mut_conn_resp_{i}", OP_CONN_RESP, _pack_u32(256) + bytes([i & 1]) + rwire, "", "fuzz_conn_resp"))

    return cases


# --- Deterministic + mutational fuzz suite for Wave 2B Part 2 (h2, hpack, tls, tls13, dns, ws) ---
def build_proto_all_deterministic() -> List[Case]:
    cases: List[Case] = []
    valid_ws_key = b"dGhlIHNhbXBsZSBub25jZQ=="

    # --- A. HTTP/2 (#62-#65, 8b5f7d2) ---
    def h2_blk(pairs: Sequence[Tuple[bytes, bytes]]) -> bytes:
        return b"".join(_hpack_lit_noidx(k, v) for k, v in pairs)

    h2_bad_reqs = [
        ("empty_auth", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"")]),
        ("userinfo_auth", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"good@evil.com")]),
        ("port0_auth", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"evil.com:0")]),
        ("path_dslash", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"//evil.com/x"), (b":authority", b"ok.test")]),
        ("path_frag", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/a#frag"), (b":authority", b"ok.test")]),
        ("connect_noport", [(b":method", b"CONNECT"), (b":authority", b"example.com")]),
        ("get_star", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"*"), (b":authority", b"ok.test")]),
        ("conn_hdr", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ok.test"), (b"connection", b"close")]),
        ("te_gzip", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ok.test"), (b"te", b"gzip")]),
        ("upper_hdr", [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ok.test"), (b"X-Bad", b"1")]),
        ("pseudo_after_reg", [(b":method", b"GET"), (b":scheme", b"https"), (b"x-a", b"1"), (b":path", b"/"), (b":authority", b"ok.test")]),
        ("cl_conflict", [(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ok.test"), (b"content-length", b"1"), (b"content-length", b"2")]),
    ]
    for name, pairs in h2_bad_reqs:
        cases.append(Case(f"h2_bad_{name}", OP_H2_REQ_HDRS, h2_blk(pairs), "H2_VALID=0", "h2_req_hdrs"))

    cases.append(Case(
        "h2_good_options_star",
        OP_H2_REQ_HDRS,
        h2_blk([(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")]),
        "H2_VALID=1",
        "h2_req_hdrs",
    ))
    cases.append(Case(
        "h2_bad_options_star_authority",
        OP_H2_REQ_HDRS,
        h2_blk([(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*"), (b":authority", b"ok.test")]),
        "H2_VALID=0",
        "h2_req_hdrs",
    ))
    # Adversarial RFC 9113 section 8.3.1 authority vs host checks
    cases.append(Case(
        "h2_authority_vs_host_mismatch",
        OP_H2_REQ_HDRS,
        h2_blk([(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/admin"), (b":authority", b"victim.example"), (b"host", b"attacker.example")]),
        "H2_VALID=0",
        "h2_authority_confusion",
        note="RFC 9113 section 8.3.1: conflicting :authority and host header fields",
    ))
    cases.append(Case(
        "h2_dup_host_headers",
        OP_H2_REQ_HDRS,
        h2_blk([(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"victim.example"), (b"host", b"victim.example"), (b"host", b"attacker.example")]),
        "H2_VALID=0",
        "h2_authority_confusion",
        note="RFC 9113 section 8.3.1: duplicate host header fields in H2 request",
    ))
    cases.append(Case(
        "h2_invalid_host_header",
        OP_H2_REQ_HDRS,
        h2_blk([(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"victim.example"), (b"host", b"evil@victim.example")]),
        "H2_VALID=0",
        "h2_authority_confusion",
        note="Malformed host header value accepted in H2 request",
    ))
    cases.append(Case(
        "h2_out_host_vs_authority_mismatch",
        OP_H2_OUT_HOST,
        b"victim.example\x00attacker.example",
        "BADH2",
        "h2_authority_confusion",
        note="Outbound H2Req accepts conflicting Host header alongside :authority",
    ))

    # Loopback H2 checks for 8b5f7d2 (32-byte field overhead, ENABLE_PUSH=1, 204/205 CL)
    def pack_h2_lb(mhl: int, settings: bytes, hdr_blk: bytes, send_data: bool = False) -> bytes:
        return _pack_u32(mhl) + _pack_u16(len(settings)) + settings + _pack_u16(len(hdr_blk)) + hdr_blk + bytes([1 if send_data else 0])

    hdr_76 = b"\x88" + _hpack_lit_noidx(b"x", b"1")  # (7+3+32) + (1+1+32) = 76
    cases.append(Case("h2_lb_field_overhead_76_ok", OP_H2_LOOPBACK, pack_h2_lb(76, b"", hdr_76), "OK", "h2_framing"))
    cases.append(Case("h2_lb_field_overhead_75_bad", OP_H2_LOOPBACK, pack_h2_lb(75, b"", hdr_76), "BADH2", "h2_framing"))
    cases.append(Case("h2_lb_enable_push_0_ok", OP_H2_LOOPBACK, pack_h2_lb(128, b"\x00\x02\x00\x00\x00\x00", b"\x88"), "OK", "h2_framing"))
    cases.append(Case("h2_lb_enable_push_1_bad", OP_H2_LOOPBACK, pack_h2_lb(128, b"\x00\x02\x00\x00\x00\x01", b"\x88"), "BADH2", "h2_framing"))
    hdr_204_cl0 = _hpack_lit_noidx(b":status", b"204") + _hpack_lit_noidx(b"content-length", b"0")
    hdr_205_cl0 = _hpack_lit_noidx(b":status", b"205") + _hpack_lit_noidx(b"content-length", b"0")
    hdr_205_cl1 = _hpack_lit_noidx(b":status", b"205") + _hpack_lit_noidx(b"content-length", b"1")
    cases.append(Case("h2_lb_204_cl0_bad", OP_H2_LOOPBACK, pack_h2_lb(256, b"", hdr_204_cl0), "BADH2", "h2_framing"))
    cases.append(Case("h2_lb_205_cl0_ok", OP_H2_LOOPBACK, pack_h2_lb(256, b"", hdr_205_cl0), "OK", "h2_framing"))
    cases.append(Case("h2_lb_205_cl1_bad", OP_H2_LOOPBACK, pack_h2_lb(256, b"", hdr_205_cl1), "BADH2", "h2_framing"))

    # --- B. HPACK (#66, 8b5f7d2 lazy DynTable rollback) ---
    cases.append(Case(
        "hpack_atomic_resize_inc_badop",
        OP_HPACK_ATOMIC,
        b"\x20" + _hpack_lit_inc(b"x-new", b"v") + b"\x80",
        "ATOMIC_OK",
        "hpack_atomic",
    ))
    cases.append(Case(
        "hpack_atomic_inc_trunc_huf",
        OP_HPACK_ATOMIC,
        _hpack_lit_inc(b"x-new", b"val") + b"\x40\x01k\x84\xff\xff\xff\xff",
        "ATOMIC_OK",
        "hpack_atomic",
    ))
    cases.append(Case(
        "hpack_atomic_evict_then_oob_idx",
        OP_HPACK_ATOMIC,
        b"\x3f\x21" + _hpack_lit_inc(b"x-a", b"1234567890") + b"\xff\x7f",
        "ATOMIC_OK",
        "hpack_atomic",
    ))

    # --- C. TLS and TLS 1.3 (#67-#69, #78) ---
    ch_good = _tls_build_ch()
    ch_frag = _tls_split_records(ch_good[5:], 23)
    cases.append(Case("tls_ch_single_ok", OP_TLS_CH, ch_good, "OK", "tls_ch"))
    cases.append(Case("tls_ch_frag2_ok", OP_TLS_CH, ch_frag, "OK", "tls_frag"))
    # Fragmented ClientHello SNI/ALPN/JA4 differential check
    cases.append(Case(
        "tls_ch_frag_ja4_sni_diff",
        OP_TLS_CH_FRAG_DIFF,
        _pack_u32(23) + ch_good,
        "FRAG_PARITY",
        "tls_frag_fingerprint",
        note="2-record fragmented ClientHello drops cfg.sni/cfg.alpn and changes JA4 fingerprint",
    ))
    # #69 ClientHello compression methods != [0]
    cases.append(Case("tls_ch_bad_comp_1", OP_TLS_CH, _tls_build_ch(comp_methods=b"\x01"), "BAD", "tls_comp"))
    cases.append(Case("tls_ch_bad_comp_01", OP_TLS_CH, _tls_build_ch(comp_methods=b"\x00\x01"), "BAD", "tls_comp"))
    # #69 ServerHello legacy_version != 0x0303 with TLS 1.3
    sh_body = (
        struct.pack(">H", 0x0302) + b"\x01" * 32 + b"\x00" + struct.pack(">H", 0x1303) + b"\x00"
        + struct.pack(">H", 15) + b"\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x05\x00\x1d\x00\x01\xaa"
    )
    sh_bad_ver = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
    cases.append(Case("tls_sh_bad_legacy_ver", OP_TLS_SH, sh_bad_ver, "BAD", "tls_sh_ver"))
    # #67 >16380B Certificate message across 2 records (and 1-byte split!)
    cert_blob = b"C" * 16500
    cert_entries = len(cert_blob).to_bytes(3, "big") + cert_blob + b"\x00\x00"
    cert_inner = b"\x00" + len(cert_entries).to_bytes(3, "big") + cert_entries
    cert_hs = b"\x0b" + len(cert_inner).to_bytes(3, "big") + cert_inner
    cases.append(Case("tls_cert13_frag_gt16k_ok", OP_TLS_CERT13, _tls_split_records(cert_hs, 10000), "OK_CNT=1", "tls_frag"))
    # 1-byte split on smaller cert
    sm_ent = b"\x00\x00\x04test\x00\x00"
    sm_in = b"\x00" + len(sm_ent).to_bytes(3, "big") + sm_ent
    sm_hs = b"\x0b" + len(sm_in).to_bytes(3, "big") + sm_in
    cases.append(Case("tls_cert13_split_at_1", OP_TLS_CERT13, _tls_split_records(sm_hs, 1), "OK_CNT=1", "tls_frag"))
    cases.append(Case("tls_cert13_split_at_3", OP_TLS_CERT13, _tls_split_records(sm_hs, 3), "OK_CNT=1", "tls_frag"))
    # Oversized >65536B Certificate rejected
    big_blob = b"B" * 65540
    big_ent = len(big_blob).to_bytes(3, "big") + big_blob + b"\x00\x00"
    big_in = b"\x00" + len(big_ent).to_bytes(3, "big") + big_ent
    big_hs = b"\x0b" + len(big_in).to_bytes(3, "big") + big_in
    cases.append(Case("tls_cert13_oversized_bad", OP_TLS_CERT13, big_hs, "BAD", "tls_frag"))
    # #68 EncryptedExtensions duplicate extension and ALPN checks
    cases.append(Case("tls13_ee_empty_ok", OP_TLS13_EE_ALPN, b"\x08\x00\x00\x02\x00\x00", "EE=1,1", "tls13_ee"))
    cases.append(Case("tls13_ee_dup_bad", OP_TLS13_EE_ALPN, b"\x08\x00\x00\x0a\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00", "EE=0,0", "tls13_ee"))
    cases.append(Case("tls13_ee_alpn_h2", OP_TLS13_EE_ALPN, b"\x08\x00\x00\x0b\x00\x09\x00\x10\x00\x05\x00\x03\x02h2", "EE=0,1", "tls13_ee"))
    cases.append(Case("tls13_ee_alpn_unoffered_h3", OP_TLS13_EE_ALPN, b"\x08\x00\x00\x0b\x00\x09\x00\x10\x00\x05\x00\x03\x02h3", "EE=0,0", "tls13_ee"))
    cases.append(Case("tls13_ee_alpn_two_protos", OP_TLS13_EE_ALPN, b"\x08\x00\x00\x0e\x00\x0c\x00\x10\x00\x08\x00\x06\x02h2\x02h2", "EE=0,0", "tls13_ee"))
    # #78 Unoffered key_share group (offers P256 only, sends X25519 key_share)
    ch_unoff_ks = _tls_build_ch(groups=(23,), ks_group=29, ks_bytes=b"\x09" + b"\x00" * 31)
    cases.append(Case("tls13_srv_unoffered_ks_bad", OP_TLS13_SRV_ACC, ch_unoff_ks, "BADTLS", "tls13_ks"))
    # RFC 8446 section 4.1.2: TLS 1.3 ClientHello with legacy_version != 0x0303
    ch_bad_lv = _tls_build_ch(legacy_ver=0x0301, groups=(29,), ks_group=29, ks_bytes=b"\x09" + b"\x00" * 31)
    cases.append(Case(
        "tls13_srv_bad_ch_legacy_ver",
        OP_TLS13_SRV_ACC,
        ch_bad_lv,
        "BADTLS",
        "tls13_ch_ver",
        note="RFC 8446 section 4.1.2 mandates ClientHello legacy_version == 0x0303 for TLS 1.3",
    ))

    # --- D. DNS (#72-#74, #81, 380f052) ---
    # #72 Escaped literal dot, backslash, CR, LF, DEL in wire label
    dns_esc = (
        b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x03a.b\x03a\nb\x04c\\d\x7f\x03com\x00\x00\x01\x00\x01"
    )
    cases.append(Case("dns_esc_labels_ok", OP_DNS_DEC, dns_esc, "DNS_Q0_ESC", "dns_escape"))
    # #73 Forward pointer, header pointer (<12), mid-label pointer
    dns_fwd = (
        b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        b"\xc0\x12\x00\x01\x00\x01"
        b"\x01a\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
    )
    dns_hdr_ptr = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x04\x00\x01\x00\x01"
    dns_mid_lbl = (
        b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        b"\x05\x01x\x00ab\x00\x00\x01\x00\x01"
        b"\xc0\x0d\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
    )
    cases.append(Case("dns_fwd_ptr_bad", OP_DNS_DEC, dns_fwd, "BAD", "dns_ptr"))
    cases.append(Case("dns_hdr_ptr_bad", OP_DNS_DEC, dns_hdr_ptr, "BAD", "dns_ptr"))
    cases.append(Case("dns_mid_label_ptr_bad", OP_DNS_DEC, dns_mid_lbl, "BAD", "dns_ptr"))
    # #74 OPT in Answer, non-root OPT in Additional, duplicate OPT in Additional
    dns_opt_ans = b"\x00\x01\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"
    dns_opt_nonroot = b"\x00\x01\x81\x80\x00\x00\x00\x00\x00\x00\x00\x01\x01a\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"
    dns_opt_dup = (
        b"\x00\x01\x81\x80\x00\x00\x00\x00\x00\x00\x00\x02"
        b"\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"
    )
    dns_opt_good = b"\x00\x01\x81\x80\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"
    cases.append(Case("dns_opt_in_answer_bad", OP_DNS_DEC, dns_opt_ans, "BAD", "dns_opt"))
    cases.append(Case("dns_opt_nonroot_bad", OP_DNS_DEC, dns_opt_nonroot, "BAD", "dns_opt"))
    cases.append(Case("dns_opt_dup_bad", OP_DNS_DEC, dns_opt_dup, "BAD", "dns_opt"))
    cases.append(Case("dns_opt_good_ok", OP_DNS_DEC, dns_opt_good, "OK", "dns_opt"))
    # 380f052: DNS expansion ratio bomb (651 compressed 253B questions in 4171B wire -> >20x rejected)
    bomb_lbl = b"\x3f" + b"a" * 63 + b"\x3f" + b"a" * 63 + b"\x3f" + b"a" * 63 + b"\x3d" + b"a" * 61 + b"\x00"
    dns_bomb = (
        struct.pack(">HHHHHH", 42, 0x8180, 651, 0, 0, 0)
        + bomb_lbl + struct.pack(">HH", 1, 1)
        + (b"\xc0\x0c\x00\x01\x00\x01" * 650)
    )
    cases.append(Case("dns_expansion_bomb_bad", OP_DNS_DEC, dns_bomb, "BAD", "dns_bomb"))
    # Adversarial: dirty bitmap from truncated CNAME RDATA bleeding into Answer 2!
    # Off 0..12: header (qd=0, an=3)
    # Off 12..27: Ans1: owner=\x00 (off 12), rtype=5 (CNAME), rclass=1, ttl=0, rdlen=4, rdata=\x03abc (off 23..27, NO NUL!)
    # Off 27..47: Ans2: owner=\x04evil\x00 (off 27..33), rtype=1, rclass=1, ttl=0, rdlen=4, rdata=1.2.3.4
    # Off 47..63: Ans3: owner=\xc0\x17 (ptr -> 23!), rtype=1, rclass=1, ttl=0, rdlen=4, rdata=5.6.7.8
    dns_dirty_rdata_ptr = (
        struct.pack(">HHHHHH", 99, 0x8180, 0, 3, 0, 0)
        + b"\x00" + struct.pack(">HHIH", 5, 1, 0, 4) + b"\x03abc"
        + b"\x04evil\x00" + struct.pack(">HHIH", 1, 1, 0, 4) + b"\x01\x02\x03\x04"
        + b"\xc0\x17" + struct.pack(">HHIH", 1, 1, 0, 4) + b"\x05\x06\x07\x08"
    )
    cases.append(Case(
        "dns_dirty_rdata_bitmap_bleed",
        OP_DNS_DEC,
        dns_dirty_rdata_ptr,
        "BAD",
        "dns_rdata_ptr_bleed",
        note="Malformed truncated CNAME RDATA leaves bit 23 marked in starts bitmap, letting Ans3 jump past RDATA boundary into Ans2",
    ))
    # #81 Raw UTF-8 and escaped label roundtrip
    cases.append(Case("dns_enc_utf8_esc_ok", OP_DNS_ENC_NAME, "caf\xc3\xa9.a\\.b.c\\\\d.\\000.test".encode("latin1"), "OK", "dns_enc"))
    cases.append(Case("dns_enc_raw_nul_bad", OP_DNS_ENC_NAME, b"bad\x00name.com", "BAD", "dns_enc"))
    cases.append(Case("dns_enc_empty_lbl_bad", OP_DNS_ENC_NAME, b"a..b", "BAD", "dns_enc"))
    cases.append(Case("dns_enc_esc_oob_bad", OP_DNS_ENC_NAME, b"a\\256b.com", "BAD", "dns_enc"))

    # --- E. WebSocket (#75-#77, #80) ---
    # #76 Host validation and path self-consistency vs std/http
    cases.append(Case("ws_hs_valid_ok", OP_WS_HANDSHAKE, b"example.com:8080\x00/chat?room=1\x00" + valid_ws_key, "WS_HTTP_OK", "ws_hs"))
    cases.append(Case("ws_hs_bad_host_at", OP_WS_HANDSHAKE, b"evil@host\x00/ws\x00" + valid_ws_key, "REJ", "ws_hs"))
    cases.append(Case("ws_hs_bad_host_pct00", OP_WS_HANDSHAKE, b"a%00b\x00/ws\x00" + valid_ws_key, "REJ", "ws_hs"))
    cases.append(Case("ws_hs_bad_host_slash", OP_WS_HANDSHAKE, b"a/b\x00/ws\x00" + valid_ws_key, "REJ", "ws_hs"))
    cases.append(Case("ws_hs_bad_key", OP_WS_HANDSHAKE, b"example.com\x00/ws\x00not-a-valid-key", "REJ", "ws_hs"))
    # Adversarial path validation checks (must be rejected OR accepted by std/http!)
    for pname, pval in [
        ("dslash", b"//evil.com/ws"),
        ("frag", b"/ws#frag"),
        ("bslash", b"/ws\\admin"),
        ("pct00", b"/ws%00"),
        ("pct_trunc", b"/ws%2"),
        ("bracket", b"/ws[0]"),
    ]:
        cases.append(Case(
            f"ws_hs_bad_path_{pname}",
            OP_WS_HANDSHAKE,
            b"example.com\x00" + pval + b"\x00" + valid_ws_key,
            "REJ",
            "ws_path_validation",
            note=f"ws.client_handshake_req accepts invalid HTTP target path {pval!r} rejected by http.parse_req_buf",
        ))
    # #77 Sec-WebSocket-Key validation
    cases.append(Case("ws_key_valid", OP_WS_KEY, valid_ws_key, "KEY_OK", "ws_key"))
    for kname, kval in [
        ("short", b"AAAA"),
        ("bad_pad", b"dGhlIHNhbXBsZSBub25jZ==="),
        ("nonzero_padbits", b"dGhlIHNhbXBsZSBub25jZR=="),
        ("non_b64", b"dGhlIHNhbXBsZSBub25jZ!==\x00"[:24]),
        ("15bytes", b"AAAAAAAAAAAAAAAAAAAA"),
    ]:
        cases.append(Case(f"ws_key_bad_{kname}", OP_WS_KEY, kval, "KEY_REJ", "ws_key"))
    # #80 Role masking enforcement
    unmasked_txt = _ws_frame(True, 1, b"hi", masked=False)
    masked_txt = _ws_frame(True, 1, b"hi", masked=True)
    cases.append(Case("ws_role_srv_unmasked_bad", OP_WS_ROLE, b"\x01" + unmasked_txt, "BADMASK", "ws_role"))
    cases.append(Case("ws_role_srv_masked_ok", OP_WS_ROLE, b"\x01" + masked_txt, "OK", "ws_role"))
    cases.append(Case("ws_role_cli_masked_bad", OP_WS_ROLE, b"\x02" + masked_txt, "BADMASK", "ws_role"))
    cases.append(Case("ws_role_cli_unmasked_ok", OP_WS_ROLE, b"\x02" + unmasked_txt, "OK", "ws_role"))
    # #75 Incremental UTF-8 Reassembler checks
    def pack_reasm(max_len: int, frames: Sequence[bytes]) -> bytes:
        return _pack_u32(max_len) + b"".join(_pack_u16(len(f)) + f for f in frames)

    # Valid 4-byte emoji split across 3 fragments with interleaved PING
    emoji = "\U0001f680".encode("utf-8")  # f0 9f 9a 80
    cases.append(Case(
        "ws_reasm_utf8_split_ping_ok",
        OP_WS_REASM,
        pack_reasm(1024, [
            _ws_frame(False, 1, b"ok" + emoji[:2]),
            _ws_frame(True, 9, b"p"),
            _ws_frame(False, 0, emoji[2:3]),
            _ws_frame(True, 0, emoji[3:] + b"!"),
        ]),
        "REASM_OK_7",
        "ws_reasm",
    ))
    # Invalid surrogate prefix \xed\xa0 rejected immediately on non-FIN fragment
    cases.append(Case(
        "ws_reasm_surrogate_mid_bad",
        OP_WS_REASM,
        pack_reasm(1024, [_ws_frame(False, 1, b"\xed\xa0")]),
        "BADTEXT",
        "ws_reasm",
    ))
    # Invalid overlong prefix \xe0\x80 rejected immediately
    cases.append(Case(
        "ws_reasm_overlong_mid_bad",
        OP_WS_REASM,
        pack_reasm(1024, [_ws_frame(False, 1, b"\xe0\x80")]),
        "BADTEXT",
        "ws_reasm",
    ))
    # Incomplete UTF-8 at FIN rejected
    cases.append(Case(
        "ws_reasm_trunc_utf8_fin_bad",
        OP_WS_REASM,
        pack_reasm(1024, [_ws_frame(False, 1, b"\xf0\x9f"), _ws_frame(True, 0, b"\x9a")]),
        "BADTEXT",
        "ws_reasm",
    ))
    # Stray OP_CONT rejected
    cases.append(Case(
        "ws_reasm_stray_cont_bad",
        OP_WS_REASM,
        pack_reasm(1024, [_ws_frame(True, 0, b"x")]),
        "BADFRAME",
        "ws_reasm",
    ))
    # Nested OP_TEXT while active rejected
    cases.append(Case(
        "ws_reasm_nested_text_bad",
        OP_WS_REASM,
        pack_reasm(1024, [_ws_frame(False, 1, b"a"), _ws_frame(True, 1, b"b")]),
        "BADFRAME",
        "ws_reasm",
    ))
    # max_len cap enforced across fragments
    cases.append(Case(
        "ws_reasm_toolarge_bad",
        OP_WS_REASM,
        pack_reasm(5, [_ws_frame(False, 2, b"abc"), _ws_frame(True, 0, b"def")]),
        "TOOLARGE",
        "ws_reasm",
    ))

    return cases


def build_proto_all_mutations(rounds: int, seed: int) -> List[Case]:
    rng = random.Random(seed + 99991)
    cases: List[Case] = []

    h2_seeds = [
        b"\x00\x00\x03\x00\x01\x00\x00\x00\x01abc",
        b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
        b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\xff\xff",
        b"\x00\x40\x01\x01\x04\x00\x00\x00\x01" + b"A" * 16,
    ]
    hpack_seeds = [
        b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
        b"\x20\x3f\xe1\x1f\x40\x01a\x01b\xbe\xbe\xbe",
        b"\x7e\x014\xbe",
        b"\x00\x01a\x84\xff\xff\xff\xfe",
        b"\x1f\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
        b"\x00\x01k\x88\xff\xff\xff\xff\x00\x00\x00\x00",
        b"\x40\x07:method\x03GET\x40\x07:scheme\x04http\x40\x05:path\x01/\x40\x0a:authority\x09evil.com:0",
    ]
    ch_good = _tls_build_ch()
    ch_frag = _tls_split_records(ch_good[5:], 19)
    tls_seeds = [
        ch_good,
        ch_frag,
        b"\x16\x03\x03\x00\x3b\x02\x00\x00\x37\x03\x03" + b"\x01" * 32 + b"\x00\x13\x03\x00\x00\x0f\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x05\x00\x1d\x00\x01\xaa",
        b"\x0b\x00\x00\x0b\x00\x00\x00\x07\x00\x00\x02ab\x00\x00",
        b"\x08\x00\x00\x0b\x00\x09\x00\x10\x00\x05\x00\x03\x02h2",
        b"\x17\x03\x03\x00\x15" + b"\x00" * 21,
    ]
    dns_seeds = [
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01",
        b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x03com\x00\x00\x0f\x00\x01\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x06\x00\x0a\x01m\xc0\x10",
        b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x21\x00\x01\xc0\x0c\x00\x21\x00\x01\x00\x00\x00\x3c\x00\x08\x00\x01\x00\x02\x01\xbb\xc0\x0c",
        b"\x00\x01\x81\x80\x00\x01\x00\x00\x00\x00\x00\x01\x03a.b\x03com\x00\x00\x01\x00\x01\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00",
    ]
    ws_seeds = [
        b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58",
        b"\x88\x04\x03\xe8ok",
        b"\x82\x7e\x00\x7e" + b"A" * 126,
        b"\x82\x7f\x00\x00\x00\x00\x00\x01\x00\x00",
        b"\x89\x00",
        b"\x01\x02\xf0\x9f",
    ]

    def mut(buf: bytes) -> bytes:
        b = bytearray(buf)
        for _ in range(rng.randint(1, 5)):
            k = rng.randint(0, 4)
            if k == 0 and b:
                b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
            elif k == 1 and b:
                b[rng.randrange(len(b))] = rng.randrange(256)
            elif k == 2:
                idx = rng.randrange(len(b) + 1)
                b[idx:idx] = rng.randbytes(rng.randint(1, 8))
            elif k == 3 and len(b) > 1:
                i = rng.randrange(len(b))
                j = min(len(b), i + rng.randint(1, min(12, len(b) - i)))
                del b[i:j]
            else:
                b.extend(rng.randbytes(rng.randint(1, 16)))
        if len(b) > 2048:
            del b[2048:]
        return bytes(b)

    for i in range(rounds):
        cases.append(Case(f"mut_h2_frame_{i}", OP_H2_PARSE, mut(rng.choice(h2_seeds)), "", "fuzz_h2"))
        cases.append(Case(f"mut_h2_hdrs_{i}", OP_H2_REQ_HDRS, mut(rng.choice(hpack_seeds)), "", "fuzz_h2"))
        cases.append(Case(f"mut_hpack_{i}", OP_HPACK_DEC, mut(rng.choice(hpack_seeds)), "", "fuzz_hpack"))
        cases.append(Case(f"mut_tls_ch_{i}", OP_TLS_CH, mut(rng.choice(tls_seeds)), "", "fuzz_tls"))
        cases.append(Case(f"mut_tls_sh_{i}", OP_TLS_SH, mut(rng.choice(tls_seeds)), "", "fuzz_tls"))
        cases.append(Case(f"mut_tls_c12_{i}", OP_TLS_CERT12, mut(rng.choice(tls_seeds)), "", "fuzz_tls"))
        cases.append(Case(f"mut_tls_c13_{i}", OP_TLS_CERT13, mut(rng.choice(tls_seeds)), "", "fuzz_tls"))
        cases.append(Case(f"mut_tls_rec_{i}", OP_TLS_REC, mut(rng.choice(tls_seeds)), "", "fuzz_tls"))
        cases.append(Case(f"mut_tls13_ch_{i}", OP_TLS13_CH_EX, mut(rng.choice(tls_seeds)), "", "fuzz_tls13"))
        cases.append(Case(f"mut_tls13_sh_{i}", OP_TLS13_SH_EX, mut(rng.choice(tls_seeds)), "", "fuzz_tls13"))
        cases.append(Case(f"mut_tls13_ee_{i}", OP_TLS13_EE, mut(rng.choice(tls_seeds)), "", "fuzz_tls13"))
        cases.append(Case(f"mut_tls13_dec_{i}", OP_TLS13_DEC, mut(rng.choice(tls_seeds)), "", "fuzz_tls13"))
        cases.append(Case(f"mut_dns_dec_{i}", OP_DNS_DEC, mut(rng.choice(dns_seeds)), "", "fuzz_dns"))
        cases.append(Case(f"mut_dns_name_{i}", OP_DNS_ENC_NAME, mut(b"a\\.b.www.example.com."), "", "fuzz_dns"))
        cases.append(Case(f"mut_ws_dec_{i}", OP_WS_DEC, mut(rng.choice(ws_seeds)), "", "fuzz_ws"))
        if i % 4 == 0:
            f1 = mut(rng.choice(ws_seeds))
            f2 = mut(rng.choice(ws_seeds))
            cases.append(Case(
                f"mut_ws_reasm_{i}",
                OP_WS_REASM,
                _pack_u32(256) + _pack_u16(len(f1)) + f1 + _pack_u16(len(f2)) + f2,
                "",
                "fuzz_ws_reasm",
            ))

    return cases


def _preview(b: bytes, limit: int = 120) -> str:
    return repr(b[:limit]) + ("..." if len(b) > limit else "")


def evaluate_http_url(cases: Sequence[Case], results: Dict[int, Tuple[int, str]]) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    notes: List[str] = []

    for idx, c in enumerate(cases):
        if idx not in results:
            findings.append(Finding(
                "http_url", c.category, c.tag, c.op,
                "Driver exited or dropped result before completing case",
                "MISSING", c.expect or "RESULT", _preview(c.payload),
            ))
            continue
        _op, raw_res = results[idx]
        kv = _parse_kv(raw_res)
        st = kv["_status"]

        if c.expect == "BAD" and st != "BAD":
            findings.append(Finding(
                "http_url", c.category, c.tag, c.op,
                c.note or "Malformed or prohibited protocol input was accepted",
                raw_res, "BAD", _preview(c.payload),
            ))
        elif c.expect == "BAD_OR_LIM" and st not in ("BAD", "LIM"):
            findings.append(Finding(
                "http_url", c.category, c.tag, c.op,
                c.note or "Overflow or truncated chunk input was accepted",
                raw_res, "BAD or LIM", _preview(c.payload),
            ))
        elif c.expect == "OK" and st != "OK":
            findings.append(Finding(
                "http_url", c.category, c.tag, c.op,
                c.note or "Valid RFC input was unexpectedly rejected",
                raw_res, "OK", _preview(c.payload),
            ))
        elif c.expect == "ALL_REJECT":
            if kv.get("req") != "0" or kv.get("url") != "0" or kv.get("ord") != "0":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "Malformed host accepted by one or more parsers (req/url/ordered)",
                    raw_res, "req=0|url=0|ord=0", _preview(c.payload),
                ))
        elif c.expect == "ALL_ACCEPT":
            if kv.get("req") != "1" or kv.get("url") != "1" or kv.get("ord") != "1":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "Valid host rejected by req, url, or ordered parser",
                    raw_res, "req=1|url=1|ord=1", _preview(c.payload),
                ))
        elif c.expect == "PARITY_IF_OK":
            if kv.get("req") != kv.get("url") or kv.get("req") != kv.get("ord"):
                findings.append(Finding(
                    "http_url", "host_differential", c.tag, c.op,
                    "Host authority differential between parse_req_buf, url.parse_target, and request_ordered",
                    raw_res, "req==url==ord", _preview(c.payload),
                ))
        elif c.expect.startswith("OK_PORT="):
            if st != "OK" or kv.get("pt") != c.expect.split("=", 1)[1]:
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "URL port normalization mismatch", raw_res, c.expect, _preview(c.payload),
                ))
        elif c.expect.startswith("OK_KA="):
            want_ka = c.expect.split("=", 1)[1]
            if st != "OK" or kv.get("ka") != want_ka:
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    f"Resp.should_keep_alive() mismatch (expected ka={want_ka})",
                    raw_res, c.expect, _preview(c.payload),
                ))
        elif c.expect == "OK_101":
            if st != "OK" or kv.get("st") != "101" or kv.get("b") != "0" or kv.get("u") != "6" or kv.get("ka") != "0":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "101 Switching Protocols framing/upgrade_bytes/keep-alive mismatch",
                    raw_res, "st=101|b=0|u=6|ka=0", _preview(c.payload),
                ))
        elif c.expect == "CONN_PIPE_OK":
            if st != "OK" or kv.get("p1") != "/p1" or kv.get("r2") != "OK":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "Conn pipelined request framing failed",
                    raw_res, "p1=/p1|r2=OK", _preview(c.payload),
                ))
        elif c.expect == "CONN_101_OK":
            if st != "OK" or kv.get("st") != "101" or kv.get("open") != "0" or kv.get("rem") != "15":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "Conn 101 Switching Protocols upgrade handoff failed",
                    raw_res, "st=101|open=0|rem=15", _preview(c.payload),
                ))
        elif c.expect == "ONESHOT_OK":
            if st != "OK":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    "One-shot read_req failed on coalesced pipelined request",
                    raw_res, "OK", _preview(c.payload),
                ))
        elif c.expect == "OUT_SELF_CONSISTENT":
            if st == "OK" and kv.get("srv") != "OK":
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    c.note or "Outbound client accepted request rejected by own server parser",
                    raw_res, "BAD or srv=OK", _preview(c.payload),
                ))
        elif c.expect.startswith("OK_HOST="):
            if st != "OK" or kv.get("host") != c.expect.split("=", 1)[1]:
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    c.note, raw_res, c.expect, _preview(c.payload),
                ))
        elif c.expect.startswith("PROBE_"):
            notes.append(f"[PROBE {c.tag}] ({c.category}): {raw_res}")
        elif c.expect == "OK_EMPTY_Q":
            if st != "OK" or kv.get("q") != "":
                findings.append(Finding("http_url", c.category, c.tag, c.op, "Fragment-before-query leaked query", raw_res, "q=", _preview(c.payload)))
        elif c.expect.startswith("OK_Q="):
            want_q = c.expect.split("=", 1)[1]
            if st != "OK" or kv.get("q") != want_q:
                findings.append(Finding("http_url", c.category, c.tag, c.op, "Query extraction mismatch", raw_res, c.expect, _preview(c.payload)))
        elif c.expect.startswith("OK_TGT="):
            want_t = c.expect.split("=", 1)[1]
            if st != "OK" or kv.get("t") != want_t:
                findings.append(Finding("http_url", c.category, c.tag, c.op, "parse_target tail mismatch", raw_res, c.expect, _preview(c.payload)))
        elif c.op in (OP_URL_NORM, OP_URL_QUERY) and c.expect:
            if st != "OK" or kv.get("v") != c.expect:
                findings.append(Finding(
                    "http_url", c.category, c.tag, c.op,
                    f"Output mismatch for {c.tag}",
                    raw_res, f"v={c.expect}", _preview(c.payload),
                ))

        if c.op == OP_URL_NORM and st == "OK":
            val = kv.get("v", "")
            segs = val.split("/")
            if ".." in segs or "." in segs:
                findings.append(Finding(
                    "http_url", "url_normalize_invariant", c.tag, c.op,
                    "Normalized path still contains dot segment",
                    raw_res, "no '.' or '..' segment", _preview(c.payload),
                ))

    return findings, notes


def evaluate_proto_all(cases: Sequence[Case], results: Dict[int, Tuple[int, str]]) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    notes: List[str] = []
    for idx, c in enumerate(cases):
        if idx not in results:
            findings.append(Finding(
                "proto_all", c.category, c.tag, c.op,
                "Driver exited or dropped result before completing case",
                "MISSING", c.expect or "RESULT", _preview(c.payload),
            ))
            continue
        _op, raw_res = results[idx]
        kv = _parse_kv(raw_res)
        st = kv["_status"]

        if raw_res.startswith(("ROLLBACK_BUG", "RT_BAD", "RT_REENC_BAD", "RT_MISMATCH", "CORRUPT_AFTER_ROLLBACK", "WRONG_VAL_AFTER_ROLLBACK")):
            findings.append(Finding(
                "proto_all", c.category, c.tag, c.op,
                "Decoder rollback or encode/decode roundtrip invariant violated",
                raw_res, "CLEAN_ROLLBACK", _preview(c.payload),
            ))
            continue

        if c.expect == "BAD" and st != "BAD":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or "Invalid protocol input accepted", raw_res, "BAD", _preview(c.payload)))
        elif c.expect == "OK" and st != "OK":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or "Valid protocol input rejected", raw_res, "OK", _preview(c.payload)))
        elif c.expect == "BADH2" and st != "BADH2":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or "Invalid H2 input not rejected with badh2", raw_res, "BADH2", _preview(c.payload)))
        elif c.expect == "BADTLS" and st != "BADTLS":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or "Invalid TLS 1.3 handshake input accepted", raw_res, "BADTLS", _preview(c.payload)))
        elif c.expect == "ATOMIC_OK" and st != "ATOMIC_OK":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "HPACK DynTable atomic rollback failed", raw_res, "ATOMIC_OK", _preview(c.payload)))
        elif c.expect == "REJ" and st != "REJ":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or "Invalid WS handshake input accepted", raw_res, "REJ", _preview(c.payload)))
        elif c.expect == "WS_HTTP_OK" and (st != "OK" or kv.get("http_ok") != "1"):
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "Valid WS handshake rejected by ws or http", raw_res, "OK|http_ok=1", _preview(c.payload)))
        elif c.expect == "BADMASK" and st != "BADMASK":
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "WS role masking violation not rejected with badmask", raw_res, "BADMASK", _preview(c.payload)))
        elif c.expect in ("BADTEXT", "BADFRAME", "TOOLARGE") and st != c.expect:
            findings.append(Finding("proto_all", c.category, c.tag, c.op, f"WS Reassembler expected {c.expect}", raw_res, c.expect, _preview(c.payload)))
        elif c.expect == "REASM_OK_7" and (st != "OK" or kv.get("msgs") != "1" or kv.get("len") != "7" or kv.get("act") != "0"):
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "WS Reassembler failed valid UTF-8 split", raw_res, "msgs=1|len=7|act=0", _preview(c.payload)))
        elif c.expect == "KEY_OK" and (st != "OK" or kv.get("ver") != "1" or kv.get("sr") == "0"):
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "Valid Sec-WebSocket-Key rejected", raw_res, "ver=1|sr>0", _preview(c.payload)))
        elif c.expect == "KEY_REJ" and (st != "OK" or kv.get("acc") != "0" or kv.get("sr") != "0" or kv.get("ver") != "0"):
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "Malformed Sec-WebSocket-Key accepted", raw_res, "acc=0|sr=0|ver=0", _preview(c.payload)))
        elif c.expect.startswith("H2_VALID="):
            want = c.expect.split("=", 1)[1]
            if st != "OK" or kv.get("valid") != want:
                findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or f"H2 validate_req_headers expected valid={want}", raw_res, c.expect, _preview(c.payload)))
        elif c.expect.startswith("EE="):
            w0, w1 = c.expect.split("=", 1)[1].split(",")
            if st != "OK" or kv.get("empty") != w0 or kv.get("offered") != w1:
                findings.append(Finding("proto_all", c.category, c.tag, c.op, "TLS 1.3 EncryptedExtensions ALPN/duplicate check mismatch", raw_res, c.expect, _preview(c.payload)))
        elif c.expect == "OK_CNT=1" and (st != "OK" or kv.get("cnt") != "1"):
            findings.append(Finding("proto_all", c.category, c.tag, c.op, "TLS multi-record Certificate parse failed", raw_res, "OK|cnt=1", _preview(c.payload)))
        elif c.expect == "FRAG_PARITY":
            if st != "OK" or kv.get("sni_eq") != "1" or kv.get("alpn_eq") != "1" or kv.get("j4_eq") != "1":
                findings.append(Finding("proto_all", c.category, c.tag, c.op, c.note or "TLS fragmented ClientHello parity mismatch", raw_res, "sni_eq=1|alpn_eq=1|j4_eq=1", _preview(c.payload)))
        elif c.expect == "DNS_Q0_ESC":
            # Expected escaped QNAME has no raw LF/DEL and escapes dot/backslash
            if st != "OK" or "a\\x5c.b.a\\x5c010b.c\\x5c\\x5cd\\x5c127.com" != kv.get("q0"):
                findings.append(Finding("proto_all", c.category, c.tag, c.op, "DNS label escaping mismatch", raw_res, "escaped q0", _preview(c.payload)))
        elif c.expect.startswith("PROBE_"):
            notes.append(f"[PROBE {c.tag}] ({c.category}): {raw_res}")
        elif c.op == OP_WS_HANDSHAKE and st == "OK" and kv.get("http_ok") != "1":
            findings.append(Finding("proto_all", "ws_http_inconsistency", c.tag, c.op, "WS handshake accepted input rejected by http.parse_req_buf", raw_res, "http_ok=1", _preview(c.payload)))

    return findings, notes


def main() -> int:
    ap = argparse.ArgumentParser(description="Adversarial Post-Wave-2B Protocol Fuzzer")
    ap.add_argument("--qq", default=str(ROOT / "bin" / "qq"), help="Path to qq binary")
    ap.add_argument("--std", default=str(STD_DIR), help="Path to std/ directory")
    ap.add_argument("--suite", choices=["http_url", "proto_all"], default="proto_all")
    ap.add_argument("--rounds", type=int, default=400, help="Mutational fuzz rounds per target")
    ap.add_argument("--seed", type=int, default=1, help="PRNG seed")
    ap.add_argument("--quick", action="store_true", help="Fast smoke run (40 rounds)")
    ap.add_argument("--json-out", default="", help="Optional path to save JSON report")
    ap.add_argument("--fail-on-findings", action="store_true", help="Exit nonzero if protocol findings exist")
    args = ap.parse_args()

    rounds = 40 if args.quick else max(1, args.rounds)
    qq_bin = Path(args.qq).expanduser().resolve()
    if not qq_bin.is_file() or not os.access(qq_bin, os.X_OK):
        ap.error(f"qq compiler binary not found or not executable: {qq_bin}")
    std_dir = Path(args.std)

    t0 = time.monotonic()
    all_findings: List[Finding] = []
    all_notes: List[str] = []
    stats: Dict[str, object] = {"suite": args.suite, "rounds": rounds, "seed": args.seed}

    with tempfile.TemporaryDirectory(prefix="qq_wave2b_fuzz_") as td:
        workdir = Path(td)

        # 1. Always run HTTP + URL suite
        http_cases = build_http_url_deterministic() + build_http_url_mutations(rounds, args.seed)
        http_corpus = workdir / "http_url.bin"
        _write_corpus(http_corpus, http_cases)
        http_bin = _compile_driver(qq_bin, std_dir, HTTP_URL_DRIVER_QQ, workdir, "drv_http_url")
        rc, http_res, http_err = _run_driver(http_bin, http_corpus)
        stats["http_url_cases"] = len(http_cases)
        stats["http_url_rc"] = rc
        if rc != 0:
            all_findings.append(Finding(
                "http_url", "sanitizer_or_trap", "driver_crash", 0,
                f"ASan/UBSan/LSan or trap exit code {rc}",
                http_err[-1200:], "exit 0", "",
            ))
        f1, n1 = evaluate_http_url(http_cases, http_res)
        all_findings.extend(f1)
        all_notes.extend(n1)

        # 2. Run Wave 2B Part 2 suite when proto_all is selected
        if args.suite == "proto_all":
            p2_cases = build_proto_all_deterministic() + build_proto_all_mutations(rounds, args.seed)
            p2_corpus = workdir / "proto_all.bin"
            _write_corpus(p2_corpus, p2_cases)
            p2_bin = _compile_driver(qq_bin, std_dir, PROTO_ALL_DRIVER_QQ, workdir, "drv_proto_all")
            rc2, p2_res, p2_err = _run_driver(p2_bin, p2_corpus)
            stats["proto_all_cases"] = len(p2_cases)
            stats["proto_all_rc"] = rc2
            if rc2 != 0:
                all_findings.append(Finding(
                    "proto_all", "sanitizer_or_trap", "driver_crash", 0,
                    f"ASan/UBSan/LSan or trap exit code {rc2}",
                    p2_err[-1200:], "exit 0", "",
                ))
            f2, n2 = evaluate_proto_all(p2_cases, p2_res)
            all_findings.extend(f2)
            all_notes.extend(n2)

    elapsed = time.monotonic() - t0
    stats["elapsed_s"] = round(elapsed, 2)
    stats["finding_count"] = len(all_findings)

    print(
        f"fuzz_wave2b_proto: suite={args.suite} rounds={rounds} seed={args.seed} "
        f"http_url_cases={stats['http_url_cases']} "
        f"proto_all_cases={stats.get('proto_all_cases', 0)} "
        f"findings={len(all_findings)} elapsed={elapsed:.2f}s"
    )
    for note in all_notes:
        print(f"  {note}")
    for f in all_findings:
        print(f"  FINDING [{f.suite}/{f.category}] {f.tag}: {f.detail}")
        print(f"    observed={f.observed} expected={f.expected}")
        if f.payload_preview:
            print(f"    payload={f.payload_preview}")

    if args.json_out:
        payload = {
            "stats": stats,
            "notes": all_notes,
            "findings": [f.__dict__ for f in all_findings],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Always fail on sanitizer or trap crash, optionally fail on protocol findings
    has_crash = any(f.category == "sanitizer_or_trap" for f in all_findings)
    if has_crash or (args.fail_on_findings and all_findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
