from . import TortureCase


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


def cases_http_net() -> list[TortureCase]:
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
import std/par
import std/str
import std/sync

struct Job: hits par.Shared<sync.Atomic>, mode,step uint

Job.poll(turn async.Turn<Job>) async.Step uses alloc io sync:
 step++
 counter = hits.as_ref()
 if mode == 0:
  if step == 1:
   counter.store(1)
   _ = turn.spawn(Job{hits=hits.clone() mode=1})
   return async.ready()
  counter.store(counter.load() * 10 + 3)
 elif mode == 1:
  counter.store(counter.load() * 10 + 2)
 elif mode == 2:
  n = counter.inc()
  if n == 0: return async.Step{state=99 fd=-1}
  if n == 1: return async.wait_read(-1)
  return async.Step{state=async.PENDING_IO fd=0 events=net.POLL_ERR}
 elif counter.inc() == 0: return async.wait_ns(0)
 async.done()

main() uses alloc io net sync:
 use out = str.buf_new()
 use rt = async.runtime<Job>()
 rt.run() !_: { out.push("async_empty_err;") }
 if rt.active_count() != 0: out.push("async_empty_active;")

 // The parent spawns a child on its first turn and finishes before the child runs.
 hits = par.shared(sync.atomic(0))
 first = rt.spawn(Job{hits=hits.clone()})
 rt.run() !_: { out.push("async_nested_err;") }
 if hits.as_ref().load() != 132 || rt.active_count() != 0: out.push("async_order_mismatch;")

 hits.as_ref().store(0)
 for _..3: _ = rt.spawn(Job{hits=hits.clone() mode=2})
 rt.run() !_: { out.push("async_bad_state_err;") }
 if hits.as_ref().load() != 3 || rt.active_count() != 0: out.push("async_bad_state_cnt;")

 hits.as_ref().store(0)
 _ = rt.spawn(Job{hits=hits.clone() mode=3})
 rt.cancel(first)
 rt.run() !_: { out.push("async_timer0_err;") }
 if hits.as_ref().load() != 2 || hits.strong_count() != 1: out.push("async_timer0_hits;")
 sat = async.wait_ns(0xffff_ffff_ffff_ffff)
 if sat.state != async.PENDING_TIMER || sat.wake_ns != 0xffff_ffff_ffff_ffff: out.push("async_wait_sat;")

 use w = async.waker() !_: { puts("BUG:async_waker_new"); return }
 if w.fd() < 0: out.push("async_waker_fd;")
 for _..10:
  if !w.wake(): out.push("async_waker_signal;")
 w.drain()

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]
