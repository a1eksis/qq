from . import TortureCase


def cases_text_formats_w2() -> list[TortureCase]:
    return [
        TortureCase(
            group="text_formats_w2",
            name="url_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P0_SECURITY",
            code="""import std/url
import std/str

try_parse(s str) bool:
 _ = url.parse(s) !_: return false
 true

try_dec(s str) bool uses alloc:
 b = url.decode(s) !_: return false
 b.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Invalid % sequences, CRLF/NUL injection, missing ], userinfo confusion,
 //    port 0/65536/overflow, empty scheme, ://, backslash
 bads = [
  "", "://", "://host", "ftp://host/", "http://", "https://", "http:///path",
  "http://user:pass@host/", "http://@host/", "http://a@b@c/",
  "http://ex/%", "http://ex/%A", "http://ex/%GG", "http://ex/%00",
  "http://ex/?q=%", "http://ex/?q=%00", "http://ex/#%GG",
  "http://ex\\r\\nEvil: 1/", "http://ex/a\\r\\nb", "http://ex/?a=1\\n", "http://ex/a\\x00b",
  "http://[::1:8080/", "http://[]/", "http://[:::]", "http://[1::2::3]/",
  "http://[::ffff:01.2.3.4]/", "http://[12345::1]/", "http://[::1]junk/",
  "http://ex:0/", "http://ex:000000/", "http://ex:65536/", "http://ex:99999999999999999999/",
  "http://ex:ab/", "http://ex:00065536/"
 ]
 for b in bads:
  if try_parse(b): out.push("url_accepted_bad;")

 // 2) Valid boundaries: IPv6, empty/zero-padded ports, port 1 & 65535, # before ?, ? before #, empty query
 u0 = url.parse("http://ex:/") !_: { out.push("url_empty_port_fail;"); url.Url{} }
 if u0.host != "ex" || u0.port != 80: out.push("url_empty_port_fields;")
 uz = url.parse("http://ex:000080/") !_: { out.push("url_padded_port_fail;"); url.Url{} }
 if uz.host != "ex" || uz.port != 80: out.push("url_padded_port_fields;")
 u1 = url.parse("http://[::1]:8080/a?b=1#c") !_: { out.push("url_ipv6_fail;"); url.Url{} }
 if u1.host != "::1" || u1.port != 8080 || u1.path != "/a" || u1.query != "b=1": out.push("url_ipv6_fields;")
 u2 = url.parse("https://ex.com:65535#frag?notq") !_: { out.push("url_65535_fail;"); url.Url{} }
 if u2.port != 65535 || u2.path != "/" || u2.query != "": out.push("url_frag_before_q;")
 u3 = url.parse("http://ex.com:1/?a=1#b?c=2") !_: { out.push("url_p1_fail;"); url.Url{} }
 if u3.port != 1 || u3.query != "a=1": out.push("url_q_before_frag;")

 // 3) Percent decode errors & full 256-byte roundtrip
 for bd in ["%", "%A", "%GG", "abc%2", "abc%2g"]:
  if try_dec(bd): out.push("url_dec_accepted_bad;")
 all byte[256]; for i..256: all[i] = i as byte
 use enc = url.encode(all[..] as str)
 use dec = url.decode(enc.as_str()) !_: { out.push("url_rt_dec_fail;"); str.buf_new() }
 if dec.as_str() != (all[..] as str): out.push("url_256_rt_mismatch;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="html_adversarial_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/html
import std/str

main() uses alloc io:
 use out = str.buf_new()
 use scr = str.buf_new()

 // 1) Unterminated tags/attrs/comments, bogus comments, script/style/title raw text, NUL bytes
 cases = [
  "", "<", "<div", "<a href=\\"abc", "<a href='abc", "<!--", "<!-- a --",
  "<!foo>", "<!>", "<!-->", "<!--->", "<?xml version=\\"1.0\\"?>",
  "<script><div></scriptx></script><p>ok</p>",
  "<style><div></stylex></style><p>ok</p>",
  "<div\\x00a=1>hi\\x00there</div>",
  "</>"
 ]
 for s in cases:
  pg = html.parse(s); pos = 0; steps = 0
  while pg.next(&pos, &scr) as t:
   steps++
   _ = t.attr("href")
   if steps > 64 { out.push("html_excess_steps;"); break }
  if pos != s.len: out.push("html_did_not_reach_eof;")

 // 2) Malformed/huge/overflow/zero/surrogate entities
 ent_in = "&#99999999999999999;&#xFFFFFFFF;&#0;&#xD800;&#xDFFF;&#x110000;&nonexistent;&amp;&amp&&&#;&#x;&#12g;"
 dec = html.decode(ent_in, &scr)
 if !str.is_utf8(dec): out.push("html_ent_bad_utf8;")
 if !str.contains(dec, "&nonexistent;"): out.push("html_ent_lost_unknown;")

 // 3) Adversarial 8KB quadratic-blowup probes MUST each complete in < 100ms!
 use b_lt = str.repeat("<", 8192)
 use b_open = str.repeat("<a ", 2730)
 use b_cmt = str.repeat("<!--", 2048)
 use b_amp = str.repeat("&", 8192)
 use b_ent = str.repeat("&#", 4096)
 use b_attr = str.buf_with_cap(8300)
 b_attr.push("<div ")
 for _..2000: b_attr.push("a=1 ")
 b_attr.push(">")

 t0 = clock_ns()
 for adv in [b_lt.as_str(), b_open.as_str(), b_cmt.as_str(), b_amp.as_str(), b_ent.as_str(), b_attr.as_str()]:
  pg = html.parse(adv); pos = 0; scr.clear()
  while pg.next(&pos, &scr) as t:
   use it = html.attrs()
   while t.next_attr(&it) as _a: _ = 0
  _ = html.decode(adv, &scr)
 elapsed_ms = (clock_ns() - t0) / 1_000_000
 if elapsed_ms > 100:
  out.push("html_quadratic_slow_ms="); out.push_u64(elapsed_ms); out.push(";")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="json_ext_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/json
import std/json_ext as jx
import std/math
import std/str

main() uses alloc io:
 use out = str.buf_new()
 // 1) Deep nesting (500 arrays & 500 objects) -> clean false, zero stack overflow
 use da = str.buf_with_cap(1004)
 for _..500: da.push_byte('[')
 for _..500: da.push_byte(']')
 if json.validate(da.as_str()): out.push("json_500_arr;")
 use do_ = str.buf_with_cap(3010)
 for _..500: do_.push("{\\"a\\":")
 do_.push("1")
 for _..500: do_.push_byte('}')
 if json.validate(do_.as_str()): out.push("json_500_obj;")

 // 2) Trailing garbage, leading zeros, unescaped controls, invalid UTF-8, lone surrogates, truncated escapes, empty
 bads = [
  "", "   ", "123abc", "{}{}", "[1] 2", "true false",
  "01", "-01", "00", "+1", ".5", "1.", "1e", "1e+",
  "\\"a\\x00b\\"", "\\"a\\nb\\"", "\\"a\\tb\\"", "\\"\\\\", "\\"\\\\u12\\"",
  "\\"\\\\uD800\\"", "\\"\\\\uDC00\\"", "\\"\\\\uD800\\\\u0041\\"", "\\"\\\\uDFFF\\\\uD800\\"",
  "\\"\\x80\\"", "\\"\\xc0\\xaf\\"", "\\"\\xed\\xa0\\x80\\"", "\\"\\xf4\\x90\\x80\\x80\\""
 ]
 for b in bads:
  if json.validate(b): out.push("json_accepted_bad;")

 // 3) Extreme exponents & NaN/Inf rollback in write_f64 / parse_f64
 if jx.parse_f64_str("1e99999") != none || jx.parse_f64_str("-1e99999") != none: out.push("json_exp_ovf;")
 if v = jx.parse_f64_str("1e-99999"):
  if v != 0.0: out.push("json_exp_unf;")
 else: out.push("json_exp_unf_none;")
 use fb = str.buf_new(); fb.push("[")
 if json.push_f64(&fb, math.nan()) || json.push_f64(&fb, math.inf()) || json.push_f64(&fb, -math.inf()):
  out.push("json_pushed_nonfinite;")
 if fb.as_str() != "[": out.push("json_nonfinite_mutated_buf;")

 // 4) Escape roundtrip for all bytes 0..128 + UTF-8 multi-byte
 all128 byte[128]; for i..128: all128[i] = i as byte
 use enc = str.buf_new(); json.push_str(&enc, all128[..] as str)
 if !json.validate(enc.as_str()): out.push("json_esc128_invalid;")
 p = json.parser(enc.as_str()); use dec = str.buf_new()
 if !p.parse_str(&dec) || dec.as_str() != (all128[..] as str): out.push("json_esc128_rt;")

 // 5) Duplicate keys deterministic first-match + malformed tail check
 if (json.obj_get("{\\"a\\":1,\\"a\\":2}", "a") ?? "") != "1": out.push("json_dup_key;")
 if json.obj_get("{\\"a\\":1} trailing", "a") != none: out.push("json_obj_trailing;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="toml_csv_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/toml
import std/csv
import std/str
import std/vec

try_toml(s str) bool uses alloc:
 d = toml.parse(s) !_: return false
 d.close()
 true

try_csv(s str, delim byte = ',') bool uses alloc:
 t = csv.parse_all(s, delim) !_: return false
 t.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) TOML adversarial: unterminated basic/literal/multiline, dup keys/tables,
 //    invalid numbers, bare CR, NUL bytes, bad comments, deep nesting
 bad_tomls = [
  "k = \\"unterm", "k = 'unterm", "k = \\"\\"\\"multi", "k = '''multi",
  "a = 1\\na = 2\\n", "[a]\\nx=1\\n[a]\\ny=2\\n", "a = { x = 1, x = 2 }",
  "x = 1__2", "x = 0x", "x = 1_", "x = _1", "x = 01", "x = -01", "x = 1.",
  "x = 9223372036854775808", "x = -9223372036854775809",
  "k = 1\\r", "k = 1\\rk2 = 2\\n", "k = \\"a\\x00b\\"", "k = 'a\\x00b'",
  "# comment\\x00\\nk = 1\\n", "# bad\\x7f\\nk = 1\\n"
 ]
 for bt in bad_tomls:
  if try_toml(bt): out.push("toml_accepted_bad;")

 // 1b) TOML RFC 3339 calendar date validation (Feb 29 non-leap, Feb 30, Apr 31)
 if try_toml("d = 2025-02-29\\n") || try_toml("d = 2025-02-30\\n") || try_toml("d = 2025-04-31\\n"):
  out.push("toml_accepted_invalid_calendar_date;")

 // 2) CSV adversarial: unterminated quotes, unescaped quote mid-field, invalid delim,
 //    empty input, single-column empty fields, roundtrip with commas/quotes/newlines/CR
 bad_csvs = [
  "\\"unterm", "a,\\"unterm", "a\\"b", " \\"a\\"", "\\"a\\"b", "\\"a\\"\\rx", "a,b\\"c\\n"
 ]
 for bc in bad_csvs:
  if try_csv(bc): out.push("csv_accepted_bad;")
 if try_csv("a", '"') || try_csv("a", '\\n') || try_csv("a", '\\r'): out.push("csv_bad_delim;")

 use t_empty = csv.parse_all("") !_: { out.push("csv_empty;"); csv.Table{} }
 if t_empty.rows() != 0: out.push("csv_empty_rows;")
 use t_nl = csv.parse_all("\\n") !_: { out.push("csv_nl;"); csv.Table{} }
 if t_nl.rows() != 1 || t_nl.row_len(0) != 1 || t_nl.get(0, 0) != "": out.push("csv_nl_cell;")
 use t_crlf = csv.parse_all("a,b\\r\\nc,d\\r\\n") !_: { out.push("csv_crlf;"); csv.Table{} }
 if t_crlf.rows() != 2 || t_crlf.get(0, 1) != "b" || t_crlf.get(1, 0) != "c": out.push("csv_crlf_cells;")

 // Roundtrip with commas, quotes, newlines, CR, empty, and >64B long field
 use long_f = str.repeat("abc,\\"def\\"\\n", 8)
 use wbuf = str.buf_new()
 csv.write_row(&wbuf, ["plain", "a,b", "c\\"d", "e\\nf", "g\\rh", "", long_f.as_str()]) !badquote { out.push("csv_write_error;") }
 csv.write_row(&wbuf, [""]) !badquote { out.push("csv_write_error;") }
 use rt = csv.parse_all(wbuf.as_str()) !_: { out.push("csv_rt_fail;"); csv.Table{} }
 if rt.rows() != 2 || rt.row_len(0) != 7 || rt.get(0, 2) != "c\\"d" || rt.get(0, 3) != "e\\nf" || rt.get(0, 4) != "g\\rh" || rt.get(0, 6) != long_f.as_str() || rt.row_len(1) != 1 || rt.get(1, 0) != "":
  out.push("csv_rt_mismatch;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="text_formats_w2",
            name="regex_ext_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/regex_ext as rx
import std/str
import std/vec

main() uses alloc io:
 use out = str.buf_new()
 // 1) escape + glob backtracking killer
 use esc = rx.escape("a+b*(c)?[d]{1,2}^$.|\\\\")
 if esc.as_str() != "a\\\\+b\\\\*\\\\(c\\\\)\\\\?\\\\[d\\\\]\\\\{1,2\\\\}\\\\^\\\\$\\\\.\\\\|\\\\\\\\":
  out.push("rx_escape;")
 use ga = str.repeat("a", 500)
 if rx.glob("*a*a*a*a*a*a*b", ga.as_str()) || !rx.glob("*a*a*", ga.as_str()):
  out.push("rx_glob;")

 // 2) scan_range boundaries: lo=0 (NUL), hi=127 (DEL), and invalid lo>hi or hi>=128
 hay = "zzzzzzzz\\x00zzzzzzz\\x7f"
 if rx.scan_range(hay, 0, 0, 31) != 8: out.push("rx_scan_range_lo0;")
 if rx.scan_range(hay, 9, 127, 127) != 16: out.push("rx_scan_range_hi127;")
 // Guard check on out-of-range lo/hi (>= 128) or inverted lo > hi
 hay2 = "0123456789abcdef"
 if rx.scan_range(hay2, 0, 'z', 'a') != hay2.len: out.push("rx_scan_range_inverted_matched;")
 if rx.scan_range(hay2, 0, 200, 250) != hay2.len: out.push("rx_scan_range_highbyte_underflow;")

 // 3) expand_rep edge cases ($$, $0, $9 OOB, trailing $)
 use rb = str.buf_new()
 slots uint[4] = [1, 4, 2, 3]
 rx.expand_rep(&rb, "abcdef", "$$-$0-$1-$9-$", slots[..])
 if rb.as_str() != "$-bcd-c--$": out.push("rx_expand_rep;")

 // 4) verify_ops & pike_run on empty/invalid ops
 use ops = vec.new<rx.Op>()
 use cls = vec.new<uint>()
 caps uint[2]
 if rx.pike_run(&ops, &cls, "abc", 0, 2, caps[..]): out.push("rx_empty_ops_matched;")
 ops.push(rx.Op{kind=rx.OP_JMP a=99})
 if rx.verify_ops(&ops, 0): out.push("rx_verify_oob_jmp;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]
