from . import TortureCase


def cases_parsers() -> list[TortureCase]:
    return [
        TortureCase(
            group="parsers",
            name="json_depth_surrogates_exponents",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_CRASH_OOM",
            code="""import std/json
import std/json_ext as jx
import std/str

try_pretty(s str) bool uses alloc:
 b = json.pretty(s, 2) !_: return false
 b.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) 10,000-deep nested arrays & objects -> must fail cleanly (depth cap 128, zero stack overflow!)
 use deep_arr = str.buf_with_cap(20002)
 for _..10000: deep_arr.push_byte('[')
 for _..10000: deep_arr.push_byte(']')
 if json.validate(deep_arr.as_str()): out.push("json_accepted_10k_depth;")
 if try_pretty(deep_arr.as_str()): out.push("pretty_accepted_10k_depth;")

 use deep_obj = str.buf_with_cap(50005)
 for _..5000: deep_obj.push("{\\"a\\":")
 deep_obj.push("1")
 for _..5000: deep_obj.push_byte('}')
 if json.validate(deep_obj.as_str()): out.push("json_accepted_5k_obj;")

 // Reject lone surrogates. Accept valid pairs and escaped NUL.
 if json.validate("\\"\\\\uD800\\""): out.push("lone_hi_surr;")
 if json.validate("\\"\\\\uDC00\\""): out.push("lone_lo_surr;")
 if json.validate("\\"\\\\uD800\\\\u0041\\""): out.push("bad_surr_pair;")
 if !json.validate("\\"\\\\uD83D\\\\uDE00\\""): out.push("valid_surr_rejected;")
 if !json.validate("\\"\\\\u0000\\""): out.push("u0000_rejected;")
 use u0_out = str.buf_new()
 p0 = json.parser("\\"\\\\u0000\\"")
 if !p0.parse_str(&u0_out) || u0_out.len != 1 || u0_out[0] != 0: out.push("u0000_decode;")

 // Check overflow to none and underflow to zero.
 p1 = json.parser("1e999999")
 if _ = p1.parse_f64(): out.push("1e999999_parsed_as_f64;")
 p2 = json.parser("-1e999999")
 if _ = p2.parse_f64(): out.push("neg_1e999999_parsed;")
 p3 = json.parser("1e-999999")
 if v = p3.parse_f64():
  if v != 0.0: out.push("1e-999999_not_zero;")
 else: out.push("1e-999999_failed;")
 if _ = jx.parse_f64_str("1.7976931348623159e308"): out.push("f64_inf_accepted;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="parsers",
            name="regex_redos_zerowidth_and_quantifiers",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P0_HANG_DEADLOCK",
            code="""import std/regex
import std/str

try_compile(pat str) bool uses alloc:
 r = regex.compile(pat) !_: return false
 r.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Classic ReDoS backtracking killers (must complete in linear time, zero hang!)
 use evil = str.repeat("a", 45)
 evil.push_byte('!')
 killers = ["(a+)+b", "a*a*a*a*a*a*a*a*b", "((a|a)*)*b", "^([a-zA-Z]+)*$", "(a|aa)+b"]
 for pat in killers:
  use r = regex.compile(pat) !_: { out.push("compile_killer;"); continue }
  if r.is_match(evil.as_str()): out.push("killer_false_match;")
  if _ = r.find(evil.as_str()): out.push("killer_false_find;")

 // 2) Zero-width loop patterns -> find_all / replace_all / split must NOT infinite-loop!
 zw = ["(a*)*", "(|a)*", "(a?)*", "a*"]
 for pat in zw:
  use r = regex.compile(pat) !_: { out.push("compile_zw;"); continue }
  use ms = r.find_all("aba")
  if ms.len == 0 || ms.len > 10: out.push("zw_find_all_len;")
  use rep = r.replace_all("aba", "X")
  if rep.len == 0: out.push("zw_replace_empty;")
  use sp = r.split("aba")
  if sp.len == 0 || sp.len > 10: out.push("zw_split_len;")

 // 3) Huge / invalid quantifiers & syntax -> must cleanly reject with badregex
 bads = ["a{999999999}", "a{256,255}", "[", "(", "*", "+", "?", "\\\\", "[z-a]", "a{1,2}{3,4}"]
 for pat in bads:
  if try_compile(pat): out.push("regex_accepted_bad;")

 // 4) regex.glob backtracking test (*a*a*a*a*a*a*b on 500x 'a')
 use ga = str.repeat("a", 500)
 if regex.glob("*a*a*a*a*a*a*b", ga.as_str()): out.push("glob_false_match;")

 // 5) Overlapping bitmask edge case: (a.)+c on "aaac" (must find 1..4 "aac")
 use ov = regex.compile("(a.)+c") !_: return
 if m = ov.find("aaac"):
  if m.start != 1 || m.end != 4: out.push("bm_overlap_span;")
 else: out.push("bm_overlap_missed;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="parsers",
            name="html_toml_url_path_adversarial",
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/html
import std/toml
import std/url
import std/path
import std/str

try_toml(s str) bool uses alloc:
 d = toml.parse(s) !_: return false
 d.close()
 true

try_url(s str) bool:
 _ = url.parse(s) !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) HTML: unclosed tags, comments, scripts, 10k-char entity, huge numeric entity
 use ent = str.buf_with_cap(10010)
 ent.push_byte('&')
 for _..10000: ent.push_byte('a')
 ent.push_byte(';')
 use scr = str.buf_new()
 dec = html.decode(ent.as_str(), &scr)
 if dec.len != 10002: out.push("html_10k_ent;")
 dec2 = html.decode("&#99999999999999999999;&#x110000;&#0;&#xd800;", &scr)
 if !str.is_utf8(dec2): out.push("html_bad_utf8_ent;")
 mal_html = ["<", "<div", "<div a='unclosed", "<!-- unclosed", "<script>unclosed</scripted>", "<style>x", "<<<<<<"]
 for mh in mal_html:
  pg = html.parse(mh)
  pos = 0
  iters = 0
  while pg.next(&pos) as _t:
   iters++
   if iters > 100 { out.push("html_loop;"); break }

 // 2) TOML: 500-deep nested array & inline table -> must cleanly fail badtoml (depth cap 64)
 use ta = str.buf_with_cap(1010)
 ta.push("x = ")
 for _..500: ta.push_byte('[')
 for _..500: ta.push_byte(']')
 if try_toml(ta.as_str()): out.push("toml_500_arr;")
 use tt = str.buf_with_cap(3010)
 tt.push("x = ")
 for _..200: tt.push("{a=")
 tt.push("1")
 for _..200: tt.push_byte('}')
 if try_toml(tt.as_str()): out.push("toml_200_tbl;")
 if try_toml("a = 1\\na = 2\\n"): out.push("toml_dup_key;")

 // 3) URL: malformed schemes, userinfo @, bad %XX, unclosed IPv6, port 0/65536/overflow, backslash
 bad_urls = ["http://", "https://", "http://a@b/", "http://ex/%", "http://ex/%2", "http://ex/%00", "http://[::1/", "http://ex:0/", "http://ex:65536/", "http://ex:999999/", "http://ex\\\\a", "http://ex/a b"]
 for bu in bad_urls:
  if try_url(bu): out.push("url_accepted_bad;")
 use np = url.normalize_path("/a/b/../../..")
 if np.as_str() != "/": out.push("url_norm_root;")

 // 4) Path: traversal & normalization checks
 if path.is_safe_rel("") || path.is_safe_rel("..") || path.is_safe_rel("../a") || path.is_safe_rel("a/../b") || path.is_safe_rel("/abs"):
  out.push("path_unsafe_accepted;")
 use pn = path.norm("/a/b/../../c/./d")
 if pn.as_str() != "/c/d": out.push("path_norm;")

 if out.len > 0:
  use msg = str.buf_new(); msg.push("BUG:"); msg.push(out.as_str()); puts(msg.as_str())
 else:
  puts("OK")
""",
        ),
    ]
