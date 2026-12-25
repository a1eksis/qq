from . import TortureCase


def cases_fs_path_time() -> list[TortureCase]:
    return [
        TortureCase(
            group="fs_path_time",
            name="os_argument_presence_w2",
            wave=2,
            args=("", "two words", 'quote"slash\\', "λ🚀", "--looks-like-flag", ""),
            code='''import std/os

check(i uint,s str) uses io:
 if value=os.arg_at(i): assert(value==s)
 else: assert(false)

main() uses io:
 expected=["", "two words", "quote\\"slash\\\\", "λ🚀", "--looks-like-flag", ""]
 assert(os.argc()==expected.len+1)
 check(0,arg(0))
 for i,s in expected:
  check(i+1,s)
  assert(arg(i+1)==s&&os.argv(i+1)==s)
 assert(os.arg_at(os.argc())==none&&os.arg_at(0xffff_ffff_ffff_ffff)==none)
 assert(arg(os.argc())==""&&os.argv(os.argc())=="")
 puts("OK")
''',
        ),
        TortureCase(
            group="fs_path_time",
            name="fs_path_os_io_adversarial_w2",
            wave=2,
            single_threaded=True,
            skip_interp=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/fs
import std/path
import std/os
import std/io
import std/str

try_fs_open(p str) bool uses io:
 f = fs.open(p) !open: return false
 f.close()
 true

try_fs_excl(p str) bool uses io:
 f = fs.create_excl(p) !open: return false
 f.close()
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) std/path normalization & edge cases
 use n_empty = path.norm(""); use n_root = path.norm("/"); use n_r3 = path.norm("///")
 use n_dot = path.norm("."); use n_dd = path.norm(".."); use n_ab = path.norm("a/../b")
 use n_esc = path.norm("../../etc/passwd"); use n_aesc = path.norm("/../../etc/passwd")
 if n_empty.as_str() != "." || n_root.as_str() != "/" || n_r3.as_str() != "/" || n_dot.as_str() != "." || n_dd.as_str() != ".." || n_ab.as_str() != "b" || n_esc.as_str() != "../../etc/passwd" || n_aesc.as_str() != "/etc/passwd":
  out.push("path_norm_basic;")

 use j_abs = path.join("a/b", "/c/d"); use j_e1 = path.join("", "x"); use j_e2 = path.join("x", "")
 use j3 = path.join3("a", "/b", "c")
 if j_abs.as_str() != "/c/d" || j_e1.as_str() != "x" || j_e2.as_str() != "x" || j3.as_str() != "/b/c":
  out.push("path_join;")

 if path.ext(".gitignore") != "" || path.stem(".gitignore") != ".gitignore": out.push("path_dotfile;")
 if path.ext("a.b.c") != ".c" || path.stem("a.b.c") != "a.b": out.push("path_multi_ext;")
 if path.ext("foo.") != "." || path.stem("foo.") != "foo": out.push("path_trailing_dot;")
 if path.dir("") != "." || path.dir("///") != "/" || path.base("///") != "/" || path.base("") != "": out.push("path_dir_base;")
 if path.is_safe_rel("a\\x00b") || path.is_safe_rel("../../etc/passwd") || path.is_safe_rel("/a"): out.push("path_safe_rel;")

 // 2) std/fs operations strictly inside sandbox dir
 root = "{SANDBOX_DIR}"
 fs.mkdir_all(root) !_: { puts("BUG:mkdir_sandbox"); return }
 use missing = path.join(root, "does_not_exist.txt")
 use sub = path.join(root, "subdir")
 fs.mkdir_all(sub.as_str()) !_: { out.push("fs_mkdir_sub;") }

 // Missing file operations must fail cleanly (never trap!)
 if try_fs_open(missing.as_str()): out.push("fs_open_missing;")
 m_rb = true; _mb = fs.read_buf(missing.as_str()) !_: { m_rb = false; str.buf_new() }
 if m_rb: out.push("fs_read_missing;")
 m_sz = true; _ = fs.size(missing.as_str()) !io { m_sz = false; 0 }
 if m_sz: out.push("fs_size_missing;")
 m_rm = true; fs.remove(missing.as_str()) !io: m_rm = false
 if m_rm: out.push("fs_remove_missing;")

 // Opening/reading/writing a directory as a file must fail cleanly (never trap!)
 d_rb = true; _db = fs.read_buf(sub.as_str()) !_: { d_rb = false; str.buf_new() }
 if d_rb: out.push("fs_read_dir_succeeded;")
 d_wr = true; fs.write_all(sub.as_str(), "x") !_: d_wr = false
 if d_wr: out.push("fs_write_dir_succeeded;")
 d_wa = true; fs.write_atomic(sub.as_str(), "x") !_: d_wa = false
 if d_wa: out.push("fs_write_atomic_dir_succeeded;")

 // 0-byte read/write + atomic overwrite + create_excl collision
 use f0 = path.join(root, "zero.bin")
 fs.write_all(f0.as_str(), "") !_: { out.push("fs_write0;") }
 use r0 = fs.read_buf(f0.as_str()) !_: { out.push("fs_read0;"); str.buf_new() }
 if r0.len != 0: out.push("fs_read0_len;")
 fs.write_atomic(f0.as_str(), "v1") !_: { out.push("fs_atomic1;") }
 fs.write_atomic(f0.as_str(), "v2_longer") !_: { out.push("fs_atomic2;") }
 use r2 = fs.read_buf(f0.as_str()) !_: { out.push("fs_read2;"); str.buf_new() }
 if r2.as_str() != "v2_longer": out.push("fs_atomic_val;")
 if try_fs_excl(f0.as_str()): out.push("fs_excl_overwrote;")

 np = f"{f0.as_str()}\\x00x"
 if fs.exists(np.as_str()): out.push("fs_nul_exists;")
 // A rejected directory target must leave its contents intact.
 dot = f"{root}/."
 refused = false; fs.remove_all(dot.as_str()) !io: refused = true
 if !refused || !fs.is_file(f0.as_str()): out.push("fs_rm_dot;")

 // 3) std/os & std/io guards
 if os.env("") != none || os.env("PATH\\x00x") != none: out.push("os_env_nul;")
 bad_av str[1] = ["/bin/echo\\x00bad"]
 if os.exec(bad_av[..]) != -1 || os.exec(bad_av[..0]) != -1: out.push("os_exec_nul;")
 if io.write_all_fd(-1, "x") || !io.write_all_fd(1, ""): out.push("io_fd_guard;")

 _ = fs.remove_all(root) !_: _ = 0
 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
        TortureCase(
            group="fs_path_time",
            name="time_adversarial_w2",
            wave=2,
            single_threaded=True,
            expected_severity="P1_CORRUPTION",
            code="""import std/time
import std/str

try_rfc(s str) bool:
 _ = time.parse_rfc3339(s) !_: return false
 true

try_unix(dt time.DateTime) bool:
 _ = dt.to_unix_sec() !_: return false
 true

main() uses alloc io:
 use out = str.buf_new()
 // 1) Leap years: 1900 non-leap, 2000 leap, 2100 non-leap, 2400 leap, 0 leap
 if time.is_leap_year(1900) || !time.is_leap_year(2000) || time.is_leap_year(2100) || !time.is_leap_year(2400) || !time.is_leap_year(0):
  out.push("time_leap;")
 if time.days_in_month(1900, 2) != 28 || time.days_in_month(2000, 2) != 29 || time.days_in_month(2100, 2) != 28 || time.days_in_month(2400, 2) != 29 || time.days_in_month(2024, 0) != 0 || time.days_in_month(2024, 13) != 0:
  out.push("time_days_in_month;")

 // 2) Invalid dates/times & malformed RFC 3339 strings
 bads = [
  "", "not-a-date", "2025-02-29T00:00:00Z", "2024-02-30T00:00:00Z", "2024-04-31T00:00:00Z",
  "1900-02-29T00:00:00Z", "2100-02-29T00:00:00Z",
  "2024-00-01T00:00:00Z", "2024-13-01T00:00:00Z", "2024-01-00T00:00:00Z", "2024-01-32T00:00:00Z",
  "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T23:59:60Z", "2024-01-01T23:59:61Z",
  "2024-01-01T00:00:00+24:00", "2024-01-01T00:00:00-24:00", "2024-01-01T00:00:00+00:00:30",
  "2024-01-01T00:00:00+00:60", "2024-01-01T00:00:00Z\\x00", "2024-01-01T00:00:00.Z"
 ]
 for b in bads:
  if try_rfc(b): out.push("time_accepted_bad_rfc;")

 // 3) Valid extreme offsets (+23:59, -23:59), negative/epoch-0/year-9999, i64::MIN/MAX roundtrip
 use buf = str.buf_new()
 dt_p = time.parse_rfc3339("2000-02-29T23:59:59.999999999+23:59") !_: { out.push("time_p2359;"); time.DateTime{} }
 dt_p.fmt_rfc3339(&buf)
 if buf.as_str() != "2000-02-29T23:59:59.999999999+23:59": out.push("time_p2359_fmt;")
 buf.clear()
 dt_m = time.parse_rfc3339("1969-12-31T00:01:00-23:59") !_: { out.push("time_m2359;"); time.DateTime{} }
 if (dt_m.to_unix_sec() !_: 1) != 0: out.push("time_m2359_unix;")

 imin = (0x8000_0000_0000_0000) as int; imax = (0x7fff_ffff_ffff_ffff) as int
 for ts in [imin, -2208988800, -1, 0, 253402300799, imax]:
  dt = time.from_unix_sec(ts)
  back = dt.to_unix_sec() !_: { out.push("time_unix_rt_err;"); 0 }
  if back != ts: out.push("time_unix_rt_val;")
 if try_unix(time.DateTime{year=300_000_000_000 month=1 day=1}): out.push("time_unix_ovf;")

 // 4) fmt_rfc3339 on malformed/extreme off_sec = i64::MIN must NOT trap on -off_sec!
 bad_dt = time.DateTime{year=2024 month=1 day=1 hour=0 min=0 sec=0 off_sec=imin}
 buf.clear()
 bad_dt.fmt_rfc3339(&buf)
 if buf.len == 0: out.push("time_fmt_imin_off_empty;")

 // Clamping a valid leap day to a non-leap maximum year must keep RFC 3339 valid.
 buf.clear()
 time.DateTime{year=10000 month=2 day=29}.fmt_rfc3339(&buf)
 clipped_ok = true
 clipped = time.parse_rfc3339(buf.as_str()) !_: { clipped_ok = false; time.DateTime{} }
 if !clipped_ok || buf.as_str() != "9999-02-28T00:00:00Z" || clipped.day != 28: out.push("time_fmt_year_clamp;")

 if out.len > 0:
  use m = str.buf_new(); m.push("BUG:"); m.push(out.as_str()); puts(m.as_str())
 else:
  puts("OK")
""",
        ),
    ]
