#!/usr/bin/env python3
"""Verify transitive closure-indirection borrow and arena invalidation across Stage 0 and Selfhost."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

OWNER_PREAMBLE = """import std/str
struct Owner: b str.Buf
Owner.close() uses alloc: b.close()
Owner.view() str: b.as_str()
Owner.mutate() uses alloc:
 for i..64:
  b.push(" world 0123456789")
"""


@dataclass(frozen=True)
class NegCase:
    name: str
    source: str
    expected_codes: tuple[str, ...] = ("E130",)


NEG_CASES = (
    NegCase(
        "arena_enum_close",
        """import std/mem
enum Wrap:
 Ptr(**mem.Arena)
 Empty
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 w = Wrap.Ptr(&p)
 f = || {
  match w {
   Wrap.Ptr(pp) => (*pp).close()
   Wrap.Empty => {}
  }
 }
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_enum_helper_close",
        """import std/mem
kill_a(a *mem.Arena) uses alloc: a.close()
enum Wrap:
 Ptr(**mem.Arena)
 Empty
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 w = Wrap.Ptr(&p)
 f = || {
  match w {
   Wrap.Ptr(pp) => kill_a(*pp)
   Wrap.Empty => {}
  }
 }
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_enum_reset",
        """import std/mem
enum Wrap:
 Ptr(**mem.Arena)
 Empty
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 w = Wrap.Ptr(&p)
 f = || {
  match w {
   Wrap.Ptr(pp) => (*pp).reset()
   Wrap.Empty => {}
  }
 }
 f()
 _ = a.dup("ZZZZZ")
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_returned_ptr_reset",
        """import std/mem
id_p(p *mem.Arena) *mem.Arena: p
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 pp = &p
 f = || { id_p(*pp).reset() }
 f()
 _ = a.dup("ZZZZZ")
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_array_ptr_reset",
        """import std/mem
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 arr = [&p]
 f = || { (*arr[0]).reset() }
 f()
 _ = a.dup("ZZZZZ")
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_slice_ptr_reset",
        """import std/mem
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 arr = [&a]
 sl = arr[..]
 f = || { sl[0].reset() }
 f()
 _ = a.dup("ZZZZZ")
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_ifelse_ptr_reset",
        """import std/mem
main() uses alloc io:
 use a = mem.arena_new(64)
 use a2 = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 pp = &p
 q = &a2
 qq = &q
 f = || { (if true { *pp } else { *qq }).reset() }
 f()
 _ = a.dup("ZZZZZ")
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_opt_ptr_reset",
        """import std/mem
main() uses alloc io:
 use a = mem.arena_new(64)
 use a2 = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 pp = &p
 op ?**mem.Arena = pp
 q = &a2
 f = || { (*(op ?? &q)).reset() }
 f()
 _ = a.dup("ZZZZZ")
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "arena_double_ptr_close",
        """import std/mem
main() uses alloc io:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p = &a
 pp = &p
 f = || { (*pp).close() }
 f()
 print_u(s[0] as uint)
""",
        expected_codes=("E123", "E130"),
    ),
    NegCase(
        "owner_enum_double_ptr_mutate",
        OWNER_PREAMBLE + """enum Wrap:
 Ptr(**Owner)
 Empty
main() uses alloc io:
 use o = Owner{str.buf_from("hello")}
 p = &o
 w = Wrap.Ptr(&p)
 f = || {
  match w {
   Wrap.Ptr(pp) => (*pp).mutate()
   Wrap.Empty => {}
  }
 }
 s = o.view()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "owner_returned_ptr_mutate",
        OWNER_PREAMBLE + """id_p(p *Owner) *Owner: p
main() uses alloc io:
 use o = Owner{str.buf_from("hello")}
 p = &o
 pp = &p
 f = || { id_p(*pp).mutate() }
 s = o.view()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "owner_slice_ptr_mutate",
        OWNER_PREAMBLE + """main() uses alloc io:
 use o = Owner{str.buf_from("hello")}
 arr = [&o]
 sl = arr[..]
 f = || { sl[0].mutate() }
 s = o.view()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "owner_vec_ptr_mutate",
        """import std/str
import std/vec
struct Owner: b str.Buf
Owner.close() uses alloc: b.close()
Owner.view() str: b.as_str()
Owner.mutate() uses alloc:
 for i..64:
  b.push(" world 0123456789")
main() uses alloc io:
 use o = Owner{str.buf_from("hello")}
 use v = vec.new<*Owner>()
 v.push(&o)
 pv = &v
 f = || { (*pv)[0].mutate() }
 s = o.view()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "strbuf_returned_ptr_push",
        """import std/str
id_p(p *str.Buf) *str.Buf: p
main() uses alloc io:
 use b = str.buf_from("hello")
 p = &b
 pp = &p
 f = || { id_p(*pp).push(" world 0123456789 0123456789 0123456789 0123456789") }
 s = b.as_str()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "strbuf_returned_ptr_grow",
        """import std/str
id_p(p *str.Buf) *str.Buf: p
grow(b *str.Buf) uses alloc:
 for i..64:
  b.push(" world 0123456789")
main() uses alloc io:
 use b = str.buf_from("hello")
 p = &b
 pp = &p
 f = || { grow(id_p(*pp)) }
 s = b.as_str()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "strbuf_slice_ptr_grow",
        """import std/str
grow(b *str.Buf) uses alloc:
 for i..64:
  b.push(" world 0123456789")
main() uses alloc io:
 use b = str.buf_from("hello")
 arr = [&b]
 sl = arr[..]
 f = || { grow(sl[0]) }
 s = b.as_str()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "strbuf_triple_ptr_mutate",
        """import std/str
main() uses alloc io:
 use b = str.buf_from("hello")
 p = &b
 pp = &p
 ppp = &pp
 f = || { (**ppp).push(" world 0123456789 0123456789 0123456789 0123456789") }
 s = b.as_str()
 f()
 print_u(s[0] as uint)
""",
    ),
    NegCase(
        "immediate_lambda_returned_ptr_push",
        """import std/str
id_p(p *str.Buf) *str.Buf: p
main() uses alloc io:
 use b = str.buf_from("hello")
 p = &b
 pp = &p
 s = b.as_str()
 (|| { id_p(*pp).push(" world 0123456789 0123456789 0123456789 0123456789") })()
 print_u(s[0] as uint)
""",
    ),
)

GOOD_COMBINED = """import std/mem
import std/str
import std/vec

struct Pair: view str, other *str.Buf

enum BufWrap:
 Ptr(**str.Buf)
 Empty

id_buf(p *str.Buf) *str.Buf: p

check_const_ptr_read() uses alloc:
 use b = str.buf_from("hello")
 s = b.as_str()
 p const *str.Buf = &b
 pp const *const *str.Buf = &p
 n = 0
 f = || { n = (*pp).len }
 f()
 assert(n == 5)
 assert(s[0] == 'h')

check_unrelated_owner_mut() uses alloc:
 use b1 = str.buf_from("hello")
 use b2 = str.buf_from("world")
 s = b1.as_str()
 p = &b2
 pp = &p
 f = || { id_buf(*pp).push(" 0123456789 0123456789 0123456789") }
 f()
 assert(s[0] == 'h')
 assert(b2.len > 10)

check_no_live_view_mut() uses alloc:
 use b = str.buf_from("hello")
 p = &b
 w = BufWrap.Ptr(&p)
 f = || {
  match w {
   BufWrap.Ptr(pp) => (*pp).push(" 0123456789 0123456789")
   BufWrap.Empty => {}
  }
 }
 f()
 assert(b.len > 10)

check_after_last_use_mut() uses alloc:
 use b = str.buf_from("hello")
 s = b.as_str()
 first = s[0]
 assert(first == 'h')
 arr = [&b]
 sl = arr[..]
 f = || { sl[0].push(" 0123456789 0123456789") }
 f()
 assert(b.len > 10)

check_vec_ptr_no_view_mut() uses alloc:
 use b = str.buf_from("hello")
 use v = vec.new<*str.Buf>()
 v.push(&b)
 pv = &v
 f = || { (*pv)[0].push(" 0123456789 0123456789") }
 f()
 assert(b.len > 10)

check_mixed_struct_unrelated_mut() uses alloc:
 use b1 = str.buf_from("hello")
 use b2 = str.buf_from("world")
 s = b1.as_str()
 pr = Pair{view=s other=&b2}
 p = &pr
 f = || { p.other.push(" 0123456789 0123456789") }
 f()
 assert(s[0] == 'h')
 assert(b2.len > 10)

check_const_arena_read() uses alloc:
 use a = mem.arena_new(64)
 s = a.dup("hello") ?? ""
 p const *mem.Arena = &a
 pp const *const *mem.Arena = &p
 used = 0
 f = || { used = (*pp).used }
 f()
 assert(used >= 5)
 assert(s[0] == 'h')

main() uses alloc:
 check_const_ptr_read()
 check_unrelated_owner_mut()
 check_no_live_view_mut()
 check_after_last_use_mut()
 check_vec_ptr_no_view_mut()
 check_mixed_struct_unrelated_mut()
 check_const_arena_read()
"""


def run_check(binary: Path, std_dir: Path, path: Path) -> tuple[int, list[dict]]:
    env = dict(os.environ, QQ_STD=str(std_dir))
    proc = subprocess.run(
        [str(binary), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert proc.stdout.strip(), (binary, proc.returncode, proc.stderr)
    data = json.loads(proc.stdout)
    assert data["ok"] == (proc.returncode == 0), (binary, data)
    errors = [
        row
        for row in data.get("errors", ())
        if row.get("level", "error") == "error"
    ]
    return proc.returncode, errors


def user_error_codes(errors: list[dict], path: Path) -> set[str]:
    target = path.name
    return {
        row.get("code", "")
        for row in errors
        if Path(row.get("file", "")).name == target
    }


def verify_positive_controls(stage0: Path, selfhost: Path, std_dir: Path, work: Path) -> None:
    src = work / "good_controls.qq"
    src.write_text(GOOD_COMBINED, encoding="utf-8")
    for label, binary in (("stage0", stage0), ("selfhost", selfhost)):
        rc, errs = run_check(binary, std_dir, src)
        assert rc == 0 and not errs, (label, rc, errs)

    env = dict(os.environ, QQ_STD=str(std_dir))
    res = subprocess.run(
        [str(selfhost), "run", "-t", "interp", "--strict-borrows", str(src)],
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert res.returncode == 0, ("selfhost", "interp", res.returncode, res.stdout, res.stderr)

    clang = shutil.which("clang")
    assert clang is not None, "clang is required for sanitizer verification"
    c_file = work / "good_controls.c"
    exe = work / "good_controls_asan"
    subprocess.run(
        [str(selfhost), "build", "-t", "c11", "-o", str(c_file), str(src)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=45,
    )
    subprocess.run(
        [
            clang,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            str(c_file),
            "-o",
            str(exe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=45,
    )
    asan_env = dict(
        os.environ,
        ASAN_OPTIONS="detect_stack_use_after_return=1:detect_leaks=1",
    )
    res = subprocess.run(
        [str(exe)],
        env=asan_env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert res.returncode == 0, ("asan", res.returncode, res.stdout, res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    args = parser.parse_args()

    stage0 = args.stage0.resolve()
    selfhost = args.selfhost.resolve()
    std_dir = args.std.resolve()

    with tempfile.TemporaryDirectory(prefix="qq-closure-indirection-") as tmp:
        work = Path(tmp)
        for case in NEG_CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_errs = run_check(stage0, std_dir, path)
            sh_rc, sh_errs = run_check(selfhost, std_dir, path)
            s0_codes = user_error_codes(s0_errs, path)
            sh_codes = user_error_codes(sh_errs, path)
            for expected in case.expected_codes:
                assert s0_rc == 1 and expected in s0_codes, (
                    f"stage0 {case.name}: rc={s0_rc} codes={s0_codes} errs={s0_errs}"
                )
                assert sh_rc == 1 and expected in sh_codes, (
                    f"selfhost {case.name}: rc={sh_rc} codes={sh_codes} errs={sh_errs}"
                )
            assert s0_codes == sh_codes, (
                f"Stage 0 / Selfhost mismatch on {case.name}: s0={s0_codes} sh={sh_codes}"
            )
            print(f"PASS {case.name}")

        verify_positive_controls(stage0, selfhost, std_dir, work)
        print("PASS positive_controls_interp_and_sanitizers")

    print(json.dumps({"ok": True, "neg_cases": len(NEG_CASES), "positive_controls": True}))


if __name__ == "__main__":
    main()
