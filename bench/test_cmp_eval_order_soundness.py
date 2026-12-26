#!/usr/bin/env python3
"""Verify comparison and membership evaluation-order view lifetime safety across Stage 0, Selfhost, SCFG, and runtimes."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

HELPERS = """import std/str

struct BoxS: s str
struct OuterS: inner BoxS
struct PairBuf: a str.Buf, b str.Buf
struct Point: x uint, y uint

grow_s(b *str.Buf) str uses alloc:
 for i in 0..64: b.push("aaaaaaaa")
 b.as_str()[0..5]

grow_b(b *str.Buf) BoxS uses alloc:
 for i in 0..64: b.push("aaaaaaaa")
 BoxS{s=b.as_str()[0..5]}

grow_o(b *str.Buf) ?str uses alloc:
 for i in 0..64: b.push("aaaaaaaa")
 b.as_str()[0..5]

grow_ob(b *str.Buf) ?BoxS uses alloc:
 for i in 0..64: b.push("aaaaaaaa")
 BoxS{s=b.as_str()[0..5]}

take_b(x str.Buf) str uses alloc:
 x.close()
 "hello"

mut_arr(p *byte[3]) str:
 (*p)[0] = 90
 (*p)[0..3] as str

bump_pt(p *Point) Point:
 p.x += 1
 *p
"""


@dataclass(frozen=True)
class NegCase:
    name: str
    source: str
    expected_code: str = "E130"
    check_scfg: bool = True


NEG_CASES = (
    NegCase(
        "str_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() == grow_s(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "str_view_ne_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() != grow_s(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "buf_implicit_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b == grow_s(&b)
main() uses alloc: _ = f()
""",
        check_scfg=False,
    ),
    NegCase(
        "buf_implicit_ne_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b != grow_s(&b)
main() uses alloc: _ = f()
""",
        check_scfg=False,
    ),
    NegCase(
        "struct_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 BoxS{s=b.as_str()} == grow_b(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "struct_view_ne_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 BoxS{s=b.as_str()} != grow_b(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "nested_struct_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 OuterS{inner=BoxS{s=b.as_str()}} == OuterS{inner=grow_b(&b)}
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "array_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 [b.as_str()] == [grow_s(&b)]
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "tuple_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 (b.as_str(), 1 as uint) == (grow_s(&b), 1 as uint)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "opt_local_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 x ?str = b.as_str()
 x == grow_o(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "opt_payload_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 x ?str = b.as_str()
 x == grow_s(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "plain_vs_opt_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() == (grow_s(&b) as ?str)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "opt_struct_view_eq_mut_rhs",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 x ?BoxS = BoxS{s=b.as_str()}
 x == grow_ob(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "in_list_view_mut_later_item",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() in "nope", grow_s(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "not_in_list_view_mut_later_item",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 !(b.as_str() in "nope", grow_s(&b))
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "in_list_buf_mut_later_item",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b in "nope", grow_s(&b)
main() uses alloc: _ = f()
""",
        check_scfg=False,
    ),
    NegCase(
        "double_mut_call_eq",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 grow_s(&b) == grow_s(&b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "move_owner_in_rhs_eq",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() == take_b(b)
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "close_owner_in_rhs_eq",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() == if true { b.close(); "hello" } else { "hello" }
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "array_slice_view_mut_rhs",
        HELPERS + """
f() bool:
 a = [65 as byte, 66 as byte, 67 as byte]
 (a[0..3] as str) == mut_arr(&a)
main(): _ = f()
""",
    ),
    NegCase(
        "nested_cmp_mut_outer_owner",
        HELPERS + """
f() bool uses alloc:
 b = str.buf_from("hello")
 b.as_str() == if grow_s(&b) == "hello" { "hello" } else { "world" }
main() uses alloc: _ = f()
""",
    ),
    NegCase(
        "global_buf_view_mut_rhs",
        """import std/str

mut gb = str.buf_new()

grow_global() str uses alloc state:
 for i in 0..64: gb.push("aaaaaaaa")
 gb.as_str()[0..5]

f() bool uses alloc state:
 gb.push("hello")
 gb.as_str() == grow_global()

main() uses alloc state: _ = f()
""",
    ),
)

GOOD_CONTROLS = HELPERS + """
make_buf() str.Buf uses alloc: str.buf_from("hello")

main() uses alloc:
 // Distinct owners stay valid across RHS mutation
 a = str.buf_from("hello")
 b = str.buf_from("hello")
 assert(a.as_str() == grow_s(&b))
 assert(BoxS{s=a.as_str()} == grow_b(&b))
 x ?str = a.as_str()
 assert(x == grow_o(&b))
 assert(a.as_str() in ("nope", grow_s(&b)))

 // Disjoint struct fields stay independent
 p = PairBuf{a=str.buf_from("hello") b=str.buf_from("world")}
 assert(p.a.as_str() != grow_s(&p.b))
 assert(p.a != grow_s(&p.b))

 // Mutating on LHS then reading a fresh view on RHS is well-ordered
 c = str.buf_from("hello")
 assert(grow_s(&c) == c.as_str()[0..5])

 // Non-mutating comparisons and membership checks
 d = str.buf_from("hello")
 assert(d.as_str() == "hello")
 assert(d == "hello")
 assert(d == d)
 assert(d.as_str() in ("nope", "hello"))
 assert(d in ("nope", "hello"))
 assert(make_buf() == "hello")
 assert(make_buf() in ("nope", "hello"))

 // Optional presence checks do not dereference the view payload
 ov ?str = d.as_str()
 assert(ov != none)
 nv ?str = none
 assert(nv == none)

 // Value-only struct comparison with mutating RHS copies scalar fields
 pt = Point{x=1 y=2}
 assert(pt != bump_pt(&pt))
"""


def run_check(
    binary: Path, std_dir: Path, path: Path, extra_args: tuple[str, ...] = ()
) -> tuple[int, list[dict]]:
    proc = subprocess.run(
        [str(binary), "check", "--json", *extra_args, str(path)],
        env=dict(os.environ, QQ_STD=str(std_dir)),
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert proc.returncode in (0, 1), (binary, proc.returncode, proc.stderr)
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
    src.write_text(GOOD_CONTROLS, encoding="utf-8")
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
            "-lm",
            "-lpthread",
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

    with tempfile.TemporaryDirectory(prefix="qq-cmp-eval-order-") as tmp:
        work = Path(tmp)
        for case in NEG_CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_errs = run_check(stage0, std_dir, path)
            sh_rc, sh_errs = run_check(selfhost, std_dir, path)
            s0_codes = user_error_codes(s0_errs, path)
            sh_codes = user_error_codes(sh_errs, path)
            assert s0_rc == 1 and case.expected_code in s0_codes, (
                f"stage0 {case.name}: rc={s0_rc} codes={s0_codes} errs={s0_errs}"
            )
            assert sh_rc == 1 and case.expected_code in sh_codes, (
                f"selfhost {case.name}: rc={sh_rc} codes={sh_codes} errs={sh_errs}"
            )
            assert s0_codes == sh_codes, (
                f"Stage 0 / Selfhost mismatch on {case.name}: s0={s0_codes} sh={sh_codes}"
            )
            if case.check_scfg:
                scfg_rc, scfg_errs = run_check(
                    stage0, std_dir, path, ("--safety-cfg-cutover",)
                )
                scfg_codes = user_error_codes(scfg_errs, path)
                assert scfg_rc == 1 and case.expected_code in scfg_codes, (
                    f"scfg {case.name}: rc={scfg_rc} codes={scfg_codes} errs={scfg_errs}"
                )
            print(f"PASS {case.name}")

        verify_positive_controls(stage0, selfhost, std_dir, work)
        print("PASS positive_controls_interp_and_sanitizers")

    print(json.dumps({"ok": True, "neg_cases": len(NEG_CASES), "positive_controls": True}))


if __name__ == "__main__":
    main()
