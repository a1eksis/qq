#!/usr/bin/env python3
"""Verify self-borrowing owning reassignment safety across Stage 0, Selfhost, SCFG, and runtimes."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parents[1]

STRUCT_S = """import std/str
import std/io

struct S: b str.Buf, s str
"""


@dataclass(frozen=True)
class NegCase:
    name: str
    source: str
    expected_code: str = "E130"
    check_scfg: bool = True


NEG_CASES = (
    NegCase(
        "direct_struct_lit_used",
        STRUCT_S + """
main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.b.as_str()}
 io.println(a.s)
""",
    ),
    NegCase(
        "direct_struct_lit_unused",
        STRUCT_S + """
main() uses alloc:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.b.as_str()}
 _ = a.b.len
""",
    ),
    NegCase(
        "direct_struct_lit_mem",
        STRUCT_S + """
main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.b.as_str()}
 io.println(a.s)
""",
    ),
    NegCase(
        "helper_call_self_rebind",
        STRUCT_S + """
make_s(view str) S uses alloc:
 S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=view}

main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a = make_s(a.b.as_str())
 io.println(a.s)
""",
    ),
    NegCase(
        "ptr_param_helper_self_rebind",
        STRUCT_S + """
_take(p const *S) str: p.b.as_str()

main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=_take(&a)}
 io.println(a.s)
""",
    ),
    NegCase(
        "tuple_unpack_lit_self_rebind",
        STRUCT_S + """
main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 dummy = 0
 a, dummy = (S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.b.as_str()}, 1)
 _ = dummy
 io.println(a.s)
""",
    ),
    NegCase(
        "tuple_unpack_call_self_rebind",
        STRUCT_S + """
make_pair(view str) (S, uint) uses alloc:
 (S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=view}, 1)

main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 dummy = 0
 a, dummy = make_pair(a.b.as_str())
 _ = dummy
 io.println(a.s)
""",
        check_scfg=False,
    ),
    NegCase(
        "indirect_local_view_self_rebind",
        STRUCT_S + """
main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 v = a.b.as_str()
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=v}
 io.println(a.s)
""",
    ),
    NegCase(
        "indirect_struct_copy_self_rebind",
        STRUCT_S + """
main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 b = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.b.as_str()}
 a = b
 io.println(a.s)
""",
    ),
    NegCase(
        "owning_param_self_rebind",
        STRUCT_S + """
rebind(a S) uses alloc io:
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.b.as_str()}
 io.println(a.s)

main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 rebind(a)
""",
    ),
    NegCase(
        "vec_slice_self_rebind",
        """import std/vec
import std/io

struct V: items vec.Vec<uint>, sl const []uint

main() uses alloc io:
 a = V{items=vec.new<uint>() sl=[]}
 a.items.push(7)
 a = V{items=vec.new<uint>() sl=a.items[..]}
 io.println(f"{a.sl.len}")
""",
    ),
    NegCase(
        "intra_direct_self_rebind_no_mem",
        STRUCT_S + """
main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a.s = a.b.as_str()
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.s}
 io.println(a.s)
""",
    ),
    NegCase(
        "intra_direct_self_rebind_mem",
        STRUCT_S + """
main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a.s = a.b.as_str()
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.s}
 io.println(a.s)
""",
    ),
    NegCase(
        "intra_helper_self_rebind_mem",
        STRUCT_S + """
init_self(p *S): p.s = p.b.as_str()

main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 init_self(&a)
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.s}
 io.println(a.s)
""",
        check_scfg=False,
    ),
    NegCase(
        "intra_method_self_rebind_mem",
        STRUCT_S + """
S.bind(): s = b.as_str()

main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a.bind()
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.s}
 io.println(a.s)
""",
    ),
    NegCase(
        "intra_tuple_unpack_self_rebind_mem",
        STRUCT_S + """
main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a.s = a.b.as_str()
 dummy = 0
 a, dummy = (S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=a.s}, 1)
 _ = dummy
 io.println(a.s)
""",
    ),
    NegCase(
        "intra_helper_call_self_rebind_mem",
        STRUCT_S + """
make_s(view str) S uses alloc:
 S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=view}

main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a.s = a.b.as_str()
 a = make_s(a.s)
 io.println(a.s)
""",
    ),
    NegCase(
        "intra_indirect_view_self_rebind_mem",
        STRUCT_S + """
main() uses alloc mem io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 a.s = a.b.as_str()
 v = a.s
 a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=v}
 io.println(a.s)
""",
    ),
    NegCase(
        "field_self_rebind",
        STRUCT_S + """
struct Holder: a S

main() uses alloc io:
 h = Holder{a=S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}}
 h.a = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=h.a.b.as_str()}
 io.println(h.a.s)
""",
    ),
    NegCase(
        "array_elem_self_rebind",
        STRUCT_S + """
main() uses alloc io:
 arr S[1] = [S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}]
 arr[0] = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=arr[0].b.as_str()}
 io.println(arr[0].s)
""",
        check_scfg=False,
    ),
    NegCase(
        "deref_self_rebind",
        STRUCT_S + """
upd(p *S) uses alloc:
 *p = S{b=str.buf_from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") s=p.b.as_str()}

main() uses alloc io:
 a = S{b=str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") s=""}
 upd(&a)
 io.println(a.s)
""",
        expected_code="E123",
        check_scfg=False,
    ),
)

GOOD_COMBINED = """import std/str

struct S: b str.Buf, s str
struct Cursor: text str
Cursor.rest() Cursor: Cursor{text=text[1..]}
struct Node: val uint, next ?const *Node
struct InlineT: buf byte[8], s str

consume(x S) uses alloc: _ = x.b.len

main() uses alloc:
 // Non-owning view self-rebinds
 s = "  hello  "
 s = s[1..]
 s = str.trim(s)
 assert(s == "hello")

 // Non-owning cursor self-rebind
 c = Cursor{text="abcd"}
 c = c.rest()
 assert(c.text == "bcd")

 // Pointer traversal self-rebind
 n2 = Node{val=20 next=none}
 n1 = Node{val=10 next=&n2}
 cur ?const *Node = &n1
 sum = 0
 while p = cur:
  sum += p.val
  cur = p.next
 assert(sum == 30)

 // Scalar self-rebind
 n = 41
 n = n + 1
 assert(n == 42)

 // Owning rebind with static and external views
 other = str.buf_from("external")
 a = S{b=str.buf_from("first") s="init"}
 a = S{b=str.buf_from("second") s="static"}
 assert(a.s == "static")
 a = S{b=str.buf_from("third") s=other.as_str()}
 assert(a.s == "external")

 // Self-move of owning local
 a = a
 assert(a.s == "external")

 // Rebind after explicit consume
 consume(a)
 a = S{b=str.buf_from("fourth") s="fresh"}
 assert(a.s == "fresh")

 // Owning and view tuple swaps
 x = S{b=str.buf_from("x") s="sx"}
 y = S{b=str.buf_from("y") s="sy"}
 x, y = (y, x)
 assert(x.s == "sy" && y.s == "sx")
 sa = "left"
 sb = "right"
 sa, sb = (sb, sa)
 assert(sa == "right" && sb == "left")

 // Unrelated intra-aggregate owner does not block clean rebind
 z = S{b=str.buf_from("zzzz") s=""}
 z.s = z.b.as_str()
 a.s = a.b.as_str()
 a = S{b=str.buf_from("clean") s="ok"}
 assert(a.s == "ok" && z.s == "zzzz")

 // Non-owning inline-array struct self-rebind
 t = InlineT{buf=[65, 66, 67, 68, 0, 0, 0, 0] s=""}
 t = InlineT{buf=[69, 70, 71, 72, 0, 0, 0, 0] s=t.buf[0..4] as str}
 assert(t.s.len == 4)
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

    with tempfile.TemporaryDirectory(prefix="qq-self-rebind-safety-") as tmp:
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
