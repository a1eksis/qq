#!/usr/bin/env python3
"""Verify non-place assignment rejection and const/packed cast place checks."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NON_PLACE_MSG = "cannot assign to non-place expression"
CONST_WRITE_MSG = "cannot mutate through 'const' pointer or immutable target"
CONST_ARR_MSG = "cannot coerce immutable 'const' array to mutable slice or 'bytes'"
CONST_METHOD_MSG = "cannot call mutating method 'mutate' on 'const' receiver"
PACKED_SLICE_MSG = "cannot slice unaligned packed struct field"
PACKED_RECV_MSG = "cannot call method on unaligned packed struct field"


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    msg_substr: str = ""
    old_passed: bool = False


CASES = (
    Case(
        "cast_const_ptr_set",
        "f(p const *uint):\n"
        "    (*p as uint) = 99\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_ptr_add",
        "f(p const *uint):\n"
        "    (*p as uint) += 5\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_ptr_max",
        "f(p const *uint):\n"
        "    (*p as uint) max= 10\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_ptr_qq",
        "f(p const *?uint):\n"
        "    (*p as ?uint) ??= 1\n"
        "main():\n"
        "    x ?uint = none\n"
        "    f(&x)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_ptr_inc",
        "f(p const *uint):\n"
        "    (*p as uint)++\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_ptr_dec",
        "f(p const *uint):\n"
        "    (*p as uint)--\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_str_index_set",
        "main():\n"
        "    s = \"hello\"\n"
        "    (s[0] as byte) = 65\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_slice_index_set",
        "f(s const []byte):\n"
        "    (s[0] as byte) = 65\n"
        "main():\n"
        "    a byte[2] = [1, 2]\n"
        "    f(a[..])\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_shared_as_ref_add",
        "import std/par\n"
        "main() uses alloc sync:\n"
        "    use sh = par.shared(1)\n"
        "    (*sh.as_ref() as uint) += 1\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "if_branch_const_deref_set",
        "f(p const *uint):\n"
        "    (if true: *p else: *p) = 77\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "match_branch_const_deref_set",
        "f(p const *uint):\n"
        "    (match 1 { 1 => *p, _ => *p }) = 99\n"
        "main():\n"
        "    x = 1\n"
        "    f(&x)\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_global_set",
        "const G = 5\n"
        "main():\n"
        "    (G as uint) = 99\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_literal_set",
        "main():\n"
        "    (1 as uint) = 99\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "binary_expr_set",
        "main():\n"
        "    x = 1\n"
        "    (x + 1) = 99\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "call_expr_set",
        "g() uint: 1\n"
        "main():\n"
        "    g() = 99\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_local_set",
        "main():\n"
        "    x = 1\n"
        "    (x as uint) = 99\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_local_inc",
        "main():\n"
        "    x = 1\n"
        "    (x as uint)++\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "binary_expr_inc",
        "main():\n"
        "    (1 + 2)++\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "rvalue_struct_field_set",
        "struct S: x uint\n"
        "mk() S: S{x = 1}\n"
        "main():\n"
        "    mk().x = 2\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "rvalue_array_index_set",
        "main():\n"
        "    [1, 2][0] = 3\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "checked_index_set",
        "main():\n"
        "    a uint[2] = [1, 2]\n"
        "    a?[0] = 3\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "discard_compound_add",
        "main():\n"
        "    _ += 1\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "enum_variant_set",
        "enum E: A, B\n"
        "main():\n"
        "    E.A = E.B\n",
        ("E114",),
        NON_PLACE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_method_mutate",
        "struct S: x uint\n"
        "S.mutate(): x = 9\n"
        "f(p const *S):\n"
        "    (*p as S).mutate()\n"
        "main():\n"
        "    s = S{x = 1}\n"
        "    f(&s)\n",
        ("E114",),
        CONST_METHOD_MSG,
        old_passed=False,
    ),
    Case(
        "use_const_receiver",
        "struct S: n uint\n"
        "S.mutate(): n++\n"
        "struct Box<T>: part T\n"
        "f<T>(use x const *Box<T>): part.mutate()\n"
        "run(x const *Box<S>): f<S>(x)\n",
        ("E114",),
        CONST_METHOD_MSG,
        old_passed=True,
    ),
    Case(
        "use_const_alias",
        "struct Row: data []uint\n"
        "struct Other: values []uint\n"
        "shadow(use _ *Row, use _ const *Row) []uint: data\n"
        "distinct(use _ const *Row, use _ *Other) []uint: data\n",
        ("E114", "E114"),
        "cannot copy mutable pointer or slice out of 'const' target",
        old_passed=True,
    ),
    Case(
        "use_const_anonymous_write",
        "struct Row: n uint\n"
        "struct Other: m uint\n"
        "f(use _ const *Row, use _ *Other): n+=1\n",
        ("E114",),
        CONST_WRITE_MSG,
    ),
    Case(
        "anonymous_use_alias_label",
        "struct Row: n uint\n"
        "struct Other: m uint\n"
        "update(x,y *uint): *x=*y\n"
        "f(use _ *Row, use _ *Other): update(&n,&n)\n",
        ("E132",),
        "cannot borrow '_' as mutable",
    ),
    Case(
        "use_mutable_alias",
        "struct Row: data []uint\n"
        "struct Other: values []uint\n"
        "shadow(use _ const *Row, use _ *Row) []uint: data\n"
        "distinct(use _ *Row, use _ const *Other) []uint: data\n",
    ),
    Case(
        "cast_const_field_set_with_mem",
        "struct S: x uint\n"
        "f(p const *S) uses mem:\n"
        "    (*p as S).x = 9\n"
        "main() uses mem:\n"
        "    s = S{x = 1}\n"
        "    f(&s)\n",
        ("E114",),
        CONST_WRITE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_const_array_coerce",
        "f(p const *byte[4]):\n"
        "    s bytes = (*p as byte[4])\n"
        "    s[0] = 9\n"
        "main():\n"
        "    a byte[4] = [1, 2, 3, 4]\n"
        "    f(&a)\n",
        ("E114",),
        CONST_ARR_MSG,
        old_passed=True,
    ),
    Case(
        "cast_packed_array_slice",
        "packed struct P: a byte, arr uint[2]\n"
        "f(p *P):\n"
        "    s = ((*p).arr as uint[2])[..]\n"
        "    _ = s\n"
        "main():\n"
        "    p = P{a = 1 arr = [1, 2]}\n"
        "    f(&p)\n",
        ("E116",),
        PACKED_SLICE_MSG,
        old_passed=True,
    ),
    Case(
        "cast_packed_field_method",
        "struct U: v uint\n"
        "U.get() uint: v\n"
        "packed struct P: a byte, u U\n"
        "f(p *P) uint: ((*p).u as U).get()\n"
        "main():\n"
        "    p = P{a = 1 u = U{v = 2}}\n"
        "    _ = f(&p)\n",
        ("E116",),
        PACKED_RECV_MSG,
        old_passed=True,
    ),
    Case(
        "valid_places_positive",
        "struct Box: val uint\n"
        "struct Row: part Box\n"
        "Box.mutate(): val++\n"
        "Box.read() uint: val\n"
        "struct Right: other Box\n"
        "update(use _ *Row, use _ const *Right): part.mutate()\n"
        "read(use _ const *Row, _ *Right) uint: part.read()+_.other.val\n"
        "id_ptr(p *uint) *uint: p\n"
        "id_slice(s []uint) []uint: s\n"
        "pick_ptr(p1 *uint, p2 *uint, take_first bool):\n"
        "    *(if take_first: p1 else: p2) = 11\n"
        "pick_box(b1 *Box, b2 *Box, take_first bool):\n"
        "    (if take_first: b1 else: b2).val = 22\n"
        "set_paren(p *uint):\n"
        "    (*p) = 33\n"
        "    (*p)++\n"
        "main():\n"
        "    x = 1\n"
        "    y = 2\n"
        "    row = Row{}\n"
        "    right = Right{Box{9}}\n"
        "    update(&row, &right)\n"
        "    assert(row.part.val == 1 && right.other.val == 9)\n"
        "    assert(read(&row, &right) == 10)\n"
        "    pick_ptr(&x, &y, true)\n"
        "    assert(x == 11 && y == 2)\n"
        "    b1 = Box{val = 1}\n"
        "    b2 = Box{val = 2}\n"
        "    pick_box(&b1, &b2, false)\n"
        "    assert(b1.val == 1 && b2.val == 22)\n"
        "    set_paren(&x)\n"
        "    assert(x == 34)\n"
        "    b1.val++\n"
        "    assert(b1.val == 2)\n"
        "    a uint[2] = [5, 6]\n"
        "    a[0] = 7\n"
        "    a[1]++\n"
        "    id_slice(a[..])[0] = 9\n"
        "    assert(a[0] == 9 && a[1] == 7)\n"
        "    *id_ptr(&y) = 44\n"
        "    assert(y == 44)\n"
        "    q = &(y as uint)\n"
        "    *q = 55\n"
        "    assert(y == 55)\n"
        "    _ = 123\n",
        (),
        "",
        old_passed=False,
    ),
)


def run_check(compiler: Path, std_dir: Path, path: Path) -> tuple[int, list[str], list[str]]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report = json.loads(res.stdout)
    errors = report.get("errors", [])
    codes = [diag["code"] for diag in errors]
    msgs = [diag.get("msg", "") for diag in errors]
    return res.returncode, codes, msgs


def verify_positive_runtime(
    compiler: Path, std_dir: Path, src: Path, work: Path, tag: str, run_interp: bool = True
) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    if run_interp:
        interp_res = subprocess.run(
            [str(compiler), "run", "-t", "interp", "--strict-borrows", str(src)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert interp_res.returncode == 0, (tag, "interp", interp_res.returncode, interp_res.stdout, interp_res.stderr)

    clang = shutil.which("clang")
    if not clang:
        return
    c_file = work / f"positive_{tag}.c"
    exe = work / f"positive_{tag}.asan"
    subprocess.run(
        [str(compiler), "build", "-t", "c11", str(src), "-o", str(c_file)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    subprocess.run(
        [
            clang,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            str(c_file),
            "-lm",
            "-lpthread",
            "-o",
            str(exe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    run_res = subprocess.run(
        [str(exe)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert run_res.returncode == 0, (tag, "asan", run_res.returncode, run_res.stdout, run_res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    parser.add_argument("--old-stage0", type=Path, default=None)
    parser.add_argument("--old-selfhost", type=Path, default=None)
    parser.add_argument("--old-std", type=Path, default=None)
    args = parser.parse_args()

    stage0 = args.stage0.resolve()
    selfhost = args.selfhost.resolve()
    std_dir = args.std.resolve()
    old_checked = 0

    with tempfile.TemporaryDirectory(prefix="qq-lvalue-const-assign-") as tmp:
        work = Path(tmp)
        positive_path: Path | None = None
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes, s0_msgs = run_check(stage0, std_dir, path)
            sh_rc, sh_codes, sh_msgs = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 and Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes, s0_msgs)} selfhost={(sh_rc, sh_codes, sh_msgs)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {(s0_codes, s0_msgs)}, want {case.codes}"
            )
            if case.codes:
                assert s0_rc != 0 and sh_rc != 0, f"Expected non-zero exit on {case.name}"
                if case.msg_substr:
                    assert any(case.msg_substr in m for m in s0_msgs), (case.name, "s0", s0_msgs)
                    assert any(case.msg_substr in m for m in sh_msgs), (case.name, "sh", sh_msgs)
            else:
                assert s0_rc == 0 and sh_rc == 0, f"Expected zero exit on {case.name}"
                positive_path = path

            if case.old_passed and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, old_s0_codes, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0 and not old_s0_codes, (
                    f"Expected old stage0 to accept {case.name}, got {(old_s0_rc, old_s0_codes)}"
                )
                old_checked += 1
            if case.old_passed and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, old_sh_codes, _ = run_check(args.old_selfhost.resolve(), old_std, path)
                assert old_sh_rc == 0 and not old_sh_codes, (
                    f"Expected old selfhost to accept {case.name}, got {(old_sh_rc, old_sh_codes)}"
                )
                old_checked += 1
            print(f"PASS {case.name}")

        assert positive_path is not None
        verify_positive_runtime(stage0, std_dir, positive_path, work, "s0", run_interp=False)
        verify_positive_runtime(selfhost, std_dir, positive_path, work, "sh", run_interp=True)
        print("PASS valid_places_runtime")

    print(json.dumps({"ok": True, "cases": len(CASES), "old_repros_verified": old_checked}))


if __name__ == "__main__":
    main()
