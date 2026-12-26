#!/usr/bin/env python3
"""Regression suite for projected dereference stack-origin escape checks across Stage 0, Selfhost, and SCFG cutover."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STD_DIR = ROOT / "std"
STAGE0 = ROOT / "target" / "release" / "qqc"
SELFHOST = ROOT / "bin" / "qq"
CLANG = shutil.which("clang") or "/usr/bin/clang"
DIAG_RE = re.compile(r"\b(E\d{3})\b")


# (name, expected, allow_extra, source)
# expected is "pass" or "err:E122" (with optional extra allowed codes on type/escape hybrids)
CASES: list[tuple[str, str, tuple[str, ...], str]] = [
    ("01_deref_addrof_struct_arr_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).arr[..]

main() int:
 sl = leak()
 if sl[0] == 1 && sl[15] == 16: 0 else: 1
"""),
    ("02_deref_addrof_struct_arr_coerce", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).arr

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("03_deref_addrof_struct_arr_ptr", "err:E122", (), """struct Box: arr byte[16]

leak() *byte uses mem:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).arr.ptr

main() int uses mem:
 p = leak()
 if *p == 1: 0 else: 1
"""),
    ("04_ctrl_direct_struct_arr_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 s.arr[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("05_deref_addrof_struct_arr_subslice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).arr[0..4]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("06_deref_addrof_struct_arr_out_param", "err:E122", (), """struct Box: arr byte[16]
struct Out: sl []byte

stash(o *Out):
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 o.sl = (*(&s)).arr[..]

main() int:
 o = Out{sl = []}
 stash(&o)
 if o.sl[0] == 1: 0 else: 1
"""),
    ("07_ptr_local_deref_struct_arr_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 p = &s
 (*p).arr[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("08_ptr_local_autoderef_struct_arr_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 p = &s
 p.arr[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("09_with_value_copy_deref_arr_slice", "err:E122", (), """struct Leaf: arr byte[16]
struct Wrap: leaf Leaf

leak(p const *Wrap) const []byte:
 with *p
 (*(&leaf)).arr[..]

main() int:
 w = Wrap{leaf = Leaf{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}
 sl = leak(&w)
 if sl[0] == 1: 0 else: 1
"""),
    ("10_with_value_copy_deref_bare_arr", "err:E122", (), """struct Leaf: arr byte[16]

leak(p const *Leaf) const []byte:
 with *p
 (*(&arr))[..]

main() int:
 l = Leaf{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 sl = leak(&l)
 if sl[0] == 1: 0 else: 1
"""),
    ("11_double_deref_ptr_struct_arr_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 p = &s
 (**(&p)).arr[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("12_nested_struct_deref_arr_slice", "err:E122", (), """struct Inner: arr byte[16]
struct Outer: inner Inner

leak1() []byte:
 o = Outer{inner = Inner{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}
 (*(&o)).inner.arr[..]

main() int:
 sl = leak1()
 if sl[0] == 1: 0 else: 1
"""),
    ("13_nested_struct_inner_deref_arr_slice", "err:E122", (), """struct Inner: arr byte[16]
struct Outer: inner Inner

leak2() []byte:
 o = Outer{inner = Inner{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}
 (*(&o.inner)).arr[..]

main() int:
 sl = leak2()
 if sl[0] == 1: 0 else: 1
"""),
    ("14_tuple_deref_arr_slice", "err:E122", (), """leak() []byte:
 arr byte[16] = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
 t = (arr, 42)
 (*(&t)).0[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("15_enum_match_deref_arr_slice", "err:E122", (), """struct Box: arr byte[16]
enum E: A(Box), B

leak() []byte:
 e = E.A(Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]})
 match e {
  .A(b): (*(&b)).arr[..]
  .B: []
 }

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("16_addrof_local_arr_slice", "err:E105", ("E116", "E122"), """leak() []byte:
 arr byte[16] = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
 (&arr)[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("17_deref_addrof_local_arr_slice", "err:E122", (), """leak() []byte:
 arr byte[16] = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
 (*(&arr))[..]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("18_deref_addrof_struct_array_elem_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 boxes Box[2]
 boxes[0].arr[0] = 7
 (*(&boxes))[0].arr[..]

main() int:
 sl = leak()
 if sl[0] == 7: 0 else: 1
"""),
    ("19_addrof_deref_addrof_struct_field", "err:E122", (), """struct Pair: x int, y int

leak() *int:
 s = Pair{x = 123, y = 456}
 &(*(&s)).x

main() int:
 p = leak()
 if *p == 123: 0 else: 1
"""),
    ("20_deref_addrof_struct_method_view", "err:E122", (), """struct Box: arr byte[16]
Box.view() []byte: arr[..]

leak() []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).view()

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("21_ctrl_param_ptr_deref_arr_slice_ok", "pass", (), """struct Box: arr byte[16]

borrow(p *Box) []byte:
 (*p).arr[..]

main() int:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 sl = borrow(&s)
 if sl[0] == 1 && sl[15] == 16: 0 else: 1
"""),
    ("22_ctrl_deref_addrof_struct_arr_byval_ok", "pass", (), """struct Box: arr byte[16]

copy_arr() byte[16]:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).arr

main() int:
 a = copy_arr()
 if a[0] == 1 && a[15] == 16: 0 else: 1
"""),
    ("23_deref_nested_struct_arr_subslice", "err:E122", (), """struct Inner: arr byte[16]
struct Outer: inner Inner

leak() []byte:
 o = Outer{inner = Inner{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}
 (*(&o)).inner.arr[0..2]

main() int:
 sl = leak()
 if sl[0] == 1: 0 else: 1
"""),
    ("24_deref_struct_arr_in_struct_lit", "err:E122", (), """struct Box: arr byte[16]
struct Wrap: sl []byte

leak() Wrap:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 Wrap{sl = (*(&s)).arr}

main() int:
 w = leak()
 if w.sl[0] == 1: 0 else: 1
"""),
    ("25_deref_struct_arr_in_if_branch", "err:E122", (), """struct Box: arr byte[16]

leak(c bool) []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 if c: (*(&s)).arr[..] else: []

main() int:
 sl = leak(true)
 if sl[0] == 1: 0 else: 1
"""),
    ("26_deref_struct_arr_in_coalesce", "err:E122", (), """struct Box: arr byte[16]

leak(opt ?[]byte) []byte:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 opt ?? (*(&s)).arr[..]

main() int:
 sl = leak(none)
 if sl[0] == 1: 0 else: 1
"""),
    ("27_deref_2d_struct_array_elem_slice", "err:E122", (), """struct Box: arr byte[16]

leak() []byte:
 grid Box[2][2]
 grid[0][1].arr[0] = 7
 (*(&grid))[0][1].arr[..]

main() int:
 sl = leak()
 if sl[0] == 7: 0 else: 1
"""),
    ("28_deref_2d_byte_array_elem_slice", "err:E122", (), """leak() []byte:
 grid byte[2][4]
 (*(&grid))[0][..]

main() int:
 sl = leak()
 if sl.len == 2: 0 else: 1
"""),
    ("29_ctrl_deref_nested_arr_byval_ok", "pass", (), """struct Inner: arr byte[16]
struct Outer: inner Inner

copy_arr() byte[16]:
 o = Outer{inner = Inner{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}
 (*(&o)).inner.arr

main() int:
 a = copy_arr()
 if a[0] == 1 && a[15] == 16: 0 else: 1
"""),
    ("30_ctrl_deref_struct_scalar_byval_ok", "pass", (), """struct Box: x int, arr byte[16]

read_x() int:
 s = Box{x = 42, arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 (*(&s)).x

main() int:
 if read_x() == 42: 0 else: 1
"""),
    ("31_ctrl_deref_struct_byval_ok", "pass", (), """struct Inner: arr byte[16]
struct Outer: inner Inner

copy_inner() Inner:
 o = Outer{inner = Inner{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}
 (*(&o)).inner

main() int:
 x = copy_inner()
 if x.arr[0] == 1 && x.arr[15] == 16: 0 else: 1
"""),
    ("32_ctrl_deref_array_elem_struct_arr_byval_ok", "pass", (), """struct Box: arr byte[16]

copy_elem_arr() byte[16]:
 boxes Box[2]
 boxes[0].arr[0] = 7
 (*(&boxes))[0].arr

main() int:
 a = copy_elem_arr()
 if a[0] == 7: 0 else: 1
"""),
    ("33_ctrl_deref_2d_array_elem_byval_ok", "pass", (), """copy_row() byte[2]:
 grid byte[2][4]
 grid[0][0] = 9
 grid[0][1] = 3
 (*(&grid))[0]

main() int:
 r = copy_row()
 if r[0] == 9 && r[1] == 3: 0 else: 1
"""),
    ("34_ctrl_deref_struct_arr_byval_in_lit_ok", "pass", (), """struct Box: arr byte[16]

copy_box() Box:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 Box{arr = (*(&s)).arr}

main() int:
 b = copy_box()
 if b.arr[0] == 1 && b.arr[15] == 16: 0 else: 1
"""),
    ("35_ctrl_param_ptr_copy_deref_arr_slice_ok", "pass", (), """struct Box: arr byte[16]

borrow(p *Box) []byte:
 q = p
 (*q).arr[..]

main() int:
 s = Box{arr = [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}
 sl = borrow(&s)
 if sl[0] == 1 && sl[15] == 16: 0 else: 1
"""),
    ("36_ctrl_deref_local_struct_caller_str_ok", "pass", (), """struct Row: text str

read_text(s str) str:
 row = Row{text = s}
 p = &row
 (*p).text

main() int:
 out = read_text("ok")
 if out == "ok": 0 else: 1
"""),
    ("37_ctrl_deref_addrof_local_struct_caller_str_ok", "pass", (), """struct Row: text str

read_text(s str) str:
 row = Row{text = s}
 (*(&row)).text

main() int:
 out = read_text("ok")
 if out == "ok": 0 else: 1
"""),
    ("38_ctrl_deref_local_struct_pair_caller_str_ok", "pass", (), """struct Row: a str, b str

read_b(x str, y str) str:
 row = Row{a = x, b = y}
 p = &row
 (*p).b

main() int:
 out = read_b("hi", "ok")
 if out == "ok": 0 else: 1
"""),
    ("39_deref_local_struct_local_str_reject", "err:E122", (), """struct Row: text str

leak() str:
 arr byte[4] = [65, 66, 67, 68]
 row = Row{text = arr[..] as str}
 p = &row
 (*p).text

main() int:
 s = leak()
 if s.len == 4: 0 else: 1
"""),
    ("40_deref_local_struct_local_ptr_reject", "err:E122", (), """struct Holder: p *int

leak() *int:
 x int = 7
 h = Holder{p = &x}
 r = &h
 (*r).p

main() int:
 q = leak()
 if *q == 7: 0 else: 1
"""),
    ("41_ctrl_temp_owner_projected_field_index_ok", "pass", (), """import vec

struct Wrap: v vec.Vec<int>
Wrap.close() uses alloc: v.close()

make_wrap() Wrap uses alloc:
 v = vec.new<int>()
 v.push(42)
 Wrap{v = v}

peek() int uses alloc:
 w = make_wrap()
 w.v[0]

main() int uses alloc:
 if peek() == 42: 0 else: 1
"""),
    ("42_ctrl_deref_local_str_slot_copy_ok", "pass", (), """read_str(s str) str:
 t = s
 p = &t
 *p

main() int:
 out = read_str("ok")
 if out == "ok": 0 else: 1
"""),
]


def run_check(binary: Path, qq_path: Path, flags: list[str], env: dict[str, str]) -> tuple[int, list[str], str]:
    cp = subprocess.run([str(binary), "check", "--json", *flags, str(qq_path)], env=env, capture_output=True, text=True, timeout=20)
    codes: list[str] = []
    try:
        data = json.loads(cp.stdout)
        codes = sorted({e.get("code", "") for e in data.get("errors", []) if e.get("code")})
    except Exception:
        codes = sorted(set(DIAG_RE.findall(cp.stdout + "\n" + cp.stderr)))
    return cp.returncode, codes, (cp.stdout + "\n" + cp.stderr).strip()


def run_positive_runtime(selfhost: Path, qq_path: Path, env: dict[str, str]) -> list[str]:
    errs: list[str] = []
    pi = subprocess.run([str(selfhost), "run", "-t", "interp", "--strict-borrows", str(qq_path)], env=env, capture_output=True, text=True, timeout=20)
    if pi.returncode != 0:
        errs.append(f"interp --strict-borrows rc={pi.returncode}: {(pi.stdout + pi.stderr).strip()[:200]}")

    with tempfile.TemporaryDirectory(prefix="deref_asan_") as td:
        c_path = Path(td) / "prog.c"
        b_path = Path(td) / "prog"
        pc = subprocess.run([str(selfhost), "build", "-t", "c11", "-o", str(c_path), str(qq_path)], env=env, capture_output=True, text=True, timeout=20)
        if pc.returncode != 0 or not c_path.exists():
            errs.append(f"c11 build failed rc={pc.returncode}: {(pc.stdout + pc.stderr).strip()[:200]}")
            return errs
        pcc = subprocess.run(
            [CLANG, "-std=c11", "-O0", "-gline-tables-only", "-fno-omit-frame-pointer",
             "-fno-strict-aliasing", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             str(c_path), "-o", str(b_path), "-lm"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        if pcc.returncode != 0:
            errs.append(f"clang ASan compile failed: {pcc.stderr.strip()[:200]}")
            return errs
        aenv = dict(env)
        aenv["ASAN_OPTIONS"] = "detect_leaks=1:detect_stack_use_after_return=1:abort_on_error=1"
        aenv["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        pr = subprocess.run([str(b_path)], env=aenv, capture_output=True, text=True, timeout=20)
        if pr.returncode != 0:
            errs.append(f"ASan/UBSan/LSan failed rc={pr.returncode}: {(pr.stdout + pr.stderr).strip()[:200]}")
    return errs


def verify_mode(label: str, binary: Path, flags: list[str], name: str, expected: str, allow_extra: tuple[str, ...], qq_path: Path, env: dict[str, str]) -> str | None:
    rc, codes, out = run_check(binary, qq_path, flags, env)
    if expected == "pass":
        if rc != 0:
            return f"{name} [{label}]: expected PASS, got rc={rc} codes={codes} ({out[:160]})"
        return None
    want = expected.split(":", 1)[1]
    extra = [c for c in codes if c != want and c not in allow_extra]
    if rc <= 0 or want not in codes or extra:
        return f"{name} [{label}]: expected {want}, got rc={rc} codes={codes}"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage0", type=Path, default=STAGE0)
    ap.add_argument("--selfhost", type=Path, default=SELFHOST)
    ap.add_argument("--no-runtime", action="store_true")
    args = ap.parse_args()

    env = dict(os.environ)
    env["QQ_STD"] = str(STD_DIR)

    failures: list[str] = []
    pos_count = 0
    neg_count = 0

    with tempfile.TemporaryDirectory(prefix="deref_stack_escape_") as td:
        tdir = Path(td)
        for name, expected, allow_extra, src in CASES:
            qq_path = tdir / f"{name}.qq"
            qq_path.write_text(src, encoding="utf-8")
            if expected == "pass":
                pos_count += 1
            else:
                neg_count += 1

            for label, binary, flags in (
                ("stage0", args.stage0, []),
                ("selfhost", args.selfhost, []),
                ("stage0-cutover", args.stage0, ["--safety-cfg-cutover"]),
                ("selfhost-cutover", args.selfhost, ["--safety-cfg-cutover"]),
            ):
                err = verify_mode(label, binary, flags, name, expected, allow_extra, qq_path, env)
                if err:
                    failures.append(err)

            if expected == "pass" and not args.no_runtime:
                for rerr in run_positive_runtime(args.selfhost, qq_path, env):
                    failures.append(f"{name} [runtime]: {rerr}")

    if failures:
        print(f"FAIL ({len(failures)} failures across {len(CASES)} cases: {neg_count} negative, {pos_count} positive):")
        for f in failures:
            print("  -", f)
        return 1

    print(f"PASS: {len(CASES)}/{len(CASES)} projected deref stack-escape cases verified ({neg_count} negative, {pos_count} positive) across Stage 0, Selfhost, SCFG cutover, interp --strict-borrows, and Clang ASan/UBSan/LSan.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
