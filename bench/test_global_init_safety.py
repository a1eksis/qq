#!/usr/bin/env python3
"""Verify legacy global initializer escape analysis parity and runtime safety."""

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
RESOURCE = "struct R: x uint\nR.close(): _ = x\n"


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CASES = (
    Case(
        "if_local_addr",
        "struct Box: n uint\n"
        "mut G ?const *Box = if true { b = Box{n=42}; &b } else { none }\n"
        "main() uses state: _ = G\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "if_local_holder",
        "struct Box: n uint\n"
        "struct Holder: p const *Box\n"
        "mut G ?Holder = if true { b = Box{n=42}; Holder{p=&b} } else { none }\n"
        "main() uses state: _ = G\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "if_local_slice",
        "mut G const []byte = if true { a byte[64]; a[..] } else { [] }\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "empty_slice_lit",
        "mut G const []byte = []\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "nonempty_slice_lit",
        "mut G const []byte = [65, 66, 67, 68]\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "optional_slice_lit",
        "mut G ?const []uint = [1, 2]\n"
        "main() uses state: _ = G\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "temp_array_slice",
        "mk_arr() byte[4]: [1, 2, 3, 4]\n"
        "mut G const []byte = mk_arr()\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "temp_buf_view",
        "import str\n"
        "mk_buf() str.Buf: str.buf_new()\n"
        "mut G str = mk_buf()\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "temp_vec_view",
        "import vec\n"
        "mk_vec() Vec<uint>: vec.new<uint>()\n"
        "mut G const []uint = mk_vec()\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "match_local_addr",
        "struct Box: n uint\n"
        "mut G ?const *Box = match 1 { 1: { b = Box{n=7}; &b } _: none }\n"
        "main() uses state: _ = G\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "match_local_slice",
        "mut G const []byte = match 1 { 1: { a byte[8]; a[..] } _: [] }\n"
        "main() uses state: _ = G.len\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "escaping_closure_capture",
        "mut G Fn() uint = if true { x = 1; || x } else { || 0 }\n"
        "main() uses state: _ = G()\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "intra_self_borrow",
        "struct Box: n uint\n"
        "struct Pair: b Box, p ?const *Box\n"
        "mut G Pair = if true { pr = Pair{b=Box{n=1} p=none}; pr.p = &pr.b; pr } else { Pair{b=Box{n=0} p=none} }\n"
        "main() uses state: _ = G.b.n\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "trust_local_addr",
        "mut G ?const *uint = trust { x = 9; &x }\n"
        "main() uses state: _ = G\n",
        ("E122",),
        old_passed=True,
    ),
    Case(
        "use_local_addr",
        "struct Box: n uint\n"
        "Box.close(): _ = n\n"
        "mut G ?const *Box = if true { use b = Box{n=42}; &b } else { none }\n"
        "main() uses state: _ = G\n",
        ("E122", "E130"),
        old_passed=False,
    ),
    Case(
        "closed_local_read",
        RESOURCE + "mut G = if true { r = R{1}; r.close(); r.x } else { 0 }\n"
        "main() uses state: _ = G\n",
        ("E123",),
        old_passed=False,
    ),
    Case(
        "ok_inline_array",
        "mut G byte[4] = [65, 66, 67, 68]\n"
        "main() uses state: assert(G[0] == 65 && G[3] == 68)\n",
    ),
    Case(
        "ok_const_array_slice",
        "const ARR byte[4] = [65, 66, 67, 68]\n"
        "mut G const []byte = ARR[..]\n"
        "main() uses state: assert(G.len == 4 && G[1] == 66)\n",
    ),
    Case(
        "ok_static_str",
        'mut G str = "hello"\n'
        'main() uses state: assert(G == "hello")\n',
    ),
    Case(
        "ok_trust_null_ptr",
        "mut G const *uint = trust { 0 as const *uint }\n"
        "main() uses state: _ = G\n",
    ),
    Case(
        "ok_owned_buf_and_vec",
        "import str\n"
        "import vec\n"
        "mut B = str.buf_new()\n"
        "mut V = vec.new<uint>()\n"
        "main() uses state: assert(B.len == 0 && V.len == 0)\n",
    ),
    Case(
        "ok_internal_local_borrow",
        "mut G uint = if true { a byte[4] = [1, 2, 3, 4]; p = &a[2]; *p as uint } else { 0 }\n"
        "main() uses state: assert(G == 3)\n",
    ),
    Case(
        "ok_copied_local_array",
        "mut G uint[2] = if true { a uint[2] = [10, 20]; a } else { [30, 40] }\n"
        "main() uses state: assert(G[0] == 10 && G[1] == 20)\n",
    ),
    Case(
        "ok_invoked_capture",
        "mut G = if true { x = 41; c = || x + 1; c() } else { 0 }\n"
        "main() uses state: assert(G == 42)\n",
    ),
)

GOOD_COMBINED = """import str
import vec
const ARR byte[4] = [65, 66, 67, 68]
mut G_ARR byte[4] = [1, 2, 3, 4]
mut G_SLICE const []byte = ARR[..]
mut G_STR str = "hello"
mut G_PTR const *uint = trust { 0 as const *uint }
mut G_BUF = str.buf_new()
mut G_VEC = vec.new<uint>()
mut G_SCALAR uint = if true { a byte[4] = [10, 20, 30, 40]; p = &a[2]; *p as uint } else { 0 }
mut G_COPIED uint[2] = if true { a uint[2] = [7, 8]; a } else { [0, 0] }
mut G_CAP uint = if true { x = 41; c = || x + 1; c() } else { 0 }

main() uses state:
 assert(G_ARR[0] == 1 && G_ARR[3] == 4)
 assert(G_SLICE.len == 4 && G_SLICE[2] == 67)
 assert(G_STR == "hello")
 _ = G_PTR
 assert(G_BUF.len == 0 && G_VEC.len == 0)
 assert(G_SCALAR == 30)
 assert(G_COPIED[0] == 7 && G_COPIED[1] == 8)
 assert(G_CAP == 42)
"""


def run_check(binary: Path, std_dir: Path, path: Path) -> tuple[int, tuple[str, ...]]:
    proc = subprocess.run(
        [str(binary), "check", "--json", str(path)],
        env=dict(os.environ, QQ_STD=str(std_dir)),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode in (0, 1), (binary, proc.returncode, proc.stderr)
    data = json.loads(proc.stdout)
    assert data["ok"] == (proc.returncode == 0), (binary, data)
    codes = tuple(
        sorted(
            row.get("code", "")
            for row in data.get("errors", ())
            if row.get("level", "error") == "error"
        )
    )
    return proc.returncode, codes


def verify_runtime_sanitizers(binary: Path, std_dir: Path, work: Path) -> None:
    clang = shutil.which("clang")
    assert clang is not None, "clang is required for ASan+UBSan verification"
    src = work / "good_runtime.qq"
    c_file = work / "good_runtime.c"
    exe = work / "good_runtime_asan"
    src.write_text(GOOD_COMBINED, encoding="utf-8")
    env = dict(os.environ, QQ_STD=str(std_dir))
    subprocess.run(
        [str(binary), "build", "-t", "c11", "-o", str(c_file), str(src)],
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
            "-o",
            str(exe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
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
        timeout=30,
    )
    assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)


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

    with tempfile.TemporaryDirectory(prefix="qq-global-init-safety-") as tmp:
        work = Path(tmp)
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes = run_check(stage0, std_dir, path)
            sh_rc, sh_codes = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 / Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes)} selfhost={(sh_rc, sh_codes)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {s0_codes}, want {case.codes}"
            )
            if case.old_passed and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0, f"Expected old stage0 to accept {case.name}"
            if case.old_passed and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, _ = run_check(args.old_selfhost.resolve(), old_std, path)
                assert old_sh_rc == 0, f"Expected old selfhost to accept {case.name}"
            print(f"PASS {case.name}")

        verify_runtime_sanitizers(selfhost, std_dir, work)
        print("PASS runtime_asan_ubsan_lsan")

    print(json.dumps({"ok": True, "cases": len(CASES), "runtime_sanitizers": True}))


if __name__ == "__main__":
    main()
