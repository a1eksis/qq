#!/usr/bin/env python3
"""Verify rejection of coalescing assignment '??=' on non-optional targets."""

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
QQ_ASSIGN_MSG = "coalescing assignment '??=' requires an optional target"


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CASES = (
    Case(
        "local_int",
        "main():\n"
        "    x = 7\n"
        "    x ??= 99\n"
        "    assert(x == 7)\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "local_str",
        "main():\n"
        "    s = \"hi\"\n"
        "    s ??= \"bye\"\n"
        "    assert(s == \"hi\")\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "local_ptr",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    p ??= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116", "E130"),
        old_passed=True,
    ),
    Case(
        "local_const_ptr",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p const *int = &a[0]\n"
        "    p ??= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116", "E130"),
        old_passed=True,
    ),
    Case(
        "struct_field_int",
        "struct Pair:\n"
        "    x int\n"
        "    canary int\n"
        "main():\n"
        "    s = Pair{x = 7, canary = 0}\n"
        "    s.x ??= 99\n"
        "    assert(s.x == 7 && s.canary == 0)\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "struct_field_ptr",
        "import vec\n"
        "struct Holder:\n"
        "    p *int\n"
        "    pad int\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(11)\n"
        "    b = vec.new<int>()\n"
        "    b.push(22)\n"
        "    h = Holder{p = &a[0], pad = 0}\n"
        "    h.p ??= &b[0]\n"
        "    b.close()\n"
        "    _ = *h.p\n"
        "    a.close()\n",
        ("E116", "E130"),
        old_passed=True,
    ),
    Case(
        "deref_ptr",
        "main():\n"
        "    x = 7\n"
        "    p = &x\n"
        "    *p ??= 99\n"
        "    assert(x == 7)\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "deref_ptr_ptr",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    pp = &p\n"
        "    *pp ??= &b[0]\n"
        "    b.close()\n"
        "    _ = **pp\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "array_elem",
        "main():\n"
        "    arr = [7, 8]\n"
        "    arr[0] ??= 99\n"
        "    assert(arr[0] == 7 && arr[1] == 8)\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "vec_elem",
        "import vec\n"
        "main() uses alloc:\n"
        "    v = vec.new<int>()\n"
        "    v.push(7)\n"
        "    v[0] ??= 99\n"
        "    v.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "generic_nonopt_inst",
        "fill<T>(x T, v T) T:\n"
        "    x ??= v\n"
        "    x\n"
        "main():\n"
        "    assert(fill<int>(7, 99) == 7)\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "optional_targets_positive",
        "import vec\n"
        "struct Boxed:\n"
        "    opt_field ?int\n"
        "fill_opt<T>(x ?T, v T) ?T:\n"
        "    x ??= v\n"
        "    x\n"
        "set_slice(q []?int):\n"
        "    q[0] ??= 31\n"
        "    q[0] ??= 44\n"
        "main() uses alloc:\n"
        "    oi ?int = none\n"
        "    oi ??= 42\n"
        "    oi ??= 99\n"
        "    assert((oi ?? 0) == 42)\n"
        "    a int = 10\n"
        "    b int = 20\n"
        "    op ?*int = none\n"
        "    op ??= &a\n"
        "    op ??= &b\n"
        "    if p = op: assert(*p == 10)\n"
        "    else: assert(false)\n"
        "    oo ? ?int = none\n"
        "    oo ??= 5\n"
        "    if inner = oo: assert((inner ?? 0) == 5)\n"
        "    else: assert(false)\n"
        "    bx = Boxed{opt_field = none}\n"
        "    bx.opt_field ??= 17\n"
        "    bx.opt_field ??= 23\n"
        "    assert((bx.opt_field ?? 0) == 17)\n"
        "    v = vec.new<?int>()\n"
        "    v.push(none)\n"
        "    v[0] ??= 88\n"
        "    v[0] ??= 77\n"
        "    assert((v[0] ?? 0) == 88)\n"
        "    v.push(none)\n"
        "    set_slice(v[1..2])\n"
        "    assert((v[1] ?? 0) == 31)\n"
        "    v.close()\n"
        "    p_oi = &oi\n"
        "    *p_oi = none\n"
        "    *p_oi ??= 64\n"
        "    assert((oi ?? 0) == 64)\n"
        "    g = fill_opt<int>(none, 123)\n"
        "    assert((g ?? 0) == 123)\n"
        "    g2 = fill_opt<int>(55, 123)\n"
        "    assert((g2 ?? 0) == 55)\n",
        (),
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


def verify_positive_runtime(compiler: Path, std_dir: Path, src: Path, work: Path, *, selfhost: bool) -> None:
    # Strict borrowing and direct targets would delegate back to Selfhost in Stage 0.
    tag = "sh" if selfhost else "s0"
    flags = ["--strict-borrows"] if selfhost else []
    target = "x86_64-linux" if selfhost else "native"
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    interp_res = subprocess.run(
        [str(compiler), "run", "-t", "interp", *flags, str(src)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert interp_res.returncode == 0, (tag, "interp", interp_res.returncode, interp_res.stdout, interp_res.stderr)

    binary = work / f"positive_{tag}"
    subprocess.run(
        [str(compiler), "build", "-t", target, "--release", str(src), "-o", str(binary)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    result = subprocess.run(
        [str(binary)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, (tag, target, result.returncode, result.stdout, result.stderr)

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
        env=dict(os.environ, ASAN_OPTIONS="detect_leaks=1"),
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
    if stage0.samefile(selfhost):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    std_dir = args.std.resolve()
    old_checked = 0

    with tempfile.TemporaryDirectory(prefix="qq-nonopt-coalesce-assign-") as tmp:
        work = Path(tmp)
        positive_path: Path | None = None
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes, s0_msgs = run_check(stage0, std_dir, path)
            sh_rc, sh_codes, sh_msgs = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 and Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes)} selfhost={(sh_rc, sh_codes)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {s0_codes}, want {case.codes}"
            )
            if case.codes:
                assert s0_rc != 0 and sh_rc != 0, f"Expected non-zero exit on {case.name}"
                assert QQ_ASSIGN_MSG in s0_msgs, (case.name, "s0", s0_msgs)
                assert QQ_ASSIGN_MSG in sh_msgs, (case.name, "sh", sh_msgs)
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
        verify_positive_runtime(stage0, std_dir, positive_path, work, selfhost=False)
        verify_positive_runtime(selfhost, std_dir, positive_path, work, selfhost=True)
        print("PASS optional_targets_runtime")

    print(json.dumps({"ok": True, "cases": len(CASES), "old_repros_verified": old_checked}))


if __name__ == "__main__":
    main()
