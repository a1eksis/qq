#!/usr/bin/env python3
"""Verify rejection of min= and max= compound assignments on pointer types."""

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
PTR_OP_MSG = "invalid compound assignment operator on pointer type"


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CASES = (
    Case(
        "local_ptr_min",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    p min= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "local_ptr_max",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    p max= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "local_ptr_minmax_repro",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    p min= &b[0]\n"
        "    p max= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116", "E116"),
        old_passed=True,
    ),
    Case(
        "const_ptr_min",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p const *int = &a[0]\n"
        "    p min= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "const_ptr_max",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p const *int = &a[0]\n"
        "    p max= &b[0]\n"
        "    b.close()\n"
        "    _ = *p\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "field_ptr_min",
        "import vec\n"
        "struct Holder:\n"
        "    p *int\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    h = Holder{p = &a[0]}\n"
        "    h.p min= &b[0]\n"
        "    b.close()\n"
        "    _ = *h.p\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "field_ptr_max",
        "import vec\n"
        "struct Holder:\n"
        "    p *int\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    h = Holder{p = &a[0]}\n"
        "    h.p max= &b[0]\n"
        "    b.close()\n"
        "    _ = *h.p\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "field_const_ptr_minmax",
        "import vec\n"
        "struct ConstHolder:\n"
        "    p const *int\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    h = ConstHolder{p = &a[0]}\n"
        "    h.p min= &b[0]\n"
        "    h.p max= &b[0]\n"
        "    b.close()\n"
        "    _ = *h.p\n"
        "    a.close()\n",
        ("E116", "E116"),
        old_passed=True,
    ),
    Case(
        "deref_ptr_min",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    pp = &p\n"
        "    *pp min= &b[0]\n"
        "    b.close()\n"
        "    _ = **pp\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "deref_ptr_max",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    p = &a[0]\n"
        "    pp = &p\n"
        "    *pp max= &b[0]\n"
        "    b.close()\n"
        "    _ = **pp\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "index_ptr_min",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    arr = [&a[0]]\n"
        "    arr[0] min= &b[0]\n"
        "    b.close()\n"
        "    _ = *arr[0]\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "index_ptr_max",
        "import vec\n"
        "main() uses alloc:\n"
        "    a = vec.new<int>()\n"
        "    a.push(1)\n"
        "    b = vec.new<int>()\n"
        "    b.push(2)\n"
        "    arr = [&a[0]]\n"
        "    arr[0] max= &b[0]\n"
        "    b.close()\n"
        "    _ = *arr[0]\n"
        "    a.close()\n",
        ("E116",),
        old_passed=True,
    ),
    Case(
        "numeric_minmax_positive",
        "struct Bounds:\n"
        "    lo int\n"
        "    hi uint\n"
        "    temp f64\n"
        "main():\n"
        "    si = -3 as int\n"
        "    si min= -10\n"
        "    si max= 4\n"
        "    assert(si == 4)\n"
        "    su = 5 as uint\n"
        "    su min= 2\n"
        "    su max= 9\n"
        "    assert(su == 9)\n"
        "    sf = 1.5\n"
        "    sf min= -0.25\n"
        "    sf max= 3.75\n"
        "    assert(sf == 3.75)\n"
        "    b = Bounds{lo = 10, hi = 1, temp = 2.0}\n"
        "    b.lo min= -5\n"
        "    b.hi max= 42\n"
        "    b.temp min= 0.5\n"
        "    b.temp max= 1.25\n"
        "    assert(b.lo == -5 && b.hi == 42 && b.temp == 1.25)\n"
        "    p = &si\n"
        "    *p min= -1\n"
        "    assert(si == -1)\n"
        "    vals = [10, 20]\n"
        "    vals[0] max= 30\n"
        "    vals[1] min= 15\n"
        "    assert(vals[0] == 30 && vals[1] == 15)\n",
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


def verify_positive_runtime(compiler: Path, std_dir: Path, src: Path, work: Path, tag: str) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    interp_res = subprocess.run(
        [str(compiler), "run", "-t", "interp", str(src)],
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

    with tempfile.TemporaryDirectory(prefix="qq-ptr-minmax-assign-") as tmp:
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
                assert all(msg == PTR_OP_MSG for msg in s0_msgs), (case.name, "s0", s0_msgs)
                assert all(msg == PTR_OP_MSG for msg in sh_msgs), (case.name, "sh", sh_msgs)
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
        verify_positive_runtime(stage0, std_dir, positive_path, work, "s0")
        verify_positive_runtime(selfhost, std_dir, positive_path, work, "sh")
        print("PASS numeric_minmax_runtime")

    print(json.dumps({"ok": True, "cases": len(CASES), "old_repros_verified": old_checked}))


if __name__ == "__main__":
    main()
