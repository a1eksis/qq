#!/usr/bin/env python3
"""Dynamic ASan + UBSan C11 Sanitizer Gate for `qq` (`bench/torture_sanitizers.py`).

Compiles and executes `qq` programs emitted via BOTH Selfhost (`./bin/qq`) and
Stage 0 (`./target/release/qqc`) C11 backends under strict AddressSanitizer and
UndefinedBehaviorSanitizer:

  clang -std=c11 -O1 -g -fno-omit-frame-pointer -fno-strict-aliasing \
        -ffp-contract=off -fsanitize=address,undefined -fno-sanitize-recover=all \
        <src.c> -lm -lpthread -o <bin>

Runtime sanitizer environment:
  ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:
               check_initialization_order=1:strict_init_order=1:abort_on_error=1
  UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1

Suites covered:
  1. stdlib   — All adversarial stdlib torture cases imported from `bench/torture_stdlib.py`
  2. examples — Runnable examples, the mix kernel and inline tests in examples/ and tests/qq/
  3. tests    — All `std/*.qq` inline `test "..."` harnesses
  4. oracle   — Stratified sample of accepted `bench/safety_oracle.py` programs across Waves 1-4

Usage:
  QQ_STD=std python3 bench/torture_sanitizers.py [--qq ./bin/qq] [--qqc ./target/release/qqc] \
      [--suite all|stdlib|examples|oracle|tests] [--oracle-seeds 60] [--strict-warnings]
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = Path(__file__).resolve().parent
STD_DIR = ROOT / "std"

sys.path.insert(0, str(BENCH_DIR))
import safety_oracle  # type: ignore
import torture_stdlib  # type: ignore

CLANG_BIN = shutil.which("clang") or "/usr/bin/clang"

CLANG_SAN_FLAGS = [
    "-std=c11",
    "-O1",
    "-g",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
]

ASAN_OPTIONS = (
    "detect_stack_use_after_return=1:"
    "strict_string_checks=1:"
    "check_initialization_order=1:"
    "strict_init_order=1:"
    "abort_on_error=1"
)
UBSAN_OPTIONS = "print_stacktrace=1:halt_on_error=1"

# Deterministic runnable examples with `main()` (excluding bare-metal kernels & browser-only `-t web`)
RUNNABLE_MAIN_EXAMPLES = [
    "examples/hello.qq",
    "bench/kernels/mix.qq",
    "examples/contracts.qq",
    "examples/frames.qq",
    "examples/kv_demo.qq",
    "examples/ledger.qq",
    "examples/logging.qq",
    "examples/serde_demo.qq",
    "examples/ui_demo.qq",
    "examples/metal_ui.qq",
    "examples/window_ui.qq",
    "examples/multi/main.qq",
]

# Examples excluded from host C11 inline-test runs (bare-metal or browser WASM only)
EXCLUDED_TEST_EXAMPLES = {
    "examples/kernel_a64.qq",
    "examples/kernel_rv32.qq",
    "examples/kernel_rv64.qq",
    "examples/web_counter.qq",
    "examples/web_ui.qq",
    "examples/multi/math.qq",
}

TEST_SUMMARY_RE = re.compile(r"(\d+)\s+tests,\s+(\d+)\s+passed,\s+(\d+)\s+failed")
_PRINT_LOCK = threading.Lock()


def _parse_filters(raw: Sequence[str]) -> List[str]:
    return [tok.strip() for item in raw for tok in item.split(",") if tok.strip()]


def _matches_filter(name: str, filters: Sequence[str]) -> bool:
    return not filters or any(f in name for f in filters)


def _uses_fixed_tmp(path: Path) -> bool:
    try:
        return '"/tmp/' in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def _run_parallel(
    tasks: Sequence[Callable[[], RunResult]],
    jobs: int,
    verbose: bool,
    fmt_line: Callable[[RunResult], str],
) -> List[RunResult]:
    def emit(res: RunResult) -> None:
        if verbose or res.status != "PASS":
            with _PRINT_LOCK:
                print(fmt_line(res), flush=True)

    if jobs <= 1 or len(tasks) <= 1:
        out: List[RunResult] = []
        for fn in tasks:
            res = fn()
            out.append(res)
            emit(res)
        return out

    results: List[Optional[RunResult]] = [None] * len(tasks)
    with ThreadPoolExecutor(max_workers=min(jobs, len(tasks))) as pool:
        futs = {pool.submit(fn): idx for idx, fn in enumerate(tasks)}
        for fut in as_completed(futs):
            idx = futs[fut]
            res = fut.result()
            results[idx] = res
            emit(res)
    return [r for r in results if r is not None]


@dataclass
class RunResult:
    suite: str
    case_name: str
    compiler: str  # "selfhost" | "stage0"
    status: str  # PASS | EMIT_ERR | CLANG_ERR | ASAN_ERR | UBSAN_ERR | TIMEOUT | CRASH | WRONG_OUT
    elapsed_s: float = 0.0
    warnings: int = 0
    subtests: int = 1
    detail: str = ""
    full_log: str = ""
    repro_qq: str = ""
    repro_c: str = ""


def _base_env(extra_path: Optional[str] = None) -> Dict[str, str]:
    env = os.environ.copy()
    env["QQ_STD"] = str(STD_DIR)
    env["ASAN_OPTIONS"] = ASAN_OPTIONS
    env["UBSAN_OPTIONS"] = UBSAN_OPTIONS
    env["DEBUGINFOD_URLS"] = ""
    env["QQ_WINDOW_HEADLESS"] = "1"
    if extra_path:
        env["PATH"] = f"{extra_path}:{env.get('PATH', '')}"
    return env


def _run_cmd(
    cmd: Sequence[str],
    timeout_s: float,
    cwd: str,
    env: Dict[str, str],
) -> Tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        list(cmd),
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, out, err, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=2.0)
        except Exception:
            out, err = "", ""
        return -9, out, err, True


def _count_clang_warnings(stderr: str) -> int:
    return sum(1 for ln in stderr.splitlines() if ": warning:" in ln)


def _classify_sanitizer_text(out: str, err: str) -> Optional[str]:
    blob = f"{err}\n{out}"
    if "AddressSanitizer" in blob or "LeakSanitizer" in blob:
        return "ASAN_ERR"
    if (
        "UndefinedBehaviorSanitizer" in blob
        or ": runtime error:" in blob
        or "SUMMARY: UndefinedBehaviorSanitizer" in blob
    ):
        return "UBSAN_ERR"
    return None


def _first_meaningful_line(err: str, out: str) -> str:
    for blob in (err, out):
        for ln in blob.splitlines():
            s = ln.strip()
            if not s or s.startswith("==="):
                continue
            if (
                "ERROR:" in s
                or "runtime error:" in s
                or "SUMMARY:" in s
                or "error:" in s
                or "FAIL" in s
                or "BUG:" in s
            ):
                return s[:220]
    for blob in (err, out):
        for ln in blob.splitlines():
            s = ln.strip()
            if s:
                return s[:220]
    return ""


def _save_repro(
    keep_dir: Optional[Path],
    suite: str,
    case_name: str,
    compiler: str,
    src_qq: Optional[Path],
    src_c: Optional[Path],
    log_text: str,
) -> Tuple[str, str]:
    if keep_dir is None:
        return "", ""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{suite}_{case_name}_{compiler}")
    out_dir = keep_dir / safe
    out_dir.mkdir(parents=True, exist_ok=True)
    qq_dst = ""
    c_dst = ""
    if src_qq is not None and src_qq.is_file():
        dst = out_dir / "repro.qq"
        shutil.copy2(src_qq, dst)
        qq_dst = str(dst)
    if src_c is not None and src_c.is_file():
        dst = out_dir / "repro.c"
        shutil.copy2(src_c, dst)
        c_dst = str(dst)
    (out_dir / "log.txt").write_text(log_text, encoding="utf-8", errors="replace")
    return qq_dst, c_dst


def _create_clang_wrapper(bin_dir: Path, strict_warnings: bool) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    wrapper = bin_dir / "clang"
    script = f"""#!/usr/bin/env python3
import os, sys
real_clang = {CLANG_BIN!r}
strict = {strict_warnings!r}
raw = sys.argv[1:]
filtered = []
for a in raw:
    if a in ("-O0", "-O1", "-O2", "-O3"):
        continue
    if strict and a.startswith("-Wno-"):
        continue
    filtered.append(a)
san = [
    "-O1",
    "-g",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
]
if strict:
    san.append("-Werror")
# Put sanitizer flags before `-x` / input paths; append libs at the end.
cmd = [real_clang] + san + filtered + ["-lm", "-lpthread"]
os.execv(real_clang, cmd)
"""
    wrapper.write_text(script, encoding="utf-8")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


def _emit_compile_run_c11(
    suite: str,
    case_name: str,
    compiler_name: str,
    compiler_bin: Path,
    src_qq: Path,
    workdir: Path,
    timeout_s: float,
    strict_warnings: bool,
    keep_dir: Optional[Path],
    cwd: str,
    check_output_fn,
    run_args: Sequence[str] = (),
) -> RunResult:
    t0 = time.monotonic()
    env = _base_env()
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{case_name}_{compiler_name}")
    c_path = workdir / f"{safe}.c"
    bin_path = workdir / f"{safe}.bin"

    # 1. Emit C11 via `qq build -t c11` / `qqc build -t c11`
    rc, out, err, to = _run_cmd(
        [str(compiler_bin), "build", "-t", "c11", "-o", str(c_path), str(src_qq)],
        timeout_s=max(25.0, timeout_s),
        cwd=cwd,
        env=env,
    )
    if to or rc != 0 or not c_path.is_file():
        status = "TIMEOUT" if to else "EMIT_ERR"
        log = f"CMD: {compiler_bin} build -t c11 -o {c_path} {src_qq}\nRC: {rc}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        rqq, rc_p = _save_repro(keep_dir, suite, case_name, compiler_name, src_qq, c_path if c_path.is_file() else None, log)
        return RunResult(
            suite=suite,
            case_name=case_name,
            compiler=compiler_name,
            status=status,
            elapsed_s=time.monotonic() - t0,
            detail=f"emit rc={rc}: {_first_meaningful_line(err, out)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    # 2. Compile emitted C11 with strict ASan + UBSan flags
    clang_cmd = [CLANG_BIN, *CLANG_SAN_FLAGS]
    if strict_warnings:
        clang_cmd.append("-Werror")
    clang_cmd.extend([str(c_path), "-lm", "-lpthread", "-o", str(bin_path)])

    rc, cout, cerr, to = _run_cmd(clang_cmd, timeout_s=max(30.0, timeout_s), cwd=cwd, env=env)
    nwarn = _count_clang_warnings(cerr)
    if to or rc != 0:
        status = "TIMEOUT" if to else "CLANG_ERR"
        log = f"CMD: {' '.join(clang_cmd)}\nRC: {rc}\nSTDOUT:\n{cout}\nSTDERR:\n{cerr}\n"
        rqq, rc_p = _save_repro(keep_dir, suite, case_name, compiler_name, src_qq, c_path, log)
        return RunResult(
            suite=suite,
            case_name=case_name,
            compiler=compiler_name,
            status=status,
            elapsed_s=time.monotonic() - t0,
            warnings=nwarn,
            detail=f"clang rc={rc}: {_first_meaningful_line(cerr, cout)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    # 3. Execute sanitized binary under strict ASAN_OPTIONS + UBSAN_OPTIONS
    rc, rout, rerr, to = _run_cmd([str(bin_path), *run_args], timeout_s=timeout_s, cwd=cwd, env=env)
    elapsed = time.monotonic() - t0

    if to:
        log = f"RUN TIMEOUT ({timeout_s}s): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, suite, case_name, compiler_name, src_qq, c_path, log)
        return RunResult(
            suite=suite,
            case_name=case_name,
            compiler=compiler_name,
            status="TIMEOUT",
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"timed out after {timeout_s:.1f}s",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    san_kind = _classify_sanitizer_text(rout, rerr)
    if san_kind is not None:
        log = f"RUN {san_kind} (rc={rc}): {bin_path}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, suite, case_name, compiler_name, src_qq, c_path, log)
        return RunResult(
            suite=suite,
            case_name=case_name,
            compiler=compiler_name,
            status=san_kind,
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=f"rc={rc}: {_first_meaningful_line(rerr, rout)}",
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    ok_status, ok_detail = check_output_fn(rc, rout, rerr)
    if ok_status != "PASS":
        log = f"RUN {ok_status} (rc={rc}): {bin_path}\nDETAIL: {ok_detail}\nSTDOUT:\n{rout}\nSTDERR:\n{rerr}\n"
        rqq, rc_p = _save_repro(keep_dir, suite, case_name, compiler_name, src_qq, c_path, log)
        return RunResult(
            suite=suite,
            case_name=case_name,
            compiler=compiler_name,
            status=ok_status,
            elapsed_s=elapsed,
            warnings=nwarn,
            detail=ok_detail,
            full_log=log,
            repro_qq=rqq,
            repro_c=rc_p,
        )

    return RunResult(
        suite=suite,
        case_name=case_name,
        compiler=compiler_name,
        status="PASS",
        elapsed_s=elapsed,
        warnings=nwarn,
    )


def _run_inline_tests_file(
    suite: str,
    rel_path: str,
    compiler_name: str,
    compiler_bin: Path,
    wrapper_dir: Path,
    timeout_s: float,
    keep_dir: Optional[Path],
) -> RunResult:
    t0 = time.monotonic()
    env = _base_env(extra_path=str(wrapper_dir))
    if compiler_name == "selfhost":
        cmd = [str(compiler_bin), "test", "-t", "native", rel_path]
    else:
        # Stage 0 `--diff` compiles and runs the C11 test driver (via our sanitized clang wrapper)
        # AND cross-checks against the Stage 0 interpreter.
        cmd = [str(compiler_bin), "test", "--diff", rel_path]

    rc, out, err, to = _run_cmd(cmd, timeout_s=timeout_s, cwd=str(ROOT), env=env)
    elapsed = time.monotonic() - t0
    m = TEST_SUMMARY_RE.search(out)
    subtests = int(m.group(1)) if m else 1
    nwarn = _count_clang_warnings(err) + _count_clang_warnings(out)

    if to:
        log = f"CMD: {' '.join(cmd)}\nTIMEOUT ({timeout_s}s)\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        rqq, _ = _save_repro(keep_dir, suite, rel_path, compiler_name, ROOT / rel_path, None, log)
        return RunResult(
            suite=suite,
            case_name=rel_path,
            compiler=compiler_name,
            status="TIMEOUT",
            elapsed_s=elapsed,
            warnings=nwarn,
            subtests=subtests,
            detail=f"timed out after {timeout_s:.1f}s",
            full_log=log,
            repro_qq=rqq,
        )

    san_kind = _classify_sanitizer_text(out, err)
    if san_kind is not None:
        log = f"CMD: {' '.join(cmd)}\nRC: {rc}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        rqq, _ = _save_repro(keep_dir, suite, rel_path, compiler_name, ROOT / rel_path, None, log)
        return RunResult(
            suite=suite,
            case_name=rel_path,
            compiler=compiler_name,
            status=san_kind,
            elapsed_s=elapsed,
            warnings=nwarn,
            subtests=subtests,
            detail=f"rc={rc}: {_first_meaningful_line(err, out)}",
            full_log=log,
            repro_qq=rqq,
        )

    if rc != 0:
        blob = f"{err}\n{out}"
        if "clang failed" in blob or "[compile error]" in blob or ": error:" in blob:
            st = "CLANG_ERR"
        else:
            st = "WRONG_OUT"
        log = f"CMD: {' '.join(cmd)}\nRC: {rc}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        rqq, _ = _save_repro(keep_dir, suite, rel_path, compiler_name, ROOT / rel_path, None, log)
        return RunResult(
            suite=suite,
            case_name=rel_path,
            compiler=compiler_name,
            status=st,
            elapsed_s=elapsed,
            warnings=nwarn,
            subtests=subtests,
            detail=f"rc={rc}: {_first_meaningful_line(err, out)}",
            full_log=log,
            repro_qq=rqq,
        )

    return RunResult(
        suite=suite,
        case_name=rel_path,
        compiler=compiler_name,
        status="PASS",
        elapsed_s=elapsed,
        warnings=nwarn,
        subtests=subtests,
    )


def _check_stdlib_output(rc: int, out: str, err: str) -> Tuple[str, str]:
    if rc != 0:
        sig = f"SIG{-rc}" if rc < 0 else f"rc={rc}"
        return "CRASH", f"{sig}: {_first_meaningful_line(err, out)}"
    text = out.strip()
    if text == "OK":
        return "PASS", ""
    return "WRONG_OUT", f"expected 'OK', got {text[:160]!r}"


def _check_zero_exit(rc: int, out: str, err: str) -> Tuple[str, str]:
    if rc != 0:
        sig = f"SIG{-rc}" if rc < 0 else f"rc={rc}"
        return "CRASH", f"{sig}: {_first_meaningful_line(err, out)}"
    return "PASS", ""


def run_suite_stdlib(
    compilers: List[Tuple[str, Path]],
    workdir: Path,
    timeout_s: float,
    strict_warnings: bool,
    keep_dir: Optional[Path],
    filters: Sequence[str],
    jobs: int,
    verbose: bool,
) -> List[RunResult]:
    cases: List[torture_stdlib.TortureCase] = []
    for fn in torture_stdlib.ALL_GROUPS.values():
        cases.extend(fn())

    sdir = workdir / "stdlib"
    sdir.mkdir(parents=True, exist_ok=True)
    tasks: List[Callable[[], RunResult]] = []

    for c in cases:
        full_name = f"{c.group}/{c.name}"
        if not _matches_filter(full_name, filters):
            continue
        for cname, cbin in compilers:
            case_dir = sdir / f"{c.name}_{cname}"
            case_dir.mkdir(parents=True, exist_ok=True)
            sandbox = case_dir / "sandbox"
            src_qq = case_dir / f"{c.name}.qq"
            src_qq.write_text(c.source(sandbox), encoding="utf-8")
            # ASan+UBSan can be ~3x slower on tight crypto/kv loops
            eff_to = max(timeout_s, c.timeout_s * 3.0)
            tasks.append(
                lambda fn_name=full_name, cn=cname, cb=cbin, sq=src_qq, cd=case_dir, et=eff_to, rargs=c.args: _emit_compile_run_c11(
                    suite="stdlib",
                    case_name=fn_name,
                    compiler_name=cn,
                    compiler_bin=cb,
                    src_qq=sq,
                    workdir=cd,
                    timeout_s=et,
                    strict_warnings=strict_warnings,
                    keep_dir=keep_dir,
                    cwd=str(ROOT),
                    check_output_fn=_check_stdlib_output,
                    run_args=rargs,
                )
            )

    return _run_parallel(
        tasks,
        jobs,
        verbose,
        lambda res: (
            f"  [{res.status:<9}] stdlib   {res.case_name:<46} ({res.compiler:<8}) {res.elapsed_s:5.2f}s"
            + (f"  {res.detail}" if res.detail else "")
        ),
    )


def _discover_test_examples() -> List[str]:
    found: List[str] = []
    dirs = ("examples", "examples/multi", "tests/qq")
    for p in sorted(p for sub in dirs for p in (ROOT / sub).glob("*.qq")):
        rel = p.relative_to(ROOT).as_posix()
        if rel in EXCLUDED_TEST_EXAMPLES:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if re.search(r'^test\s+"', text, re.MULTILINE):
            found.append(rel)
    return found


def run_suite_examples(
    compilers: List[Tuple[str, Path]],
    workdir: Path,
    wrapper_dir: Path,
    timeout_s: float,
    strict_warnings: bool,
    keep_dir: Optional[Path],
    filters: Sequence[str],
    jobs: int,
    verbose: bool,
) -> List[RunResult]:
    edir = workdir / "examples"
    edir.mkdir(parents=True, exist_ok=True)
    file_locks: Dict[str, threading.Lock] = {}

    def lock_for(rel: str) -> Optional[threading.Lock]:
        if rel not in file_locks and _uses_fixed_tmp(ROOT / rel):
            file_locks[rel] = threading.Lock()
        return file_locks.get(rel)

    tasks: List[Callable[[], RunResult]] = []

    # 1. Standalone `main()` examples compiled directly via `-t c11`
    for rel in RUNNABLE_MAIN_EXAMPLES:
        case_name = f"{rel}[main]"
        if not _matches_filter(case_name, filters):
            continue
        src_qq = ROOT / rel
        flk = lock_for(rel)
        for cname, cbin in compilers:
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{case_name}_{cname}")
            case_dir = edir / safe
            case_dir.mkdir(parents=True, exist_ok=True)

            def _run_main(cn=case_name, cmp_n=cname, cmp_b=cbin, sq=src_qq, cd=case_dir, lk=flk) -> RunResult:
                with (lk or nullcontext()):
                    return _emit_compile_run_c11(
                        suite="examples",
                        case_name=cn,
                        compiler_name=cmp_n,
                        compiler_bin=cmp_b,
                        src_qq=sq,
                        workdir=cd,
                        timeout_s=max(timeout_s, 45.0),
                        strict_warnings=strict_warnings,
                        keep_dir=keep_dir,
                        cwd=str(ROOT),
                        check_output_fn=_check_zero_exit,
                    )

            tasks.append(_run_main)

    # 2. Inline tests in examples and language fixtures
    for rel in _discover_test_examples():
        case_name = f"{rel}[tests]"
        if not _matches_filter(case_name, filters):
            continue
        flk = lock_for(rel)
        for cname, cbin in compilers:
            def _run_inline(r=rel, cn=case_name, cmp_n=cname, cmp_b=cbin, lk=flk) -> RunResult:
                with (lk or nullcontext()):
                    res = _run_inline_tests_file(
                        suite="examples",
                        rel_path=r,
                        compiler_name=cmp_n,
                        compiler_bin=cmp_b,
                        wrapper_dir=wrapper_dir,
                        timeout_s=max(timeout_s, 45.0),
                        keep_dir=keep_dir,
                    )
                res.case_name = cn
                return res

            tasks.append(_run_inline)

    return _run_parallel(
        tasks,
        jobs,
        verbose,
        lambda res: (
            f"  [{res.status:<9}] examples {res.case_name:<46} ({res.compiler:<8}) {res.elapsed_s:5.2f}s"
            + (f" ({res.subtests}t)" if res.case_name.endswith("[tests]") else "")
            + (f"  {res.detail}" if res.detail else "")
        ),
    )


def _discover_std_tests() -> List[str]:
    found: List[str] = []
    for p in sorted(STD_DIR.glob("*.qq")):
        text = p.read_text(encoding="utf-8", errors="replace")
        if re.search(r'^test\s+"', text, re.MULTILINE):
            found.append(str(p.relative_to(ROOT)))
    return found


def run_suite_std_tests(
    compilers: List[Tuple[str, Path]],
    wrapper_dir: Path,
    timeout_s: float,
    keep_dir: Optional[Path],
    filters: Sequence[str],
    jobs: int,
    verbose: bool,
) -> List[RunResult]:
    file_locks: Dict[str, threading.Lock] = {}
    tasks: List[Callable[[], RunResult]] = []

    for rel in _discover_std_tests():
        if not _matches_filter(rel, filters):
            continue
        flk = None
        if _uses_fixed_tmp(ROOT / rel):
            flk = file_locks.setdefault(rel, threading.Lock())
        for cname, cbin in compilers:
            def _run_std(r=rel, cmp_n=cname, cmp_b=cbin, lk=flk) -> RunResult:
                with (lk or nullcontext()):
                    return _run_inline_tests_file(
                        suite="tests",
                        rel_path=r,
                        compiler_name=cmp_n,
                        compiler_bin=cmp_b,
                        wrapper_dir=wrapper_dir,
                        timeout_s=max(timeout_s, 60.0),
                        keep_dir=keep_dir,
                    )

            tasks.append(_run_std)

    return _run_parallel(
        tasks,
        jobs,
        verbose,
        lambda res: (
            f"  [{res.status:<9}] tests    {res.case_name:<46} ({res.compiler:<8}) {res.elapsed_s:5.2f}s ({res.subtests}t)"
            + (f"  {res.detail}" if res.detail else "")
        ),
    )


def _collect_accepted_oracle_cases(
    target_count: int,
    selfhost_bin: Path,
    stage0_bin: Path,
    workdir: Path,
    filters: Sequence[str],
) -> List[Tuple[safety_oracle.GeneratedCase, Path]]:
    """Collect stratified accepted `safety_oracle.py` cases across Waves 1, 2, 3, and 4."""
    exec_cats = [c for c in safety_oracle.CATEGORIES if c != "ownership_query"]
    env = _base_env()
    collected: List[Tuple[safety_oracle.GeneratedCase, Path]] = []
    seen_templates: Dict[str, int] = {}
    probe_dir = workdir / "oracle_cases"
    probe_dir.mkdir(parents=True, exist_ok=True)

    # Round-robin across all 16 categories so Waves 1, 2, 3, and 4 are all well covered.
    max_rounds = max(30, (target_count // len(exec_cats) + 1) * 10)
    seed_seq = 1
    for rnd in range(max_rounds):
        if len(collected) >= target_count:
            break
        for cat in exec_cats:
            if len(collected) >= target_count:
                break
            seed = seed_seq
            seed_seq += 1
            case = safety_oracle.generate_case(seed, category=cat, wave="all")
            if case.expect_accept is False or "main(" not in case.code:
                continue
            cname = f"{case.category}/{case.template}#s{case.seed}"
            if not _matches_filter(cname, filters):
                continue
            # Prefer distinct templates before repeating the same template
            tkey = f"{case.category}/{case.template}"
            if seen_templates.get(tkey, 0) >= 2 and rnd < max_rounds // 2:
                continue

            cdir = probe_dir / f"s{seed}_{cat}"
            cdir.mkdir(parents=True, exist_ok=True)
            for fname, content in case.extra_files.items():
                (cdir / fname).write_text(content, encoding="utf-8")
            src_qq = cdir / "main.qq"
            src_qq.write_text(case.code, encoding="utf-8")

            # Verify accepted by BOTH compilers so we only feed accepted ASTs to the sanitizer gate
            rc1, _, _, to1 = _run_cmd([str(selfhost_bin), "check", str(src_qq)], timeout_s=15.0, cwd=str(cdir), env=env)
            if to1 or rc1 != 0:
                continue
            rc2, _, _, to2 = _run_cmd([str(stage0_bin), "check", str(src_qq)], timeout_s=15.0, cwd=str(cdir), env=env)
            if to2 or rc2 != 0:
                continue

            seen_templates[tkey] = seen_templates.get(tkey, 0) + 1
            collected.append((case, src_qq))
    return collected


def run_suite_oracle(
    compilers: List[Tuple[str, Path]],
    selfhost_bin: Path,
    stage0_bin: Path,
    oracle_seeds: int,
    workdir: Path,
    timeout_s: float,
    strict_warnings: bool,
    keep_dir: Optional[Path],
    filters: Sequence[str],
    jobs: int,
    verbose: bool,
) -> List[RunResult]:
    cases = _collect_accepted_oracle_cases(oracle_seeds, selfhost_bin, stage0_bin, workdir, filters)
    tasks: List[Callable[[], RunResult]] = []

    def _make_checker(c: safety_oracle.GeneratedCase, comp: str):
        def _check(rc: int, out: str, err: str) -> Tuple[str, str]:
            finding = safety_oracle.verify_runtime_output(c, f"c11-{comp}", rc, out, err, False)
            if finding is None:
                return "PASS", ""
            if rc != 0:
                return "CRASH", f"{finding.kind}: {finding.summary}"
            return "WRONG_OUT", f"{finding.kind}: {finding.summary}"
        return _check

    for case, src_qq in cases:
        case_name = f"{case.category}/{case.template}#s{case.seed}"
        for cname, cbin in compilers:
            tasks.append(
                lambda cn=case_name, cmp_n=cname, cmp_b=cbin, sq=src_qq, chk=_make_checker(case, cname): _emit_compile_run_c11(
                    suite="oracle",
                    case_name=cn,
                    compiler_name=cmp_n,
                    compiler_bin=cmp_b,
                    src_qq=sq,
                    workdir=sq.parent,
                    timeout_s=timeout_s,
                    strict_warnings=strict_warnings,
                    keep_dir=keep_dir,
                    cwd=str(sq.parent),
                    check_output_fn=chk,
                )
            )

    return _run_parallel(
        tasks,
        jobs,
        verbose,
        lambda res: (
            f"  [{res.status:<9}] oracle   {res.case_name:<46} ({res.compiler:<8}) {res.elapsed_s:5.2f}s"
            + (f"  {res.detail}" if res.detail else "")
        ),
    )


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="ASan + UBSan C11 Sanitizer Gate for qq")
    ap.add_argument("--qq", default="./bin/qq", help="Path to selfhost qq binary (default: ./bin/qq)")
    ap.add_argument("--qqc", default="./target/release/qqc", help="Path to Stage 0 qqc binary (default: ./target/release/qqc)")
    ap.add_argument(
        "--suite",
        default="all",
        choices=("all", "stdlib", "examples", "oracle", "tests"),
        help="Suite to run (default: all)",
    )
    ap.add_argument(
        "--compiler",
        default="both",
        choices=("both", "selfhost", "stage0"),
        help="Which C11 emitter(s) to test (default: both)",
    )
    ap.add_argument("--oracle-seeds", type=int, default=60, help="Number of accepted safety_oracle cases to sanitize (default: 60)")
    ap.add_argument("--strict-warnings", action="store_true", help="Pass -Werror and reject any clang warnings")
    ap.add_argument(
        "--filter",
        action="append",
        default=[],
        help="Substring filter on case names (repeatable or comma-separated)",
    )
    ap.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Parallel worker count (default: min(cpu_count, 8))",
    )
    ap.add_argument("--timeout", type=float, default=30.0, help="Per-run timeout in seconds (default: 30)")
    ap.add_argument("--keep-repros", default="", help="Optional directory to preserve failing .qq/.c/log repros")
    ap.add_argument("--json-out", default="", help="Optional JSON report path")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print PASS runs as well as failures")
    args = ap.parse_args(argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    return args


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    filters = _parse_filters(args.filter)
    selfhost_bin = (ROOT / args.qq).resolve() if not os.path.isabs(args.qq) else Path(args.qq).resolve()
    stage0_bin = (ROOT / args.qqc).resolve() if not os.path.isabs(args.qqc) else Path(args.qqc).resolve()

    compilers: List[Tuple[str, Path]] = []
    if args.compiler in ("both", "selfhost"):
        if not selfhost_bin.is_file():
            print(f"error: selfhost binary not found: {selfhost_bin}", file=sys.stderr)
            return 2
        compilers.append(("selfhost", selfhost_bin))
    if args.compiler in ("both", "stage0"):
        if not stage0_bin.is_file():
            print(f"error: stage0 binary not found: {stage0_bin}", file=sys.stderr)
            return 2
        compilers.append(("stage0", stage0_bin))

    keep_dir = Path(args.keep_repros).resolve() if args.keep_repros else None
    t_start = time.monotonic()
    all_results: List[RunResult] = []

    print(
        f"=== qq ASan+UBSan C11 Sanitizer Gate (suite={args.suite}, jobs={args.jobs}, strict_warnings={args.strict_warnings}) ===",
        flush=True,
    )
    print(f"Compilers : selfhost={selfhost_bin}", flush=True)
    print(f"            stage0={stage0_bin}", flush=True)
    print(f"Clang     : {CLANG_BIN} {' '.join(CLANG_SAN_FLAGS)}", flush=True)

    with tempfile.TemporaryDirectory(prefix="qq_san_gate_") as td:
        workdir = Path(td)
        wrapper_dir = workdir / "san_bin"
        _create_clang_wrapper(wrapper_dir, args.strict_warnings)

        if args.suite in ("all", "stdlib"):
            print("\n[Suite 1/4: stdlib — Adversarial Stdlib Torture Cases]", flush=True)
            all_results.extend(
                run_suite_stdlib(compilers, workdir, args.timeout, args.strict_warnings, keep_dir, filters, args.jobs, args.verbose)
            )
        if args.suite in ("all", "examples"):
            print("\n[Suite 2/4: examples — Runnable main() + Inline Test Examples]", flush=True)
            all_results.extend(
                run_suite_examples(
                    compilers, workdir, wrapper_dir, args.timeout, args.strict_warnings, keep_dir, filters, args.jobs, args.verbose
                )
            )
        if args.suite in ("all", "tests"):
            print("\n[Suite 3/4: tests — All std/*.qq Inline Test Harnesses]", flush=True)
            all_results.extend(
                run_suite_std_tests(compilers, wrapper_dir, args.timeout, keep_dir, filters, args.jobs, args.verbose)
            )
        if args.suite in ("all", "oracle"):
            print(f"\n[Suite 4/4: oracle — {args.oracle_seeds} Accepted safety_oracle.py Cases (Waves 1-4)]", flush=True)
            all_results.extend(
                run_suite_oracle(
                    compilers,
                    selfhost_bin,
                    stage0_bin,
                    args.oracle_seeds,
                    workdir,
                    args.timeout,
                    args.strict_warnings,
                    keep_dir,
                    filters,
                    args.jobs,
                    args.verbose,
                )
            )

    elapsed = time.monotonic() - t_start
    suites_present = [s for s in ("stdlib", "examples", "tests", "oracle") if any(r.suite == s for r in all_results)]

    print(f"\n=== Summary ({len(all_results)} runs across {len(suites_present)} suites in {elapsed:.2f}s) ===")
    print("| Suite | Compiler | Runs | Subtests | PASS | ASAN | UBSAN | CLANG | EMIT | CRASH/OUT/TO | Warnings |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for s in suites_present:
        for cname, _ in compilers:
            rs = [r for r in all_results if r.suite == s and r.compiler == cname]
            if not rs:
                continue
            n_pass = sum(1 for r in rs if r.status == "PASS")
            n_asan = sum(1 for r in rs if r.status == "ASAN_ERR")
            n_ubsan = sum(1 for r in rs if r.status == "UBSAN_ERR")
            n_clang = sum(1 for r in rs if r.status == "CLANG_ERR")
            n_emit = sum(1 for r in rs if r.status == "EMIT_ERR")
            n_other = sum(1 for r in rs if r.status in ("CRASH", "WRONG_OUT", "TIMEOUT"))
            n_warn = sum(r.warnings for r in rs)
            n_sub = sum(r.subtests for r in rs)
            print(
                f"| `{s}` | `{cname}` | {len(rs)} | {n_sub} | {n_pass} | {n_asan} | {n_ubsan} | {n_clang} | {n_emit} | {n_other} | {n_warn} |"
            )

    failures = [r for r in all_results if r.status != "PASS"]
    total_pass = len(all_results) - len(failures)
    total_sub = sum(r.subtests for r in all_results)
    print(f"\nTotal: {total_pass}/{len(all_results)} runs PASS ({total_sub} subtests), {len(failures)} findings.")

    if failures:
        print("\n=== Failure Details ===")
        for idx, f in enumerate(failures, 1):
            print(f"\n--- [{idx}/{len(failures)}] {f.status} | {f.suite} | {f.case_name} ({f.compiler}) ---")
            print(f"Detail: {f.detail}")
            if f.repro_qq:
                print(f"Repro .qq: {f.repro_qq}")
            if f.repro_c:
                print(f"Repro .c : {f.repro_c}")
            # Print concise tail/head of full log so ASan/UBSan traces are directly visible
            lines = f.full_log.splitlines()
            if len(lines) > 60:
                print("\n".join(lines[:40] + [f"... ({len(lines) - 55} lines omitted) ..."] + lines[-15:]))
            else:
                print(f.full_log.rstrip())

    if args.json_out:
        payload = {
            "elapsed_s": round(elapsed, 3),
            "total_runs": len(all_results),
            "total_subtests": total_sub,
            "passed_runs": total_pass,
            "failed_runs": len(failures),
            "strict_warnings": args.strict_warnings,
            "findings": [
                {
                    "suite": f.suite,
                    "case": f.case_name,
                    "compiler": f.compiler,
                    "status": f.status,
                    "elapsed_s": round(f.elapsed_s, 3),
                    "warnings": f.warnings,
                    "detail": f.detail,
                    "repro_qq": f.repro_qq,
                    "repro_c": f.repro_c,
                    "full_log": f.full_log,
                }
                for f in failures
            ],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
