#!/usr/bin/env python3
"""Compare qq diagnostics and runtime behavior across bootstrap and self-hosted compilers."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import re
import tempfile
import signal
import subprocess
import sys
import time
from typing import Optional

if __package__:
    from .cases import Case, build_cases, ALL_RT_PROFILES, ALL_RT_INTERP_PROFILES, DEV_RT_PROFILES, NAT_O3_PROFILES
    from .direct_host import direct_runner
else:
    from cases import Case, build_cases, ALL_RT_PROFILES, ALL_RT_INTERP_PROFILES, DEV_RT_PROFILES, NAT_O3_PROFILES
    from direct_host import direct_runner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qqc")
DEFAULT_SELFHOST = os.path.join(ROOT, "bin", "qq")

TRAP_RE = re.compile(r"(?:qq trap\s+|QQ_TRAP\s+|trapped with code\s+)(0x[0-9a-fA-F]+|[0-9]+)")
DIAG_RE = re.compile(r"\b(E\d{3})\b")
_MAIN_DECL_RE = re.compile(r"^main\(", re.MULTILINE)
_MAIN_RET_RE = re.compile(r"^main\([^)]*\)\s+(?!uses\b|[:{])", re.MULTILINE)
_UNSAFE_BATCH_TOKENS = ("os.args", "args_len(", "arg(", "os.set_env", "os.chdir", "exit(", "os.exit")

@dataclass
class RunResult:
    ok: bool
    summary: str
    detail: str = ""
    xfail: bool = False


def _fmt_rc(rc: int) -> str:
    if rc < 0:
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"sig{-rc}"
    return f"rc={rc}"


def _parse_trap(stderr: str) -> Optional[int]:
    m = TRAP_RE.search(stderr)
    return int(m.group(1), 0) if m else None


def _run_cmd(cmd: list[str], env: dict[str, str], timeout: float = 25.0, cwd: str = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


_NO_WL_CODES = frozenset({"E120", "E122", "E123", "E130", "E132", "E134"})


def _eval_check_once(qq_bin: str, case: Case, flags: tuple[str, ...], src: str, env: dict[str, str], cwd: str) -> RunResult:
    cmd = [qq_bin, "check", *flags, src]
    try:
        cp = _run_cmd(cmd, env, timeout=5.0, cwd=cwd)
    except subprocess.TimeoutExpired:
        return RunResult(False, "TIMEOUT", " ".join(cmd))
    out = (cp.stdout + "\n" + cp.stderr).strip()
    codes = sorted(set(DIAG_RE.findall(out)))

    if case.expected == "pass":
        if cp.returncode == 0:
            if case.must_not_contain_re and re.search(case.must_not_contain_re, out):
                return RunResult(False, "unexpected diagnostic", out)
            return RunResult(True, "ok", out)
        tag = ",".join(codes) if codes else _fmt_rc(cp.returncode)
        return RunResult(False, f"FAIL({tag})", out)

    if case.expected.startswith("warn:"):
        want = case.expected.split(":", 1)[1]
        # Count distinct sites in the fixture. Its imports can produce the same warning.
        headers = re.findall(rf"^(.+):(\d+):(\d+): warning\[{want}\]:", out, re.MULTILINE)
        source = Path(cwd, src).resolve()
        sites = {(line, col) for path, line, col in headers if Path(cwd, path).resolve() == source}
        if cp.returncode == 0:
            if len(sites) < case.min_count:
                return RunResult(False, f"{want}×{len(sites)}<{case.min_count}", out)
            return RunResult(True, f"warn {want}" if case.min_count == 1 else f"warn {want}×{len(sites)}", out)
        tag = ",".join(codes) if codes else "none"
        return RunResult(False, f"FAIL({_fmt_rc(cp.returncode)},{tag})", out)

    if case.expected.startswith("err:"):
        want = case.expected.split(":", 1)[1]
        has = want in codes
        extra = [c for c in codes if c != want and c not in case.allow_extra]
        cnt = sum(1 for ln in out.splitlines() if "error" in ln.lower() and want in ln)
        sub_ok = all(s in out for s in case.must_contain)
        neg_ok = True
        if case.must_not_contain_re:
            neg_ok = re.search(case.must_not_contain_re, out) is None
        if cp.returncode > 0 and has and not extra and cnt >= case.min_count and sub_ok and neg_ok:
            return RunResult(True, want if case.min_count == 1 else f"{want}×{cnt}", out)
        if cp.returncode < 0:
            return RunResult(False, f"CRASH({_fmt_rc(cp.returncode)})", out)
        if cp.returncode == 0:
            return RunResult(False, "ACCEPT", out)
        tag = ",".join(codes) if codes else _fmt_rc(cp.returncode)
        if has and not extra and cnt < case.min_count:
            return RunResult(False, f"{want}×{cnt}<{case.min_count}", out)
        if has and not extra and not (sub_ok and neg_ok):
            return RunResult(False, f"{want}(msg-mismatch)", out)
        return RunResult(False, f"got {tag}", out)

    return RunResult(False, f"bad-exp:{case.expected}", out)


def eval_check(qq_bin: str, case: Case, src: str, env: dict[str, str], cwd: str = ROOT) -> RunResult:
    res = _eval_check_once(qq_bin, case, case.check_flags, src, env, cwd)
    if not res.ok:
        return res
    # Safety rejection cases must never rely on --warn-leaks being enabled.
    if case.expected.startswith("err:") and case.expected.split(":", 1)[1] in _NO_WL_CODES and "--warn-leaks" in case.check_flags:
        no_wl = tuple(f for f in case.check_flags if f != "--warn-leaks")
        res2 = _eval_check_once(qq_bin, case, no_wl, src, env, cwd)
        if not res2.ok:
            return RunResult(False, f"no-wl:{res2.summary}", res2.detail)
    return res


def _host_profile(pname: str, flags: tuple[str, ...], requires_extern: bool) -> Optional[tuple[str, tuple[str, ...], tuple[str, ...]]]:
    if flags[:2] != ("-t", "aarch64"):
        return pname, flags, ()
    root_path = Path(ROOT)
    runner = direct_runner("aarch64", root_path)
    if runner is not None:
        return pname, flags, runner
    # The static Linux backends cannot link the Darwin profile's C imports.
    if requires_extern:
        return None
    for target, label in (("x86_64-linux", "x64"), ("aarch64-linux", "a64-linux")):
        alt = direct_runner(target, root_path)
        if alt is not None:
            return pname.replace("a64", label, 1), ("-t", target, *flags[2:]), alt
    return None


def paired_seed_case(case: Case) -> Case:
    # qqc delegates direct ARM64 to its sibling bin/qq, which can differ from --selfhost.
    if case.kind != "run":
        return case
    profiles = tuple(p for p in case.profiles if p[1][:2] != ("-t", "aarch64"))
    if not profiles:
        raise ValueError(f"{case.name} needs a Stage 0 runtime profile")
    return replace(case, profiles=profiles)


def eval_run(qq_bin: str, case: Case, src: str, out_dir: str, env: dict[str, str]) -> RunResult:
    want_trap: Optional[int] = None
    if case.expected.startswith("trap:"):
        want_trap = int(case.expected.split(":", 1)[1], 0)

    failures: list[str] = []
    details: list[str] = []
    ran = 0
    for orig_pname, orig_flags in case.profiles:
        resolved = _host_profile(orig_pname, orig_flags, case.requires_extern)
        if resolved is None:
            continue
        pname, flags, runner = resolved
        ran += 1
        if pname == "interp":
            try:
                rp = _run_cmd([qq_bin, "run", *flags, src], env, timeout=15.0, cwd=out_dir)
            except subprocess.TimeoutExpired:
                failures.append("interp:r-timeout")
                details.append("[interp] run timeout")
                continue
        else:
            out_bin = os.path.join(out_dir, f"{case.name}_{pname}")
            bcmd = [qq_bin, "build", *flags, "-o", out_bin, src]
            try:
                bp = _run_cmd(bcmd, env)
            except subprocess.TimeoutExpired:
                failures.append(f"{pname}:b-timeout")
                details.append(f"[{pname}] build timeout")
                continue
            if bp.returncode != 0:
                bout = (bp.stdout + "\n" + bp.stderr).strip()
                codes = sorted(set(DIAG_RE.findall(bout)))
                tag = ",".join(codes) if codes else _fmt_rc(bp.returncode)
                failures.append(f"{pname}:build({tag})")
                details.append(f"[{pname}] build failed:\n{bout}")
                continue

            try:
                rp = _run_cmd([*runner, out_bin], env, timeout=10.0, cwd=out_dir)
            except subprocess.TimeoutExpired:
                failures.append(f"{pname}:r-timeout")
                details.append(f"[{pname}] run timeout")
                continue
            finally:
                try:
                    os.unlink(out_bin)
                except OSError:
                    pass

        rout = (rp.stdout + "\n" + rp.stderr).strip()
        if want_trap is None:
            if rp.returncode != 0:
                tc = _parse_trap(rp.stderr)
                tag = f"trap:0x{tc:02x}" if tc is not None else _fmt_rc(rp.returncode)
                failures.append(f"{pname}:{tag}")
                details.append(f"[{pname}] expected exit 0, got {tag}:\n{rout}")
        else:
            tc = _parse_trap(rp.stderr)
            if rp.returncode == 0:
                failures.append(f"{pname}:exit0")
                details.append(f"[{pname}] expected trap 0x{want_trap:02x}, got exit 0:\n{rout}")
            elif tc != want_trap:
                tag = f"0x{tc:02x}" if tc is not None else _fmt_rc(rp.returncode)
                failures.append(f"{pname}:got {tag}")
                details.append(f"[{pname}] expected trap 0x{want_trap:02x}, got {tag}:\n{rout}")

    if not failures:
        lbl = "ok" if want_trap is None else f"0x{want_trap:02x}"
        return RunResult(True, f"{lbl} ({ran}/{ran})")
    return RunResult(False, ", ".join(failures[:3]) + ("..." if len(failures) > 3 else ""), "\n".join(details))


def run_case(qq_bin: str, tag: str, case: Case, tmp_dir: str, env: dict[str, str], allow_xfail: bool) -> RunResult:
    sub = os.path.join(tmp_dir, tag, case.name)
    os.makedirs(sub)
    for rel, content in case.extra_files:
        ep = os.path.join(sub, rel)
        os.makedirs(os.path.dirname(ep), exist_ok=True)
        with open(ep, "w", encoding="utf-8") as efh:
            efh.write(content)
    src = os.path.join(sub, case.src_rel if case.extra_files else f"{case.name}.qq")
    os.makedirs(os.path.dirname(src), exist_ok=True)
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(case.code)
    cenv = {k: v for k, v in env.items() if k != "QQ_STD"} if case.clear_qq_std else env
    ccwd = sub if case.clear_qq_std else ROOT
    if case.kind == "check":
        res = eval_check(qq_bin, case, src, cenv, cwd=ccwd)
    else:
        res = eval_run(qq_bin, case, src, sub, env)
    if not res.ok and allow_xfail and case.selfhost_strict:
        res.xfail = True
    return res


def fmt_expected(case: Case) -> str:
    if case.kind == "run":
        n = len(case.profiles)
        if case.profiles == ALL_RT_PROFILES:
            scope = "Darwin arm64/nat dev+rel" if case.requires_extern else "direct/nat dev+rel"
        elif case.profiles == ALL_RT_INTERP_PROFILES:
            scope = "interp+a64/nat"
        elif case.profiles == DEV_RT_PROFILES:
            scope = "a64/nat dev"
        elif case.profiles == NAT_O3_PROFILES:
            scope = "nat -O3 dev+rel"
        else:
            scope = f"{n}x"
        return f"{case.expected} ({scope})"
    return case.expected


def _is_batchable_run(case: Case) -> bool:
    if case.kind != "run" or case.expected != "pass":
        return False
    if case.extra_files or case.clear_qq_std or case.requires_extern:
        return False
    if any(tok in case.code for tok in _UNSAFE_BATCH_TOKENS):
        return False
    if len(_MAIN_DECL_RE.findall(case.code)) != 1 or _MAIN_RET_RE.search(case.code):
        return False
    m = _MAIN_DECL_RE.search(case.code)
    if not m:
        return False
    line_end = case.code.find("\n", m.start())
    sig_line = case.code[m.start():line_end if line_end != -1 else len(case.code)]
    if "!" in sig_line:
        return False
    # Skip cases where `main()` implicitly propagates errors with `?` or `fail`.
    body = case.code[m.start():]
    lines = body.splitlines()
    main_lines = [lines[0]]
    for ln in lines[1:]:
        if ln and not ln[0].isspace():
            break
        main_lines.append(ln)
    main_text = "\n".join(main_lines)
    if re.search(r"[\w)\]]\?(?!\?)", main_text) or "fail " in main_text:
        return False
    return True


def _avail_cpus() -> int:
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 4


def _is_batchable_check(case: Case) -> bool:
    if case.kind != "check" or case.extra_files or case.clear_qq_std or case.check_flags or case.must_not_contain_re:
        return False
    # JSON supplies E100 when a diagnostic has no code. Check the text that users see.
    if case.expected == "err:E100":
        return False
    # Parse/lex errors abort before semantic checking of sibling files, and deep nesting stress
    # cases can trigger slow cross-module passes if paired with globals, so keep both solo.
    if case.expected.startswith("err:E0") or case.name.startswith("depth_") or case.code.count("{") > 40:
        return False
    return case.expected == "pass" or case.expected.startswith("err:")


def run_check_batch(
    qq_bin: str,
    tag: str,
    batch_id: int,
    cases: list[Case],
    tmp_dir: str,
    env: dict[str, str],
    allow_xfail: bool,
) -> dict[str, RunResult]:
    bdir = os.path.join(tmp_dir, tag, f"_chkbatch_{batch_id}")
    paths: list[tuple[Case, str]] = []
    for idx, c in enumerate(cases):
        sub = os.path.join(bdir, f"k{idx}")
        os.makedirs(sub)
        p = os.path.join(sub, f"{c.name}.qq")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(c.code)
        paths.append((c, p))
    cmd = [qq_bin, "check", "--json", *(p for _, p in paths)]
    try:
        cp = _run_cmd(cmd, env, timeout=10.0, cwd=ROOT)
        data = json.loads(cp.stdout)
    except (subprocess.TimeoutExpired, ValueError, TypeError):
        return {c.name: run_case(qq_bin, tag, c, tmp_dir, env, allow_xfail) for c in cases}
    if cp.returncode < 0 or not isinstance(data, dict):
        return {c.name: run_case(qq_bin, tag, c, tmp_dir, env, allow_xfail) for c in cases}
    by_file: dict[str, list[dict]] = {}
    for item in data.get("errors", ()):
        if isinstance(item, dict) and isinstance(item.get("file"), str):
            by_file.setdefault(os.path.abspath(item["file"]), []).append(item)
    out: dict[str, RunResult] = {}
    for c, p in paths:
        errs = by_file.get(os.path.abspath(p), [])
        if c.expected == "pass":
            if not errs and not c.must_not_contain_re:
                out[c.name] = RunResult(True, "ok")
                continue
        else:
            want = c.expected.split(":", 1)[1]
            codes = sorted({e.get("code", "") for e in errs if e.get("code")})
            extra = [x for x in codes if x != want and x not in c.allow_extra]
            cnt = sum(1 for e in errs if e.get("code") == want)
            blob = "\n".join(
                f"error[{e.get('code', '')}]: {e.get('msg', '')}" for e in errs
            )
            sub_ok = all(s in blob for s in c.must_contain)
            neg_ok = True if not c.must_not_contain_re else (re.search(c.must_not_contain_re, blob) is None)
            if want in codes and not extra and cnt >= c.min_count and sub_ok and neg_ok:
                out[c.name] = RunResult(True, want if c.min_count == 1 else f"{want}×{cnt}")
                continue
        # Per-case fallback preserves exact diagnostics, failure formatting, and xfail semantics.
        out[c.name] = run_case(qq_bin, tag, c, tmp_dir, env, allow_xfail)
    return out


def run_batch(
    qq_bin: str,
    tag: str,
    batch_id: int,
    cases: list[Case],
    tmp_dir: str,
    env: dict[str, str],
    allow_xfail: bool,
) -> dict[str, RunResult]:
    bdir = os.path.join(tmp_dir, tag, f"_batch_{batch_id}")
    os.makedirs(bdir)
    imports: list[str] = []
    calls: list[str] = []
    for idx, c in enumerate(cases):
        mod = f"c{idx}"
        rewritten = _MAIN_DECL_RE.sub("qq_smat_case(", c.code, count=1)
        with open(os.path.join(bdir, f"{mod}.qq"), "w", encoding="utf-8") as fh:
            fh.write(rewritten)
        imports.append(f"import {mod}")
        calls.append(f" {mod}.qq_smat_case()")
    driver_src = (
        "\n".join(imports)
        + "\n\nmain() uses alloc io mem net panic state sync:\n"
        + "\n".join(calls)
        + "\n"
    )
    driver_path = os.path.join(bdir, "driver.qq")
    with open(driver_path, "w", encoding="utf-8") as fh:
        fh.write(driver_src)
    driver_case = Case(
        name=f"batch_{batch_id}",
        category=cases[0].category,
        kind="run",
        expected="pass",
        code=driver_src,
        profiles=cases[0].profiles,
    )
    res = eval_run(qq_bin, driver_case, driver_path, bdir, env)
    if res.ok:
        return {c.name: RunResult(True, res.summary) for c in cases}
    # Automatic per-case fallback preserves exact failure attribution and xfail semantics.
    return {c.name: run_case(qq_bin, tag, c, tmp_dir, env, allow_xfail) for c in cases}


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="qq adversarial safety regression matrix")
    ap.add_argument("--mode", choices=("stage0", "selfhost", "both"), default="stage0")
    ap.add_argument("--both", action="store_true", help="Alias for --mode both")
    ap.add_argument("--qq", default=None, help="Override compiler binary (stage0, or selfhost if --mode selfhost)")
    ap.add_argument("--selfhost", default=None, help=f"Self-hosted compiler binary (default {DEFAULT_SELFHOST})")
    ap.add_argument("--strict", "--expect-selfhost-strict", dest="strict", action="store_true",
                    help="Require E122-E135 (strict safety) to pass on selfhost")
    ap.add_argument("--owner-drop-regressions", action="store_true",
                    help="Run the temporary-owner runtime, shadow, and LSan gate")
    ap.add_argument("--category", choices=("spatial", "arith", "cap", "temporal"), default=None)
    ap.add_argument("-k", "--filter", action="append", help="Match any of these case name substrings (repeatable)")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, _avail_cpus()))
    ap.add_argument("--no-batch", action="store_true", help="Disable batching of passing runtime cases")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print failure details")
    args = ap.parse_args(argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    if args.both:
        args.mode = "both"
    return args


def run_owner_drop_regressions(stage0_bin: str, selfhost_bin: str) -> int:
    if not __debug__:
        print("error: --owner-drop-regressions requires Python assertions", file=sys.stderr)
        return 2
    if sys.platform != "linux":
        print("error: --owner-drop-regressions requires Linux LeakSanitizer", file=sys.stderr)
        return 2
    wanted = (
        "iteration_indexed_owner",
        "for_method_temp_owner_f134",
        "array_projection_cleanup",
        "array_projection_cleanup_no_warning",
        "array_projection_fallible_call",
        "array_projection_sync_view",
        "array_projection_two_views",
        "array_projection_compare_saved_left_frame",
        "array_projection_compare_at_frame_limit",
        "array_projection_view_close",
        "array_projection_view_escape",
        "array_projection_deferred_read",
        "array_projection_close_effect",
        "iteration_view_direct_control",
        "iteration_view_may_return",
        "iteration_view_guard_may_return",
        "projection_slice_read",
        "projection_slice_defer",
        "projection_slice_get_field",
        "projection_slice_arg",
        "projection_slice_arg_writable",
        "projection_slice_compare",
    )
    available = build_cases()
    all_cases = {case.name: case for case in available}
    if len(all_cases) != len(available):
        print("error: duplicate safety case names", file=sys.stderr)
        return 2
    missing = set(wanted) - all_cases.keys()
    if missing:
        print(f"error: missing temporary-owner cases {sorted(missing)}", file=sys.stderr)
        return 2
    # These ownership checks exercise the shadow solver as well as the front end.
    expect_shadow_diagnostic = {
        "array_projection_view_close",
        "array_projection_view_escape",
        "array_projection_deferred_read",
    }
    # Keep mandatory fixtures and include new view producers with their warning controls.
    cases = [replace(case, profiles=(("interp", ("-t", "interp")),)) for case in available
             if case.name in wanted or case.name.startswith("iteration_view_")]
    env = os.environ.copy()
    env["QQ_STD"] = os.path.abspath(env.get("QQ_STD", STD_DIR))
    Path(ROOT, "target").mkdir(exist_ok=True)
    failures: list[str] = []
    failed_cases: set[str] = set()
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qq_owner_drop_", dir=os.path.join(ROOT, "target")) as td:
        temp_root = Path(td)
        try:
            import safety_cfg_parity
            import torture_sanitizers
        except ImportError:
            from . import safety_cfg_parity, torture_sanitizers
        for case in cases:
            for tag, binary in (("stage0", stage0_bin), ("selfhost", selfhost_bin)):
                result = run_case(binary, tag, case, td, env, False)
                status = "PASS" if result.ok else f"FAIL {result.summary}"
                print(f"{status} {case.name} {tag} {case.kind}", flush=True)
                if not result.ok:
                    failed_cases.add(case.name)
                    failures.append(f"{case.name} {tag} {case.kind}: {result.detail or result.summary}")

            source_dir = temp_root / case.name
            for relative, text in (*case.extra_files, (case.src_rel, case.code)):
                path = source_dir / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            source = source_dir / case.src_rel
            cwd = source_dir if case.clear_qq_std else Path(ROOT)
            entry = str(source.relative_to(cwd))
            try:
                reports = []
                for tag, binary in (("stage0", stage0_bin), ("selfhost", selfhost_bin)):
                    report, elapsed_ms = safety_cfg_parity.run(
                        binary, entry, not case.expected.startswith("err:"), cwd=cwd,
                        flags=case.check_flags, clear_qq_std=case.clear_qq_std,
                    )
                    reports.append(report)
                    print(f"PASS {case.name} {tag} safety_cfg_shadow {elapsed_ms:.2f}ms", flush=True)
                safety_cfg_parity.compare(*reports)
                if case.name in expect_shadow_diagnostic:
                    code = case.expected.removeprefix("err:")
                    if not any(row["code"] == code for row in reports[0]["findings"]):
                        raise ValueError(f"missing expected {code} shadow finding")
                print(f"PASS {case.name} Stage 0/Selfhost safety_cfg_shadow parity", flush=True)
            except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
                failed_cases.add(case.name)
                failures.append(f"{case.name} safety_cfg_shadow: {error}")
                print(f"FAIL {case.name} safety_cfg_shadow {error}", file=sys.stderr, flush=True)

            if case.kind == "check":
                continue
            for tag, binary in (("stage0", stage0_bin), ("selfhost", selfhost_bin)):
                result = torture_sanitizers.run_single_source_c11_lsan(
                    case.name, tag, Path(binary), source, temp_root / "lsan" / case.name, timeout_s=30.0
                )
                print(f"{result.status} {case.name} {tag} C11 ASan/UBSan/LSan", flush=True)
                if result.status != "PASS":
                    failed_cases.add(case.name)
                    failures.append(f"{case.name} {tag} sanitizer {result.status}: {result.detail}")

    elapsed = time.monotonic() - t0
    print(f"Temporary-owner gate: {len(cases) - len(failed_cases)}/{len(cases)} cases PASS, "
          f"{len(failures)} findings ({elapsed:.2f}s)")
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    return int(bool(failures))


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    stage0_bin = DEFAULT_STAGE0
    selfhost_bin = args.selfhost or DEFAULT_SELFHOST
    if args.qq:
        if args.mode == "selfhost" and not args.selfhost:
            selfhost_bin = args.qq
        else:
            stage0_bin = args.qq

    stage0_bin = os.path.abspath(stage0_bin)
    selfhost_bin = os.path.abspath(selfhost_bin)
    run_s0 = args.mode in ("stage0", "both")
    run_sh = args.mode in ("selfhost", "both")
    if run_s0 and not os.path.isfile(stage0_bin):
        print(f"error: stage0 binary not found: {stage0_bin}", file=sys.stderr)
        return 2
    if run_sh and not os.path.isfile(selfhost_bin):
        print(f"error: selfhost binary not found: {selfhost_bin}", file=sys.stderr)
        return 2

    if args.owner_drop_regressions:
        if not (run_s0 and run_sh):
            print("error: --owner-drop-regressions requires --both", file=sys.stderr)
            return 2
        return run_owner_drop_regressions(stage0_bin, selfhost_bin)

    cases = build_cases()
    if args.category:
        cases = [c for c in cases if c.category == args.category]
    if args.filter:
        cases = [c for c in cases if any(term in c.name for term in args.filter)]

    if not cases or len({case.name for case in cases}) != len(cases):
        print("error: no matching cases or duplicate case names", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["QQ_STD"] = os.path.abspath(env.get("QQ_STD", STD_DIR))
    t0 = time.monotonic()

    s0_res: dict[str, RunResult] = {}
    sh_res: dict[str, RunResult] = {}
    batch_groups: dict[tuple, list[Case]] = {}
    check_batchable: list[Case] = []
    standalone: list[Case] = []
    for c in cases:
        if not args.no_batch and _is_batchable_run(c):
            batch_groups.setdefault(c.profiles, []).append(c)
        elif not args.no_batch and _is_batchable_check(c):
            check_batchable.append(c)
        else:
            standalone.append(c)
    chunks: list[list[Case]] = []
    for grp in batch_groups.values():
        if len(grp) < 2:
            standalone.extend(grp)
        else:
            for i in range(0, len(grp), 32):
                chunk = grp[i:i + 32]
                if len(chunk) < 2:
                    standalone.extend(chunk)
                else:
                    chunks.append(chunk)
    chk_chunks: list[list[Case]] = []
    if len(check_batchable) < 2:
        standalone.extend(check_batchable)
    else:
        for i in range(0, len(check_batchable), 48):
            chunk = check_batchable[i:i + 48]
            if len(chunk) < 2:
                standalone.extend(chunk)
            else:
                chk_chunks.append(chunk)

    with tempfile.TemporaryDirectory(prefix="qq_smat_") as tmp_dir:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futs = {}
            # Schedule heaviest native-compiling run batches first (LPT), then standalone runs,
            # then check batches, then standalone checks.
            for bid, chunk in enumerate(chunks):
                if run_s0:
                    s0_chunk = [paired_seed_case(c) if run_sh else c for c in chunk]
                    futs[pool.submit(run_batch, stage0_bin, "s0", bid, s0_chunk, tmp_dir, env, False)] = ("s0", None)
                if run_sh:
                    futs[pool.submit(run_batch, selfhost_bin, "sh", bid, chunk, tmp_dir, env, not args.strict)] = ("sh", None)
            standalone_runs = [c for c in standalone if c.kind == "run"]
            standalone_chks = [c for c in standalone if c.kind != "run"]
            for c in standalone_runs:
                if run_s0:
                    seed = paired_seed_case(c) if run_sh else c
                    futs[pool.submit(run_case, stage0_bin, "s0", seed, tmp_dir, env, False)] = ("s0", c.name)
                if run_sh:
                    futs[pool.submit(run_case, selfhost_bin, "sh", c, tmp_dir, env, not args.strict)] = ("sh", c.name)
            for bid, chunk in enumerate(chk_chunks):
                if run_s0:
                    futs[pool.submit(run_check_batch, stage0_bin, "s0", bid, chunk, tmp_dir, env, False)] = ("s0", None)
                if run_sh:
                    futs[pool.submit(run_check_batch, selfhost_bin, "sh", bid, chunk, tmp_dir, env, not args.strict)] = ("sh", None)
            for c in standalone_chks:
                if run_s0:
                    futs[pool.submit(run_case, stage0_bin, "s0", c, tmp_dir, env, False)] = ("s0", c.name)
                if run_sh:
                    futs[pool.submit(run_case, selfhost_bin, "sh", c, tmp_dir, env, not args.strict)] = ("sh", c.name)
            for fut in as_completed(futs):
                tag, name = futs[fut]
                target = s0_res if tag == "s0" else sh_res
                if name is None:
                    target.update(fut.result())
                else:
                    target[name] = fut.result()

    elapsed = time.monotonic() - t0
    print("| Case | Category | Expected | Stage 0 | Selfhost | Status |")
    print("|---|---|---|---|---|---|")
    passed = failed = xfailed = 0
    cat_stats: dict[str, list[int]] = {}
    fail_notes: list[str] = []
    missing = RunResult(False, "missing result")
    for c in cases:
        r0 = s0_res.get(c.name, missing if run_s0 else None)
        r1 = sh_res.get(c.name, missing if run_sh else None)
        c0 = r0.summary if r0 else "—"
        if r1 is None:
            c1 = "—"
        elif r1.xfail:
            c1 = f"XFAIL ({r1.summary})"
        elif not args.strict and c.selfhost_strict and r1.ok:
            c1 = f"XPASS ({r1.summary})"
        else:
            c1 = r1.summary

        cs = cat_stats.setdefault(c.category, [0, 0, 0])
        ok0 = True if r0 is None else r0.ok
        ok1 = True if r1 is None else (r1.ok or r1.xfail)
        if ok0 and ok1:
            if r1 is not None and r1.xfail:
                status = "XFAIL"
                xfailed += 1
                cs[1] += 1
            else:
                status = "PASS"
                passed += 1
                cs[0] += 1
        else:
            status = "FAIL"
            failed += 1
            cs[2] += 1
            if r0 and not r0.ok:
                fail_notes.append(f"=== {c.name} [stage0] ===\n{r0.detail or r0.summary}")
            if r1 and not (r1.ok or r1.xfail):
                fail_notes.append(f"=== {c.name} [selfhost] ===\n{r1.detail or r1.summary}")

        print(f"| `{c.name}` | {c.category} | `{fmt_expected(c)}` | {c0} | {c1} | {status} |")

    cats = ", ".join(f"{k}: {v[0]}P/{v[1]}X/{v[2]}F" for k, v in cat_stats.items())
    print(
        f"\nTotal: {len(cases)} cases — {passed} PASS, {xfailed} XFAIL, {failed} FAIL "
        f"({elapsed:.2f}s, mode={args.mode}, strict={args.strict})\n"
        f"By category: {cats}"
    )
    if fail_notes and args.verbose:
        print("\n" + "\n\n".join(fail_notes))
    elif fail_notes:
        print("\nRe-run with `-v` for full diagnostics. First failure summaries:")
        for note in fail_notes[:12]:
            lines = note.splitlines()
            print("\n".join(lines[:6]))
            if len(lines) > 6:
                print("  ...")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
