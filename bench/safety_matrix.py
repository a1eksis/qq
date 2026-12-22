#!/usr/bin/env python3
"""Compare qq diagnostics and runtime behavior across bootstrap and self-hosted compilers."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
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
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qq")
DEFAULT_SELFHOST = os.path.join(ROOT, "bin", "qq")

TRAP_RE = re.compile(r"(?:qq trap\s+|QQ_TRAP\s+|trapped with code\s+)(0x[0-9a-fA-F]+|[0-9]+)")
DIAG_RE = re.compile(r"\b(E\d{3})\b")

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
        has = want in codes
        if cp.returncode == 0 and has:
            return RunResult(True, f"warn {want}", out)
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


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="qq adversarial safety regression matrix")
    ap.add_argument("--mode", choices=("stage0", "selfhost", "both"), default="stage0")
    ap.add_argument("--both", action="store_true", help="Alias for --mode both")
    ap.add_argument("--qq", default=None, help="Override compiler binary (stage0, or selfhost if --mode selfhost)")
    ap.add_argument("--selfhost", default=None, help=f"Self-hosted compiler binary (default {DEFAULT_SELFHOST})")
    ap.add_argument("--strict", "--expect-selfhost-strict", dest="strict", action="store_true",
                    help="Require E122-E135 (strict safety) to pass on selfhost")
    ap.add_argument("--category", choices=("spatial", "arith", "cap", "temporal"), default=None)
    ap.add_argument("-k", "--filter", action="append", help="Match any of these case name substrings (repeatable)")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 4))
    ap.add_argument("-v", "--verbose", action="store_true", help="Print failure details")
    args = ap.parse_args(argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    if args.both:
        args.mode = "both"
    return args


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
    with tempfile.TemporaryDirectory(prefix="qq_smat_") as tmp_dir:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futs = {}
            for c in cases:
                if run_s0:
                    seed = paired_seed_case(c) if run_sh else c
                    futs[pool.submit(run_case, stage0_bin, "s0", seed, tmp_dir, env, False)] = ("s0", c.name)
                if run_sh:
                    futs[pool.submit(run_case, selfhost_bin, "sh", c, tmp_dir, env, not args.strict)] = ("sh", c.name)
            for fut in as_completed(futs):
                tag, name = futs[fut]
                (s0_res if tag == "s0" else sh_res)[name] = fut.result()

    elapsed = time.monotonic() - t0
    print("| Case | Category | Expected | Stage 0 | Selfhost | Status |")
    print("|---|---|---|---|---|---|")
    passed = failed = xfailed = 0
    cat_stats: dict[str, list[int]] = {}
    fail_notes: list[str] = []
    for c in cases:
        r0 = s0_res.get(c.name)
        r1 = sh_res.get(c.name)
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
