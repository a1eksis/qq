#!/usr/bin/env python3
"""Adversarial memory-safety audit & Wave 8H roadmap harness for qq vs Rust.

Runs every probe in ``bench/cases/safety_beyond_rust.py`` against BOTH Stage 0
(``./target/release/qq``) and Selfhost (``./bin/qq``), executes live runtime
proofs of confirmed P0 holes, and prints a structured Markdown scorecard plus
a line-count-safe Wave 8H compiler implementation roadmap.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import glob
import json
import os
import platform
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Optional

if __package__:
    from .cases.safety_beyond_rust import PROBES, RUNTIME_PROOFS, RuntimeProof, SafetyProbe
else:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from cases.safety_beyond_rust import PROBES, RUNTIME_PROOFS, RuntimeProof, SafetyProbe

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qq")
DEFAULT_SELFHOST = os.path.join(ROOT, "bin", "qq")

DIAG_RE = re.compile(r"\b(E\d{3})\b")


@dataclass(frozen=True)
class ProbeOutcome:
    tag: str       # "PASS" | "ERR(E...)" | "CRASH(...)" | "TIMEOUT"
    rc: int
    first_line: str
    detail: str
    extra: str = ""


@dataclass(frozen=True)
class RuntimeOutcome:
    confirmed: bool
    status: str
    observed: str


def _fmt_rc(rc: int) -> str:
    if rc < 0:
        try:
            return f"CRASH({signal.Signals(-rc).name})"
        except ValueError:
            return f"CRASH(sig{-rc})"
    return f"ERR(rc={rc})"


def _run_probe_bin(qq_bin: str, probe: SafetyProbe, src_path: str, env: dict[str, str]) -> ProbeOutcome:
    cmd = [qq_bin, *probe.cmd, src_path]
    try:
        cp = subprocess.run(
            cmd,
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=8.0,
        )
    except subprocess.TimeoutExpired:
        return ProbeOutcome("TIMEOUT", -1, "timeout", " ".join(cmd))

    out = (cp.stdout + "\n" + cp.stderr).strip()
    codes = sorted(set(DIAG_RE.findall(out)))
    first = out.splitlines()[0] if out else ""
    extra = ""

    if cp.returncode == 0:
        if "--json" in probe.cmd and cp.stdout.strip():
            try:
                data = json.loads(cp.stdout)
                if "proved" in data:
                    extra = f"proved={data['proved']} disproved={data['disproved']} unknown={data['unknown']}"
            except json.JSONDecodeError:
                pass
        return ProbeOutcome("PASS", 0, first, out, extra)

    if cp.returncode < 0:
        return ProbeOutcome(_fmt_rc(cp.returncode), cp.returncode, first, out)

    tag = f"ERR({','.join(codes)})" if codes else _fmt_rc(cp.returncode)
    return ProbeOutcome(tag, cp.returncode, first, out)


def _run_probe(
    stage0_bin: str,
    selfhost_bin: str,
    probe: SafetyProbe,
    tmp_dir: str,
    env: dict[str, str],
) -> tuple[str, ProbeOutcome, ProbeOutcome]:
    sub = os.path.join(tmp_dir, "probes", probe.name)
    os.makedirs(sub, exist_ok=True)
    src = os.path.join(sub, f"{probe.name}.qq")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(probe.code)
    r0 = _run_probe_bin(stage0_bin, probe, src, env)
    r1 = _run_probe_bin(selfhost_bin, probe, src, env)
    return probe.name, r0, r1


def _run_runtime_proof(
    qq_bin: str,
    proof: RuntimeProof,
    tmp_dir: str,
    env: dict[str, str],
) -> tuple[str, RuntimeOutcome]:
    sub = os.path.join(tmp_dir, "rt", proof.name)
    os.makedirs(sub, exist_ok=True)
    src = os.path.join(sub, f"{proof.name}.qq")
    out_bin = os.path.join(sub, proof.name)
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(proof.code)

    system = platform.system()
    machine = platform.machine().lower()
    runner: list[str] = []
    if system == "Linux":
        target = "aarch64-linux"
        if machine not in ("aarch64", "arm64"):
            qemu = shutil.which("qemu-aarch64")
            if qemu is None:
                return proof.name, RuntimeOutcome(False, "SKIP_NO_AARCH64_RUNNER", "")
            runner = [qemu]
    elif system == "Darwin" and machine in ("aarch64", "arm64"):
        target = "aarch64"
    else:
        return proof.name, RuntimeOutcome(False, "SKIP_NO_AARCH64_RUNNER", "")

    try:
        bp = subprocess.run(
            [qq_bin, "build", "-t", target, "-o", out_bin, src],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10.0,
        )
    except subprocess.TimeoutExpired:
        return proof.name, RuntimeOutcome(False, "BUILD_TIMEOUT", "")

    if bp.returncode != 0:
        out = (bp.stdout + "\n" + bp.stderr).strip()
        codes = sorted(set(DIAG_RE.findall(out)))
        return proof.name, RuntimeOutcome(False, f"FIXED/BLOCKED({','.join(codes) or bp.returncode})", out.splitlines()[0] if out else "")

    try:
        rp = subprocess.run(
            [*runner, out_bin],
            cwd=sub,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=8.0,
        )
    except subprocess.TimeoutExpired:
        return proof.name, RuntimeOutcome(False, "RUN_TIMEOUT", "")
    except OSError as exc:
        return proof.name, RuntimeOutcome(False, f"RUN_UNAVAILABLE({exc.errno})", "")
    finally:
        try:
            os.unlink(out_bin)
        except OSError:
            pass

    stdout = rp.stdout.strip()
    if rp.returncode != 0:
        return proof.name, RuntimeOutcome(False, f"RUN_FAILED(rc={rp.returncode})", stdout or rp.stderr.strip())

    confirmed = False
    if proof.expected_bug_out is not None:
        confirmed = stdout == proof.expected_bug_out
    elif proof.expected_bug_int is not None:
        try:
            confirmed = int(stdout) == proof.expected_bug_int
        except ValueError:
            confirmed = False
    elif proof.expected_safe_int is not None:
        try:
            confirmed = int(stdout) != proof.expected_safe_int
        except ValueError:
            confirmed = True

    status = "EXPLOITED" if confirmed else "NO_REPRO"
    return proof.name, RuntimeOutcome(confirmed, status, stdout.replace("\n", ", "))


def _measure_std_zero_trust() -> tuple[int, int]:
    std_files = sorted(glob.glob(os.path.join(STD_DIR, "*.qq")))
    zero = 0
    for path in std_files:
        with open(path, encoding="utf-8") as fh:
            code = "\n".join(re.sub(r"//.*", "", ln) for ln in fh)
        if not re.search(r"\btrust\b", code):
            zero += 1
    return zero, len(std_files)


def _measure_root_tcb(qq_bin: str, tmp_dir: str, env: dict[str, str]) -> Optional[dict[str, int]]:
    src = os.path.join(tmp_dir, "tcb_root_check.qq")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write('import std/str\nmain() uint: str.parse_u64("42") !_: 0\n')
    try:
        cp = subprocess.run(
            [qq_bin, "safety", "--json", src],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=8.0,
        )
        if cp.returncode == 0 and cp.stdout.strip():
            data = json.loads(cp.stdout)
            return {
                "root_unsafe_blocks": int(data.get("root_unsafe_blocks", -1)),
                "root_uses_mem": int(data.get("root_uses_mem", -1)),
                "unsafe_blocks": int(data.get("unsafe_blocks", -1)),
                "proved": int(data.get("proved", -1)),
            }
    except (subprocess.TimeoutExpired, json.JSONDecodeError, ValueError):
        pass
    return None


def _combined_obs(r0: ProbeOutcome, r1: ProbeOutcome) -> str:
    if r0.tag == r1.tag:
        return r0.tag
    return f"DIFF(S0={r0.tag},SH={r1.tag})"


def _print_roadmap() -> None:
    print(
        """
## 5. Prioritized Wave 8H Compiler Implementation Blueprint (Line-Count-Safe <= 500 LoC/file)

> Every file in `src/check/` and `selfhost/src/` enforces a strict **500-line ceiling**.
> Current headroom hotspots:
> - **Full (0-9 lines left)**: `safety_borrow.rs` (500), `safety_field.rs` (500), `safety_sum.rs` (500), `safety_util.rs` (500), `safety_pointer.rs` (499), `safety_expr.rs` (496), `safety.rs` (493), `safety_state.rs` (491); selfhost `safety_borrow.qq` (500), `safety_expr.qq` (500), `safety_state.qq` (500), `safety.qq` (499), `safety_alias.qq` (498), `safety_sum.qq` (498), `safety_util.qq` (497).
> - **Spacious drop-in modules**: `src/check/safety/` subdir (already has `loops.rs` at 60 lines -> add `safety/store.rs`, `safety/sync.rs`, `safety/lambda_flow.rs`), `safety_alias.rs` (311/500), `safety_arena.rs` (453/500), `safety_defer.rs` (474/500), `reserve.rs` (74/500); selfhost `safety_flags.qq` (76/500), `safety_index.qq` (87/500), `safety_store.qq` (83/500), `safety_chk.qq` (280/500), `lambda.qq` (288/500).

### Phase 1 (P0 — Close Every Confirmed Soundness Hole FIRST)

1. **P0-A: Fix `contains_mut_ptr([]T)` + aggregate `call_arg_is_mut` / `push_arg_borrows` (Closes Cluster A3 + P1 closure parity — 11 probes!)**
   - `src/check/safety_util.rs:183-184` & `selfhost/src/safety_util.qq:223-224`: Move `Ty::Slice(_)` / `K_SLICE` into the `return true` arm alongside `Ty::Bytes` (until `const []T` exists, every `[]T` is mutable!).
   - `src/check/safety_borrow.rs:368-379,400` -> delegate helper to `src/check/safety_alias.rs` (189 lines free) so `call_arg_is_mut` and `push_elem`/`mut_t` use `contains_mut_ptr(t)` for `Struct`/`Enum`/`Opt`/`Array`/`Slice`/`Closure`.
   - `selfhost/src/safety_alias.qq:155,186,215,293`: Replace `sm.is_iface(ty)` with `sm.is_iface(ty) || sm.tys[ty].kind == K_CLOSURE` (or `safety_util.contains_mut_ptr0(sm, ty)`), closing all Selfhost closure-aliasing parity regressions immediately.
   - `src/check/safety_state.rs:270` & `selfhost/src/safety_state.qq:370`: Stop skipping invalidation for `owner & SLICE_PARAM != 0` when mutating elements of an incoming slice param (`a[0] = ...`), while still preserving rebind separation (`old = s; s = t`).

2. **P0-B: Close Indirect-Store & Summary-Laundering Holes (Closes Cluster A2 — 9 probes!)**
   - **New helper `src/check/safety/store.rs`** (called in 1 line from `safety.rs:404,411` and `safety_alias.rs:71`) & **`selfhost/src/safety_store.qq`** (417 lines free):
     - In `store_owners`: when peeling `Expr::Deref`, `Expr::Field` through `*T`, or `Expr::Index` through `[]T`, resolve pointee roots via `st.borrows[ptr]` + `st.pointers` + `expr_owners(base)` and attach `own` (both `borrows` and `arena_borrows`) to every target owner (`s`, `h`, `arr`, `v`).
     - In `safety.rs:411` (`val_esc` on `Stmt::Assign`): when `local_root_vid` is `None` on `*pp = &x` / `p.f = &x`, propagate `st.alias.insert(root)` to all pointees of `pp` (and emit `E122` if any pointee is a param / param-alias).
     - In `safety_sum.rs:236-244` (`stmts_flow`) & `selfhost/src/safety_sum.qq`: track local pointer aliases (`fl.direct` + `fl.env`) on `Stmt::Assign` through `Deref`/`Field`/`Index` so `*q = a` / `q.p = a` taints the pointed-to local's `fl.env` (eliminating `fn_ret_borrows == 0` laundering!) AND tracks global/capture alias bits in `fl.env` (eliminating `q = &v; q.push(p)` closure escape!).

3. **P0-C: Close Summary Blind Spots (`Expr::Lambda`, `WithField` Close) & Enforce Deep `const` (Closes Cluster A4 + A1 `Shared` race + P1 `const` diff — 7 probes!)**
   - **New helper `src/check/safety/lambda_flow.rs`** (1-line hook in `safety_sum.rs:309`) & **`selfhost/src/safety_store.qq`**:
     - Add `Expr::Lambda` arm to `expr_flow`: map each captured variable (including `self` -> bit 0 and params -> bit `i+1`) into `fl.env` and merge the closure thunk's `(mut_p, ret, glob, close, ar_m)` summary back into the enclosing function! This simultaneously fixes `a1_closure_self_shared_race`, `a4_closure_self_mut_e130`, `a4_closure_self_mut_const_e114`, and `a4_closure_param_wrapper_e130`!
   - `src/check/safety_arena.rs:170` & `selfhost/src/safety_arena.qq`: Handle `ExprRes::WithField(wn, ..)` in `direct_mask_ext` by resolving `wn` through `direct`/`env` (fixes `a4_with_close_summary_bypass` live double-close!).
   - `src/check/fx.rs:340-351` & `selfhost/src/consts.qq:471-482`: Align BOTH compilers on **deep `const` propagation** through `Ty::Ptr`, `Ty::Slice`, and `Ty::Bytes` fields of a `const *T` (fixing `a4_const_ptr_shallow_mut_ptr_field` AND `p1_const_struct_slice_diff`!).

4. **P0-D: Close `par.*` FnVal Send Bypass & Safe `sync.Pool` Ownership (Closes Cluster A1 — 4 probes!)**
   - `src/check/safety_expr.rs` (delegate to `src/check/lambda.rs:186`, 36 lines free) & `selfhost/src/lambda.qq:42` (212 lines free): Check `check_par_call_send` on **`ExprRes::FnVal(f)`** as well as `ExprRes::Fn(f)` / `MethodCall` (and also verify `GenericRef` instantiation sites for `par.*` / `sync.*`).
   - `std/sync.qq:260`: Wrap `*Pool` in an owning value struct `struct PoolHandle: p *Pool` (with `.close()` freeing and nulling `p`, non-copyable owning semantics) so `sync.pool_new()` returns an affine owner instead of a raw copyable `*Pool` (closes `a1_sync_pool_double_close_uaf` & `a1_sync_pool_uaf_via_box`).

5. **P0-E: Close Destructor Leaks & `defer` Pointer Rebind (Closes Cluster A5 + P1 defer diff — 5 probes!)**
   - `src/check/safety_defer.rs:115` & `selfhost/src/safety_defer.qq`: When registering `defer p.close()` on a pointer variable `p`, ALSO insert `p` into `st.deferred` (rejecting reassignment `p = &b` with `E123` while `defer` depends on `p`!). Unify `E123` vs `E130` ordering between `safety_defer.rs:164` and `safety_defer.qq:173`.
   - `src/check/implicit.rs:320` & `selfhost/src/drop_live.qq`: Generalize `replace_field` (or emit `drop_val(&target)` before assignment) for nested owning struct fields (`o.inn.b = ...`), deref overwrites (`*p = ...`), and array element overwrites (`a[i] = ...`), or reject un-droppable indirect overwrites with `E123` until implicit drop lowering handles arbitrary place expressions.

### Phase 2 (P1 — Expressiveness Parity & Beyond-Rust Leap)

6. **P1-A: Zero-Annotation Immutable Slices (`const []T`) (Closes Cluster B1 — 3 probes)**
   - Add `is_const: bool` to `Ty::Slice { is_const, inner }` (making `str` cleanly alias `const []byte` for borrow rules, while keeping `str` UTF-8 semantics).
   - Auto-coerce `[]T`, `T[N]`, and `const T[N]` to `const []T`; treat `const []T` as shared/read-only in `call_arg_is_mut` (`false`) and `is_const_lvalue` (`true`), enabling `dot(v[..], v[..])`, `overlap(rs[..], rs[..])`, and `sum(K[..])` with ZERO `'a` annotations.

7. **P1-B: Strict `Sync` Trait Distinction for `par.Shared<T>` / `par.for_each` / `par.reduce`**
   - Add `is_sync_ty` in `src/check/safety/sync.rs` & `selfhost/src/safety_chk.qq`:
     - Deeply immutable POD + `const` containers + synchronized primitives (`Atomic`, `Mutex`, `RwLock`, `Semaphore`, `Barrier`, `Once`, `Cancel`, `Chan<T: Send>`, `Locked<T: Send>`, `SharedLock<T: Send>`, `Shared<T: Send+Sync>`) are `Sync`.
     - Require `T: Send + Sync` on `par.Shared<T>`, `par.for_each<C>`, `par.reduce<C>`.

8. **P1-C: Precision Field Borrows (`str`-Field Preservation) & Expanded Splits / Two-Phase Borrows (Closes Clusters B2, B3, B4 — 7 probes)**
   - `src/check/safety_field.rs` (extract helper into `src/check/safety/field_split.rs`) & `selfhost/src/safety_field.qq`:
     - Allow `inline_field` on local `Ty::Struct` to recognize scalar field writes (`lx.pos += 1`) as disjoint from `str` / `str.Buf` sibling fields (`lx.src`).
     - Extend `SafetySummaries` with per-field return/mutation bitmasks for small structs (`<= 8` fields, e.g. `Parser{src, pos}`): if `Parser.next()` only reads immutable field `src` (bit 0) and only mutates scalar field `pos` (bit 1), returned views borrow only `p.src`, never invalidated by `p.pos`!
   - `src/check/safety_alias.rs:163-201` & `selfhost/src/safety_index.qq`: Lift `args.len() == 2` and scalar-only element restrictions in `slice_bounds` to support N-way splits (`a[..i], a[i..j], a[j..]`), POD struct slices (`[]Pt`), extra scalar args, and local slice-bound tracking (`lo = a[..m]; hi = a[m..]`).
   - `src/check/reserve.rs:44` & `selfhost/src/reserve.qq`: Extend `reservation_head` from `parameter_root` to unaliased locals (`use vm = Vm{...}; vm.items.push(vm.mk_ty())` and `eval(&vm, vm.mk_ty())`).

### Phase 3 (Beyond-Rust Strategic Guarantees — Wave 8I+)

- **`qq verify --strict-zero`**: Fail CI if any function in root crate has `unknown > 0` or `disproved > 0` (turning bounds, division, and `req`/`ens` contracts into mathematically proved zero-panic guarantees with zero external tools).
- **`trust` Proof Obligations (`trust req ...`)**: Require every `trust` block to document/assert its safety precondition, surfaced in `qq safety --json` alongside `root_unsafe_blocks=0` CI gates.
- **Whole-Program Effect & Stack Certificates**: Combine `--freestanding`, `--stack-limit N`, `root_unsafe_blocks=0`, and `verify --strict-zero` into a single signed build safety certificate (`qq safety --cert`).
"""
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Audit qq v0.8.1 memory-safety gaps vs Rust")
    ap.add_argument("--stage0", default=DEFAULT_STAGE0, help=f"Stage 0 compiler binary (default {DEFAULT_STAGE0})")
    ap.add_argument("--selfhost", default=DEFAULT_SELFHOST, help=f"Selfhost compiler binary (default {DEFAULT_SELFHOST})")
    ap.add_argument(
        "--axis",
        choices=("A_SOUNDNESS", "A_PARITY", "B_EXPRESSIVENESS", "C_BEYOND_RUST"),
        default=None,
        help="Run only one audit axis",
    )
    ap.add_argument("--no-runtime", action="store_true", help="Skip live aarch64 runtime exploit proofs")
    ap.add_argument("-j", "--jobs", type=int, default=1, help="Parallel workers (default 1 for serial safety)")
    ap.add_argument("--json", action="store_true", help="Print machine-readable JSON report instead of Markdown")
    ap.add_argument("--check-target", action="store_true", help="Exit 1 if any probe has not yet reached qq_target_v08")
    args = ap.parse_args(argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    s0_bin = os.path.abspath(args.stage0)
    sh_bin = os.path.abspath(args.selfhost)
    for lbl, path in (("stage0", s0_bin), ("selfhost", sh_bin)):
        if not os.path.isfile(path):
            print(f"error: {lbl} binary not found: {path}", file=sys.stderr)
            return 2

    probes = [p for p in PROBES if args.axis is None or p.axis == args.axis]
    if not probes:
        print("error: no matching probes", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["QQ_STD"] = os.path.abspath(env.get("QQ_STD", STD_DIR))
    t0 = time.monotonic()

    results: dict[str, tuple[ProbeOutcome, ProbeOutcome]] = {}
    rt_results: dict[str, RuntimeOutcome] = {}
    tcb_info: Optional[dict[str, int]] = None

    with tempfile.TemporaryDirectory(prefix="qq_safety_audit_") as tmp_dir:
        if args.jobs == 1:
            for p in probes:
                name, r0, r1 = _run_probe(s0_bin, sh_bin, p, tmp_dir, env)
                results[name] = (r0, r1)
        else:
            with ThreadPoolExecutor(max_workers=args.jobs) as pool:
                futs = [pool.submit(_run_probe, s0_bin, sh_bin, p, tmp_dir, env) for p in probes]
                for fut in as_completed(futs):
                    name, r0, r1 = fut.result()
                    results[name] = (r0, r1)

        if not args.no_runtime and args.axis in (None, "A_SOUNDNESS"):
            for proof in RUNTIME_PROOFS:
                name, out = _run_runtime_proof(sh_bin, proof, tmp_dir, env)
                rt_results[name] = out

        if args.axis in (None, "C_BEYOND_RUST"):
            tcb_info = _measure_root_tcb(sh_bin, tmp_dir, env)

    elapsed = time.monotonic() - t0
    zero_trust_std, total_std = _measure_std_zero_trust()

    p0_probes = [p for p in probes if p.severity == "P0_SOUNDNESS"]
    accepted_p0 = [p for p in p0_probes if _combined_obs(*results[p.name]) == "PASS"]
    runtime_by_probe: dict[str, list[RuntimeOutcome]] = {}
    for proof in RUNTIME_PROOFS:
        if proof.name in rt_results:
            runtime_by_probe.setdefault(proof.probe_name, []).append(rt_results[proof.name])
    confirmed_p0 = [p for p in accepted_p0 if any(out.confirmed for out in runtime_by_probe.get(p.name, []))]
    unverified_p0 = [
        p for p in accepted_p0
        if not runtime_by_probe.get(p.name)
        or all(
            out.status.startswith("SKIP_")
            or out.status.startswith("RUN_")
            or out.status == "BUILD_TIMEOUT"
            for out in runtime_by_probe[p.name]
        )
    ]
    confirmed_parity = [p for p in probes if p.severity == "P1_PARITY" and results[p.name][0].tag != results[p.name][1].tag]
    unexpected_parity = [p for p in probes if p.severity != "P1_PARITY" and results[p.name][0].tag != results[p.name][1].tag]
    confirmed_expr = [p for p in probes if p.severity == "P1_EXPRESSIVENESS" and results[p.name][0].tag.startswith("ERR(")]
    confirmed_adv = [p for p in probes if p.severity == "C_ADVANTAGE" and _combined_obs(*results[p.name]) == p.qq_target_v08]
    exploited_rt = [pr for pr in RUNTIME_PROOFS if pr.name in rt_results and rt_results[pr.name].confirmed]
    crashes = [p.name for p in probes if results[p.name][0].tag.startswith("CRASH") or results[p.name][1].tag.startswith("CRASH")]

    if args.json:
        payload = {
            "elapsed_s": round(elapsed, 3),
            "counts": {
                "total_probes": len(probes),
                "confirmed_p0_soundness": len(confirmed_p0),
                "accepted_p0_candidates": len(accepted_p0),
                "unverified_p0_candidates": len(unverified_p0),
                "confirmed_p1_parity": len(confirmed_parity) + len(unexpected_parity),
                "confirmed_p1_expressiveness": len(confirmed_expr),
                "confirmed_beyond_rust": len(confirmed_adv),
                "runtime_exploits_confirmed": len(exploited_rt),
                "std_zero_trust": zero_trust_std,
                "std_total": total_std,
                "crashes": len(crashes),
            },
            "root_tcb_sample": tcb_info,
            "probes": [
                {
                    "name": p.name,
                    "axis": p.axis,
                    "cluster": p.cluster,
                    "severity": p.severity,
                    "rust_behavior": p.rust_behavior,
                    "qq_expected_now": p.qq_expected_now,
                    "qq_target_v08": p.qq_target_v08,
                    "stage0": results[p.name][0].tag,
                    "selfhost": results[p.name][1].tag,
                    "summary": p.summary,
                    "root_cause": p.root_cause,
                }
                for p in probes
            ],
            "runtime_proofs": [
                {
                    "name": pr.name,
                    "probe_name": pr.probe_name,
                    "kind": pr.kind,
                    "confirmed": rt_results[pr.name].confirmed,
                    "status": rt_results[pr.name].status,
                    "observed": rt_results[pr.name].observed,
                }
                for pr in RUNTIME_PROOFS
                if pr.name in rt_results
            ],
        }
        print(json.dumps(payload, indent=2))
        return 1 if crashes else 0

    print("# qq v0.8.1 Adversarial Memory-Safety Audit vs Rust\n")
    print(f"- **Stage 0**: `{os.path.relpath(s0_bin, ROOT)}`")
    print(f"- **Selfhost**: `{os.path.relpath(sh_bin, ROOT)}`")
    print(f"- **Elapsed**: `{elapsed:.2f}s` (serial-safe `jobs={args.jobs}`, zero leftover temp files)")
    print(f"- **P0 probes accepted by both compilers**: **{len(accepted_p0)} / {len(p0_probes)}**")
    print(f"- **Runtime-confirmed P0 soundness violations**: **{len(confirmed_p0)} / {len(accepted_p0)} accepted probes**")
    print(f"- **Accepted P0 probes without usable runtime evidence**: **{len(unverified_p0)}**")
    print(f"- **Confirmed Stage 0 vs Selfhost Disagreements**: **{len(confirmed_parity) + len(unexpected_parity)}**")
    print(f"- **Confirmed Expressiveness Gaps vs Rust**: **{len(confirmed_expr)} / {sum(1 for p in probes if p.severity == 'P1_EXPRESSIVENESS')}**")
    if rt_results:
        print(f"- **Live aarch64 Runtime Exploit Proofs Confirmed**: **{len(exploited_rt)} / {len(rt_results)}**")
    print(f"- **Stdlib Zero-`trust` Modules**: **{zero_trust_std} / {total_std}**")
    if tcb_info:
        print(
            f"- **Safe Root TCB Audit (`qq safety --json` importing `std/str`)**: "
            f"`root_unsafe_blocks={tcb_info['root_unsafe_blocks']}`, "
            f"`root_uses_mem={tcb_info['root_uses_mem']}` (stdlib internal `unsafe_blocks={tcb_info['unsafe_blocks']}`, SMT `proved={tcb_info['proved']}`)"
        )

    if p0_probes:
        print("\n## 1. P0 Soundness Probes and Runtime Evidence\n")
        print("| Probe | Cluster | Stage 0 | Selfhost | Runtime evidence | Rust | Target v0.8 | Impact / Root Cause |")
        print("|---|---|---|---|---|---|---|---|")
        for p in p0_probes:
            r0, r1 = results[p.name]
            runtime_status = ", ".join(out.status for out in runtime_by_probe.get(p.name, [])) or "NO_LINKED_PROOF"
            print(
                f"| `{p.name}` | `{p.cluster}` | `{r0.tag}` | `{r1.tag}` | `{runtime_status}` | {p.rust_behavior} | `{p.qq_target_v08}` | {p.summary} (`{p.root_cause}`) |"
            )

    if rt_results:
        print("\n### Live Runtime Exploitation Proofs (Built & Executed on `aarch64` via `./bin/qq`)\n")
        print("| Proof | Linked Probe | Bug Class | Safe Expectation | Observed Output | Verdict |")
        print("|---|---|---|---|---|---|")
        for pr in RUNTIME_PROOFS:
            if pr.name not in rt_results:
                continue
            ro = rt_results[pr.name]
            print(
                f"| `{pr.name}` | `{pr.probe_name}` | `{pr.kind}` | {pr.safe_expectation} | `{ro.observed}` | **{ro.status}** |"
            )

    parity_probes = [p for p in probes if p.severity == "P1_PARITY"] + unexpected_parity
    if parity_probes:
        print("\n## 2. Confirmed Stage 0 vs Selfhost Disagreements (`P1_PARITY`)\n")
        print("| Probe | Stage 0 | Selfhost | Target v0.8 | Root Cause |")
        print("|---|---|---|---|---|")
        for p in parity_probes:
            r0, r1 = results[p.name]
            print(f"| `{p.name}` | `{r0.tag}` | `{r1.tag}` | `{p.qq_target_v08}` | {p.summary} (`{p.root_cause}`) |")

    expr_probes = [p for p in probes if p.severity == "P1_EXPRESSIVENESS"]
    if expr_probes:
        print("\n## 3. Confirmed Expressiveness Gaps vs Rust (`P1_EXPRESSIVENESS`)\n")
        print("| Probe | Cluster | Stage 0 | Selfhost | Rust | Target v0.8 | Friction |")
        print("|---|---|---|---|---|---|---|")
        for p in expr_probes:
            r0, r1 = results[p.name]
            print(
                f"| `{p.name}` | `{p.cluster}` | `{r0.tag}` | `{r1.tag}` | {p.rust_behavior} | `{p.qq_target_v08}` | {p.summary} |"
            )

    adv_probes = [p for p in probes if p.severity == "C_ADVANTAGE"]
    if adv_probes:
        print("\n## 4. Where `qq v0.8.1` Already Exceeds Rust (`C_BEYOND_RUST`)\n")
        print("| Probe | Stage 0 | Selfhost | Rust Baseline | Verified Advantage |")
        print("|---|---|---|---|---|")
        for p in adv_probes:
            r0, r1 = results[p.name]
            note = f" ({r1.extra})" if r1.extra else ""
            print(f"| `{p.name}` | `{r0.tag}` | `{r1.tag}`{note} | {p.rust_behavior} | {p.summary} |")

    if args.axis is None:
        _print_roadmap()

    if crashes:
        print(f"\nERROR: compiler crashed on probes: {', '.join(crashes)}", file=sys.stderr)
        return 1

    if args.check_target:
        not_met = [
            p.name
            for p in probes
            if p.qq_target_v08 != "DROP_OR_ERR(E123)"
            and (results[p.name][0].tag != p.qq_target_v08 or results[p.name][1].tag != p.qq_target_v08)
        ]
        if not_met:
            print(f"\nTarget v0.8 not yet met for {len(not_met)} probes.", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
