#!/usr/bin/env python3
"""Bounded Linux x64 regression suites for both compiler generations."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tempfile
import time

from safety_cfg_issue41 import CASES as ISSUE41_CASES
from torture_output import run_cmd

ROOT = Path(__file__).resolve().parents[1]
OWNERSHIP = ("tests/qq/owned_fn.qq", "tests/qq/packed_index.qq",
             "tests/qq/container_swap_before_drop.qq", "tests/qq/threading.qq")
DIGEST_TARGETS = "interp-sh,interp-s0,c11,native,x86_64-linux,aarch64-linux,riscv64-linux,wasm32"


def check_inventory() -> str:
    modules = {p.stem for p in (ROOT / "std").glob("*.qq") if not p.name.startswith("_")}
    text = (ROOT / "STABILITY.md").read_text(encoding="utf-8")
    section = text.partition("## Standard Library Module Status\n")[2].partition("\n## ")[0]
    # Only the Modules column counts. Mentions in prose do not classify a module.
    listed = Counter(name for row in section.splitlines() if row.startswith("| `")
                     for name in re.findall(r"`([^`]+)`", row.split("|")[2]))
    missing = sorted(modules - listed.keys())
    extra = sorted(listed.keys() - modules)
    duplicates = sorted(name for name, count in listed.items() if count > 1)
    if not modules or missing or extra or duplicates:
        raise ValueError(f"STABILITY.md inventory: {missing=}, {extra=}, {duplicates=}")
    return f"{len(modules)} std modules classified"


def check_soundness(report: Path) -> None:
    # Two broken drivers can agree on every rejection without testing a program.
    counts = json.loads(report.read_text())
    if (counts["total"] != 100 or counts["both_ok"] + counts["both_err"] != counts["total"]
            or not 0 < counts["runtime_tested"] == counts["both_ok"]
            or any(counts[k] for k in ("s0_only_ok", "sh_only_ok", "code_mismatch",
                                       "compiler_crashes", "soundness_hits"))):
        raise ValueError(f"incomplete soundness run or checker disagreement: {counts}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64":
        parser.error("requires Linux x86_64")
    qq, qqc = str(args.qq.resolve()), str(args.qqc.resolve())
    for tool in (qq, qqc, "node", "clang", "qemu-aarch64", "qemu-riscv64"):
        if not shutil.which(tool):
            parser.error(f"required tool missing: {tool}")
    # Several standalone probes use Python assertions. Never inherit -O in their processes.
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), PYTHONOPTIMIZE="0")
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qq_regressions_") as td:
        tmp = Path(td)
        report = tmp / "soundness.json"
        sanitized = tmp / "ownership.json"
        expected = Counter((path, name) for path in OWNERSHIP
                           for name in re.findall(r'^test\s+"([^"]+)"', (ROOT / path).read_text(), re.MULTILINE))
        if {path for path, _ in expected} != set(OWNERSHIP):
            raise ValueError("missing inline ownership tests")
        alias = tmp / "alias"
        (tmp / "real").mkdir()
        alias.symlink_to("real", target_is_directory=True)
        sh = ["--qq", qq]
        both = [*sh, "--qqc", qqc]
        pair = ["--stage0", qqc, "--selfhost", qq]
        # Start long single-process compilations first. Keep nested worker pools small.
        suites = {
            "test_sigpipe": [*both, "--targets", "native,x86_64-linux,aarch64-linux,riscv64-linux"],
            "test_reactor": [*sh, "--targets", "x86_64-linux", "aarch64-linux", "riscv64-linux"],
            "test_signal_cgen": ["--selfhost", qq],
            "test_rv64_traps": [*sh, "--proof-dir", str(tmp / "rv64_traps")],
            "test_a64_traps": sh,
            "test_x64_traps": sh,
            "test_x64_last_byte": sh,
            "test_c11_traps": ["--qq", qqc, "--selfhost", qq],
            "test_debuginfo": sh,
            "test_tls_webpki": [*sh, "--target", "x86_64-linux"],
            "test_doctor": sh,
            "test_cli_bench": sh,
            "test_doc_html": sh,
            "find": both,
            "test_pkg_effects": sh,
            "fuzz_tier3_parsers": [*sh, "--quick", "--fail-on-findings"],
            # Includes safety_cfg_issue41 cases and diagnostic spans.
            "safety_cfg_parity": [*pair, "--parallel"],
            "fuzz_wave2b_proto": [*sh, "--quick", "--fail-on-findings"],
            "fuzz_soundness": [*both, "--quick", "--jobs", "2", "--no-minimize", "--json-out", str(report)],
            "test_process_capture": sh,
            "test_fmt_source": both,
            "test_warn_leaks": both,
            "test_sqlite_binding": [*sh, "--seed", qqc],
            "test_stage0_link_args": both,
            "test_pkg_workspace": sh,
            "test_pkg_link": sh,
            "test_pkg_live_path": both,
            "test_pkg_mvs": both,
            "test_pkg_scope": both,
            "test_pkg_vendor": both,
            "test_pkg_security": sh,
            "test_pkg_verify_security": sh,
            "test_pkg_audit_completeness": sh,
            "test_lsp_incremental": sh,
            "lsp_session": sh,
            "test_roots": [*sh, "--stage0", qqc],
            "test_stdin_link": sh,
            "lsp_refs_workspace": sh,
            "test_extern_ffi": both,
            "test_extern_pod": [*both, "--sanitize"],
            "test_cli_lint": sh,
            "test_scfg_const": pair,
            "test_scfg_cutover_checks": ["--qq", qqc, "--selfhost", qq],
            "test_scfg_captures": pair,
            "test_scfg_captured_close": pair,
            "test_introspection": sh,
            "test_pkg_unsafe_policy": both,
            "test_return_cleanup": both,
            "test_dx_queries": sh,
            "test_fs_at_setgid": [*sh, "--qqc", qqc],
            "diff_fuzz": [*sh, "--stage0", qqc, "--batches", "4", "--jobs", "1", "--all-qemu"],
            "test_kv_recovery": sh,
            "test_fs_traversal": both,
            "test_fs_exec_modes": [*sh, "--targets", "native,x86_64-linux,interp,wasm32,aarch64-linux,riscv64-linux"],
            "crypto_oracle": [*both, "--targets", DIGEST_TARGETS],
            "test_scfg_p1_13": [*pair, "--strict"],
            "test_scfg_move": pair,
            "test_scfg_projection_loans": pair,
            "test_scfg_callback_invocation": pair,
            "test_scfg_close_projection": pair,
            "test_scfg_library_open_world": pair,
            "test_scfg_open_world": pair,
            "test_scfg_receiver_transitive": pair,
            "test_scfg_drop_effects": pair,
            "test_scfg_closure_inputs": pair,
            "test_scfg_closure_owners": pair,
            "test_scfg_closure_call_capture": pair,
            "test_scfg_invocation_loans": pair,
            "test_scfg_scalar_anchors": pair,
            "test_scfg_slots": pair,
            "test_scfg_vector_index": pair,
            "test_scfg_callback_closes": pair,
            "test_scfg_return_globals": pair,
            "test_scfg_cutover_globals": pair,
            "test_scfg_realloc": pair,
            "test_scfg_transitive": pair,
            "test_x64_simd": sh,
            "test_x64_find": ["--stage0", qqc, "--candidate-compiler", qq],
            "test_dir_limits": sh,
            "test_audit_tcb": sh,
            "test_safety_cfg_cutover": [],
            "test_array_slice_escape": pair,
            "test_global_init_safety": pair,
            "test_x64_wrapper_inline": sh,
            "test_sys_stdlib": sh,
            "test_pkg_manifest": sh,
            "test_c11_sync": both,
            "test_self_rebind_safety": ["--stage0", qqc, "--selfhost", qq],
        }
        jobs = {name: [sys.executable, f"bench/{name}.py", *opts] for name, opts in suites.items()}
        jobs["ownership_diff"] = [qq, "test", "--diff", "--json", "--release", "-t",
                                   "x86_64-linux", *OWNERSHIP]
        jobs["ownership_interp"] = [qq, "test", "--json", "--release", "-t", "interp", *OWNERSHIP]
        jobs["ownership_sanitizers"] = [
            sys.executable, "bench/torture_sanitizers.py", *both, "--suite", "examples",
            "--examples-filter", ",".join(OWNERSHIP), "--no-batch", "-j", "2",
            "--json-out", str(sanitized),
        ]
        jobs["safety_matrix_owner_drops"] = [
            sys.executable, "bench/safety_matrix.py", "--both", "--owner-drop-regressions",
            "--qq", qqc, "--selfhost", qq,
        ]
        for part in ("parser_lexer", "sema_mono_const", "agent_cli"):
            jobs[part] = [sys.executable, "bench/torture_frontend.py", *pair, "--suite", part]
        jobs["guide"] = [sys.executable, "scripts/sync_guide.py", *sh]
        jobs["http_framing"] = [qq, "test", "--diff", "--json", "--release", "-t",
                                "x86_64-linux", "tests/qq/http_framing.qq"]
        jobs["TMPDIR alias"] = [qq, "test", "--json", "-t", "wasm32", "--release", "tests/qq/fs_module.qq"]

        def run(item):
            name, cmd = item
            env = dict(settings, TMPDIR=str(alias)) if name == "TMPDIR alias" else settings
            t0 = time.monotonic()
            rc, out, err, expired = run_cmd(cmd, 120, ROOT, env)
            if expired or rc:
                status = "timeout" if expired else f"exit {rc}"
                raise ValueError(f"{status}\n{out}{err}")
            if name == "fuzz_soundness":
                check_soundness(report)
            elif name == "safety_cfg_parity":
                result = json.loads(out)
                missing = ISSUE41_CASES.keys() - set(result["cases"])
                if not result["ok"] or not ISSUE41_CASES or missing:
                    raise ValueError(f"incomplete SCFG parity report: {sorted(missing)}")
            elif name == "test_extern_pod":
                passes = [line for line in out.splitlines() if line.startswith("PASS ")]
                if len(passes) != 2 or any(line.startswith("SKIP ") for line in (out + "\n" + err).splitlines()):
                    raise ValueError(f"incomplete Stage 0/Selfhost extern POD coverage: {out}{err}")
            elif name in ("ownership_diff", "ownership_interp"):
                result = json.loads(out)
                passed = Counter((row["file"], row["name"]) for row in result["cases"]
                                 if row.get("ok") is True and not row.get("skipped"))
                if not (passed == expected and result["total"] == result["passed"] == len(result["cases"]) == expected.total()
                        and not result["failed"] and not result.get("skipped")):
                    raise ValueError(f"incomplete {name}: {out}")
            elif name == "ownership_sanitizers":
                data = json.loads(sanitized.read_text())
                runs = 2 * len(OWNERSHIP)
                if not (data["total_runs"] == data["passed_runs"] == runs and not data["failed_runs"]
                        and data["total_subtests"] == 2 * expected.total() and not data["findings"]):
                    raise ValueError(f"incomplete ownership sanitizer run: {data}")
            elif name == "TMPDIR alias":
                result = json.loads(out)
                if not (result["total"] == result["passed"] > 0 and result["failed"] == 0):
                    raise ValueError(f"expected nonempty test run: {out}")
            elif name == "crypto_oracle":
                if json.loads(out)["executed_targets"] != DIGEST_TARGETS.split(","):
                    raise ValueError(f"incomplete digest target coverage: {out}")
            elif name == "test_fs_at_setgid":
                lines = [line for line in out.splitlines() if line.startswith("PASS test_fs_at_setgid:")]
                required = {"interp", "native", "x86_64-linux", "aarch64-linux", "riscv64-linux",
                            "stage0-interp", "stage0-native"}
                reported = set(lines[0].partition(":")[2].strip().split(", ")) if len(lines) == 1 else set()
                if not required <= reported:
                    raise ValueError(f"incomplete setgid target coverage: {out}")
            skips = "".join("\n" + line for line in (out + "\n" + err).splitlines() if line.startswith("SKIP "))
            # Archive and SQLite probes can skip a subtest and still print PASS.
            if name in ("test_stage0_link_args", "test_pkg_link", "test_sqlite_binding"):
                if skips or not any(line.startswith("PASS ") for line in out.splitlines()):
                    raise ValueError(f"incomplete native link coverage: {out}{err}")
            return f"{time.monotonic() - t0:.2f}s{skips}"

        def verify_marks():
            t0 = time.monotonic()
            reports = {}
            for name, compiler in (("Stage 0", qqc), ("Selfhost", qq)):
                cmd = [compiler, "test", "--json", "-t", "interp", "selfhost/tests/verify_marks.qq"]
                rc, out, err, expired = run_cmd(cmd, 120, ROOT, settings)
                if expired or rc:
                    status = "timeout" if expired else f"exit {rc}"
                    raise ValueError(f"{name} verify_marks {status}\n{out}{err}")
                if name == "Stage 0":
                    rows = [json.loads(line) for line in out.splitlines() if line.strip()]
                    if len(rows) == 1 and "cases" in rows[0]:
                        summary, cases, key = rows[0], rows[0]["cases"], "name"
                    elif rows and rows[-1].get("summary") is True:
                        summary, cases, key = rows[-1], rows[:-1], "test"
                    else:
                        raise ValueError(f"{name} verify_marks has unsupported JSON output: {out}")
                else:
                    summary = json.loads(out)
                    cases = summary["cases"]
                    key = "name"
                if not (summary["total"] == summary["passed"] == len(cases) > 0
                        and summary["failed"] == 0 and all(case["ok"] for case in cases)):
                    raise ValueError(f"{name} expected nonempty passing verifier mark tests: {out}")
                reports[name] = [(case["file"], case[key], case["ok"]) for case in cases]
            if reports["Stage 0"] != reports["Selfhost"]:
                raise ValueError(f"Stage 0/Selfhost verify_marks parity mismatch: {reports}")
            return f"{len(reports['Stage 0'])} Stage 0/Selfhost tests match in {time.monotonic() - t0:.2f}s"

        def examples():
            t0 = time.monotonic()
            # Git wildcards span subdirectories. Require both sets and skip local benchmark output.
            cmd = ["git", "ls-files", "-z", "--error-unmatch", "--", "examples/*.qq", "bench/*.qq"]
            rc, out, err, expired = run_cmd(cmd, 15, ROOT, settings)
            if expired or rc or not out:
                raise ValueError(f"cannot list examples and benchmarks: {err}")
            paths = {p: p for p in out.rstrip("\0").split("\0")}
            for doc in ("README.md", "ai.txt", "skills/qq/SKILL.md"):
                text = (ROOT / doc).read_text(encoding="utf-8")
                blocks = re.findall(r"(?ms)^```qq[ \t]*\n(.*?)^```[ \t]*$", text)
                if not blocks or not all(block.strip() for block in blocks):
                    raise ValueError(f"{doc}: missing or empty qq example")
                for i, block in enumerate(blocks, 1):
                    path = tmp / f"{Path(doc).stem}-{i}.qq"
                    path.write_text(block, encoding="utf-8")
                    paths[f"{doc} block {i}"] = str(path)

            def check(path):
                cmd = [qq, "check", "--json", "--warn-leaks", path]
                rc, out, err, expired = run_cmd(cmd, 120, ROOT, settings)
                # A warning alone leaves the compiler exit status at zero.
                result = json.loads(out) if not expired and not rc else {}
                if expired or rc or err or result.get("ok") is not True or result.get("warnings"):
                    status = "timeout" if expired else f"exit {rc}" if rc else "unexpected diagnostics"
                    raise ValueError(f"{status}\n{out}{err}")

            with ThreadPoolExecutor(2) as pool:
                checks = {name: pool.submit(check, path) for name, path in paths.items()}
                errors = [f"{p}: {error}" for p, f in checks.items() if (error := f.exception())]
            if errors:
                raise ValueError("\n".join(errors))
            return f"{len(paths)} files in {time.monotonic() - t0:.2f}s"

        failures = 0
        with ThreadPoolExecutor(6) as pool:
            heavy_first = ("fuzz_tier3_parsers", "safety_cfg_parity", "diff_fuzz", "fuzz_soundness",
                           "test_roots", "test_stdin_link", "lsp_refs_workspace",
                           "verify_marks", "fuzz_wave2b_proto", "test_process_capture",
                           "test_fs_traversal", "test_fs_exec_modes", "test_kv_recovery", "crypto_oracle",
                           "test_pkg_audit_completeness", "test_scfg_projection_loans", "test_lsp_incremental",
                           "safety_matrix_owner_drops")
            priority = {name: i for i, name in enumerate(heavy_first)}
            ordered = sorted([*jobs.items(), ("verify_marks", None)],
                             key=lambda item: (item[0] not in priority,
                                               priority.get(item[0], 0), item[0]))
            pending = {
                name: pool.submit(verify_marks) if name == "verify_marks"
                else pool.submit(run, (name, cmd))
                for name, cmd in ordered
            }
            pending["examples"] = pool.submit(examples)
            pending["STABILITY"] = pool.submit(check_inventory)
            for name, future in pending.items():
                try:
                    print(f"PASS {name} {future.result()}", flush=True)
                except (ValueError, OSError, KeyError) as error:
                    print(f"FAIL {name} {error}", file=sys.stderr, flush=True)
                    failures += 1
    print(f"Regression gate: {len(pending) - failures}/{len(pending)} passed in {time.monotonic() - start:.2f}s")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
