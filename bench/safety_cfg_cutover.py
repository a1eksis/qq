#!/usr/bin/env python3
"""Check SCFG-only diagnostics against the full shared matrix and both compilers.

Run through serial.py. This gate checks the sources of runtime fixtures without
executing their programs. Runtime sanitizers and fuzz_soundness remain separate gates.
Filtered runs report partial coverage and cannot establish cutover readiness.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from functools import cache
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

if __package__:
    from .cases import Case, build_cases
    from .safety_matrix import _NO_WL_CODES
else:
    from cases import Case, build_cases
    from safety_matrix import _NO_WL_CODES

ROOT = Path(__file__).resolve().parents[1]
SCFG_CODES = frozenset({"E122", "E123", "E130", "E132", "E134"})
FRONTEND_DIAGNOSTICS = frozenset({
    ("E122", "OwnedFn invocation cannot store a reference to its environment in a global"),
    ("E122", "OwnedFn cleanup cannot store a reference to its environment in a global"),
})
GROUPS = ("matrix", "selfhost", "std", "tests")


def has_function_body(source):
    """Recognize top-level function and test bodies."""
    header = re.compile(r"^(?:pkg\s+)?!?[A-Za-z_]\w*(?:<[^\n]+>)?(?:\.[A-Za-z_]\w*(?:<[^\n]+>)?)*\s*\(")
    test_header = re.compile(r'^test\s+"')
    lines = source.splitlines()

    def code_part(line):
        result = []
        quote = None
        escaped = False
        index = 0
        while index < len(line):
            char = line[index]
            if quote is not None:
                result.append(" ")
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
                result.append(" ")
            elif line.startswith("//", index):
                break
            else:
                result.append(char)
            index += 1
        return "".join(result)

    for start, line in enumerate(lines):
        if not line or line[0].isspace() or line.startswith("//"):
            continue
        if test_header.match(line):
            return True
        match = header.match(line)
        if match is None:
            continue
        depth = 0
        closed = False
        for row in range(start, len(lines)):
            code = code_part(lines[row])
            first = match.end() - 1 if row == start else 0
            for index in range(first, len(code)):
                if code[index] == "(":
                    depth += 1
                elif code[index] == ")":
                    depth -= 1
                    if depth == 0:
                        closed = True
                        if ":" in code[index + 1:] or "{" in code[index + 1:]:
                            return True
                        for tail in lines[row + 1:]:
                            candidate = code_part(tail)
                            if not candidate.strip():
                                continue
                            if ":" in candidate or "{" in candidate:
                                return True
                            if not candidate[0].isspace():
                                break
                        break
            if closed:
                break
    return False


class GateError(ValueError):
    pass


def _counter(marker, key):
    value = marker.get(key)
    if type(value) is not int or value < 0:
        raise GateError(f"invalid cutover counter {key}")
    return value


def check_report(data, returncode, require_solver_work=False):
    """Reject missing mode evidence, legacy execution and incomplete solver work.

    The compiler dispatcher must increment legacy_safety_runs when the legacy
    checker executes. The gate cannot independently attest compiler instrumentation.
    """
    if not isinstance(data, dict) or type(data.get("ok")) is not bool:
        raise GateError("invalid outer check report")
    marker = data.get("safety_cfg_cutover")
    if not isinstance(marker, dict):
        raise GateError("missing safety_cfg_cutover evidence or unsupported mode")
    if returncode not in (0, 1) or data["ok"] != (returncode == 0):
        raise GateError(f"check exit status disagrees with report ({returncode})")
    if type(marker.get("version")) is not int or marker["version"] != 1:
        raise GateError("unsupported cutover report version")
    if marker.get("checker") != "scfg":
        raise GateError("unexpected cutover checker")
    for key in ("frontend_ok", "complete", "summaries_converged", "findings_truncated"):
        if type(marker.get(key)) is not bool:
            raise GateError(f"invalid cutover flag {key}")
    if _counter(marker, "legacy_safety_runs"):
        raise GateError("legacy safety checker executed")
    if not marker["summaries_converged"]:
        raise GateError("SCFG summaries did not converge")
    if not marker["complete"] or marker["findings_truncated"]:
        raise GateError("cutover analysis is incomplete or findings were truncated")
    for group in ("fns", "globals"):
        eligible, checked, failed, unconverged = (
            _counter(marker, f"{group}_{field}") for field in ("eligible", "checked", "failed", "unconverged"))
        if failed or unconverged:
            raise GateError(f"SCFG lowering or solver failed for {group}")
        if checked != eligible:
            raise GateError(f"SCFG coverage mismatch for {group}")
        if not marker["frontend_ok"] and checked:
            raise GateError("frontend rejection reports solver work")
    diagnostics = []
    for key, level in (("errors", "error"), ("warnings", "warning")):
        rows = data.get(key, [])
        if not isinstance(rows, list):
            raise GateError(f"invalid diagnostic group {key}")
        for row in rows:
            if not isinstance(row, dict) or row.get("level", level) != level:
                raise GateError("invalid diagnostic level")
            if not isinstance(row.get("code"), str) or not re.fullmatch(r"E\d{3}", row["code"]):
                raise GateError("invalid diagnostic code")
            if not isinstance(row.get("msg"), str) or not isinstance(row.get("file"), str):
                raise GateError("invalid diagnostic message or file")
            if any(type(row.get(k)) is not int or row[k] < 0 for k in ("line", "col")):
                raise GateError("invalid diagnostic position")
            if level == "warning" and row["code"] in SCFG_CODES:
                raise GateError("SCFG safety finding was downgraded to a warning")
            diagnostics.append(dict(row, level=level))
    errors = data.get("errors", [])
    if data["ok"] == bool(errors):
        raise GateError("check success disagrees with error diagnostics")
    if marker["frontend_ok"]:
        if require_solver_work and not (marker["fns_checked"] or marker["globals_checked"]):
            raise GateError("source has no SCFG solver work")
    else:
        if not errors or any(row["code"] in SCFG_CODES and (row["code"], row["msg"]) not in FRONTEND_DIAGNOSTICS for row in errors):
            raise GateError("frontend rejection lacks an independent frontend diagnostic")
    return diagnostics


def check_expectation(case, diagnostics, returncode):
    """Apply the shared fixtures' code, count and message expectations to JSON."""
    expected = "pass" if case.kind == "run" else case.expected
    lines = []
    for row in diagnostics:
        lines.append(f"{row['file']}:{row['line']}:{row['col']}: {row['level']}[{row['code']}]: {row['msg']}")
        if row["code"] == "E105" and (origin := row.get("origin")):
            chain = origin.get("chain", ())
            via = " (via " + " -> ".join(chain) + ")" if len(chain) > 1 else ""
            lines.append(f"{origin['file']}:{origin['line']}:{origin['col']}: note: {origin['reason']}{via}")
    text = "\n".join(lines)
    codes = Counter(row["code"] for row in diagnostics)
    if case.must_not_contain_re and re.search(case.must_not_contain_re, text):
        raise GateError("forbidden diagnostic text")
    if expected == "pass":
        if returncode:
            raise GateError("unexpected rejection " + ",".join(sorted(codes)))
        unexpected = set(codes) - set(case.allow_extra)
        if unexpected:
            raise GateError("unexpected diagnostics " + ",".join(sorted(unexpected)))
        return
    kind, _, want = expected.partition(":")
    if kind not in ("err", "warn"):
        raise GateError(f"unsupported fixture expectation {expected}")
    level = "error" if kind == "err" else "warning"
    count = sum(row["level"] == level and row["code"] == want for row in diagnostics)
    if returncode != int(kind == "err"):
        raise GateError(f"expected {expected}, got exit {returncode}")
    if count < case.min_count:
        raise GateError(f"expected {want} at least {case.min_count} times, got {count}")
    extra = set(codes) - {want, *case.allow_extra}
    if extra:
        raise GateError("unexpected diagnostics " + ",".join(sorted(extra)))
    if not all(part in text for part in case.must_contain):
        raise GateError(f"{want} message expectation failed")


def signature(rows, directory):
    def normalize(value):
        if isinstance(value, dict):
            return {key: normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, str):
            return value.replace(str(directory) + os.sep, "")
        return value
    return Counter(json.dumps(normalize(row), sort_keys=True) for row in rows)


@dataclass(frozen=True)
class Entry:
    group: str
    case: Case
    path: Path | None = None


def fixture_cases(root):
    if root == ROOT:
        return build_cases()
    source = root / "bench/cases/__init__.py"
    if not source.is_file():
        raise GateError("target tree has no shared matrix fixtures")
    name = "_scfg_cutover_cases_" + hashlib.sha256(str(root).encode()).hexdigest()[:16]
    spec = importlib.util.spec_from_file_location(name, source,
                                                submodule_search_locations=[str(source.parent)])
    if spec is None or spec.loader is None:
        raise GateError("cannot load target tree matrix fixtures")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module.build_cases()


def entries(root, required_groups=GROUPS):
    cases = fixture_cases(root)
    if len({case.name for case in cases}) != len(cases):
        raise GateError("duplicate matrix case names")
    result = [Entry("matrix", case) for case in cases]
    compiler = root / "selfhost/src"
    selfhost = {compiler / "main.qq", compiler / "view.qq", compiler / "verify_mc_rv64_amo_test.qq"}
    selfhost.update(compiler.glob("*_test.qq"))
    roots = {
        "selfhost": sorted(selfhost),
        "std": sorted((root / "std").rglob("*.qq")),
        "tests": sorted((root / "tests/qq").rglob("*.qq")),
    }
    for group, paths in roots.items():
        known = [path for path in paths if path.is_file()]
        if group in required_groups and (not known or len(known) != len(paths)):
            raise GateError(f"missing {group} sources")
        for path in known:
            name = path.relative_to(root).as_posix()
            result.append(Entry(group, Case(name, group, "check", "pass", ""), path))
    return result


def invoke(binary, case, source, directory, root, flags, timeout, require_solver_work=False):
    environment = dict(os.environ, QQ_STD=str(root / "std"))
    if case.clear_qq_std:
        environment.pop("QQ_STD", None)
    command = [str(binary), "check", "--json", "--safety-cfg-cutover", *flags, str(source)]
    try:
        process = subprocess.run(command, cwd=directory, env=environment, capture_output=True,
                                 text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GateError(str(error)) from error
    try:
        data = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise GateError(f"invalid JSON report, exit {process.returncode}, stderr {process.stderr[:1000]}") from error
    rows = check_report(data, process.returncode, require_solver_work)
    return rows, data["safety_cfg_cutover"], process.returncode


def check_fixture(case, rows, status, is_local, item):
    """Keep local expectations visible even when imports fail the full check."""
    local, outside = [], Counter()
    for row in rows:
        if is_local(row["file"]):
            local.append(row)
        else:
            outside[row["code"]] += 1
    local_status = status
    if outside:
        item["outside_fixture"] = dict(outside)
        local_status = int(any(row["level"] == "error" for row in local))
    item["local_diagnostics"] = dict(Counter(row["code"] for row in local)) if outside else item["diagnostics"]
    try:
        check_expectation(case, local, local_status)
        item["local_ok"] = True
    except GateError as error:
        item.update(local_ok=False, local_error=str(error))
    if outside:
        # Preserve forbidden text, extra codes and the compiler's actual exit status.
        check_expectation(case, rows, status)
        imported = SCFG_CODES.intersection(outside)
        if imported:
            raise GateError("SCFG diagnostics outside fixture " + ",".join(sorted(imported)))
    # Imported diagnostics cannot supply a required count or message.
    if not item["local_ok"]:
        raise GateError(item["local_error"])


def run_entry(entry, binaries, root, folder, timeout):
    case = entry.case
    fixture_dir = folder / entry.group / case.name.replace("/", "_")
    fixture_dir.mkdir(parents=True)
    directory = fixture_dir if case.clear_qq_std else root
    source = entry.path
    fixture_paths = {source.resolve()} if source else set()
    if source is None:
        source_relative = case.src_rel if case.extra_files else case.name + ".qq"
        for relative, code in (*case.extra_files, (source_relative, case.code)):
            path = (fixture_dir / relative).resolve()
            if not path.is_relative_to(fixture_dir):
                raise GateError(f"fixture file escapes directory {relative}")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(code, encoding="utf-8")
            fixture_paths.add(path)
        source = fixture_dir / source_relative
        # Generic bodies can diagnose at the definition instead of the call.
        expected_file = getattr(case, "expected_file", None)
        if expected_file:
            fixture_paths = {(root / expected_file).resolve()}
    # The compiler entry checks a project. The other entries check individual roots.
    project = source.parent.resolve() if case.name == "selfhost/src/main.qq" else None

    @cache
    def is_local(filename):
        path = (directory / filename).resolve()
        return path.is_relative_to(project) if project else path in fixture_paths

    require_solver_work = has_function_body(source.read_text(encoding="utf-8"))
    # Shadow fixtures still use shadow in the shared matrix. The modes are exclusive.
    flags = tuple(flag for flag in case.check_flags if flag != "--safety-cfg-shadow")
    variants = [flags]
    if (case.expected.startswith("err:") and case.expected.split(":", 1)[1] in _NO_WL_CODES
            and "--warn-leaks" in flags):
        variants.append(tuple(flag for flag in flags if flag != "--warn-leaks"))
    result = {"group": entry.group, "case": case.name, "ok": True, "compilers": {}}
    for variant, flags in enumerate(variants):
        signatures = {}
        for label, binary in binaries.items():
            key = label if not variant else label + "_no_warn_leaks"
            item = result["compilers"][key] = {"ok": False}
            try:
                rows, marker, status = invoke(binary, case, source, directory, root, flags, timeout, require_solver_work)
                # Two compilers can both miss the expectation in different ways.
                signatures[label] = signature(rows, fixture_dir)
                item["diagnostics"] = dict(Counter(row["code"] for row in rows))
                item["frontend_ok"] = marker["frontend_ok"]
                item["fns_checked"] = marker["fns_checked"]
                item["globals_checked"] = marker["globals_checked"]
                if require_solver_work and marker["frontend_ok"] and not marker["fns_checked"]:
                    raise GateError("body-bearing source has no checked functions")
                check_fixture(case, rows, status, is_local, item)
                item["ok"] = True
            except GateError as error:
                result["ok"] = False
                item["error"] = str(error)
        if len(signatures) == 2 and signatures["stage0"] != signatures["selfhost"]:
            result["ok"] = False
            result.setdefault("parity_errors", []).append({
                "variant": variant,
                "stage0_only": list((signatures["stage0"] - signatures["selfhost"]).elements()),
                "selfhost_only": list((signatures["selfhost"] - signatures["stage0"]).elements()),
            })
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, required=True, help="Stage 0 compiler under test")
    parser.add_argument("--selfhost", type=Path, required=True, help="Selfhost compiler under test")
    parser.add_argument("--root", type=Path, default=ROOT, help="source tree under test")
    parser.add_argument("--group", action="append", choices=GROUPS, help="repeat to select groups")
    parser.add_argument("-k", action="append", default=[], help="repeat to select a union of case-name substrings")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--output", type=Path, help="also save the JSON report")
    args = parser.parse_args(argv)
    if args.jobs < 1 or args.timeout <= 0:
        parser.error("--jobs and --timeout must be positive")
    root = args.root.resolve()
    binaries = {"stage0": args.qq.resolve(), "selfhost": args.selfhost.resolve()}
    started = time.monotonic()
    try:
        for label, path in binaries.items():
            if not path.is_file() or not os.access(path, os.X_OK):
                raise GateError(f"{label} compiler is unavailable or not executable")
        if binaries["stage0"].samefile(binaries["selfhost"]):
            raise GateError("Stage 0 and Selfhost resolve to the same executable")
        hashes = {label: hashlib.sha256(path.read_bytes()).hexdigest() for label, path in binaries.items()}
        groups = set(args.group or GROUPS)
        all_entries = entries(root, groups)
        selected = [entry for entry in all_entries if entry.group in groups
                    and (not args.k or any(part in entry.case.name for part in args.k))]
        if not selected:
            raise GateError("selection contains zero cases")
        (root / "target").mkdir(exist_ok=True)
        # Probe once before scheduling thousands of unsupported-mode checks.
        with tempfile.TemporaryDirectory(prefix="scfg_cutover_", dir=root / "target") as temporary:
            folder = Path(temporary)
            probe = folder / "probe.qq"
            probe.write_text("mut G=1\nf() uses state: _=G\n", encoding="utf-8")
            probe_case = Case("probe", "probe", "check", "pass", "")
            for label, binary in binaries.items():
                rows, marker, status = invoke(binary, probe_case, probe, folder, root, (), args.timeout)
                check_expectation(probe_case, rows, status)
                if not marker["frontend_ok"] or not marker["fns_checked"] or not marker["globals_checked"]:
                    raise GateError(f"{label} capability probe must check both the function and global")
            results = []
            with ThreadPoolExecutor(max_workers=args.jobs) as executor:
                pending = {executor.submit(run_entry, entry, binaries, root, folder, args.timeout): entry
                           for entry in selected}
                for future in as_completed(pending):
                    entry = pending[future]
                    try:
                        result = future.result()
                    except (GateError, OSError) as error:
                        result = {"group": entry.group, "case": entry.case.name, "ok": False, "error": str(error)}
                    results.append(result)
                    if not result["ok"]:
                        print(f"FAIL {entry.group}/{entry.case.name}", file=sys.stderr, flush=True)
        results.sort(key=lambda result: (result["group"], result["case"]))
        failed = sum(not result["ok"] for result in results)
        complete = not args.k and groups == set(GROUPS) and len(results) == len(all_entries)
        if any(hashlib.sha256(path.read_bytes()).hexdigest() != hashes[label]
               for label, path in binaries.items()):
            raise GateError("a compiler executable changed during the gate")
        report = {"ok": failed == 0, "static_gate_passed": failed == 0 and complete,
                  "cutover_ready": False, "complete": complete,
                  "runtime_verified": False, "fuzz_verified": False, "selected": len(selected),
                  "total": len(all_entries), "passed": len(results) - failed, "failed": failed,
                  "root": str(root),
                  "groups": dict(Counter(entry.group for entry in selected)),
                  "compilers": {label: {"path": str(path), "sha256": hashes[label]}
                                for label, path in binaries.items()}, "results": results}
    except (GateError, OSError) as error:
        report = {"ok": False, "static_gate_passed": False, "cutover_ready": False,
                  "complete": False, "error": str(error),
                  "runtime_verified": False, "fuzz_verified": False}
    report["elapsed_s"] = round(time.monotonic() - started, 3)
    output = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    print(output, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
