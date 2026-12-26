#!/usr/bin/env python3
"""Check global SCFG coverage, ownership transfer and initializer-local lifetimes."""
import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import compare

ROOT = Path(__file__).resolve().parents[1]
RESOURCE = "struct R: x uint\nR.close(): _=x\n"
COPY = "put(a,b []uint) uint { a[0]=b[0]; a[0] }\nmut G=if true {n uint[4]=[1,2,3,4]; put(n[..2],"
NO_FUNCTION = 0xffff_ffff


@dataclass(frozen=True)
class GlobalCase:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    extras: tuple[tuple[str, str], ...] = ()
    standard: bool = False
    globals: int = 1


CASES = (
    GlobalCase("global_only", "mut G=if true {x=1; x+2} else {0}\n"),
    GlobalCase("closed_read", RESOURCE + "mut G=if true {r=R{1}; r.close(); r.x} else {0}\n", ("E123",)),
    GlobalCase("owning_result", RESOURCE + "mut G=if true {r=R{1}; r} else {R{2}}\n"),
    GlobalCase("closed_owning_result", RESOURCE + "mut G=if true {r=R{1}; r.close(); r} else {R{2}}\n", ("E123",)),
    GlobalCase("local_pointer", "mut G ?*uint=if true {x=1; &x} else {none}\n", ("E122",)),
    GlobalCase("local_aggregate_view", "struct V: p ?*uint\nmut G=if true {x=1; V{&x}} else {V{none}}\n", ("E122",)),
    GlobalCase("array_to_slice", "mut G const []uint=if true {a uint[2]=[1,2]; a} else {[3,4]}\n", ("E122",)),
    GlobalCase("invoked_capture", "mut G=if true {x=1; c=||x; c()} else {0}\n"),
    GlobalCase("escaping_capture", "mut G Fn() uint=if true {x=1; ||x} else {||0}\n", ("E122",)),
    GlobalCase("local_slices", COPY + "n[2..])} else {0}\n"),
    GlobalCase("overlapping_slices", COPY + "n[..2])} else {0}\n", ("E132",)),
    GlobalCase("copied_array", "mut G uint[2]=if true {a uint[2]=[1,2]; a} else {[3,4]}\n"),
    GlobalCase("optional_view", "mut G ?const []uint=[1,2]\n", ("E122",)),
    GlobalCase("pointer_slot", "mut G=if true {x=1; p=&x; p=&x; *p} else {0}\n"),
    GlobalCase("constant_backed_view", "A uint[2]=[1,2]\nmut G const []uint=A\n"),
    GlobalCase("literal_view", "mut G const []uint=[1,2]\n", ("E122",)),
    GlobalCase("imported_default", "import helper\nmut G=helper.value()\n",
               extras=(("helper.qq", "value(n uint=42) uint: n\n"),)),
    GlobalCase("multi_global_identity", "mut A=1\nmut B ?*uint=if true {x=1; &x} else {none}\n", ("E122",), globals=2),
    GlobalCase("replay_groups", "import prs; import load; import lsp; import arena\nmut G ?*uint=if true {x=1; &x} else {none}\n", ("E122",),
               tuple((f"{name}.qq", "probe() uint: 1\n") for name in ("prs", "load", "lsp", "arena"))),
    GlobalCase("standard_initializer", "mut G ?*uint=if true {x=1; &x} else {none}\n",
               ("E122",), standard=True),
)


def run(binary, entry, cwd, standard):
    proc = subprocess.run([str(binary), "check", "--json", "--safety-cfg-shadow", str(entry)],
                          cwd=cwd, env=dict(os.environ, QQ_STD=str(standard)), text=True,
                          capture_output=True, timeout=30)
    assert proc.returncode in (0, 1), ("compiler status", proc.returncode, proc.stderr)
    result = json.loads(proc.stdout)
    assert result["ok"] == (proc.returncode == 0), (proc.returncode, result)
    report = result.get("safety_cfg_shadow")
    assert isinstance(report, dict), ("missing shadow report", result, proc.stderr)
    assert report["ok"] and report["replay_ok"], report
    assert report.get("globals_total", 0) > 0, ("no global coverage", report)
    assert report["globals_total"] == report["globals_lowered"] == report["globals_solved"], report
    assert not report["globals_failed"] and not report["globals_widened"], report
    assert report["globals_solved"] == report["globals_converged"], report
    return result, report


def check_case(case, binaries, folder):
    directory = folder / case.name
    directory.mkdir()
    standard = ROOT / "std"
    if case.standard:
        standard = directory / "std"
        standard.mkdir()
        for path in (ROOT / "std").iterdir():
            (standard / path.name).symlink_to(path, target_is_directory=path.is_dir())
    for relative, source in case.extras:
        target = (standard if case.standard else directory) / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source)
    entry = standard / "scfg_global_probe.qq" if case.standard else directory / "main.qq"
    entry.write_text(case.source)
    reports = []
    for binary in binaries:
        result, report = run(binary, entry, directory, standard)
        assert report["globals_total"] == case.globals, (str(binary), case.globals, report)
        actual = Counter(row["code"] for row in report["findings"])
        assert actual == Counter(case.codes), (str(binary), actual, case.codes, result)
        assert all(row["fn_id"] == NO_FUNCTION for row in report["findings"]), report
        if case.name == "multi_global_identity":
            finding, = report["findings"]
            assert (finding["primary"]["line"], finding["origin"]["line"]) == (2, 2), finding
        ordinary = {row.get("code") for row in result.get("errors", ())
                    if row.get("level", "error") == "error"}
        assert ordinary <= set(case.codes), (str(binary), "unrelated ordinary diagnostic", result)
        if not case.codes:
            assert result["ok"], (str(binary), result)
        reports.append(report)
    compare(*reports)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    args = parser.parse_args()
    binaries = (args.stage0.resolve(), args.selfhost.resolve())
    selected = [case for case in CASES if args.filter in case.name]
    if not selected:
        parser.error("case filter matched no tests")
    failures = []
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="qq_scfg_globals_", dir=ROOT / "target") as tmp:
        for case in selected:
            try:
                check_case(case, binaries, Path(tmp))
                print(f"PASS {case.name}", flush=True)
            except (AssertionError, ValueError, subprocess.TimeoutExpired) as error:
                failures.append(case.name)
                print(f"FAIL {case.name} {error}", flush=True)
    print(json.dumps({"ok": not failures, "passed": len(selected) - len(failures),
                      "total": len(selected), "failed": failures}))
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
