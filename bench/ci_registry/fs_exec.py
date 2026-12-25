"""Check filesystem modes with the Stage 0 native compiler and interpreter."""
import json
from pathlib import Path

from . import Variant

# The seed delegates direct and WebAssembly targets to the self-hosted compiler.
TARGETS = ("native", "interp")

# The same fixture runs on every backend. A repeated result can hide an omitted case.
CASES = {
    *(f"mode_{m}" for m in (600, 640, 644, 660, 666, 700, 755, 400, 200, 0, 611)),
    "symlink_relative_file", "symlink_absolute_file", "symlink_dangling", "symlink_directory",
    "symlink_directory_4", "symlink_directory_5", "symlink_directory_6", "parent_component_symlink",
    *(f"cloexec_{k}" for k in ("open", "open_rw", "create", "append", "exclusive", "closed")),
    "oracle_clean", "oracle_inherited",
}
PATH_CASES = {"path_exact_limit", "path_overlong_stops"}


def suites(c):
    path = c.tmp / "fs_exec_stage0.json"
    compiler = str(Path(c.qqc).resolve())
    args = ("--qq", c.qqc, "--stage0", "--targets", ",".join(TARGETS), "--json-out", str(path))

    def check():
        report = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(report, dict) or report.get("qq") != compiler or report.get("expect") != "fixed":
            raise ValueError("expected a Stage 0 fs exec report in fixed mode")
        rows = report.get("results")
        if not isinstance(rows, list) or len(rows) != len(TARGETS):
            raise ValueError("incomplete Stage 0 fs exec target coverage")
        for target, row in zip(TARGETS, rows):
            if (not isinstance(row, dict) or row.get("target") != target
                    or row.get("strict") is not False or row.get("emulated") is not False):
                raise ValueError(f"unexpected Stage 0 fs exec configuration for {target}")
            cases = row.get("cases")
            expected_cases = CASES | (PATH_CASES if target == "native" else set())
            if (not isinstance(cases, list) or len(cases) != len(expected_cases)
                    or any(not isinstance(r, dict) or not isinstance(r.get("case"), str)
                           or r.get("fixed_pass") is not True or r.get("timed_out") is not False
                           or r.get("stderr") != "" for r in cases)
                    or {r["case"] for r in cases} != expected_cases):
                raise ValueError(f"incomplete Stage 0 fs exec cases for {target}")

    return [("test_fs_exec_modes_stage0", Variant("test_fs_exec_modes", args, check))]
