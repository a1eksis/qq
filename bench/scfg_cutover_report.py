"""Validate compiler evidence from a Safety CFG cutover check."""
import re


SCFG_CODES = frozenset({"E122", "E123", "E130", "E132", "E134"})
FRONTEND_DIAGNOSTICS = frozenset({
    ("E122", "OwnedFn invocation cannot store a reference to its environment in a global"),
    ("E122", "OwnedFn cleanup cannot store a reference to its environment in a global"),
})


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


def _file_counts(marker, source, directory, kind, columns):
    rows = marker.get(kind + "_coverage")
    if not isinstance(rows, list) or (not marker["frontend_ok"] and rows):
        raise GateError(f"missing or invalid per-file {kind} coverage")
    files = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("file"), str) or not row["file"]:
            raise GateError(f"invalid file in {kind} coverage")
        try:
            file = (directory / row["file"]).resolve(strict=True)
        except (OSError, RuntimeError, ValueError) as error:
            raise GateError(f"invalid source file in {kind} coverage {row['file']!r}") from error
        if not file.is_file():
            raise GateError(f"invalid source file in {kind} coverage {row['file']!r}")
        if file in files:
            raise GateError(f"{kind} coverage mismatch in {row['file']}")
        files[file] = tuple(_counter(row, column) for column in columns)
    if marker["frontend_ok"] and source.resolve() not in files:
        raise GateError(f"missing {kind} coverage for source {source.name}")
    return files


def global_coverage(marker, source, directory):
    """Require declared and checked globals to agree within each parsed file."""
    files = _file_counts(marker, source, directory, "global", ("declared", "checked"))
    for file, (declared, checked) in files.items():
        if declared != checked:
            raise GateError(f"global coverage mismatch in {file.name}")
    if sum(checked for _, checked in files.values()) != marker["globals_checked"]:
        raise GateError("global coverage totals disagree")
    return {file: checked for file, (_, checked) in files.items()}


def function_coverage(marker, source, directory):
    """Count ordinary functions and tests separately from instantiated templates and thunks."""
    files = _file_counts(marker, source, directory, "function", ("declared", "empty", "checked"))
    for file, (declared, empty, checked) in files.items():
        if declared != empty + checked:
            raise GateError(f"function coverage mismatch in {file.name}")
    if sum(values[2] for values in files.values()) > marker["fns_checked"]:
        raise GateError("function coverage totals disagree")
    return files
