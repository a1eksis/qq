#!/usr/bin/env python3
"""Check that terminal columns count Unicode scalars and JSON columns count bytes."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
E132 = (
    'swap(a,b *uint): *a=*b\n'
    'f() { _="é"; x=1; swap(&x,&x) }\n'
)
E130 = """import std/str
f() uses alloc {
 use b = str.buf_from("a")
 _="é"; view=b.as_str()
 _="界"; b.push("b")
 _="🫥"; _=view.len
}
"""
E122 = """mut Saved ?*uint
keep(dst **uint,pad str,x *uint) uses state { *dst=x; Saved=x; _=pad }
f(dst **uint) uses state {
 n=1
 _="é"; keep(dst=dst, pad="界", x=&n)
}
"""
WARN_SOURCE = """import std/vec
make() vec.Vec<str> uses alloc { v=vec.new<str>(); v.push("text"); v }
read() str uses alloc: make()[0]
"""
ALIAS_SITES = ((None, 2, "&x)"), ("origin", 2, "&x,"))
CASES = (
    ("unicode_alias.qq", E132, "E132", ALIAS_SITES),
    ("ascii_alias.qq", E132.replace("é", "e"), "E132", ALIAS_SITES),
    ("bare_cr.qq", 'f() { _="é" }\r', "E006", ((None, 1, "\r"),)),
    ("long_alias.qq", E132.replace("é", "a" * 234 + "🫥" + "é" * 130).replace("\n", "\r\n"),
     "E132", ALIAS_SITES),
    ("global_origin.qq", 'mut lit = _io()\n_io() uint { _="é"; puts("hit"); 1 }\n',
     "E105", ((None, 1, "mut lit"), ("origin", 2, "puts("))),
    ("borrow_notes.qq", E130, "E130",
     ((None, 6, "view.len"), ("mutation", 5, "b.push"), ("binding", 4, "view="))),
    ("retaining_origin.qq", E122, "E122", ((None, 5, "keep(dst"), ("origin", 5, "&n"))),
)
HEADER = re.compile(rb"^([^:]+):(\d+):(\d+): ((?:error\[\w+\]|note): .+)$")


def run(binary: Path, cwd: Path, name: str, *flags: str, status: int = 1) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [binary, "check", "--no-cache", *flags, name],
        cwd=cwd, capture_output=True, env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=20,
    )
    assert result.returncode == status, (binary, name, result.returncode, result.stdout, result.stderr)
    return result


def text_headers(result: subprocess.CompletedProcess, name: str) -> list[tuple[int, int, bytes]]:
    return [
        (int(line), int(col), body)
        for row in result.stderr.splitlines()
        if (header := HEADER.fullmatch(row))
        for file, line, col, body in (header.groups(),)
        if file == name.encode()
    ]


def baseline_json(result: subprocess.CompletedProcess) -> dict:
    report = json.loads(result.stdout)
    for group, level in (("errors", "error"), ("warnings", "warning")):
        for diag in report.get(group, []):
            diag.setdefault("level", level)
    return report


def check_case(qq: Path, qqc: Path, wd: Path, baseline: Path | None, case: tuple) -> None:
    name, src, code, sites = case
    (wd / name).write_bytes(src.encode())
    humans = [text_headers(run(exe, wd, name), name) for exe in (qqc, qq)]
    assert humans[0] == humans[1], (name, humans)

    json_runs = [run(exe, wd, name, "--json") for exe in (qqc, qq)]
    assert not any(p.stderr for p in json_runs), (name, json_runs)
    reports = [json.loads(p.stdout) for p in json_runs]
    if baseline:
        old = run(baseline, wd, name, "--json")
        assert (baseline_json(old), old.stderr) == (reports[1], json_runs[1].stderr), name
    assert reports[0] == reports[1], (name, reports)
    diag, = reports[1]["errors"]
    assert (diag["code"], diag["level"]) == (code, "error"), diag
    for key, line, needle in sites:
        text = src.split("\n")[line - 1]
        before = text.index(needle)
        loc = diag if key is None else diag[key]
        assert (loc["file"], loc["line"], loc["col"]) == (name, line, len(text[:before].encode()) + 1), loc
        prefix = b"note: " if key else f"error[{code}]: ".encode()
        assert any((ln, col) == (line, before + 1) and body.startswith(prefix) for ln, col, body in humans[1]), (
            name, key, humans[1],
        )


def check_deferred_output(qq: Path, qqc: Path, wd: Path) -> None:
    name = "unicode_alias.qq"
    for binary in (qqc, qq):
        human = text_headers(run(binary, wd, name), name)
        assert human == text_headers(run(binary, wd, name, "--fix", "--dry-run"), name)
        compact = run(binary, wd, name, "--compact")
        assert not compact.stderr, compact
        assert compact.stdout.startswith(b"unicode_alias.qq:2:28 E132 "), compact
        assert b"(origin at 2:25)" in compact.stdout, compact


def check_warning(qq: Path, qqc: Path, wd: Path, baseline: Path | None) -> None:
    name = "owner_warning.qq"
    (wd / name).write_text(WARN_SOURCE)
    reports = []
    for binary in (qqc, qq, *([baseline] if baseline else [])):
        result = run(binary, wd, name, "--warn-leaks", "--json", status=0)
        assert not result.stderr, result
        report = baseline_json(result) if binary == baseline else json.loads(result.stdout)
        assert report["ok"] and not report.get("errors"), report
        diag, = report["warnings"]
        assert (diag["code"], diag.get("level")) == ("E131", "warning"), diag
        reports.append(report)
    assert all(report == reports[0] for report in reports[1:]), reports


def check_unavailable(qq: Path, wd: Path, baseline: Path | None) -> None:
    (wd / "invalid.qq").write_bytes(b"f() { _=\xff }\n")
    for name in ("invalid.qq", "missing.qq"):
        for flags in ((), ("--json",)):
            result = run(qq, wd, name, *flags)
            if baseline:
                old = run(baseline, wd, name, *flags)
                if flags:
                    assert json.loads(result.stdout) == baseline_json(old) and result.stderr == old.stderr, name
                else:
                    assert (result.stdout, result.stderr) == (old.stdout, old.stderr), name
            if flags:
                diag, = json.loads(result.stdout)["errors"]
                assert (diag["level"], diag["code"], diag["file"], diag["line"], diag["col"]) == (
                    "error", "E001", "<input>", 1, 1,
                ), diag
            else:
                assert result.stderr.startswith(b"<input>:1:1: error[E001]: "), result.stderr


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--baseline-qq", type=Path)
    args = parser.parse_args()
    baseline = args.baseline_qq.resolve() if args.baseline_qq else None
    qq, qqc = args.qq.resolve(), args.qqc.resolve()
    with tempfile.TemporaryDirectory(prefix="qq-diagnostic-columns-") as d:
        wd = Path(d)
        for case in CASES:
            check_case(qq, qqc, wd, baseline, case)
        check_deferred_output(qq, qqc, wd)
        check_warning(qq, qqc, wd, baseline)
        check_unavailable(qq, wd, baseline)
    print(f"PASS {len(CASES)} paired column fixtures, warning severity and 2 unavailable sources")


if __name__ == "__main__":
    main()
