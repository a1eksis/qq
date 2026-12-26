#!/usr/bin/env python3
"""Check declared function coverage across both cutover drivers."""
from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile

if __package__:
    from .cases import Case
    from .safety_cfg_cutover import ROOT, GateError, check_expectation, function_coverage, invoke, main as cutover_main
else:
    from cases import Case
    from safety_cfg_cutover import ROOT, GateError, check_expectation, function_coverage, invoke, main as cutover_main


def cases():
    yield "templates", """struct Box<T>: x T
Box.get() T: x
struct Fixed: x uint
Fixed.pick<T>(v T) T: v
identity<T>(x T) T: x
extern strlen(p const *byte) uint uses mem
""", (0, 0, 0), "", None
    yield "reflected_empty", """f():
 if uint.is_float: _=0
""", (1, 1, 0), "", None
    yield "functions_and_tests", """f(s str = "("): _=s
test "covered": f()
""", (2, 0, 2), "", None
    yield "shared_names", """struct One: x uint
struct Two: x uint
One.read() uint: x
Two.read() uint: x
test "same": _=One{1}.read()
test "same": _=Two{2}.read()
""", (4, 0, 4), "", None
    yield "include_ordinary", """import shared
f() uint: shared.value()
identity<T>(x T) T: x
""", (1, 0, 1), "value() uint: 1\n", (1, 0, 1)
    yield "include_same_test_name", """import shared
f() uint: shared.value()
test "same":
 if uint.is_float: _=f()
""", (2, 1, 1), """value() uint: 1

test "same": _=value()
""", (2, 0, 2)
    yield "include_specialization", """import shared
f() uint: shared.identity<uint>(1)
""", (1, 0, 1), "identity<T>(x T) T: x\n", (0, 0, 0)
    yield "import_only", "import shared\n", (0, 0, 0), "f() uint: 1\n", (1, 0, 1)
    yield "sdk_templates", """import std/shared
pkg identity<T>(x T) T: x
""", (0, 0, 0), "value() uint: 1\n", (1, 0, 1)


def missing_body_control(folder):
    source, imported = folder / "root.qq", folder / "imported.qq"
    source.touch()
    imported.touch()
    marker = dict(frontend_ok=True, fns_checked=2, function_coverage=[
        dict(file=str(source), declared=1, empty=0, checked=0),
        dict(file=str(imported), declared=2, empty=0, checked=2),
    ])
    try:
        function_coverage(marker, source, folder)
    except GateError as error:
        if "function coverage mismatch in root.qq" in str(error):
            return
        raise
    raise GateError("imported functions covered a missing root function")


def selfhost_inventory(root, pair):
    project = root / "selfhost" / "src"
    project.mkdir(parents=True)
    fixtures = root / "bench" / "cases"
    fixtures.mkdir(parents=True)
    (fixtures / "__init__.py").write_text("def build_cases():\n    return []\n", encoding="utf-8")
    roots = ("main.qq", "view.qq", "verify_mc_rv64_amo_test.qq", "extra_test.qq")
    for name in roots:
        (project / name).write_text("f() uint: 1\n", encoding="utf-8")
    helper = project / "helper.qq"
    helper.write_text("value() uint: 1\n", encoding="utf-8")
    args = ["--qq", str(pair[0]), "--selfhost", str(pair[1]), "--root", str(root), "--group", "selfhost"]

    def run(*filters):
        with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()):
            status = cutover_main([*args, *filters])
        return status, json.loads(output.getvalue())

    status, report = run()
    if status != 1 or report["ok"] or report["failed"]:
        raise GateError(f"unparsed project file escaped inventory: status {status}, ok {report['ok']}")
    inventory = report["selfhost_inventory"]
    missing = [helper.relative_to(root).as_posix()]
    want = dict(parsed=len(roots), missing=missing)
    if inventory != {"source_files": len(roots) + 1, "compilers": {"stage0": want, "selfhost": want}}:
        raise GateError(f"wrong missing-file evidence {inventory}")

    status, report = run("-k", "main.qq")
    if status or report["complete"] or "selfhost_inventory" in report:
        raise GateError("filtered Selfhost run claimed full source coverage")

    (project / "main.qq").write_text("import helper\nf() uint: helper.value()\n", encoding="utf-8")
    status, report = run()
    want = dict(parsed=len(roots) + 1, missing=[])
    if status or report["selfhost_inventory"]["compilers"] != {"stage0": want, "selfhost": want}:
        raise GateError("imported helper was not credited to the Selfhost source inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    pair = args.stage0.resolve(), args.selfhost.resolve()
    if pair[0].samefile(pair[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    total = failures = 0
    with tempfile.TemporaryDirectory(prefix="scfg_cutover_functions_") as temporary:
        folder = Path(temporary)
        missing_body_control(folder)
        for name, body, want, dependency, imported_want in cases():
            total += 1
            case = Case(name, "ownership", "check", "pass", body)
            directory = folder / name
            sdk_root = directory if name == "sdk_templates" else ROOT
            files = directory / "std" if name == "sdk_templates" else directory
            files.mkdir(parents=True)
            source = files / "root.qq"
            source.write_text(body, encoding="utf-8")
            imported = files / "shared.qq"
            if dependency:
                imported.write_text(dependency, encoding="utf-8")
            try:
                found = []
                for binary in pair:
                    rows, marker, status = invoke(binary, case, source, directory, sdk_root, (), 60)
                    check_expectation(case, rows, status)
                    coverage = function_coverage(marker, source, directory)
                    if coverage[source] != want or coverage.get(imported) != imported_want:
                        raise GateError(f"{binary.name} {coverage[source]}, {coverage.get(imported)} expected {want}, {imported_want}")
                    found.append(coverage)
                if found[0] != found[1]:
                    raise GateError("function coverage differs between compilers")
                print("PASS", name)
            except GateError as error:
                print("FAIL", name, error)
                failures += 1
        try:
            selfhost_inventory(folder / "selfhost_source_inventory", pair)
            print("PASS Selfhost source inventory")
        except GateError as error:
            print("FAIL Selfhost source inventory", error)
            failures += 1
        total += 1
    print(f"Function coverage passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
