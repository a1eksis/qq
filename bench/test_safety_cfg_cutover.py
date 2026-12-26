#!/usr/bin/env python3
"""Negative controls for SCFG-only evidence and shared fixture expectations."""
from dataclasses import replace
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import safety_cfg_cutover as gate
    from .cases import Case
else:
    import safety_cfg_cutover as gate
    from cases import Case


def report(*, ok=True, frontend_ok=True, **counts):
    marker = dict(version=1, checker="scfg", legacy_safety_runs=0, frontend_ok=frontend_ok,
                  complete=True, summaries_converged=True, fns_eligible=2 if frontend_ok else 0,
                  fns_checked=2 if frontend_ok else 0, fns_failed=0,
                  fns_unconverged=0, globals_eligible=0, globals_checked=0,
                  globals_failed=0, globals_unconverged=0, findings_truncated=False)
    marker.update(counts)
    return dict(ok=ok, safety_cfg_cutover=marker)


def coverage_report(source, count=0, frontend_ok=True):
    rows = [dict(file=str(source), declared=count, checked=count)] if frontend_ok else []
    return report(frontend_ok=frontend_ok, globals_eligible=count, globals_checked=count,
                  global_coverage=rows)["safety_cfg_cutover"]


def diagnostic(code="E133", *, msg="non-null pointer", level="error"):
    return dict(level=level, code=code, file="main.qq", line=2, col=2, msg=msg)


def fake_compilers(root):
    binaries = [root / "qqc", root / "qq"]
    for binary in binaries:
        binary.touch(mode=0o700)
    return binaries


class CutoverEvidenceTests(unittest.TestCase):
    def test_rejects_missing_forged_and_partial_evidence(self):
        variants = [dict(ok=True), dict(ok=False)]
        for update in (dict(checker="legacy"), dict(legacy_safety_runs=1),
                       dict(legacy_safety_runs=False), dict(version=True),
                       dict(complete=False), dict(findings_truncated=True),
                       dict(summaries_converged=False), dict(summaries_converged=1),
                       dict(fns_failed=1), dict(fns_unconverged=1),
                       dict(fns_eligible=3), dict(fns_checked=-1), dict(frontend_ok=1),
                       dict(globals_eligible=1), dict(globals_checked=1),
                       dict(globals_failed=1), dict(globals_unconverged=1),
                       dict(globals_failed=False), dict(globals_eligible=-1, globals_checked=-1)):
            variants.append(report(**update))
        for key in ("fns_unconverged", "summaries_converged", "globals_eligible",
                    "globals_checked", "globals_failed", "globals_unconverged"):
            missing = report()
            del missing["safety_cfg_cutover"][key]
            variants.append(missing)
        for data in variants:
            with self.subTest(data=data), self.assertRaises(gate.GateError):
                gate.check_report(data, 0)

    def test_accepts_declaration_only_and_instrumented_typed_reports(self):
        self.assertEqual(gate.check_report(report(), 0), [])
        self.assertEqual(gate.check_report(report(fns_eligible=0, fns_checked=0), 0), [])

    def test_global_initializers_count_as_solver_work(self):
        data = report(fns_eligible=0, fns_checked=0, globals_eligible=1, globals_checked=1)
        self.assertEqual(gate.check_report(data, 0, require_solver_work=True), [])

    def test_fixture_global_coverage_is_local(self):
        cases = (
            ("one", "mut G=1\n", [("root", 1, 1)], 1, None),
            ("two", "mut A=1; mut B=2\n", [("root", 2, 2)], 2, None),
            ("declarations", 'TEXT = r"word\nmut Fake=1\n"\n', [("root", 0, 0)], 0, None),
            ("old_marker", "mut G=1\n", None, 0, "per-file global coverage"),
            ("missing_root", "mut G=1\n", [("import.qq", 1, 1)], 1, "coverage for source"),
            ("wrong_file", "mut G=1\n", [("root", 1, 0), ("import.qq", 0, 1)], 1, "coverage mismatch"),
            ("missing_file", "", [("root", 0, 0), ("missing.qq", 0, 0)], 0, "invalid source file"),
            ("invalid_path", "", [("root", 0, 0), ("invalid\0.qq", 0, 0)], 0, "invalid source file"),
            ("bad_total", "mut G=1\n", [("root", 1, 1)], 2, "coverage totals"),
            ("duplicate", "mut G=1\n", [("root", 1, 1), ("root", 0, 0)], 1, "coverage mismatch"),
        )
        binaries = {"stage0": Path("/compiler/qqc"), "selfhost": Path("/compiler/qq")}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "import.qq").touch()
            for name, code, rows, count, error in cases:
                with self.subTest(name=name):
                    case = Case(name, "temporal", "check", "pass", code)

                    def invoke(_binary, _case, source, *_args):
                        marker = coverage_report(source, count)
                        if rows is None:
                            del marker["global_coverage"]
                        else:
                            marker["global_coverage"] = [
                                dict(file=str(source) if file == "root" else file, declared=d, checked=c)
                                for file, d, c in rows]
                        return [], marker, 0

                    with patch.object(gate, "invoke", side_effect=invoke):
                        result = gate.run_entry(gate.Entry("matrix", case), binaries, root, root, 1)
                    self.assertEqual(result["ok"], error is None)
                    for item in result["compilers"].values():
                        if error:
                            self.assertIn(error, item["error"])
                        else:
                            self.assertEqual(item["root_globals_checked"], count)

    def test_source_coverage_disagreements_fail_parity(self):
        binaries = {"stage0": Path("qqc"), "selfhost": Path("qq")}
        case = Case("global", "temporal", "check", "pass", "mut G=1\n")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            imported = root / "import.qq"
            imported.touch()
            for name in ("root", "import", "frontend"):
                def invoke(binary, _case, source, *_args):
                    first = binary == Path("qqc")
                    marker = coverage_report(source, int(first and name == "root"), first or name != "frontend")
                    if name == "import":
                        marker["global_coverage"].append(dict(file=str(imported), declared=int(first), checked=int(first)))
                        marker.update(globals_eligible=int(first), globals_checked=int(first))
                    rows = [dict(diagnostic("E114"), file=str(source))] if name == "frontend" else []
                    return rows, marker, int(bool(rows))

                with self.subTest(name=name), patch.object(gate, "invoke", side_effect=invoke):
                    entry = gate.Entry("matrix", replace(case, name=name, expected="err:E114" if name == "frontend" else "pass"))
                    result = gate.run_entry(entry, binaries, root, root, 1)
                    self.assertFalse(result["ok"])
                    key = "frontend_errors" if name == "frontend" else "coverage_errors"
                    self.assertEqual(len(result[key]), 1)

    def test_body_bearing_sources_require_solver_work(self):
        self.assertTrue(gate.has_function_body("f(x uint) uint: x\n"))
        self.assertTrue(gate.has_function_body("f(\n x uint\n) uint:\n x\n"))
        self.assertTrue(gate.has_function_body('f(s str = "http://host/path"): _=s\n'))
        self.assertTrue(gate.has_function_body('f(s str = "("): _=s\n'))
        self.assertTrue(gate.has_function_body('f(s str = "\\\")"): _=s\n'))
        self.assertTrue(gate.has_function_body("Vec<T>.pop() ?T: none\n"))
        self.assertTrue(gate.has_function_body("!main(): _=0\n"))
        self.assertTrue(gate.has_function_body('test "body": _=0\n'))
        self.assertFalse(gate.has_function_body('// test "comment": _=0\n'))
        self.assertFalse(gate.has_function_body("struct S: x uint\n"))
        with self.assertRaisesRegex(gate.GateError, "no SCFG solver work"):
            gate.check_report(report(fns_eligible=0, fns_checked=0), 0, require_solver_work=True)

    def test_scfg_findings_cannot_be_downgraded_to_warnings(self):
        data = report()
        data["warnings"] = [diagnostic("E130", level="warning")]
        with self.assertRaisesRegex(gate.GateError, "downgraded"):
            gate.check_report(data, 0)

    def test_frontend_errors_do_not_impersonate_solver_results(self):
        for code in ("E010", "E105", "E114", "E117", "E133", "E135"):
            data = report(ok=False, frontend_ok=False)
            data["errors"] = [diagnostic(code)]
            self.assertEqual(gate.check_report(data, 1), data["errors"])
        for code in gate.SCFG_CODES - {"E122"}:
            data = report(ok=False, frontend_ok=False)
            data["errors"] = [diagnostic(code)]
            with self.subTest(code=code), self.assertRaises(gate.GateError):
                gate.check_report(data, 1)
        with self.assertRaises(gate.GateError):
            gate.check_report(report(ok=False, frontend_ok=False), 1)
        for group in ("fns", "globals"):
            data = report(ok=False, frontend_ok=False, **{f"{group}_eligible": 1, f"{group}_checked": 1})
            data["errors"] = [diagnostic()]
            with self.subTest(group=group), self.assertRaises(gate.GateError):
                gate.check_report(data, 1)

    def test_only_erased_retention_e122_is_frontend_only(self):
        for phase in ("invocation", "cleanup"):
            data = report(ok=False, frontend_ok=False)
            data["errors"] = [diagnostic("E122", msg=f"OwnedFn {phase} cannot store a reference to its environment in a global")]
            self.assertEqual(gate.check_report(data, 1), data["errors"])
        for msg in ("unrelated E122", "cannot keep a view of a temporary owner beyond the call"):
            data = report(ok=False, frontend_ok=False)
            data["errors"] = [diagnostic("E122", msg=msg)]
            with self.subTest(msg=msg), self.assertRaises(gate.GateError):
                gate.check_report(data, 1)

    def test_exit_status_and_error_list_must_agree(self):
        bad = report()
        bad["errors"] = [diagnostic()]
        for data, code in ((report(), 1), (report(ok=False), 0), (report(), -11),
                           (report(), 2), (bad, 0), (report(ok=False), 1)):
            with self.subTest(data=data, code=code), self.assertRaises(gate.GateError):
                gate.check_report(data, code)

    def test_invalid_diagnostics_cannot_hide_behind_valid_marker(self):
        for changes in (dict(level="note"), dict(code="X133"), dict(msg=None),
                        dict(file=None), dict(line=True), dict(col=-1)):
            data = report(ok=False)
            data["errors"] = [dict(diagnostic(), **changes)]
            with self.subTest(changes=changes), self.assertRaises(gate.GateError):
                gate.check_report(data, 1)

    def test_grouped_selfhost_diagnostics_get_their_declared_level(self):
        data = report(ok=False)
        row = diagnostic()
        del row["level"]
        data["errors"] = [row]
        self.assertEqual(gate.check_report(data, 1), [dict(row, level="error")])
        self.assertNotIn("level", row)


class FixtureExpectationTests(unittest.TestCase):
    def test_root_override_uses_that_trees_matrix_fixtures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixtures = root / "bench/cases/__init__.py"
            fixtures.parent.mkdir(parents=True)
            fixtures.write_text("from types import SimpleNamespace\n"
                                "def build_cases(): return [SimpleNamespace(name='target_fixture')]\n",
                                encoding="utf-8")
            self.assertEqual([entry.case.name for entry in gate.entries(root, ("matrix",))],
                             ["target_fixture"])
            roots = ("selfhost/src/main.qq", "selfhost/src/verify_mc_rv64_amo_test.qq",
                     "selfhost/src/view.qq", "std/module.qq", "tests/qq/example.qq")
            for name in roots:
                source = root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text("", encoding="utf-8")
            entries = gate.entries(root)
            (root / "selfhost/src/verify_mc_rv64_amo_test.qq").unlink()
            with self.assertRaisesRegex(gate.GateError, "missing selfhost"):
                gate.entries(root)
        self.assertEqual([entry.case.name for entry in entries], ["target_fixture", *roots])
        self.assertEqual([entry.group for entry in entries],
                         ["matrix", "selfhost", "selfhost", "selfhost", "std", "tests"])

    def test_count_text_and_unexpected_codes_remain_required(self):
        case = Case("nonnull", "temporal", "check", "err:E133", "",
                    min_count=2, must_contain=("pointer",))
        rows = [diagnostic(), diagnostic()]
        gate.check_expectation(case, rows, 1)
        for changed in (rows[:1], [diagnostic(msg="unrelated")] * 2,
                        [*rows, diagnostic("E130")]):
            with self.subTest(rows=changed), self.assertRaises(gate.GateError):
                gate.check_expectation(case, changed, 1)
        gate.check_expectation(replace(case, allow_extra=("E130",)),
                               [*rows, diagnostic("E130")], 1)
        gate.check_expectation(replace(case, must_contain=(".qq:2:2:",)), rows, 1)

    def test_passing_cases_reject_unexpected_warnings(self):
        case = Case("clean", "temporal", "check", "pass", "f(): _=0\n")
        with self.assertRaisesRegex(gate.GateError, "unexpected diagnostics E131"):
            gate.check_expectation(case, [diagnostic("E131", level="warning")], 0)

    def test_forbidden_patterns_include_codes_and_error_format(self):
        rows = [diagnostic("E114"), diagnostic("E114")]
        case = Case("const", "temporal", "check", "err:E114", "",
                    must_not_contain_re=r"(?s)error\[E114\].*error\[E114\]")
        with self.assertRaises(gate.GateError):
            gate.check_expectation(case, rows, 1)
        case = replace(case, expected="pass", must_not_contain_re=r"\bE131\b")
        with self.assertRaises(gate.GateError):
            gate.check_expectation(case, [diagnostic("E131", level="warning")], 0)

    def test_runtime_traps_remain_statically_accepted(self):
        case = Case("bounds", "spatial", "run", "trap:0x05", "")
        gate.check_expectation(case, [], 0)
        with self.assertRaises(gate.GateError):
            gate.check_expectation(case, [diagnostic("E130")], 1)

    def test_cutover_replaces_shadow_with_and_without_warn_leaks(self):
        case = Case("capture", "temporal", "check", "err:E130", "f(): _=0\n",
                    check_flags=("--safety-cfg-shadow", "--freestanding", "--warn-leaks"))

        def run(command, **_kwargs):
            data = dict(ok=False, safety_cfg_cutover=coverage_report(command[-1]),
                        errors=[dict(diagnostic("E130"), file=command[-1])])
            return subprocess.CompletedProcess(command, 1, json.dumps(data), "")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(gate.subprocess, "run", side_effect=run) as calls:
                result = gate.run_entry(gate.Entry("matrix", case), {"stage0": Path("qqc")}, root, root, 1)
        self.assertTrue(result["ok"])
        flags = ["--json", "--safety-cfg-cutover", "--freestanding"]
        self.assertEqual([call.args[0][2:-1] for call in calls.call_args_list],
                         [[*flags, "--warn-leaks"], flags])

    def test_selfhost_failure_cannot_be_replaced_by_stage0_success(self):
        case = Case("capture", "temporal", "check", "pass", "f(): _=0\n")
        binaries = {"stage0": Path("/compiler/qqc"), "selfhost": Path("/compiler/qq")}
        seen = []

        def invoke(binary, _case, source, *_args):
            seen.append(binary)
            if binary == binaries["selfhost"]:
                raise gate.GateError("unexpected Selfhost rejection")
            return [], coverage_report(source), 0

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(gate, "invoke", side_effect=invoke):
                result = gate.run_entry(gate.Entry("matrix", case), binaries, root, root, 1)
        self.assertEqual(seen, list(binaries.values()))
        self.assertFalse(result["ok"])
        self.assertTrue(result["compilers"]["stage0"]["ok"])
        self.assertFalse(result["compilers"]["selfhost"]["ok"])
        self.assertNotIn("local_ok", result["compilers"]["selfhost"])

    def test_equal_codes_with_different_diagnostics_fail_parity(self):
        case = Case("capture", "temporal", "check", "err:E130", "")
        binaries = {"stage0": Path("/compiler/qqc"), "selfhost": Path("/compiler/qq")}

        def invoke(binary, _case, source, *_args):
            row = dict(diagnostic("E130", msg=str(binary)), file=str(source))
            return [row], coverage_report(source), 1

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(gate, "invoke", side_effect=invoke):
                result = gate.run_entry(gate.Entry("matrix", case), binaries, root, root, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(len(result["parity_errors"]), 1)

    def test_failed_expectation_keeps_diagnostic_parity_evidence(self):
        case = Case("capture", "temporal", "check", "err:E130", "f(): _=0\n")
        binaries = {"stage0": Path("/compiler/qqc"), "selfhost": Path("/compiler/qq")}
        lines = iter((2, 3))

        def run(command, **_kwargs):
            data = dict(ok=False, safety_cfg_cutover=coverage_report(command[-1]),
                        errors=[dict(diagnostic("E132"), line=next(lines))])
            return subprocess.CompletedProcess(command, 1, json.dumps(data), "")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(gate.subprocess, "run", side_effect=run):
                result = gate.run_entry(gate.Entry("matrix", case), binaries, root, root, 1)
        self.assertFalse(result["ok"])
        for item in result["compilers"].values():
            self.assertIn("expected E130", item["error"])
            self.assertEqual(item["diagnostics"], {"E132": 1})
        self.assertEqual(len(result["parity_errors"]), 1)

    def test_imported_findings_do_not_satisfy_a_fixture(self):
        case = Case("count", "temporal", "check", "err:E130", "f(): _=0\n", min_count=2,
                    extra_files=(("src/lib.qq", "g(): _=0\n"),))
        binaries = {"stage0": Path("qqc"), "selfhost": Path("qq")}

        def run(keep):
            def invoke(binary, _case, source, cwd, *_args):
                companion = source.parent / "src/lib.qq"
                rows = [dict(diagnostic("E130"), file=str(source)),
                        dict(diagnostic("E130"), file=str(companion.relative_to(cwd)))]
                if keep is not None:
                    rows[keep:] = [dict(diagnostic("E130"), file="std/lib.qq")] * 2
                return rows, coverage_report(source), 1

            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with patch.object(gate, "invoke", side_effect=invoke):
                    return gate.run_entry(gate.Entry("matrix", case), binaries, root, root, 1)

        self.assertTrue(run(None)["ok"])
        for retained in (0, 1, 2):
            result = run(retained)
            self.assertFalse(result["ok"])
            for item in result["compilers"].values():
                self.assertEqual(item["outside_fixture"], {"E130": 2})
                self.assertIn("outside fixture", item["error"])
                self.assertEqual(item["local_diagnostics"], {"E130": retained} if retained else {})
                self.assertEqual(item["local_ok"], retained == 2)
                if retained == 1:
                    self.assertIn("at least 2 times, got 1", item["local_error"])

    def test_imports_do_not_hide_std_and_selfhost_local_results(self):
        binaries = {"stage0": Path("qqc"), "selfhost": Path("qq")}
        imported = dict(diagnostic("E130"), file="std/lib.qq")
        for group, path, local in (("std", "std/module.qq", "std/module.qq"),
                                   ("selfhost", "selfhost/src/main.qq", "selfhost/src/helper.qq")):
            with self.subTest(group=group), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                entry = gate.Entry(group, Case(path, group, "check", "pass", ""), root / path)
                entry.path.parent.mkdir(parents=True)
                entry.path.write_text("f(): _=0\n", encoding="utf-8")
                marker = coverage_report(entry.path)
                rows = [imported, dict(diagnostic("E132"), file=str(root / local))]
                with patch.object(gate, "invoke", side_effect=[([imported], marker, 1), (rows, marker, 1)]):
                    result = gate.run_entry(entry, binaries, root, root, 1)
                first, second = result["compilers"].values()
                self.assertFalse(first["ok"])
                self.assertTrue(first["local_ok"])
                self.assertEqual(first["local_diagnostics"], {})
                self.assertEqual(second["outside_fixture"], {"E130": 1})
                self.assertFalse(second["local_ok"])
                self.assertEqual(second["local_error"], "unexpected rejection E132")
                self.assertEqual(len(result["parity_errors"]), 1)

    def test_generic_diagnostics_must_match_the_declared_source(self):
        binaries = {"stage0": Path("qqc"), "selfhost": Path("qq")}
        case = Case("generic", "temporal", "check", "err:E123", "f(): _=0\n",
                    expected_file="std/vec.qq")

        def run(fixture, rows):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                def invoke(_binary, _case, source, *_args):
                    return rows, coverage_report(source), 1

                with patch.object(gate, "invoke", side_effect=invoke):
                    result = gate.run_entry(gate.Entry("matrix", fixture), binaries, root, root, 1)
                for item in result["compilers"].values():
                    self.assertEqual(item["local_ok"], result["ok"])
                return result["ok"]

        row = dict(diagnostic("E123"), file="std/vec.qq")
        self.assertTrue(run(case, [row]))
        self.assertFalse(run(case, [dict(row, file="other/vec.qq")]))
        self.assertFalse(run(replace(case, expected_file=None), [row]))
        frontend = replace(case, expected="err:E114", must_contain=("copy",))
        local = dict(row, code="E114", msg="copy")
        foreign = dict(local, file="other/vec.qq")
        self.assertTrue(run(frontend, [local]))
        self.assertFalse(run(frontend, [foreign]))
        self.assertFalse(run(frontend, [dict(local, msg="write"), foreign]))
        self.assertFalse(run(replace(frontend, min_count=2), [local, foreign]))

    def test_invoke_rejects_mode_ignored_by_compiler(self):
        completed = subprocess.CompletedProcess([], 0, '{"ok":true}', "")
        with patch.object(gate.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(gate.GateError, "missing safety_cfg_cutover"):
                gate.invoke(Path("qqc"), Case("probe", "probe", "check", "pass", ""),
                            Path("main.qq"), Path("."), Path("."), (), 1)

    def test_capability_probe_requires_function_and_global_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, other = fake_compilers(root)
            entry = gate.Entry("matrix", Case("capture", "temporal", "check", "pass", ""))
            for fns, globals_ in ((0, 1), (1, 0)):
                partial = report(fns_eligible=fns, fns_checked=fns, globals_eligible=globals_,
                                 globals_checked=globals_)["safety_cfg_cutover"]
                with self.subTest(fns=fns), patch.object(gate, "entries", return_value=[entry]), \
                        patch.object(gate, "invoke", return_value=([], partial, 0)), \
                        patch("sys.stdout", new_callable=io.StringIO) as output:
                    code = gate.main(["--qq", str(fake), "--selfhost", str(other), "--root", str(root)])
                    data = json.loads(output.getvalue())
                    self.assertEqual(code, 1)
                    self.assertFalse(data["static_gate_passed"])
                    self.assertIn("capability probe", data["error"])

    def test_partial_selection_never_claims_readiness(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, other = fake_compilers(root)
            source_text = "mut G=1\nf() uses state: _=G\n"
            selected = gate.Entry("matrix", Case("capture", "temporal", "check", "pass", source_text))
            omitted = gate.Entry("matrix", replace(selected.case, name="other"))

            def invoke(_binary, _case, source, *_args):
                return [], coverage_report(source, 1), 0

            for filters, count in ((["-k", "capture"], 1), (["-k", "capture", "-k", "other"], 2)):
                with self.subTest(filters=filters), patch.object(gate, "entries", return_value=[selected, omitted]), \
                        patch.object(gate, "invoke", side_effect=invoke), \
                        patch("sys.stdout", new_callable=io.StringIO) as output:
                    code = gate.main(["--qq", str(fake), "--selfhost", str(other), "--root", str(root), *filters])
                    data = json.loads(output.getvalue())
                    self.assertEqual(code, 0)
                    self.assertEqual(data["selected"], count)
                    self.assertFalse(data["complete"])
                    self.assertEqual(data["results"][0]["compilers"]["stage0"]["globals_checked"], 1)
                    self.assertFalse(data["static_gate_passed"])
                    self.assertFalse(data["cutover_ready"])

    def test_binary_replacement_invalidates_the_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binaries = fake_compilers(root)
            entry = gate.Entry("matrix", Case("capture", "temporal", "check", "pass", "f(): _=0\n"))

            def invoke(_binary, _case, source, *_args):
                binaries[0].write_text("replaced", encoding="utf-8")
                return [], coverage_report(source, 1), 0

            with patch.object(gate, "entries", return_value=[entry]), \
                    patch.object(gate, "invoke", side_effect=invoke), \
                    patch("sys.stdout", new_callable=io.StringIO) as output:
                code = gate.main(["--qq", str(binaries[0]), "--selfhost", str(binaries[1]),
                                  "--root", str(root)])
            data = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertFalse(data["static_gate_passed"])
        self.assertIn("executable changed", data["error"])


if __name__ == "__main__":
    unittest.main()
