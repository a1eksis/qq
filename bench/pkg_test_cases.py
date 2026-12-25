"""Check that a successful package test command ran every requested fixture."""
import json


def require_cases(result, files, name):
    """Each file declares exactly one test with the same name."""
    assert result.returncode == 0, result
    report = json.loads(result.stdout)
    cases = report["cases"]
    expected = sorted(str(file) for file in files)
    assert report["total"] == report["passed"] == len(expected) > 0, report
    assert report["failed"] == 0 and not report.get("skipped"), report
    assert sorted(case["file"] for case in cases) == expected, (expected, report)
    assert all(case["name"] == name and case["ok"] is True and not case.get("skipped")
               for case in cases), (name, report)
