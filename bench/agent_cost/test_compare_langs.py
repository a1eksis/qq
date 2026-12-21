"""Offline renderer checks. Run with python3 bench/agent_cost/test_compare_langs.py."""
import subprocess
import unittest
from unittest.mock import patch

if __package__:
    from .compare_langs import check_qq_task, render_markdown, timed_run
else:
    from compare_langs import check_qq_task, render_markdown, timed_run


def report(tokens=True, tools=()):
    meta = dict(platform="Linux aarch64", qq="qq 1.2", clang=None, rustc=None, go=None, python3=None,
                tokenizer="js-tiktoken" if tokens else "unavailable", compile_runs=1, exec_runs=1, warmup=0)
    source = dict(chars=45, loc=3, o200k=13 if tokens else None, cl100k=14 if tokens else None)
    build = dict(source, compile_ms=9, run_ms=2, bin_bytes=256)
    langs = dict(qq_a64=build, qq_native=build)
    for key, tool in tools:
        meta[tool] = tool
        langs[key] = dict(build, compile_ms=3, run_ms=1, bin_bytes=128)
    safety = dict(ok=True, root_unsafe_blocks=0, root_uses_mem=0, unsafe_blocks=0,
                  ownership_errors=0, possible_leaks=0, proved=1)
    task = dict(task="fixture", stdout="ok", qq_safety=safety, langs=langs,
                qq_code=dict(source, o200k=8 if tokens else None))
    return dict(meta=meta, tasks=[task], tot_calibration=[])


class ReportTests(unittest.TestCase):
    def test_inconsistent_output(self):
        runs = [subprocess.CompletedProcess([], 0, out) for out in (b"1", b"2")]
        with patch("subprocess.run", side_effect=runs), self.assertRaisesRegex(ValueError, "stdout"):
            timed_run(["fixture"], runs=2, warmup=0)

    def test_required_counts(self):
        for diff, error in (('{"total":0,"passed":0,"failed":0}', "qq d"),
                            ('{"total":1,"passed":1,"failed":0}', "safety")):
            runs = [subprocess.CompletedProcess([], 0, out) for out in (diff, '{"ok":true}')]
            with patch("subprocess.run", side_effect=runs), self.assertRaisesRegex(ValueError, error):
                check_qq_task("qq", "fixture.qq", {})

    def test_partial_tools(self):
        data = report(tools=[("c", "clang")])
        data["tasks"].append(dict(data["tasks"][0], task="second"))
        text = render_markdown(data)
        self.assertIn("| `C` | 26 | 28 |", text)
        self.assertIn("`16` `o200k_base` tokens for code alone and `26` including tests", text)
        self.assertNotIn("None", text)

    def test_no_tokenizer_or_optional_tools(self):
        text = render_markdown(report(tokens=False))
        self.assertIn("| `qq` (incl. `test`) | — | — | 45 | 3 | — |", text)
        self.assertIn("unavailable", text)
        self.assertIn("Matched stdout", text)
        self.assertNotIn("source totaled", text)
        self.assertNotIn("None", text)

    def test_slower_qq(self):
        text = render_markdown(report(tools=[("c", "clang"), ("go", "go"), ("rust", "rustc"), ("python", "python3")]))
        self.assertIn("| **Median** | **9.0** | **9.0** | **3.0**", text)
        self.assertIn("median binary size was `256 B`", text)
        self.assertIn("Across 1 Task", text)
        for claim in ("Mach-O", "faster", "beating", "byte-identical", "Cold Compile"):
            self.assertNotIn(claim, text)


if __name__ == "__main__":
    unittest.main()
