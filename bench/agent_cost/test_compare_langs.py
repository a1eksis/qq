"""Offline renderer checks. Run with python3 bench/agent_cost/test_compare_langs.py."""
import subprocess
import unittest
from unittest.mock import patch
from pathlib import Path

if __package__:
    from . import compare_langs as compare
else:
    import compare_langs as compare

check_qq_task = compare.check_qq_task
render_markdown = compare.render_markdown
timed_run = compare.timed_run


def report(tokens=True, tools=()):
    meta = dict(platform="Linux aarch64", qq="qq 1.2", qq_build="qq build --release", qq_source_revision="" + "a" * 40, qq_sha256="abc123", clang=None, rustc=None, go=None, python3=None,
                tokenizer="js-tiktoken" if tokens else "unavailable", compile_runs=1, exec_runs=1, warmup=0)
    source = dict(chars=45, loc=3, o200k=13 if tokens else None, cl100k=14 if tokens else None)
    build = dict(source, compile_ms=9, run_ms=2, bin_bytes=256)
    langs = dict(qq=build)
    for key, tool in tools:
        meta[tool] = tool
        langs[key] = dict(build, compile_ms=3, run_ms=1, bin_bytes=128)
    safety = dict(ok=True, root_unsafe_blocks=0, root_uses_mem=0, unsafe_blocks=0, uses_mem=0,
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
        runs = [subprocess.CompletedProcess([], 0, '{"total":1,"passed":1,"failed":0}'),
                subprocess.CompletedProcess([], 0, '{"ok":true,"root_unsafe_blocks":false,"root_uses_mem":0,"ownership_errors":0,"possible_leaks":0}')]
        with patch("subprocess.run", side_effect=runs), self.assertRaisesRegex(ValueError, "safety"):
            check_qq_task("qq", "fixture.qq", {})

    def test_default_release_build(self):
        def invoke(cmd, **kwargs):
            if cmd[0] == "git":
                return subprocess.CompletedProcess(cmd, 0, "a" * 40)
            if cmd[0] == "qq":
                self.assertEqual(cmd[:3], ["qq", "build", "--release"])
                self.assertEqual(len(cmd), 6)
                Path(cmd[cmd.index("-o") + 1]).write_bytes(b"executable")
            return subprocess.CompletedProcess(cmd, 0, b"ok")

        safety = report()["tasks"][0]["qq_safety"]
        with patch.object(compare, "check_qq_task", return_value=safety), \
                patch.object(compare, "file_sha256", return_value="abc123"), \
                patch("shutil.which", return_value=None), patch("subprocess.run", side_effect=invoke) as runner:
            data = compare.run_suite("qq", compile_runs=1, exec_runs=1, warmup=0)
        self.assertTrue(data["tasks"])
        self.assertEqual(data["meta"]["qq_source_revision"], "a" * 40)
        self.assertEqual(runner.call_count, 2 * len(data["tasks"]) + 1)
        for task in data["tasks"]:
            self.assertEqual(list(task["langs"]), ["qq"])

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

    def test_one_qq_build_configuration(self):
        text = render_markdown(report())
        self.assertEqual(text.count("`qq build --release`"), 5)
        self.assertIn("The qq source revision is `" + "a" * 40 + "` and binary SHA-256 is `abc123`", text)
        self.assertNotIn("qq aarch64", text)
        self.assertNotIn("qq native -O3", text)
        rows = text.splitlines()
        for index, row in enumerate(rows[:-1]):
            if row.startswith("|") and rows[index + 1].startswith("| ---"):
                self.assertEqual(row.count("|"), rows[index + 1].count("|"), row)

    def test_task_scope_caveats(self):
        data = report()
        data["meta"]["platform"] = "Linux x86_64"
        text = render_markdown(data)
        self.assertIn("`04_kv_json` task uses `std/json`", text)
        self.assertIn("task-specific scanners in Rust and C", text)
        self.assertIn("`05_crc32` task uses bundled `std/bytes.crc32`", text)
        self.assertIn("CPUID-gated PCLMULQDQ/SSSE3/SSE4.1", text)
        self.assertIn("inputs of 18 bytes or more", text)
        self.assertIn("Rust and C update a 256-entry table one byte at a time", text)
        self.assertIn("Go and Python use their standard-library CRC-32 helpers", text)
        self.assertNotIn("PCLMULQDQ", render_markdown(report()))

    def test_slower_qq(self):
        text = render_markdown(report(tools=[("c", "clang"), ("go", "go"), ("rust", "rustc"), ("python", "python3")]))
        self.assertIn("| **Median** | **9.0** | **3.0** | **3.0**", text)
        self.assertIn("median binary size was `256 B`", text)
        self.assertIn("Across 1 Task", text)
        for claim in ("Mach-O", "faster", "beating", "byte-identical", "Cold Compile"):
            self.assertNotIn(claim, text)


if __name__ == "__main__":
    unittest.main()
