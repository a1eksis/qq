#!/usr/bin/env python3
"""Check publication and replay on a tiny tree with simulated measurements."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import run


class ReportTest(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.args = SimpleNamespace(work=work, variant="small", workers=1, cpus=[0], rounds=run.BLOCK)
        self.meta = work / "prepared.json"
        self.result = work / "results/small-w1.json"
        self.receipt = work / "results/small-w1.receipt.json"
        self.entry = work / "tree/small/file"
        self.timer = work / "timer"
        ref = work / "reference/small.manifest"
        for directory in (self.entry.parent, ref.parent, work / "bin"):
            directory.mkdir(parents=True)
        self.entry.write_bytes(b"x")
        ref.write_bytes(b"manifest")
        self.timer.write_bytes(b"timer")
        binaries = {}
        for name in run.BIN_NAMES:
            binary = work / "bin" / name
            binary.write_text(name)
            binaries[name] = dict(sha256=run.digest(binary), runtime_libraries={})
        host = dict(cpu_model="test", system="test")
        fixture = dict(files=1, input_bytes=1, manifest_sha256=run.digest(ref),
                       tree_sha256=run.tree_fingerprint(self.entry.parent))
        self.info = dict(base="test", host=host, sources={}, binaries=binaries, timer_sha256=run.digest(self.timer),
                         qq_compiler=dict(version="test", sha256="test"), fixtures=dict(small=fixture),
                         host_cpus=[0], prod_o200k={}, test_o200k=0, qq_pretty_prod_o200k=0,
                         tokenizer_version="test")
        self.meta.write_text(json.dumps(self.info))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.object(run.os, "sched_getaffinity", return_value={0}))
        stack.enter_context(patch.object(run.os, "sched_setaffinity"))
        stack.enter_context(patch.object(run, "runtime_libraries", return_value={}))
        stack.enter_context(patch.object(run, "host_info", return_value=host))
        stack.enter_context(patch.object(run, "source_snapshot", return_value={}))
        stack.enter_context(patch.object(run, "run_binary", self.sample))

    def sample(self, work, binary, root, dst, workers, mode, timeout):
        dst.write_bytes(b"manifest")
        return 1, 65_535, 0

    def test_report_needs_results(self):
        with self.assertRaises(ValueError):
            run.report(self.args)

    def test_report_checks_original_tree(self):
        run.measure(self.args)
        run.report(self.args)
        self.entry.write_bytes(b"y")
        with self.assertRaises(ValueError):
            run.report(self.args)

    def test_worker_count_cannot_exceed_fixture_files(self):
        self.args.workers = 2
        self.args.cpus = self.info["host_cpus"] = [0, 1]
        self.meta.write_text(json.dumps(self.info))
        error = "fixture has too few regular files for 2 workers"
        with patch.object(run.os, "sched_getaffinity", return_value={0, 1}):
            with patch.object(run, "run_binary", side_effect=AssertionError("warmup started")):
                with self.assertRaisesRegex(ValueError, error):
                    run.measure(self.args)
            self.assertFalse(self.result.parent.exists())
            with patch.object(run, "check_worker_count"):
                run.measure(self.args)
        with self.assertRaisesRegex(ValueError, error):
            run.report(self.args)

    def test_report_rejects_sample_edit_without_receipt_update(self):
        run.measure(self.args)
        data = json.loads(self.result.read_bytes())
        data["samples"][0]["ns"] += 1
        self.result.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "receipt mismatch"):
            run.report(self.args)

    def test_report_requires_a_receipt_for_every_result(self):
        run.measure(self.args)
        self.receipt.unlink()
        with self.assertRaisesRegex(ValueError, "do not match"):
            run.report(self.args)

    def test_report_rejects_host_and_cpu_edits_without_receipt_update(self):
        run.measure(self.args)
        original = self.result.read_bytes()
        for key, value in (("host", {"cpu_model": "fabricated", "system": "fabricated"}),
                           ("cpus", [999])):
            with self.subTest(key=key):
                data = json.loads(original)
                data[key] = value
                self.result.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, "receipt mismatch"):
                    run.report(self.args)
        self.result.write_bytes(original)

    def test_measure_rejects_host_change_since_prepare(self):
        changed = {"cpu_model": "different host", "system": "different host"}
        with patch.object(run, "host_info", return_value=changed), self.assertRaisesRegex(
                ValueError, "measurement host differs"):
            run.measure(self.args)

    def test_report_rejects_symlinked_results_directory(self):
        run.measure(self.args)
        results = self.args.work / "results"
        saved = self.args.work / "results-saved"
        results.rename(saved)
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        results.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "real directory"):
            run.report(self.args)

    def test_report_rejects_symlinked_result_and_receipt_files(self):
        run.measure(self.args)
        for path in (self.result, self.receipt):
            with self.subTest(path=path.name):
                saved = path.with_name(path.name + ".saved")
                path.rename(saved)
                path.symlink_to(saved)
                with self.assertRaisesRegex(ValueError, "regular file"):
                    run.report(self.args)
                path.unlink()
                saved.rename(path)

    def test_report_rejects_fifo_without_blocking(self):
        run.measure(self.args)
        self.result.unlink()
        os.mkfifo(self.result)
        code = ("import sys, hash_report\nfrom pathlib import Path\n"
                "try:\n hash_report.read_reports(Path(sys.argv[1]))\n"
                "except ValueError:\n raise SystemExit(0)\nraise SystemExit(1)\n")
        done = subprocess.run([sys.executable, "-c", code, str(self.args.work)], cwd=run.HERE,
                              capture_output=True, text=True, timeout=2)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_report_rejects_fixture_mode_and_mtime_changes(self):
        run.measure(self.args)
        original_mode = self.entry.stat().st_mode & 0o777
        self.entry.chmod(original_mode ^ 0o100)
        with self.assertRaisesRegex(ValueError, "input tree changed"):
            run.report(self.args)
        self.entry.chmod(original_mode)
        info = self.entry.stat()
        os.utime(self.entry, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
        with self.assertRaisesRegex(ValueError, "input tree changed"):
            run.report(self.args)

    def test_matching_incomplete_binary_maps(self):
        run.measure(self.args)
        data = json.loads(self.result.read_bytes())
        del self.info["binaries"]["qq"], data["binary_sha256"]["qq"]
        (self.args.work / "bin/qq").unlink()
        self.meta.write_text(json.dumps(self.info))
        data["prepared_sha256"] = run.digest(self.meta)
        self.result.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            run.report(self.args)

    def test_timer_change_during_warmup_preserves_previous_result(self):
        self.result.parent.mkdir()
        self.result.write_bytes(b"previous")
        self.receipt.write_bytes(b"previous receipt")

        def change_timer(*args, **kwargs):
            if self.timer.read_bytes() == b"timer":
                self.timer.write_bytes(b"changed")
            return self.sample(*args, **kwargs)

        with patch.object(run, "run_binary", change_timer), self.assertRaises(ValueError):
            run.measure(self.args)
        self.assertEqual(self.result.read_bytes(), b"previous")
        self.assertEqual(self.receipt.read_bytes(), b"previous receipt")

    def test_tree_change_during_measurement_preserves_results(self):
        self.result.parent.mkdir()
        self.result.write_bytes(b"previous")
        self.receipt.write_bytes(b"previous receipt")

        def change_tree(*args, **kwargs):
            self.entry.write_bytes(b"y")
            return self.sample(*args, **kwargs)

        with patch.object(run, "run_binary", change_tree), self.assertRaises(ValueError):
            run.measure(self.args)
        self.assertEqual(self.result.read_bytes(), b"previous")
        self.assertEqual(self.receipt.read_bytes(), b"previous receipt")

    def test_mtime_change_during_measurement_preserves_results(self):
        self.result.parent.mkdir()
        self.result.write_bytes(b"previous")
        self.receipt.write_bytes(b"previous receipt")

        def change_mtime(*args, **kwargs):
            info = self.entry.stat()
            os.utime(self.entry, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
            return self.sample(*args, **kwargs)

        with patch.object(run, "run_binary", change_mtime), self.assertRaisesRegex(
                ValueError, "input tree changed"):
            run.measure(self.args)
        self.assertEqual(self.result.read_bytes(), b"previous")
        self.assertEqual(self.receipt.read_bytes(), b"previous receipt")

    def test_receipt_publish_failure_restores_previous_pair(self):
        run.measure(self.args)
        old_result = self.result.read_bytes()
        old_receipt = self.receipt.read_bytes()
        replace = os.replace

        def fail_new_receipt(src, dst, **kwargs):
            if dst == self.receipt.name and str(src).endswith(".tmp"):
                raise OSError("injected receipt rename failure")
            return replace(src, dst, **kwargs)

        with patch.object(run.hash_report.os, "replace", side_effect=fail_new_receipt):
            with self.assertRaisesRegex(OSError, "receipt rename failure"):
                run.measure(self.args)
        self.assertEqual(self.result.read_bytes(), old_result)
        self.assertEqual(self.receipt.read_bytes(), old_receipt)

    def test_rollback_failure_is_reported_and_keeps_backup(self):
        run.measure(self.args)
        old_result = self.result.read_bytes()
        old_receipt = self.receipt.read_bytes()
        replace = os.replace

        def fail_publish_and_restore(src, dst, **kwargs):
            if dst == self.receipt.name and str(src).endswith(".tmp"):
                raise OSError("injected receipt rename failure")
            if dst == self.receipt.name and str(src).endswith(".bak"):
                raise OSError("injected receipt restore failure")
            return replace(src, dst, **kwargs)

        with patch.object(run.hash_report.os, "replace", side_effect=fail_publish_and_restore):
            with self.assertRaisesRegex(OSError, "rollback failed for 1 path"):
                run.measure(self.args)
        self.assertEqual(self.result.read_bytes(), old_result)
        self.assertFalse(self.receipt.exists())
        backups = list(self.receipt.parent.glob("." + self.receipt.name + ".*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), old_receipt)
        with self.assertRaisesRegex(ValueError, "result and receipt files do not match"):
            run.hash_report.read_reports(self.args.work)

    def test_short_sample_list_rejected_before_schedule_allocation(self):
        run.measure(self.args)
        data = json.loads(self.result.read_bytes())
        data["samples"].pop()
        with patch.object(run, "schedule", side_effect=AssertionError), self.assertRaises(ValueError):
            run.validate_sample_coverage(data)


if __name__ == "__main__":
    unittest.main()
