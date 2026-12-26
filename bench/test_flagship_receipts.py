#!/usr/bin/env python3
"""Check the flagship build command and provenance."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apps import flagship


class FlagshipReceiptTest(unittest.TestCase):
    def test_cargo_release_ignores_inherited_optimization_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "bin").mkdir()
            artifact = work / "cargo-output"
            artifact.write_bytes(b"rust executable")
            overrides = {
                "RUSTFLAGS": "-Copt-level=0", "CARGO_ENCODED_RUSTFLAGS": "-Copt-level=0",
                "CARGO_BUILD_RUSTFLAGS": "-Copt-level=0", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Copt-level=0",
                "CARGO_PROFILE_RELEASE_OPT_LEVEL": "0", "CARGO_PROFILE_RELEASE_LTO": "false",
                "CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_OPT_LEVEL": "0",
            }
            kept = {"CARGO_HOME": str(work / "cache"), "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "ld"}
            command = ["cargo", "build", "--frozen", "--release", "--target-dir", work]
            with patch.dict(os.environ, overrides | kept), patch.object(flagship, "run") as run:
                record = flagship.compile_one(work, "rust", command, work, artifact)
                compiler, strip = run.call_args_list
                self.assertEqual(compiler.args[0], command)
                child = compiler.kwargs.get("env") or os.environ
                for key, value in overrides.items():
                    self.assertNotIn(key, child)
                    self.assertEqual(os.environ[key], value)
                self.assertEqual({key: child[key] for key in kept}, kept)
                self.assertEqual(strip.args[0][0], "strip")
            self.assertEqual(record["cargo_environment"], {
                "unset": ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
                          "CARGO_TARGET_*_RUSTFLAGS", "CARGO_PROFILE_RELEASE_*"],
            })

    def test_source_archive_does_not_inherit_parent_git_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / ".git").mkdir()
            archive = tree / "qq archive"
            archive.mkdir()
            revision = "a" * 40
            with patch.object(flagship, "ROOT", archive), patch.object(flagship, "run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = f"{revision}\n"
                self.assertIsNone(flagship.source_revision())
                run.assert_not_called()
                (archive / ".git").touch()
                with patch.dict(os.environ, {"GIT_COMMON_DIR": str(tree / ".git")}):
                    self.assertEqual(flagship.source_revision(), revision)
                    self.assertNotIn("GIT_COMMON_DIR", run.call_args.kwargs["env"])
                self.assertEqual(run.call_args.args[0][1:5], ["--git-dir", archive / ".git", "--work-tree", archive])
                run.return_value.returncode = 128
                self.assertIsNone(flagship.source_revision())

    def test_requires_the_default_release_command_for_the_same_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "original"
            work.mkdir()
            compiler = root / "compiler"
            source = flagship.ROOT / "bench/apps/data/data.qq"
            output = work / "bin/qq"
            executable, stripped = work / "release", work / "stripped"
            for path, data in [(compiler, b"compiler"), (executable, b"original"), (stripped, b"stripped")]:
                path.write_bytes(data)
            original = flagship.digest(executable)
            receipt = dict(schema=1, compiler="0.8.19", release=True, target="native", backend_verified=False,
                           source_sha256="a" * 64, artifact_bytes=executable.stat().st_size, artifact_sha256=original)
            (work / "receipt.json").write_text(json.dumps(receipt))
            argv = [str(compiler), "build", "--release", str(source), "-o", str(output)]
            program = dict(argv=argv, cwd=str(flagship.ROOT), built_sha256=original,
                           bytes=stripped.stat().st_size, sha256=flagship.digest(stripped))
            info = dict(programs={"qq": program}, tools={"qq": "qq 0.8.19"}, receipt=receipt,
                        qq_sha256=flagship.digest(compiler))
            flagship.verify_receipts(work, info, source)
            for args, cwd in (
                ([*argv[:3], "--unchecked", *argv[3:]], program["cwd"]),
                ([*argv[:3], str(source.with_name("other.qq")), *argv[4:]], program["cwd"]),
                ([*argv[:-1], str(work / "other")], program["cwd"]),
                (argv, str(work)),
            ):
                with self.subTest(args=args, cwd=cwd):
                    changed = dict(info, programs={"qq": dict(program, argv=args, cwd=cwd)})
                    with self.assertRaisesRegex(ValueError, "command does not match"):
                        flagship.verify_receipts(work, changed, source)
            copied_checkout = root / "another-checkout"
            copied_source = copied_checkout / source.relative_to(flagship.ROOT)
            moved = work.rename(root / "moved")
            with patch.object(flagship, "ROOT", copied_checkout):
                flagship.verify_receipts(moved, info, copied_source)
            del info["qq_sha256"]
            with self.assertRaisesRegex(ValueError, "Run prepare again"):
                flagship.verify_receipts(moved, info, source)


if __name__ == "__main__":
    unittest.main()
