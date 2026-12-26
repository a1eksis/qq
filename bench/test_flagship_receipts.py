#!/usr/bin/env python3
"""Replay the flagship build receipt with and without its recorded command."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apps import flagship


class FlagshipReceiptTest(unittest.TestCase):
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
