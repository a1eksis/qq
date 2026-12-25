"""Exercise a multi-file rollup, including conflicts in a later fragment."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class Rollup(unittest.TestCase):
    def test_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            changes = root / "docs/changes"
            changes.mkdir(parents=True)
            script = shutil.copy(Path(__file__).with_name("roll.py"), changes)

            def run(*args):
                return subprocess.run([sys.executable, script, *args], cwd=root, capture_output=True)

            spec, guide = root / "SPEC.md", root / "ai.txt"
            before = "## Types\n\n```text\n## Example\n    ```\n- Literal\n    ```\n```\n\n- Old\n"
            other = "## Projects\n\n- Keep\n"
            spec.write_bytes((before + "\n" + other).encode())
            guide.write_bytes(other.encode())
            a, b = changes / "a.md", changes / "b.md"
            head = "## SPEC.md / Types\n"
            a.write_bytes((head + "> - Old\n- Revised\n- First\n\n## ai.txt / Projects\n- Extra\n").encode())
            conflicts = [f"> - {target}\n- Conflict\n" for target in ("Old", "Literal", "Stale")]
            for invalid in (*conflicts, "- ```qq\n", "- See https://example.org; continue.\n", "- Read R&D; compare.\n"):
                b.write_bytes((head + invalid).encode())
                self.assertNotEqual(run("--write").returncode, 0)
                self.assertEqual(spec.read_bytes(), (before + "\n" + other).encode())
                self.assertEqual(guide.read_bytes(), other.encode())
                self.assertTrue(a.exists() and b.exists())

            b.write_bytes((head + "- Second\n").encode())
            preview = run()
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertIn(b"+- First\n+- Second\n", preview.stdout)
            result = run("--write")
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = before.replace("- Old", "- Revised\n- First\n- Second")
            self.assertEqual(spec.read_bytes(), (expected + "\n" + other).encode())
            self.assertEqual(guide.read_bytes(), (other + "- Extra\n").encode())
            self.assertFalse(a.exists() or b.exists())
            self.assertEqual(run().stdout, b"")


if __name__ == "__main__":
    unittest.main()
