#!/usr/bin/env python3
"""Each projected owner should produce one E131 even when cleanup reruns safety."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """mut trace=0
struct Leaf: n uint
Leaf.close() uses state: trace+=n
struct View: leaf Leaf, text str
unused() uint: 7
main() uses state:
 owner=Leaf{1}
 _=View{Leaf{2},"a"}.text==View{Leaf{3},"b"}.text
"""
# The two sites share a line and a diagnostic message, but have different spans.
SITES = [(8, 4), (8, 28)]


def verify(tool, folder):
    def run(*flags):
        return subprocess.run(
            [tool, "check", *flags, "warn.qq"], cwd=folder, capture_output=True,
            env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
            text=True, check=True, timeout=20,
        )

    quiet = run()
    assert "E131" not in quiet.stdout + quiet.stderr, quiet
    for flags in ((), ("--dead",)):
        text = run("--warn-leaks", *flags)
        sites = re.findall(r"warn\.qq:(\d+):(\d+): warning\[E131\]", text.stderr)
        assert [(int(line), int(col)) for line, col in sites] == SITES, text
        result = run("--warn-leaks", "--json", *flags)
        report = json.loads(result.stdout)
        assert report["ok"] and not result.stderr, result
        assert [(w["line"], w["col"]) for w in report["warnings"] if w["code"] == "E131"] == SITES, result
        assert ("warn.unused" in text.stdout + text.stderr) == bool(flags), text
        assert ("warn.unused" in report.get("dead", "")) == bool(flags), result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_warn_leaks_") as td:
        folder = Path(td)
        (folder / "warn.qq").write_text(SOURCE, encoding="utf-8")
        for compiler in (args.qq, args.qqc):
            verify(compiler.resolve(), folder)
    print("PASS two E131 sites in text and JSON across both stages, with and without --dead")


if __name__ == "__main__":
    main()
