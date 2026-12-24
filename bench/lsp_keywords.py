#!/usr/bin/env python3
"""Check completion of language keywords and core types over LSP."""
import argparse
import os
import tempfile
from pathlib import Path

from lsp_session import Client
from query_session import ROOT, stdio_process

URI = "file:///tmp/qq-lsp-keywords.qq"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    source = "main():\n tr\n ca\n mm\n Own\n"
    expected = ((1, 3, "trust"), (2, 3, "catch"), (3, 3, "mmio"), (4, 4, "OwnedFn"))
    with tempfile.TemporaryDirectory(prefix="qq-lsp-keywords-") as cache:
        with stdio_process([str(args.qq.resolve()), "lsp"], env=dict(env, QQ_CACHE=cache)) as proc:
            client = Client(proc)
            client.call("initialize", {})
            client.send("initialized", {})
            diagnostics = client.edit("Open", source, 1, URI)
            assert [item["code"] for item in diagnostics] == ["E108"] * 4, diagnostics
            for line, column, name in expected:
                labels = client.labels(line, column, URI)
                assert name in labels, (name, labels)
            assert client.call("shutdown", None) is None
            client.send("exit", None)
    print("LSP language completion checks passed")


if __name__ == "__main__":
    main()
