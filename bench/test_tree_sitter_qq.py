#!/usr/bin/env python3
"""Run the Tree-sitter tests with a preinstalled CLI in a temporary checkout."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = Path("editors/tree-sitter-qq")


def run(cli: Path) -> None:
    source = ROOT / PACKAGE
    lock = json.loads((source / "package-lock.json").read_bytes())
    expected = lock["packages"]["node_modules/tree-sitter-cli"]["version"]
    version = subprocess.check_output([cli, "--version"], text=True, timeout=5).split()
    if version[:2] != ["tree-sitter", expected]:
        raise SystemExit(f"Expected tree-sitter {expected}, got {' '.join(version)}")

    output = subprocess.check_output(["git", "ls-files", "-z", "--", PACKAGE], cwd=ROOT)
    files = [Path(os.fsdecode(name)).relative_to(PACKAGE) for name in output.split(b"\0") if name]
    if not files or any((source / name).is_symlink() for name in files):
        raise SystemExit("Expected a tracked Tree-sitter package with no symbolic links")
    before = {name: (source / name).read_bytes() for name in files}

    with tempfile.TemporaryDirectory(prefix="qq-tree-sitter-") as directory:
        tmp = Path(directory)
        package = tmp / PACKAGE.name
        for name in files:
            dest = package / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / name, dest)

        tools = tmp / "tools"
        tools.mkdir()
        binary = tools / ("tree-sitter.exe" if os.name == "nt" else "tree-sitter")
        shutil.copy2(cli, binary)
        settings = dict(
            os.environ,
            PATH=str(tools) + os.pathsep + os.environ.get("PATH", os.defpath),
            QQ_TREE_SITTER_CLI=str(binary),
            TREE_SITTER_DIR=str(tmp / "config"),
            TREE_SITTER_LIBDIR=str(tmp / "tree-sitter-lib"),
            XDG_CACHE_HOME=str(tmp / "cache"),
            npm_config_cache=str(tmp / "npm-cache"),
        )
        subprocess.run(["npm", "--offline", "test"], cwd=package, env=settings,
                       check=True, timeout=105)
        if any((package / name).read_bytes() != content for name, content in before.items()):
            raise SystemExit("Tree-sitter generation changed a tracked package file")
    if any((source / name).read_bytes() != content for name, content in before.items()):
        raise SystemExit("Tree-sitter CI changed a file in the checkout")
    print("Tree-sitter grammar tests passed with the checkout unchanged")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path, help="path to the verified Tree-sitter CLI")
    run(parser.parse_args().cli.resolve(strict=True))
