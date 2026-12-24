#!/usr/bin/env python3
"""Focused checks for symbol docs and safety origin accounting."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path


def run(qq: Path, std: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, QQ_STD=str(std))
    return subprocess.run(
        [str(qq), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def check(qq: Path, std: Path) -> None:
    doc = run(qq, std, "doc", "std/fs.write_atomic")
    assert doc.returncode == 0, (doc.stdout, doc.stderr)
    assert "Signature: write_atomic(" in doc.stdout
    assert "Effects: alloc io" in doc.stdout
    assert "Error triggers: io, open, write" in doc.stdout
    assert "Documentation: " in doc.stdout
    assert len(doc.stdout) < 2000

    method = run(qq, std, "doc", "std/html.Tag.attr")
    assert method.returncode == 0, (method.stdout, method.stderr)
    assert "Signature: Tag.attr(" in method.stdout
    assert "Documentation: " in method.stdout

    compact = run(qq, std, "doc", "--compact", "std/fs", "std/http")
    assert compact.returncode == 0, (compact.stdout, compact.stderr)
    cards = [card for card in compact.stdout.strip().split("\n\n") if card]
    assert len(cards) == 2, compact.stdout
    assert "open(path str)" in cards[0] and "std/fs" in cards[0], cards[0]
    assert all(len(card.encode()) <= 340 for card in cards), [len(c.encode()) for c in cards]

    guide = run(qq, std, "guide", "std", "fz")
    assert guide.returncode == 2 and "std/fs" in guide.stderr, (guide.stdout, guide.stderr)

    for mod_file in ("std/html.qq", "std/bytes.qq"):
        file_doc = run(qq, std, "doc", mod_file)
        assert file_doc.returncode == 0, (mod_file, file_doc.stdout, file_doc.stderr)
        assert file_doc.stdout.strip(), (mod_file, file_doc.stdout, file_doc.stderr)

    with tempfile.TemporaryDirectory(prefix="qq-introspection-") as raw:
        root = Path(raw)
        grouped = root / "grouped.qq"
        grouped.write_text(
            'extern "c_make" make() (OwnedFn() uint, uint)\n'
        )
        sigs = run(qq, std, "sigs", "--no-deps", str(grouped))
        assert sigs.returncode == 0, (sigs.stdout, sigs.stderr)
        assert "make() (OwnedFn() uint, uint)" in sigs.stdout
        assert "make() ((OwnedFn()" not in sigs.stdout
        source = root / "main.qq"
        source.write_text('extern "c_probe" probe() uint\nmain() uint uses mem: probe()\n')
        safety = run(qq, std, "safety", "--json", str(source))
        assert safety.returncode == 0, (safety.stdout, safety.stderr)
        report = json.loads(safety.stdout)
        assert report["root_extern"] == 1, report
        parts = (
            "root_unresolved_obligations",
            "std_unresolved_obligations",
            "dependency_unresolved_obligations",
        )
        assert all(name in report for name in parts), report
        assert report["unresolved_obligations"] == sum(report[name] for name in parts)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=Path("bin/qq"))
    parser.add_argument("--std", type=Path, default=Path("std"))
    args = parser.parse_args()
    check(args.qq.resolve(), args.std.resolve())
    print("introspection checks passed")


if __name__ == "__main__":
    main()
