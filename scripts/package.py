#!/usr/bin/env python3
"""Pack an already validated compiler with the matching SDK."""

import argparse
import gzip
import re
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("aarch64-macos", "x86_64-linux", "aarch64-linux", "x86_64-windows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("compiler", type=Path)
    parser.add_argument("--a64", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag):
        parser.error("expected a release tag such as v0.8.9")
    if args.a64 and args.target != "aarch64-macos":
        parser.error("--a64 is only available on Apple Silicon")

    windows = args.target == "x86_64-windows"
    name = f"qq-{args.tag}-{args.target}"
    output = Path("dist") / (name + (".zip" if windows else ".tar.gz"))
    installer = "scripts/install.ps1" if windows else "scripts/install.sh"
    files = {path: ROOT / path for path in (
        "LICENSE", "STABILITY.md", "SPEC.md", "ai.txt", "llms.txt", "skills/qq/SKILL.md", installer,
    )}
    files.update((p.relative_to(ROOT).as_posix(), p) for p in (ROOT / "std").rglob("*.qq"))
    files["bin/qq.exe" if windows else "bin/qq"] = args.compiler
    if args.a64:
        files["bin/qq-a64"] = args.a64
    if "std/math.qq" not in files:
        parser.error("missing standard library")
    for path in files.values():
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            parser.error(f"expected a nonempty regular file: {path}")
        if path.is_relative_to(ROOT):
            for parent in path.parents:
                if parent == ROOT:
                    break
                if parent.is_symlink():
                    parser.error(f"unexpected symlink directory: {parent}")

    output.parent.mkdir(exist_ok=True)
    # Omit host paths, uid, gid and timestamps so the same inputs give the same archive.
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        # Leave bundled links local. Examples and benchmarks live in the release checkout.
        def link(match):
            target = match[1]
            if target in files or target == "std/":
                return match[0]
            return f"](https://github.com/qq-core/qq/blob/{args.tag}/{target}"

        for doc in files:
            if "/" in doc or not doc.endswith((".md", ".txt")):
                continue
            text = re.sub(r"\]\(([\w./-]+)(?=[#)])", link, files[doc].read_text(encoding="utf-8"))
            files[doc] = Path(work) / doc
            files[doc].write_bytes(text.encode())

        tmp = Path(work) / output.name
        if windows:
            with zipfile.ZipFile(tmp, "w") as archive:
                for rel, path in sorted(files.items()):
                    archive.writestr(zipfile.ZipInfo(f"{name}/{rel}"), path.read_bytes(), zipfile.ZIP_DEFLATED)
        else:
            with tmp.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as archive:
                    for rel, path in sorted(files.items()):
                        info = tarfile.TarInfo(f"{name}/{rel}")
                        info.size = path.stat().st_size
                        info.mode = 0o755 if rel.startswith("bin/") or rel == installer else 0o644
                        with path.open("rb") as src:
                            archive.addfile(info, src)
        tmp.replace(output)
    print(f"{output} ({len(files)} files, {output.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
