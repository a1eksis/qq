#!/usr/bin/env python3
"""Check filename bytes from directory listing through Stage 0 interpreter filesystem calls."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAYLOAD = b"file payload"
SOURCE = r"""
import std/fs
import std/str

inspect(dir, name, moved str) int uses io alloc:
 p=f"{dir}/{name}"
 dst=f"{dir}/{moved}"
 out=str.buf_with_cap(32)
 fs.read_into(p.as_str(),&out) !open { return 4 } !read { return 5 }
 if out.as_str()!="file payload": return 6
 if !fs.exists(p.as_str())||fs.exists(dst.as_str()): return 7
 if fs.path_kind(p.as_str())!=fs.PK_FILE: return 8
 canon=fs.real_path(p.as_str()) !io: return 9
 suffix=f"/{p.as_str()}"
 if !str.ends_with(canon.as_str(),suffix.as_str()): return 10
 fs.make_exec(p.as_str()) !io: return 11
 info=fs.stat(p.as_str()) !io: return 12
 if (info.mode&0o100)==0: return 13
 fs.rename(p.as_str(),dst.as_str()) !io: return 14
 if fs.exists(p.as_str())||!fs.exists(dst.as_str()): return 15
 fs.remove(dst.as_str()) !io: return 16
 0

probe(dir, want, moved str) int uses io alloc:
 ls=fs.list_dir(dir) !io: return 2
 for name, _ in ls.iter():
  if name==want: return inspect(dir,name,moved)
 3

main() int uses io alloc:
 mode=arg(1)
 if mode=="ascii": return probe("files","name","moved")
 if mode=="utf8": return probe("files-\xc3\xa9","name-\xc3\xb1","moved-\xe2\x82\xac")
 if mode=="raw-file": return probe("files","name-\xff","moved-\xfe")
 if mode=="raw-dir": return probe("files-\xff","name-\xfe","moved-\x80")
 17
"""

CASES = (
    ("ascii", b"files", b"name"),
    ("utf8", b"files-\xc3\xa9", b"name-\xc3\xb1"),
    ("raw-file", b"files", b"name-\xff"),
    ("raw-dir", b"files-\xff", b"name-\xfe"),
)


def run_case(qqc, settings, src, cwd, case, directory, name):
    cwd.mkdir()
    folder = os.path.join(os.fsencode(cwd), directory)
    os.mkdir(folder)
    path = os.path.join(folder, name)
    with open(path, "wb") as stream:
        stream.write(PAYLOAD)
    os.chmod(path, 0o600)

    # Lossy decoding would read the symlink or act on the destination alias.
    aliases = {}
    replaced = b"\xef\xbf\xbd"
    link = b"name-" + replaced
    if case == "raw-file":
        marker = b"replacement payload"
        aliases = {b"alias-target": marker, b"moved-" + replaced: marker}
        for filename, content in aliases.items():
            with open(os.path.join(folder, filename), "wb") as stream:
                stream.write(content)
        os.symlink(b"alias-target", os.path.join(folder, link))

    p = subprocess.run(
        [qqc, "run", "-t", "interp", src, "--", case], cwd=cwd, env=settings,
        capture_output=True, timeout=30,
    )
    entries = sorted(os.listdir(folder))
    expected = sorted([*aliases, link]) if aliases else []
    if p.returncode or entries != expected:
        return f"{case} exit {p.returncode}, remaining {entries!r}\n{p.stdout!r}\n{p.stderr!r}"
    if aliases:
        link_path = os.path.join(folder, link)
        if not os.path.islink(link_path) or os.readlink(link_path) != b"alias-target":
            return f"{case} changed the source alias"
        for filename, content in aliases.items():
            with open(os.path.join(folder, filename), "rb") as stream:
                if stream.read() != content:
                    return f"{case} changed {filename!r}"
    print(f"PASS Stage 0 interpreter {case}")
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    args = parser.parse_args()
    if sys.platform != "linux":
        print("SKIP raw filename fixture requires Linux")
        return

    qqc = args.qqc.resolve()
    settings = dict(os.environ, QQ_STD=str(args.std.resolve()), QQ_NO_CACHE="1")
    failures = []
    with tempfile.TemporaryDirectory(prefix="qq-interp-paths-") as temp:
        root = Path(temp)
        src = root / "paths.qq"
        src.write_text(SOURCE, encoding="utf-8")
        for case, directory, name in CASES:
            failure = run_case(qqc, settings, src, root / case, case, directory, name)
            if failure is not None:
                failures.append(failure)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
