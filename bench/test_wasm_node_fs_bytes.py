#!/usr/bin/env python3
"""Check that Node Wasm can use the filename bytes returned by a Linux directory listing."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = b"file payload"
SOURCE = r"""import std/fs
import std/str

probe(dir, want, moved str) int uses io alloc:
 ls=fs.list_dir(dir) !io: return 1
 if ls.len()!=1||ls.kind(0)!=fs.PK_FILE: return 2
 name=ls.name(0)
 if name!=want: return 3
 p=f"{dir}/{name}"
 out=str.buf_with_cap(32)
 fs.read_into(p.as_str(),&out) !open { return 4 } !read { return 5 }
 if out.as_str()!="file payload"||!fs.exists(p.as_str())||fs.path_kind(p.as_str())!=fs.PK_FILE: return 6
 info=fs.stat(p.as_str()) !io: return 7
 if info.size!=out.len: return 8
 real=fs.real_path(p.as_str()) !io: return 9
 suffix=f"/{p.as_str()}"
 if !str.ends_with(real.as_str(),suffix.as_str()): return 10
 dst=f"{dir}/{moved}"
 fs.rename(p.as_str(),dst.as_str()) !io: return 11
 if fs.exists(p.as_str())||!fs.exists(dst.as_str()): return 12
 after=fs.list_dir(dir) !io: return 13
 if after.len()!=1||after.name(0)!=moved: return 14
 fs.remove(dst.as_str()) !io: return 15
 0

main() int uses io alloc:
 mode=arg(1)
 if mode=="ascii": return probe("ascii","name","moved")
 if mode=="utf8": return probe("utf8-\xc3\xa9","\xef\xbb\xbfname","moved-\xe2\x82\xac")
 if mode=="raw_file": return probe("raw-file","name-\xff","moved-\xfe")
 if mode=="raw_dir": return probe("raw-dir-\xff","name-\xfe","moved-\x80")
 16
"""
CASES = (
    ("ascii", b"ascii", b"name"),
    ("utf8", b"utf8-\xc3\xa9", b"\xef\xbb\xbfname"),
    ("raw_file", b"raw-file", b"name-\xff"),
    ("raw_dir", b"raw-dir-\xff", b"name-\xfe"),
)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = ap.parse_args()
    if sys.platform != "linux":
        print("SKIP Linux filename bytes require a Linux filesystem")
        return

    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "roundtrip.qq"
        source.write_text(SOURCE, encoding="utf-8")
        for case, directory, name in CASES:
            raw = os.path.join(os.fsencode(root), directory)
            os.mkdir(raw)
            with open(os.path.join(raw, name), "wb") as stream:
                stream.write(PAYLOAD)
            proc = subprocess.run(
                [str(args.qq.resolve()), "run", "-t", "wasm32", "--release", "--strict-borrows",
                 str(source), "--", case],
                cwd=root, env=settings, capture_output=True, timeout=30,
            )
            if proc.returncode or proc.stdout or proc.stderr or os.listdir(raw):
                failures.append((case, proc.returncode, proc.stdout, proc.stderr, os.listdir(raw)))
            else:
                print(f"PASS Node Wasm filename round trip for {case}")
    if failures:
        raise AssertionError(failures)


if __name__ == "__main__":
    main()
