#!/usr/bin/env python3
"""Check listing limits and partial reads without creating a million files."""
from __future__ import annotations

import argparse
import os
import platform
import tempfile
from pathlib import Path

from test_sys_stdlib import run

ROOT = Path(__file__).resolve().parent.parent
PROBE = '''import std/fs
listing() int uses io alloc:
 d=fs.list_dir(".") !io: return -1
 d.len() as int
main() int uses io alloc:
 if listing()!=0: return 1
 if listing()!=1_000_000: return 2
 if listing()!=-1: return 3
 if listing()!=65_536: return 4
 if listing()!=-1: return 5
 if listing()!=-1: return 6
 if listing()!=-1: return 7
 if listing()!=1: return 8
 // Two listings fit separately. Their joined paths consume exactly 16 MiB, then one byte more.
 d=fs.walk_dir(".") !io: return 9
 if d.len()!=65537: return 10
 rejected=false
 _=fs.walk_dir(".") !io { rejected=true; fs.DirList{} }
 if !rejected: return 11
 0
'''
# Use real open and close calls. A successful read can leave errno nonzero.
DIRENTS = '''#include <dirent.h>
#include <errno.h>
#include <string.h>
static unsigned scenario, i;
static struct dirent e;
struct dirent *__wrap_readdir(DIR *dir) {
 (void)dir;
 const unsigned counts[] = {0,1000000,1000001,65536,65536,2,1,1,1,65536,1,65536};
 unsigned j=i++;
 if (j>=2 && j-2>=counts[scenario]) {
  if (scenario==5) errno=EIO;
  return NULL;
 }
 unsigned n=j<2 ? j+1 : (scenario==3 || scenario==4) ? 254 : 1;
 if (scenario==4 && j==2) ++n;
 // "./x" costs 5 bytes. Each "./x/<250 bytes>" costs 256 including kind and NUL.
 if (j>=2 && (scenario==9 || scenario==11)) n=j==2 ? (scenario==9 ? 245 : 246) : 250;
 memset(e.d_name,j<2 ? '.' : 'x',n);
 e.d_name[n]=0;
 e.d_type=(scenario==8 || scenario==10) ? DT_DIR : DT_REG;
 errno=EAGAIN;
 return &e;
}
int __real_closedir(DIR *);
int __wrap_closedir(DIR *dir) {
 i=0;
 int rc=__real_closedir(dir);
 return scenario++==6 ? -1 : rc;
}
'''


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--cc", default="cc")
    args = ap.parse_args()
    if platform.system() != "Linux":
        print("SKIP readdir interposition needs GNU ld or LLD on Linux")
        return
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-dir-") as directory:
        temp = Path(directory)
        (temp / "x").mkdir()
        (temp / "probe.qq").write_text(PROBE)
        (temp / "dirents.c").write_text(DIRENTS)
        run([args.qq.resolve(), "build", "--release", "-t", "c11", "-o", "probe.c", "probe.qq"], temp, settings)
        run([args.cc, "-O1", "probe.c", "dirents.c", "-Wl,--wrap=readdir,--wrap=closedir", "-o", "probe"], temp, settings)
        run([temp / "probe"], temp, settings)
    print("PASS listing and joined walk limits, partial reads and close errors")


if __name__ == "__main__":
    main()
