#!/usr/bin/env python3
"""Check that SCFG accepts the string-buffer handoff and invalidates old views."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_cutover import check_report

ROOT = Path(__file__).resolve().parents[1]
REUSE = '''import std/str
f() bool uses alloc:
 b=str.buf_from("buffer")
 moved=b.take()
 assert(b.len==0&&b.cap==0)
 b.push("reused")
 b.as_str()=="reused"&&moved.as_str()=="buffer"
'''
STALE = '''import std/str
f() byte uses alloc:
 b=str.buf_from("buffer")
 view=b.as_str()
 moved=b.take()
 _=moved.len
 view[0]
'''
POINTER = '''import std/str
detach(b *str.Buf) str.Buf: b.take()
reuse(b *str.Buf) uses alloc:
 moved=detach(b)
 b.push(moved.as_str())
check(b *str.Buf) byte uses alloc:
 moved=b.take()
 view=moved.as_str()
 b.push("other")
 _=view.len
 moved.push("x")
 view[0]
'''
OWNED_RETURN = '''import std/vec
struct Walk: out vec.Vec<byte>, counts *uint
get() vec.Vec<byte> uses alloc:
 n uint=0
 w=Walk{out=vec.zeros<byte>(1),counts=&n}
 *w.counts=1
 w.out[0]=1
 w.out.take()
main() uses alloc:
 v=get()
 assert(v[0]==1)
'''


def check(binary, path, sdk):
    proc = subprocess.run(
        [binary, "check", "--no-cache", "--json", "--safety-cfg-cutover", path],
        cwd=ROOT, env=dict(os.environ, QQ_STD=str(sdk)), capture_output=True, text=True, timeout=60,
    )
    data = json.loads(proc.stdout)
    check_report(data, proc.returncode, require_solver_work=True)
    assert data["safety_cfg_cutover"]["frontend_ok"], (binary, path, data)
    return data["safety_cfg_cutover"], data.get("errors", [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    args = parser.parse_args()
    sdk = args.std.resolve()
    source = sdk / "str.qq"
    with tempfile.TemporaryDirectory(prefix="qq_scfg_buf_take_") as tmp:
        reuse, stale = (Path(tmp) / name for name in ("reuse.qq", "stale.qq"))
        reuse.write_text(REUSE)
        stale.write_text(STALE)
        pointer = Path(tmp) / "pointer.qq"
        pointer.write_text(POINTER)
        owned = Path(tmp) / "owned-return.qq"
        owned.write_text(OWNED_RETURN)
        for compiler in (args.stage0.resolve(), args.selfhost.resolve()):
            marker, errors = check(compiler, source, sdk)
            assert not errors, (compiler, source, errors)
            _, errors = check(compiler, reuse, sdk)
            assert all(Path(row["file"]).name != reuse.name for row in errors), (compiler, errors)
            _, errors = check(compiler, stale, sdk)
            local = Counter((row["code"], row["line"], row["col"]) for row in errors
                            if Path(row["file"]).name == stale.name)
            assert local == {("E130", len(STALE.splitlines()), 2): 1}, (compiler, errors)
            _, errors = check(compiler, pointer, sdk)
            local = Counter((row["code"], row["line"], row["col"]) for row in errors
                            if Path(row["file"]).name == pointer.name)
            assert local == {("E130", len(POINTER.splitlines()), 2): 1}, (compiler, errors)
            _, errors = check(compiler, owned, sdk)
            assert not any(Path(row["file"]).name == owned.name for row in errors), (compiler, errors)
            print(f"{compiler.name} checked {marker['fns_checked']} bodies and passed all caller checks")


if __name__ == "__main__":
    main()
