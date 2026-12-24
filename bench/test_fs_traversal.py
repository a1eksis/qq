#!/usr/bin/env python3
"""Exercise pinned filesystem traversal on POSIX hosts and available Linux targets."""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

from test_sys_stdlib import run

ROOT = Path(__file__).resolve().parent.parent
PROBE = '''import std/fs
import std/glob
import std/str
import std/vec

main() int uses io alloc:
 rejected=false
 _=fs.list_dir("link") !io { rejected=true; fs.DirList{} }
 if !rejected: return 1
 rejected=false
 fs.write_atomic("link/atomic","x") !_ { rejected=true }
 if !rejected: return 2
 rejected=false
 fs.mkdir_all("link/new") !io { rejected=true }
 if !rejected: return 3
 rejected=false
 fs.remove_all("link/victim") !io { rejected=true }
 if !rejected: return 4
 rejected=false
 fs.copy_file("source","link/file") !io { rejected=true }
 if !rejected: return 5
 rejected=false
 fs.copy_dir("tree","link/tree") !io { rejected=true }
 if !rejected: return 6
 rejected=false
 fs.mkdir_all("blocked/../new") !io { rejected=true }
 if !rejected: return 7
 rejected=false
 fs.copy_file("source/","trailing-dst") !io { rejected=true }
 if !rejected: return 8
 rejected=false
 fs.copy_file("link/victim","from-link") !io { rejected=true }
 if !rejected: return 9
 rejected=false
 _=fs.walk_dir("link/sub") !io { rejected=true; fs.DirList{} }
 if !rejected: return 10
 rejected=false
 _=glob.walk("link/sub","**") !io { rejected=true; vec.new<str.Buf>() }
 if !rejected: return 11
 rejected=false
 fs.copy_dir("tree","absent/../tree/sub") !io { rejected=true }
 if !rejected: return 15
 rejected=false
 _=fs.list_dir("link/../tree") !io { rejected=true; fs.DirList{} }
 if !rejected: return 16
 entries=fs.list_dir("tree/../tree")?
 if entries.len()!=1||entries.name(0)!="entry": return 17
 fs.copy_file("tree/../source","tree/../copied")?
 for _..80:
  rejected=false
  fs.copy_file("source","absent/dest") !io { rejected=true }
  if !rejected: return 12
 fs.remove_all("missing/entry")?
 fs.remove_all("final-link")?
 fs.remove_all("special")?
 fs.copy_file("source","alias")?
 fs.copy_dir("tree","missing/nested/tree")?
 fs.write_atomic("missing/nested/tree/value","new")?
 fs.mkdir_all("walk/deep")?
 fs.write_all("walk/deep/name","data")?
 hits=glob.walk("walk","**/name")?
 if hits.len!=1||hits[0].as_str()!="walk/deep/name": return 13
 fs.remove_all("walk")?
 0
'''
PRIVATE = '''import std/fs
main() int uses io alloc:
 d=fs.temp_dir_new("resolved-")?
 if !fs.is_dir(d.as_str())||fs.stat(d.as_str())?.mode&0o777!=0o700: return 14
 fs.remove_all(d.as_str())?
 0
'''

WINDOWS = '''import std/fs
main() int uses io alloc:
 if sys_read_dir(".", -2)!=none: return 1
 d=fs.list_dir(".")?
 if d.len()==0: return 2
 f=fs.open("src")?
 fs.copy_file("src","hard") !io: return 3
 fs.copy_file("src","./src") !io: return 4
 fs.copy_file("src","SRC") !io: return 5
 f.close()
 fs.copy_file("src","different") !io: return 6
 0
'''


def windows_aliases(qq, tmp, settings):
    source = tmp / "alias.qq"
    source.write_text(WINDOWS)
    exe = tmp / "alias.exe"
    run([qq, "build", "--release", "-t", "x86_64-windows", "--verify-output",
         "-o", exe, source], tmp, settings)
    wine = shutil.which("wine64") or "/usr/lib/wine/wine64"
    if platform.system() != "Linux" or not Path(wine).is_file():
        print("SKIP Windows execution requires Wine64 on Linux")
        return
    work = tmp / "windows"
    work.mkdir()
    (work / "src").write_bytes(b"same")
    os.link(work / "src", work / "hard")
    (work / "different").write_bytes(b"old")
    private = dict(settings, WINEPREFIX=str(tmp / "wineprefix"), WINEARCH="win64", WINEDEBUG="-all", DISPLAY="")
    try:
        run([wine, exe], work, private)
        assert os.path.samefile(work / "src", work / "hard")
        assert (work / "different").read_bytes() == b"same"
        assert not os.path.samefile(work / "src", work / "different")
    finally:
        server = Path(wine).with_name("wineserver64")
        if server.is_file():
            run([server, "-k"], work, private, expect=None)
    print("PASS Windows hardlink and open-reader aliases under Wine64")


def traversal(cmd, work, settings):
    work.mkdir()
    outside = work / "outside"
    (outside / "sub").mkdir(parents=True)
    (outside / "victim").write_text("keep")
    (outside / "sub/name").write_text("keep")
    for name in ("link", "final-link"):
        (work / name).symlink_to(outside, target_is_directory=True)
    (work / "walk").mkdir()
    (work / "walk/link").symlink_to(outside, target_is_directory=True)
    os.mkfifo(work / "special")
    (work / "source").write_text("copy")
    os.link(work / "source", work / "alias")
    (work / "tree").mkdir()
    (work / "tree/entry").write_text("tree")
    run(cmd, work, settings)
    assert (outside / "victim").read_text() == (outside / "sub/name").read_text() == "keep"
    assert sorted(p.name for p in outside.iterdir()) == ["sub", "victim"]
    assert (work / "copied").read_text() == "copy"
    assert os.path.samefile(work / "source", work / "alias")
    for name in ("final-link", "special", "walk", "from-link", "trailing-dst", "blocked", "new", "absent", "tree/sub"):
        assert not os.path.lexists(work / name), name
    assert (work / "missing/nested/tree/entry").read_text() == "tree"
    assert (work / "missing/nested/tree/value").read_text() == "new"


def private_mode(cmd, tmp, settings, drop):
    # An owner with no search bit cannot resolve "." inside a new directory.
    kwargs = {}
    if drop and os.geteuid() == 0:
        kwargs = dict(user=65534, group=65534, extra_groups=[])
    run(cmd, tmp, settings)
    subprocess.run(cmd, cwd=tmp, env=settings, check=True, timeout=30, umask=0o100, **kwargs)
    assert not list((tmp / "private").iterdir())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--std", type=Path, default=ROOT / "std")
    args = ap.parse_args()
    if platform.system() not in ("Linux", "Darwin"):
        print("SKIP requires descriptor-relative POSIX filesystem support")
        return
    qq = args.qq.resolve()
    with tempfile.TemporaryDirectory(prefix="qq-fs-traversal-") as td:
        tmp = Path(td).resolve()
        (tmp / "private").mkdir(mode=0o700)
        (tmp / "private-link").symlink_to(tmp / "private", target_is_directory=True)
        if os.geteuid() == 0:
            tmp.chmod(0o755)
            os.chown(tmp / "private", 65534, 65534)
        settings = dict(os.environ, QQ_STD=str(args.std.resolve()))
        private = dict(settings, TMPDIR=str(tmp / "private-link"))
        targets = [("native", [])]
        if platform.system() == "Linux":
            for arch, name in (("x86_64", "x86_64"), ("aarch64", "aarch64"), ("riscv64", "riscv64")):
                if platform.machine() == arch:
                    targets.append((arch + "-linux", []))
                elif emu := shutil.which("qemu-" + name):
                    targets.append((arch + "-linux", [emu]))
        for title, code in (("probe", PROBE), ("mode", PRIVATE)):
            source = tmp / (title + ".qq")
            source.write_text(code)
            cmd = [qq, "run", "-t", "interp", "--strict-borrows", source]
            if title == "probe":
                traversal(cmd, tmp / "interp", settings)
            else:
                private_mode(cmd, tmp, private, False)
            for target, prefix in targets:
                binary = tmp / (title + "-" + target)
                verify = ["--verify-output"] if target.endswith("-linux") else []
                run([qq, "build", "--release", "-t", target, *verify, "-o", binary, source], tmp, settings)
                binary.chmod(0o755)
                if title == "probe":
                    traversal([*prefix, binary], tmp / target, settings)
                else:
                    private_mode([*prefix, binary], tmp, private, True)
            if platform.machine() == "x86_64":
                run([qq, "build", "--release", "-t", "aarch64", "--verify-output",
                     "-o", tmp / (title + "-mac"), source], tmp, settings)
        windows_aliases(qq, tmp, settings)
    print("PASS traversal, nested copies, aliases and private modes on interp,", ", ".join(t[0] for t in targets))


if __name__ == "__main__":
    main()
