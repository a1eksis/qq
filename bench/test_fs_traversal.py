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
 paths=fs.walk_dir("deep")?
 if paths.len()!=129||paths.kind(127)!=fs.PK_DIR||paths.kind(128)!=fs.PK_FILE: return 18
 // Empty directories at the limit fit. A child beyond it must not disappear from a full walk.
 extra=f"{paths.name(127)}/extra"
 fs.write_all(extra,"data")?
 rejected=false
 _=fs.walk_dir("deep") !io { rejected=true; fs.DirList{} }
 if !rejected: return 19
 clipped=glob.walk("deep","**",128)?
 if clipped.len!=paths.len(): return 20
 fs.remove(extra)?
 fs.copy_dir(arg(1),"deep-copy")?
 fs.remove_all("deep")?
 0
'''
PRIVATE = '''import std/fs
main() int uses io alloc:
 d=fs.temp_dir_new("resolved-")?
 if !fs.is_dir(d.as_str())||fs.stat(d.as_str())?.mode&0o777!=0o700: return 14
 fs.remove_all(d.as_str())?
 tp=fs.temp_file_path("resolved-path-")?
 fs.write_atomic(tp.as_str(),"ok") !_ { return 15 }
 fs.remove_all(tp.as_str())?
 f,fp=fs.temp_file_new("resolved-file-")?
 f.write_all("ok") !_ { return 16 }
 f.close()
 fs.write_atomic(fp.as_str(),"updated") !_ { return 17 }
 fs.remove_all(fp.as_str())?
 0
'''

WINDOWS = r'''import std/fs
import std/glob
import std/os
import std/str

check_walk() int uses io alloc:
 cwd=os.cwd() !io: return 7
 here=cwd.as_str()
 if here.len<3||here[1]!=':': return 8
 drive=here[..2]
 root=f"{drive}/"
 entries=fs.list_dir(root) !io: return 9
 entries.sort_names()
 i=0; same=true
 fs.walk_each(root,1,|e| {
  same=i<entries.len()&&e.relative()==entries.name(i)&&e.kind==entries.kind(i)
  if same: i++
  same
 }) !io: return 10
 if !same||i!=entries.len(): return 11
 rel=glob.walk(drive,"src",1) !io: return 12
 if rel.len!=1||rel[0].as_str()!=f"{drive}src": return 13
 data=fs.read_all(rel[0].as_str()) !_: return 14
 if data.as_str()!="same": return 15
 ns=str.buf_from("\\\\?\\")
 for c in here: ns.push_byte(if c=='/': '\\' else: c)
 ns.push("\\tree")
 paths=fs.walk_dir(ns.as_str()) !io: return 16
 matches=glob.walk(ns.as_str(),"sub/leaf",2) !io: return 17
 if paths.len()!=2||matches.len!=1||paths.name(1)!=matches[0].as_str(): return 18
 leaf=fs.read_all(matches[0].as_str()) !_: return 19
 if leaf.as_str()!="nested": return 20
 0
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
 check_walk()
'''


def unknown_types(compiler, work, settings):
    # Some filesystems report DT_UNKNOWN for every dirent, including symlinks.
    work.mkdir()
    (work / "entries/sub").mkdir(parents=True)
    (work / "entries/file").touch()
    (work / "entries/link").symlink_to("sub")
    os.mkfifo(work / "entries/pipe")
    (work / "kinds.qq").write_text("""import std/fs

main() int uses alloc io:
 entries=fs.list_dir("entries") !io: return 1
 entries.sort_names()
 if entries.len()!=4: return 2
 for i,k in [fs.PK_FILE,fs.PK_LINK,fs.PK_OTHER,fs.PK_DIR]:
  if entries.kind(i)!=k: return 3
 0
""")
    (work / "unknown.c").write_text("""#define _GNU_SOURCE
#include <dirent.h>
struct dirent *__real_readdir(DIR *);
struct dirent *__wrap_readdir(DIR *d) {
    struct dirent *e = __real_readdir(d);
    if (e) e->d_type = DT_UNKNOWN;
    return e;
}
""")
    run([compiler, "build", "--release", "-t", "c11", "-o", "kinds.c", "kinds.qq"], work, settings)
    run(["cc", "-O1", "kinds.c", "unknown.c", "-Wl,--wrap=readdir", "-o", "kinds"], work, settings)
    run([work / "kinds"], work, settings)


def stream_budget(qq, work, settings):
    # Joined paths exceed 16 MiB in a single directory with a short packed listing.
    root = work / "wide"
    root.mkdir(parents=True)
    for i in range(4800):
        (root / str(i)).touch()
    (work / "stream.qq").write_text("""import std/fs

main() int uses alloc io:
 root=arg(1)
 _=fs.walk_dir(root) !io {
  count=0
  fs.walk_each(root,1,|e| { count+=(e.kind==fs.PK_FILE) as uint; true }) !io: return 1
  return if count==4800: 0 else: 2
 }
 3
""")
    run([qq, "build", "--release", "-t", "native", "-o", "stream", "stream.qq"], work, settings)
    run([work / "stream", "./" * 1800 + "wide"], work, settings)


def locate_wine64():
    if platform.system() != "Linux":
        return None
    wine = Path(shutil.which("wine64") or "/usr/lib/wine/wine64")
    return wine if wine.is_file() else None


def windows_aliases(qq, tmp, settings):
    source = tmp / "alias.qq"
    source.write_text(WINDOWS)
    exe = tmp / "alias.exe"
    run([qq, "build", "--release", "-t", "x86_64-windows", "--verify-output",
         "-o", exe, source], tmp, settings)
    wine = locate_wine64()
    if wine is None:
        print("SKIP Windows execution requires Wine64 on Linux")
        return
    # Exercise a volume root instead of Wine's synthetic mapping of the Unix root.
    work = tmp / "wineprefix/drive_c/qq-traversal"
    work.mkdir(parents=True)
    (work / "src").write_bytes(b"same")
    os.link(work / "src", work / "hard")
    (work / "different").write_bytes(b"old")
    (work / "tree/sub").mkdir(parents=True)
    (work / "tree/sub/leaf").write_bytes(b"nested")
    private = dict(settings, WINEPREFIX=str(tmp / "wineprefix"), WINEARCH="win64", WINEDEBUG="-all", DISPLAY="")
    try:
        run([wine, exe], work, private)
        assert os.path.samefile(work / "src", work / "hard")
        assert (work / "different").read_bytes() == b"same"
        assert not os.path.samefile(work / "src", work / "different")
    finally:
        server = wine.with_name("wineserver64")
        if server.is_file():
            run([server, "-k"], work, private, expect=None)
    print("PASS Windows file aliases and walk roots under Wine64")


def traversal(cmd, work, settings):
    import resource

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
    leaf = Path("deep") / ("d/" * 127) / "leaf"
    (work / leaf.parent).mkdir(parents=True)
    (work / leaf).write_bytes(b"deep data")
    (work / leaf.parent / "empty").mkdir()
    # Copy pins both trees. Leave room for stdio and the leaf on hosts capped at 256 handles.
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    root = Path("deep") / ("d/" * 64) if 0 < soft < 280 else Path("deep")
    run([*cmd, root], work, settings)
    assert (work / "deep-copy" / leaf.relative_to(root)).read_bytes() == b"deep data"
    assert not (work / "deep").exists()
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


def durable_errors(compiler, tmp, settings):
    # Report each failure at the correct publication boundary. Move the directory
    # during the successful write to check which parent is actually synced.
    (tmp / "sync.qq").write_text("""import std/fs

main() int uses io alloc:
 fs.write_atomic("out/data","after",arg(1)=="durable") !io { return 1 } !write { return 2 } !open: return 3
 0
""")
    (tmp / "sync.c").write_text("""#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
int __wrap_fsync(int fd) {
    static int step, fail_at;
    static struct stat stage;
    struct stat st, parent, dst;
    if (!step) fail_at = getchar() - '0';
    ++step;
    if (fstat(fd, &st) || step > 2) _exit(10);
    if (step == 1) {
        if (!S_ISREG(st.st_mode) || stat("out/data", &dst) ||
            (st.st_dev == dst.st_dev && st.st_ino == dst.st_ino)) _exit(11);
        stage = st;
        if (!fail_at && (rename("out", "moved") || mkdir("out", 0700))) _exit(12);
    } else {
        if (!S_ISDIR(st.st_mode) || stat(fail_at ? "out" : "moved", &parent) ||
            st.st_dev != parent.st_dev || st.st_ino != parent.st_ino) _exit(13);
        if (stat(fail_at ? "out/data" : "moved/data", &dst) ||
            stage.st_dev != dst.st_dev || stage.st_ino != dst.st_ino) _exit(14);
    }
    if (write(1, step == 1 ? "F" : "D", 1) != 1) _exit(15);
    if (step == fail_at) { errno = EIO; return -1; }
    return 0;
}
""")
    run([compiler, "build", "--release", "-t", "c11", "-o", "program.c", "sync.qq"], tmp, settings)
    run(["cc", "-O1", "program.c", "sync.c", "-Wl,--wrap=fsync", "-o", "sync"], tmp, settings)
    # Each observed fsync emits F for the staged file or D for the published directory.
    for mode, step, expected, calls in (("durable", 1, 2, b"F"), ("durable", 2, 1, b"FD"),
                                        ("durable", 0, 0, b"FD"), ("no-fsync", 0, 0, b"")):
        work = tmp / f"{mode}-{step}"
        out = work / "out"
        out.mkdir(parents=True)
        (out / "data").write_bytes(b"before")
        result = subprocess.run([tmp / "sync", mode], input=str(step).encode(), cwd=work,
                                env=settings, stdout=subprocess.PIPE, timeout=10)
        assert (result.returncode, result.stdout) == (expected, calls), (mode, step, result.returncode, result.stdout)
        if mode == "durable" and step == 0:
            assert not list(out.iterdir())
            out = work / "moved"
        assert list(out.iterdir()) == [out / "data"]
        assert (out / "data").read_bytes() == (b"before" if step == 1 else b"after")


WINDOWS_REMOVE = r'''import std/fs
import std/os
import std/str

main() int uses io alloc:
 cwd=os.cwd() !io: return 1
 if cwd.len<3||cwd.as_str()[1]!=':': return 2
 prefix=str.buf_from("\\\\?\\")
 for c in cwd.as_str(): prefix.push_byte(if c=='/': '\\' else: c)
 root=f"{prefix.as_str()}\\erase"
 child=f"{root}\\sub"
 leaf=f"{child}\\leaf"
 if !fs.is_dir(root)||!fs.is_dir(child): return 3
 data=fs.read_all(leaf) !_: return 4
 if data.as_str()!="keep until removal": return 5
 volume=f"{prefix.as_str()[..6]}\\"
 refused=false
 fs.remove_all(volume) !io { refused=true }
 if !refused||!fs.is_dir(root): return 10
 fs.remove_all(root) !io: return 6
 if fs.exists(root)||fs.exists(child)||fs.exists(leaf): return 7
 keep=fs.read_all("keep.txt") !_: return 8
 if keep.as_str()!="sibling": return 9
 0
'''



def windows_remove_extended(qq, tmp, settings):
    source = tmp / "remove_extended.qq"
    source.write_text(WINDOWS_REMOVE)
    exe = tmp / "remove_extended.exe"
    run([qq, "build", "--release", "-t", "x86_64-windows", "--verify-output", "-o", exe, source], tmp, settings)
    wine = locate_wine64()
    if wine is None:
        print("SKIP extended Windows path execution requires Wine64 on Linux. PE build passed.")
        return
    prefix = tmp / "wineprefix"
    work = prefix / "drive_c/qq-remove"
    (work / "erase/sub").mkdir(parents=True)
    (work / "erase/sub/leaf").write_bytes(b"keep until removal")
    (work / "keep.txt").write_bytes(b"sibling")
    private = dict(settings, WINEPREFIX=str(prefix), WINEARCH="win64", WINEDEBUG="-all", DISPLAY="")
    try:
        run([wine, exe], work, private)
        assert not (work / "erase").exists()
        assert (work / "keep.txt").read_bytes() == b"sibling"
    finally:
        server = wine.with_name("wineserver64")
        if server.is_file():
            run([server, "-k"], work, private, expect=None)
    print("PASS extended Windows recursive removal under Wine64")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--qqc", type=Path)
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
            for index, compiler in enumerate([qq] + ([args.qqc.resolve()] if args.qqc else [])):
                work = tmp / f"sync-{index}"
                work.mkdir()
                durable_errors(compiler, work, settings)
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
                traversal([*cmd, "--"], tmp / "interp", settings)
                if args.qqc:
                    traversal([args.qqc.resolve(), "run", "-t", "interp", source, "--"], tmp / "seed", settings)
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
        stream_budget(qq, tmp / "stream", settings)
        if platform.system() == "Linux":
            unknown_types(qq, tmp / "unknown", settings)
            if args.qqc:
                unknown_types(args.qqc.resolve(), tmp / "seed-unknown", settings)
        windows_aliases(qq, tmp, settings)
        windows_remove_extended(qq, tmp, settings)
        if platform.system() == "Darwin":
            # Verify signed macOS root aliases (/tmp, /var -> /private/*) still pin every nested component.
            mac_src = tmp / "mac_alias.qq"
            mac_src.write_text('''import std/fs
import std/os
main() int uses io alloc:
 base=f"/tmp/qq_alias_check_{os.pid()}"
 fs.mkdir_all(base.as_str())?
 defer _=fs.remove_all(base.as_str())
 ok_p=f"{base.as_str()}/ok"
 fs.write_atomic(ok_p.as_str(),"1") !_ { return 1 }
 d=fs.list_dir(base.as_str())?
 if d.len()!=1||d.name(0)!="ok": return 2
 0
''')
            for target in ("native", "aarch64"):
                binary = tmp / ("mac_alias-" + target)
                run([qq, "build", "--release", "-t", target, "-o", binary, mac_src], tmp, settings)
                run([binary], tmp, settings)
        # Verify qq test/run succeed when TMPDIR is a symlinked directory.
        smoke = tmp / "tmpdir_smoke.qq"
        smoke.write_text('main() int { 0 }\ntest "ok": assert(1 == 1)\n')
        run([qq, "test", "-t", "interp", "--strict-borrows", smoke], tmp, private)
        for target, _ in targets:
            if target == "native" or target.startswith(platform.machine() + "-"):
                run([qq, "test", "-t", target, smoke], tmp, private)
                run([qq, "run", "-t", target, smoke], tmp, private)
        if platform.system() == "Darwin":
            run([qq, "test", "-t", "aarch64", smoke], tmp, private)
            run([qq, "run", "-t", "aarch64", smoke], tmp, private)
    print("PASS traversal, nested copies, aliases and private modes on interp,", ", ".join(t[0] for t in targets))


if __name__ == "__main__":
    main()
