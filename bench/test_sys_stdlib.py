#!/usr/bin/env python3
"""End-to-end cross-target tests for systems stdlib helpers in std/os and std/fs."""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

from test_win_read_eof import test_file_read_eof

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QQ = ROOT / "bin" / "qq"

E2E_PROG = """\
import std/fs
import std/io
import std/os
import std/str

main() int uses io alloc:
 if h = os.home_dir():
  if h.len == 0: return 1
 td = fs.temp_dir_new("qq_sys_e2e_") !_ { return 2 }
 defer _ = fs.remove_all(td)
 tmp_file, tp = fs.temp_file_new("qq_sys_tf_") !_ { return 3 }
 defer _ = fs.remove(tp)
 tmp_file.write_all("hello-exact-world") !_ { return 4 }
 denied_read = false
 probe byte[1]
 _ = tmp_file.pread(probe[..], 0) !read { denied_read = true; 0 }
 if !denied_read: return 89
 tmp_file.close_checked() !_ { return 150 }
 tf = fs.open_rw(tp) !_ { return 73 }
 tf.sync() !_ { return 36 }
 tf.sync_data() !_ { return 37 }
 start = tf.seek(0, fs.SEEK_SET) !_ { return 38 }
 if start != 0: return 39
 mid = tf.seek(2, fs.SEEK_CUR) !_ { return 40 }
 if mid != 2: return 41
 end = tf.seek(-1, fs.SEEK_END) !_ { return 42 }
 if end != 16: return 43
 seek_bad = false
 _ = tf.seek(-99, fs.SEEK_SET) !io { seek_bad = true; 0 } !_ { return 44 }
 cursor = tf.seek(0, fs.SEEK_CUR) !_ { return 74 }
 if !seek_bad || cursor != 16: return 45
 whence_bad = false
 _ = tf.seek(0, 99) !io { whence_bad = true; 0 } !_ { return 46 }
 cursor = tf.seek(0, fs.SEEK_CUR) !_ { return 75 }
 if !whence_bad || cursor != 16: return 47
 pos = tf.seek(0, fs.SEEK_SET) !_ { return 48 }
 sample byte[4]
 n = tf.pread(sample[..3], 1) !_ { return 49 }
 if n != 3 || (sample[..3] as str) != "ell": return 50
 n = tf.pread(sample[..], 15) !_ { return 51 }
 if n != 2 || (sample[..2] as str) != "ld": return 52
 eof_n = tf.pread(sample[..], 17) !_ { return 53 }
 if eof_n != 0: return 54
 after_read = tf.seek(0, fs.SEEK_CUR) !_ { return 55 }
 if after_read != pos: return 56
 marker = "X"
 wrote = tf.pwrite(f"{marker}", 1) !_ { return 57 }
 if wrote != 1: return 58
 tf.pwrite_all("YZ", 2) !_ { return 93 }
 tf.pread_exact(sample[..], 0) !_ { return 94 }
 if (sample[..] as str) != "hXYZ": return 95
 tf.pwrite_all("ll", 2) !_ { return 96 }
 short = false
 tf.pread_exact(sample[..], 15) !eof { short = true } !_ { return 97 }
 if !short || (sample[..] as str) != "ldYZ": return 98
 after_write = tf.seek(0, fs.SEEK_CUR) !_ { return 59 }
 if after_write != pos: return 60
 empty_write = tf.pwrite("", 0) !_ { return 61 }
 if empty_write != 0: return 62
 empty_read = tf.pread(sample[..0], 0) !_ { return 63 }
 if empty_read != 0: return 64
 offset_bad = false
 _ = tf.pread(sample[..], 0x8000000000000000) !read { offset_bad = true; 0 } !_ { return 81 }
 if !offset_bad: return 82
 offset_bad = false
 _ = tf.pwrite("!", 0x8000000000000000) !write { offset_bad = true; 0 }
 if !offset_bad: return 83
 meta = tf.stat() !_ { return 65 }
 path_meta = fs.stat(tp) !_ { return 66 }
 if meta.size != 17 || path_meta.size != 17: return 67
 if meta.mtime != path_meta.mtime || meta.mode != path_meta.mode: return 68
 if meta.mtime <= 0 || (meta.mode & 0o170000) != 0o100000: return 76
 got = tf.read(sample[..1]) !_ { return 69 }
 if got != 1 || sample[0] != 'h': return 70
 from_dir = fs.stat(td) !_ { return 71 }
 if (from_dir.mode & 0o170000) != 0o040000: return 72
 tf.close()
 missing_stat = false
 _ = fs.stat(f"{td}/missing") !io { missing_stat = true; fs.Stat{} } !_ { return 79 }
 if !missing_stat: return 80
 if !os.is_windows():
  link = fs.stat("metadata-link") !_ { return 84 }
  if link.size != 6 || link.mtime != 1234567890 || (link.mode & 0o777) != 0o640: return 85
  pipe = fs.stat("metadata-fifo") !_ { return 86 }
  if (pipe.mode & 0o170000) != 0o010000: return 87
  rejected = false
  _ = fs.size("metadata-fifo") !io { rejected = true; 0 }
  if !rejected: return 88
 rf = fs.open(tp) !_ { return 5 }
 denied_write = false
 _ = rf.pwrite("!", 0) !write { denied_write = true; 0 }
 if !denied_write: return 90
 hdr byte[6]
 rf.read_exact(hdr[..]) !_ { return 6 }
 if (hdr[..] as str) != "hXllo-": return 7
 tail = rf.read_limit(11) !_ { return 8 }
 if tail != "exact-world": return 9
 rf.close()
 af = fs.open_append(tp) !_ { return 91 }
 denied_append = false
 _ = af.pwrite("!", 0) !write { denied_append = true; 0 }
 if !denied_append: return 92
 denied_append = false
 af.pwrite_all("", 0) !write { denied_append = true }
 if !denied_append: return 99
 if !os.is_windows():
  af.write_all("torn") !_ { return 141 }
  append_pos = af.seek(0, fs.SEEK_CUR) !_ { return 142 }
  af.truncate(17) !_ { return 143 }
  after_rollback = af.seek(0, fs.SEEK_CUR) !_ { return 144 }
  if append_pos != 21 || after_rollback != append_pos: return 145
  af.write_all("!") !_ { return 146 }
  append_size = af.size() !_ { return 147 }
  if append_size != 18: return 148
  af.truncate(17) !_ { return 149 }
 af.close()
 whole = fs.read_limit(tp, 17) !_ { return 10 }
 if whole != "hXllo-exact-world": return 11
 lim_hit = false
 _ = fs.read_limit(tp, 16) !limit { lim_hit = true; str.buf_new() } !_ { return 12 }
 if !lim_hit: return 13
 rw = fs.open_rw(tp) !_ { return 100 }
 observer = fs.open(tp) !_ { return 101 }
 _ = observer.seek(5, fs.SEEK_SET) !_ { return 102 }
 _ = rw.seek(8, fs.SEEK_SET) !_ { return 103 }
 denied_resize = false
 observer.truncate(4) !io { denied_resize = true }
 if !denied_resize: return 104
 rw.truncate(4) !_ { return 105 }
 at_eof = observer.read(sample[..]) !_ { return 106 }
 if at_eof != 0: return 107
 rw.truncate(7) !_ { return 108 }
 cursor = rw.seek(0, fs.SEEK_CUR) !_ { return 109 }
 if cursor != 8: return 110
 wrote = rw.pwrite("ok", 5) !_ { return 111 }
 seen = observer.read(sample[..]) !_ { return 112 }
 if wrote != 2 || seen != 2 || (sample[..2] as str) != "ok": return 113
 denied_resize = false
 rw.truncate(0xffffffffffffffff) !io { denied_resize = true }
 observed_size = observer.size() !_ { return 114 }
 if !denied_resize || observed_size != 7: return 115
 observer.close()
 rw.close()
 src = f"{td}/src"
 sub = f"{td}/src/d1"
 fs.mkdir_all(sub) !_ { return 14 }
 fs.write_all(f"{td}/src/a.txt", "AAA") !_ { return 15 }
 fs.write_all(f"{td}/src/d1/b.txt", "BBB") !_ { return 16 }
 dst = f"{td}/dst"
 fs.copy_dir(src, dst) !_ { return 17 }
 c1 = fs.read_all(f"{td}/dst/a.txt") !_ { return 18 }
 c2 = fs.read_all(f"{td}/dst/d1/b.txt") !_ { return 19 }
 if c1 != "AAA" || c2 != "BBB": return 20
 self_dst = f"{td}/src/d1/loop"
 self_err = false
 fs.copy_dir(src, self_dst) !io { self_err = true }
 if !self_err: return 21
 if !os.is_windows():
  mode_copy = f"{td}/mode-copy"
  fs.copy_file("mode-source", mode_copy) !_ { return 116 }
  copied_mode = fs.stat(mode_copy) !_ { return 117 }
  if (copied_mode.mode&0o777)!=0o750: return 118
  private_copy = f"{td}/private-copy"
  fs.copy_file("mode-private", private_copy) !_ { return 128 }
  private_mode = fs.stat(private_copy) !_ { return 129 }
  if (private_mode.mode&0o777)!=0o600: return 130
  fs.copy_file_ex(private_copy, private_copy, true, 0o600) !_ { return 131 }
  private_exec_mode = fs.stat(private_copy) !_ { return 132 }
  if (private_exec_mode.mode&0o777)!=0o700: return 133
  tree_copy = f"{td}/mode-tree-copy"
  fs.copy_dir("mode-tree", tree_copy) !_ { return 119 }
  nested_mode = fs.stat(f"{tree_copy}/sub/file") !_ { return 120 }
  if (nested_mode.mode&0o777)!=0o640: return 121
  explicit_copy = f"{td}/mode-copy-ex"
  fs.copy_file_ex("mode-source", explicit_copy, true, 0o640) !_ { return 122 }
  explicit_mode = fs.stat(explicit_copy) !_ { return 123 }
  if (explicit_mode.mode&0o777)!=0o750: return 124
  atomic_exec = f"{td}/atomic-exec"
  fs.write_atomic_ex(atomic_exec, "private", 0o600, true) !_ { return 125 }
  atomic_mode = fs.stat(atomic_exec) !_ { return 126 }
  if (atomic_mode.mode&0o777)!=0o700: return 127
  masked_exec = f"{td}/masked-exec"
  fs.write_atomic_ex(masked_exec, "masked", 0o644, true) !_ { return 134 }
  masked_mode = fs.stat(masked_exec) !_ { return 135 }
  if (masked_mode.mode&0o777)!=0o750: return 136
  zero_copy = f"{td}/zero-copy"
  zero_rejected = false
  fs.copy_file("mode-zero", zero_copy) !io { zero_rejected = true }
  if !zero_rejected || fs.exists(zero_copy): return 137
  zero_rejected = false
  fs.copy_file_ex("mode-source", zero_copy, false, 0) !io { zero_rejected = true }
  if !zero_rejected || fs.exists(zero_copy): return 138
  for executable in [false, true]:
   zero_rejected = false
   fs.write_atomic_ex(zero_copy, "private", 0, executable) !io { zero_rejected = true } !_ { return 139 }
   if !zero_rejected || fs.exists(zero_copy): return 140
  res = os.capture(["/bin/sh", "-c", "printf OUT; printf ERR >&2; exit 5"]) !_ { return 22 }
  if res.code != 5 || res.ok() || res.stdout != "OUT" || res.stderr != "ERR": return 23
  out = os.exec_output(["printf", "%s|%s|%s", "ok", "", "$(echo no) ' \\" $HOME"]) !_ { return 24 }
  if out != "ok||$(echo no) ' \\" $HOME": return 25
  bin = os.exec_output(["/bin/sh", "-c", "printf 'a\\\\0b'"]) !_ { return 26 }
  if bin.len != 3 || bin[0] != 'a' || bin[1] != 0 || bin[2] != 'b': return 27
  lim_o = false
  _ = os.capture(["/bin/sh", "-c", "printf 123456"], 5) !limit { lim_o = true; os.Output{} } !_ { return 28 }
  if !lim_o: return 29
  lim_e = false
  _ = os.capture(["/bin/sh", "-c", "printf ok; printf 123456 >&2"], 5) !limit { lim_e = true; os.Output{} } !_ { return 30 }
  if !lim_e: return 31
  bad_ex = false
  _ = os.exec_output(["/bin/sh", "-c", "exit 9"]) !exec { bad_ex = true; str.buf_new() } !_ { return 32 }
  if !bad_ex: return 33
  dash = false
  _ = os.capture(["-c"]) !exec { dash = true; os.Output{} } !_ { return 34 }
  if !dash: return 35
 io.write_stdout("SYS_STDLIB_OK\\n") !write: return 152
 0
"""

def run(cmd, cwd, env, expect=0):
    p = subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=30,
        preexec_fn=(lambda: os.umask(0o027)) if os.name == "posix" else None,
    )
    if expect is not None and p.returncode != expect:
        raise AssertionError(
            f"cmd={cmd} rc={p.returncode} expect={expect}\n"
            f"STDOUT:\n{p.stdout.decode('utf-8', 'replace')}\n"
            f"STDERR:\n{p.stderr.decode('utf-8', 'replace')}"
        )
    return p


def check_clocks(qq: Path, tmp: Path, settings: dict) -> None:
    # A valid -1 ms must stay distinct from both a failed clock read and the old unsigned API.
    (tmp / "clock.qq").write_text("""import std/time
main()!badtime uses io net mem:
 assert(time.unix_ms_i64()?==-1)
 assert((time.unix_ms() !badtime: 7)==7)
 assert(time.unix_ms_i64()?==-9223372036854775807)
 assert(time.unix_ms_i64()?==9223372036854775807)
 for _..4: assert((time.unix_ms_i64() !badtime: 7)==7)
 assert(time.since_boot()?.as_ns()==1234000000)
 assert((time.since_boot() !badtime: time.from_ns(7)).as_ns()==7)
 start=time.now()
 assert(start.ns==1234567890)
 assert(time.now().ns==0)
 assert(time.now().since(start).as_ns()==123)
 fds int[1]=[-1]; events uint[1]=[1]; ready uint[1]
 for _..2: assert(poll_fds(fds.ptr,events.ptr,ready.ptr,1,7)<0)
 assert(time.now().ns==1235000000)
""")
    (tmp / "clock_stub.c").write_text("""#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <time.h>
static unsigned polls;
int __wrap_poll(struct pollfd *fds, nfds_t n, int ms) {
    if (++polls!=1 || n!=1 || fds[0].fd!=-1 || ms!=7) return 1;
    errno=EINTR;
    return -1;
}
int __wrap_clock_gettime(clockid_t id, struct timespec *out) {
    static const struct timespec wall[] = {
        {-1,999999999}, {-1,999999999}, {-9223372036854776LL,193000000},
        {9223372036854775LL,807999999}, {-9223372036854776LL,191999999},
        {9223372036854775LL,808000000}, {0,1000000000}
    };
    static const struct timespec mono[] = {
        {1,234567890}, {42,123}, {1,234568013}, {42,123}, {0,0}, {42,123}, {1,235000000}
    };
    static unsigned w, b, m;
    if (id==CLOCK_REALTIME && w<sizeof wall/sizeof *wall) { *out=wall[w++]; return 0; }
    if (id==CLOCK_BOOTTIME && b++==0) { *out=(struct timespec){1,234999999}; return 0; }
    if (id==CLOCK_MONOTONIC && m<sizeof mono/sizeof *mono) {
        unsigned i=m++;
        *out=mono[i];
        if (i==1 || i==3 || i==5 || (i==6 && polls!=1)) { errno=EIO; return -1; }
        return 0;
    }
    return -1;
}
""")
    run([qq, "build", "--release", "-t", "c11", "-o", "clock.c", "clock.qq"], tmp, settings)
    run(["cc", "-O1", "-pthread", "clock.c", "clock_stub.c", "-Wl,--wrap=clock_gettime,--wrap=poll", "-o", "clock"], tmp, settings)
    run([tmp / "clock"], tmp, settings)


def check_close_errors(qq: Path, tmp: Path, settings: dict) -> None:
    # A successful write can report an error at close after the descriptor is released.
    (tmp / "close.qq").write_text("""import std/fs
main() int uses io:
 errors=0
 fs.write_all("output","a") !write { errors++ } !open { return 1 }
 fs.append_all("output","b") !write { errors++ } !open { return 2 }
 f=fs.open_append("output") !open: return 3
 f.close_checked() !write { errors++ }
 if errors!=3||f.open||f.fd>=0: return 4
 g=fs.open_append("output") !open: return 5
 f.close_checked() !write: return 6
 g.write_all("c") !write: return 7
 0
""")
    (tmp / "late.c").write_text("""#include <errno.h>
int __real_close(int);
int __wrap_close(int fd) {
    int rc = __real_close(fd);
    if (fd >= 3 && rc == 0) { errno = EIO; return -1; }
    return rc;
}
""")
    run([qq, "build", "--release", "-t", "c11", "-o", "close.c", "close.qq"], tmp, settings)
    run(["cc", "-O1", "close.c", "late.c", "-Wl,--wrap=close", "-o", "late"], tmp, settings)
    run([tmp / "late"], tmp, settings)
    assert (tmp / "output").read_bytes() == b"abc"


def check_stdout_errors(qq: Path, tmp: Path, settings: dict) -> None:
    # Limit writes to two bytes, then fail after a prefix and finally return zero.
    (tmp / "stdout.qq").write_text("""import std/io

main() int uses io:
 io.write_stdout("") !write: return 1
 io.write_stdout("abcde") !write: return 2
 io.write_stdout("fghi") !write:
  io.write_stdout("j") !write: return 0
  return 3
 4
""")
    (tmp / "short.c").write_text("""#include <errno.h>
#include <unistd.h>
ssize_t __real_write(int, const void *, size_t);
ssize_t __wrap_write(int fd, const void *p, size_t n) {
    static unsigned count;
    if (fd != 1) return __real_write(fd, p, n);
    ++count;
    if (count == 5) { errno = EIO; return -1; }
    if (count > 5) return 0;
    return __real_write(fd, p, n < 2 ? n : 2);
}
""")
    run([qq, "build", "--release", "-t", "c11", "-o", "stdout.c", "stdout.qq"], tmp, settings)
    run(["cc", "-O1", "stdout.c", "short.c", "-Wl,--wrap=write", "-o", "short"], tmp, settings)
    assert run([tmp / "short"], tmp, settings).stdout == b"abcdefg"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(DEFAULT_QQ))
    args = ap.parse_args()
    qq = Path(args.qq).resolve()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))

    with tempfile.TemporaryDirectory(prefix="qq_sys_stdlib_") as td:
        tmp = Path(td)
        prog = tmp / "sys_e2e.qq"
        prog.write_text(E2E_PROG)
        if os.name == "posix":
            fixture = tmp / "metadata"
            fixture.write_bytes(b"123456")
            fixture.chmod(0o640)
            os.utime(fixture, (1234567890, 1234567890))
            (tmp / "metadata-link").symlink_to(fixture.name)
            os.mkfifo(tmp / "metadata-fifo")
            mode_source = tmp / "mode-source"
            mode_source.write_bytes(b"source")
            # Copy ordinary permissions without transferring set-ID bits.
            mode_source.chmod(0o6750)
            mode_private = tmp / "mode-private"
            mode_private.write_bytes(b"private")
            mode_private.chmod(0o600)
            mode_zero = tmp / "mode-zero"
            mode_zero.write_bytes(b"private")
            mode_zero.chmod(0)
            mode_tree = tmp / "mode-tree" / "sub"
            mode_tree.mkdir(parents=True)
            mode_file = mode_tree / "file"
            mode_file.write_bytes(b"nested")
            mode_file.chmod(0o640)

        if platform.system() == "Linux":
            check_clocks(qq, tmp, env)
        run([qq, "check", "--dead", "--warn-leaks", prog], tmp, env)

        # User code must remain zero-trust and zero-uses-mem.
        ap_res = run([qq, "audit", "--no-std", "--summary", "--json", prog], tmp, env)
        audit = json.loads(ap_res.stdout)
        assert audit["trust"] == 0 and audit["trust_arena"] == 0 and audit["uses_mem"] == 0, audit

        # Verify zero leftover temp files in a private TMPDIR.
        priv_tmp = tmp / "priv_tmp"
        priv_tmp.mkdir()
        run_env = dict(env, TMPDIR=str(priv_tmp))

        def check_run(cmd: list[str], label: str) -> None:
            p = run(cmd, tmp, run_env)
            assert p.stdout == b"SYS_STDLIB_OK\n", (label, p.stdout)
            leftovers = list(priv_tmp.iterdir())
            assert not leftovers, (label, leftovers)

        # 1. Native C11 backend.
        nat_bin = tmp / "sys_native"
        run([qq, "build", "--release", "-t", "native", "-o", nat_bin, prog], tmp, env)
        check_run([str(nat_bin)], "native")

        # 2. Direct host backend with --verify-output.
        sys_os, mach = platform.system(), platform.machine()
        if sys_os == "Linux":
            check_close_errors(qq, tmp, env)
            check_stdout_errors(qq, tmp, env)
        direct_tgt = None
        if sys_os == "Linux" and mach == "x86_64":
            direct_tgt = "x86_64-linux"
        elif sys_os == "Linux" and mach == "aarch64":
            direct_tgt = "aarch64-linux"
        elif sys_os == "Darwin" and mach == "arm64":
            direct_tgt = "aarch64"
        if direct_tgt:
            dir_bin = tmp / "sys_direct"
            run([qq, "build", "--release", "-t", direct_tgt, "--verify-output", "-o", dir_bin, prog], tmp, env)
            check_run([str(dir_bin)], direct_tgt)

        # 3. Cross-compile and verify-output on Linux/macOS/Windows direct targets.
        for tgt in ("aarch64-linux", "aarch64", "x86_64-windows"):
            out = tmp / f"sys_{tgt}"
            run([qq, "build", "--release", "-t", tgt, "--verify-output", "-o", out, prog], tmp, env)
            assert out.exists() and out.stat().st_size > 0
            if tgt == "aarch64-linux" and shutil.which("qemu-aarch64"):
                check_run(["qemu-aarch64", str(out)], "qemu-aarch64")

        # 4. riscv64-linux compile and QEMU execution.
        rv_bin = tmp / "sys_riscv64"
        run([qq, "build", "--release", "-t", "riscv64-linux", "-o", rv_bin, prog], tmp, env)
        if shutil.which("qemu-riscv64"):
            check_run(["qemu-riscv64", str(rv_bin)], "qemu-riscv64")

        # 5. wasm32 compile + Node execution, plus web bundle compile.
        wasm_out = tmp / "sys.wasm"
        run([qq, "build", "-t", "wasm32", "-o", wasm_out, prog], tmp, env)
        assert wasm_out.exists() and wasm_out.stat().st_size > 0
        if shutil.which("node"):
            check_run([str(qq), "run", "-t", "wasm32", str(prog)], "wasm32")
        web_dir = tmp / "web_out"
        run([qq, "build", "-t", "web", "-o", web_dir, prog], tmp, env)
        assert (web_dir / "app.wasm").exists()

        # 6. Interpreter with --strict-borrows.
        check_run([str(qq), "run", "-t", "interp", "--strict-borrows", str(prog)], "interp")

    test_file_read_eof(qq, ROOT / "std")

    print("PASS: test_sys_stdlib (system stdlib helpers)")


if __name__ == "__main__":
    main()
