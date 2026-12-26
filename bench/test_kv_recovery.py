#!/usr/bin/env python3
"""Cross-target WAL mode preservation and Linux partial-write recovery regressions."""
from __future__ import annotations

import argparse
import os
import platform
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from test_sys_stdlib import run

ROOT = Path(__file__).resolve().parent.parent
WAL_HEADER = b"QQKV0001"
MODE_PROG = '''import std/fs
import std/kv
main() int uses io alloc:
 p=arg(1)
 d=kv.open(p) !_: return 11
 d.put("k","v") !_: return 12
 if args_len()>2:
  failed=false
  d.compact() !io { failed=true } !_: return 16
  if !failed: return 17
  return 0
 d.compact() !_: return 13
 if (d.get("k")??"")!="v": return 14
 d.close()
 new_path=f"{p}.new"
 fresh=kv.open(new_path.as_str()) !_: return 15
 dual=f"{p}.dual"
 a=kv.open(dual.as_str()) !_: return 18
 b=kv.open(dual.as_str()) !_: return 19
 a.put("k1","v1") !_: return 20
 b.put("k2","v2") !_: return 21
 a.close(); b.close()
 both=kv.open(dual.as_str()) !_: return 22
 if !both.has("k1")||!both.has("k2"): return 23
 return 0
'''
PARTIAL_PROG = '''import std/io
import std/kv
main() int uses io alloc:
 p=arg(1)
 d=kv.open(p) !_: return 10
 d.put("old","one") !_: return 11
 failed=false
 d.put_batch(["a","b"],["first","second"]) !io { failed=true } !_: return 12
 if !failed: return 13
 if d.has("a")||d.has("b")||!d.has("old"): return 14
 if args_len()>2:
  io.print("READY\\n")
  ch byte[1]
  _=io.read_stdin_bytes(ch[..]) !_: return 17
  failed=false
  d.put("c","third") !io { failed=true } !_: return 18
  if !failed||d.has("c"): return 19
  failed=false
  d.compact() !io { failed=true } !_: return 20
  if !failed: return 21
  return 0
 d.close()
 reopened=kv.open(p) !_: return 15
 if reopened.has("a")||reopened.has("b")||!reopened.has("old"): return 16
 return 0
'''
FAIL_TRUNCATE = '''#include <errno.h>
#include <sys/types.h>
int ftruncate(int fd, off_t length) {
 (void)fd;
 (void)length;
 errno=EIO;
 return -1;
}
'''


def prepare_mode(path: Path) -> None:
    path.write_bytes(WAL_HEADER + b"torn-tail")
    if os.name == "posix":
        path.chmod(0o600)


def check_mode(path: Path) -> None:
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600, oct(path.stat().st_mode)
        new_path = path.with_name(path.name + ".new")
        assert new_path.stat().st_mode & 0o777 == 0o600, oct(new_path.stat().st_mode)


def put_frame(key: bytes, value: bytes) -> bytes:
    body = struct.pack("<BII", 1, len(key), len(value)) + key + value
    return body + struct.pack("<I", zlib.crc32(body))


def build(qq: Path, source: Path, target: str, output: Path, tmp: Path, env: dict) -> None:
    flags = ["--verify-output"] if target in ("x86_64-linux", "aarch64-linux", "riscv64-linux", "x86_64-windows") else []
    run([qq, "build", "--release", "-t", target, *flags, "-o", output, source], tmp, env)


def check_targets(qq: Path, source: Path, tmp: Path, env: dict) -> None:
    targets = [("native", [])]
    if platform.system() == "Linux":
        host = platform.machine()
        if host in ("x86_64", "aarch64"):
            targets.append(("x86_64-linux" if host == "x86_64" else "aarch64-linux", []))
        for target, emulator, machine in (("aarch64-linux", "qemu-aarch64", "aarch64"), ("riscv64-linux", "qemu-riscv64", "riscv64")):
            if host != machine and shutil.which(emulator):
                targets.append((target, [emulator]))
    for target, prefix in targets:
        binary = tmp / f"modes_{target}"
        build(qq, source, target, binary, tmp, env)
        path = tmp / f"mode_{target}.wal"
        prepare_mode(path)
        run([*prefix, binary, path], tmp, env)
        check_mode(path)
        if os.name == "posix" and os.geteuid() == 0:
            zero = tmp / f"zero_{target}.wal"
            zero.write_bytes(WAL_HEADER)
            zero.chmod(0)
            run([*prefix, binary, zero, "zero-mode"], tmp, env)
            assert zero.stat().st_mode & 0o777 == 0
        print(f"PASS mode preservation {target}" + (f" via {prefix[0]}" if prefix else ""))
    for target in ("interp", "wasm32"):
        if target == "wasm32" and not shutil.which("node"):
            print("SKIP wasm32 execution requires node")
            continue
        path = tmp / f"mode_{target}.wal"
        prepare_mode(path)
        flags = ["--strict-borrows"] if target == "interp" else ["--release"]
        run([qq, "run", "-t", target, *flags, source, "--", path], tmp, env)
        check_mode(path)
        print(f"PASS mode preservation {target}")


def check_windows_binary(binary: Path, tmp: Path, env: dict, *, wine: str | None = None) -> None:
    path = tmp / "windows recovery.wal"
    prepare_mode(path)
    command = [binary, path]
    if wine is not None:
        windows_path = "Z:" + str(path).replace("/", "\\")
        command = [wine, binary, windows_path]
    result = run(command, tmp, env)
    assert not result.stdout and (wine is not None or not result.stderr), result
    expected = {
        "": WAL_HEADER + put_frame(b"k", b"v"),
        ".new": WAL_HEADER,
        ".dual": WAL_HEADER + put_frame(b"k1", b"v1") + put_frame(b"k2", b"v2"),
    }
    for suffix, contents in expected.items():
        wal = path.with_name(path.name + suffix)
        assert wal.read_bytes() == contents, f"{wal.name}: unexpected WAL contents"


def check_wine(qq: Path, source: Path, tmp: Path, env: dict) -> None:
    wine = shutil.which("wine64")
    if wine is None and Path("/usr/lib/wine/wine64").is_file():
        wine = "/usr/lib/wine/wine64"
    if platform.system() != "Linux" or wine is None:
        print("SKIP Windows execution requires Linux Wine64")
        return
    binary = tmp / "kv_windows.exe"
    build(qq, source, "x86_64-windows", binary, tmp, env)
    wine_env = dict(env, WINEPREFIX=str(tmp / "wineprefix"), WINEARCH="win64", WINEDEBUG="-all")
    try:
        check_windows_binary(binary, tmp, wine_env, wine=wine)
    finally:
        server = Path(wine).with_name("wineserver64")
        if server.is_file():
            run([server, "-k"], tmp, wine_env, expect=None)
    print("PASS Windows recovery, compaction and append preservation via Wine on Linux")


def limited_file_size() -> None:
    import resource
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (50, hard))


def check_partial_writes(qq: Path, tmp: Path, env: dict) -> None:
    if platform.system() != "Linux":
        print("SKIP fault injection requires Linux RLIMIT_FSIZE and ftruncate preload")
        return
    import resource
    source = tmp / "partial.qq"
    source.write_text(PARTIAL_PROG)
    original = WAL_HEADER + put_frame(b"old", b"one")
    targets = ["native"]
    if platform.machine() == "x86_64":
        targets.append("x86_64-linux")
    for target in targets:
        binary = tmp / f"partial_{target}"
        build(qq, source, target, binary, tmp, env)
        path = tmp / f"partial_{target}.wal"
        result = subprocess.run([binary, path], cwd=tmp, env=env, capture_output=True, timeout=30, preexec_fn=limited_file_size)
        assert result.returncode == 0, (target, result.returncode, result.stdout, result.stderr)
        assert path.read_bytes() == original, (target, path.read_bytes())
        print(f"PASS partial batch rollback {target}")
    cc = shutil.which("clang") or shutil.which("cc")
    assert cc, "clang or cc required for failed-truncate injection"
    c_source = tmp / "fail_truncate.c"
    c_source.write_text(FAIL_TRUNCATE)
    library = tmp / "fail_truncate.so"
    run([cc, "-shared", "-fPIC", "-o", library, c_source], tmp, env)
    path = tmp / "poisoned.wal"
    child_env = dict(env, LD_PRELOAD=str(library))
    proc = subprocess.Popen([tmp / "partial_native", path, "poison"], cwd=tmp, env=child_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=limited_file_size)
    try:
        ready, _, _ = select.select([proc.stdout], [], [], 10)
        assert ready and proc.stdout.readline() == b"READY\n", "failed-rollback child did not become ready"
        assert path.stat().st_size == 50, path.stat().st_size
        _, hard = resource.prlimit(proc.pid, resource.RLIMIT_FSIZE)
        resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (hard, hard))
        stdout, stderr = proc.communicate(b"continue\n", timeout=30)
        assert proc.returncode == 0, (proc.returncode, stdout, stderr)
        assert path.stat().st_size == 50, path.stat().st_size
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    print("PASS failed rollback rejects later writes and compaction after lifting the file-size limit")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    args = parser.parse_args()
    qq = args.qq.resolve()
    std = args.std.resolve()
    env = dict(os.environ, QQ_STD=str(std))
    with tempfile.TemporaryDirectory(prefix="qq_kv_recovery_") as directory:
        tmp = Path(directory)
        source = tmp / "modes.qq"
        source.write_text(MODE_PROG)
        run([qq, "check", "--dead", source], tmp, env)
        check_targets(qq, source, tmp, env)
        check_wine(qq, source, tmp, env)
        run([qq, "test", "--strict-borrows", "-t", "interp", std / "kv.qq"], tmp, env)
        check_partial_writes(qq, tmp, env)
    print("PASS test_kv_recovery")


if __name__ == "__main__":
    main()
