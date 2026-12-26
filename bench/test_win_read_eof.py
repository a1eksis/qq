#!/usr/bin/env python3
"""Check Windows stream EOF after a named-pipe writer closes."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROGRAM = '''import std/fs
import std/str

stream(path str) int uses io:
 f=fs.open(path) !open: return 11
 raw byte[8]=['.','.','.','.','.','.','.','.']
 n=f.read_into(raw[..]) !read: return 12
 if n!=3||(raw[..] as str)!="abc.....": return 13
 n=f.read_into(raw[..]) !read: return 23
 if n!=0||(raw[..] as str)!="abc.....": return 14
 0

whole(path str) int uses io alloc:
 out=str.buf_with_cap(16)
 out.push("old contents")
 cap=out.cap
 fs.read_into(path,&out) !open { return 16 } !read { return if out.len==0: 24 else: 25 }
 if out.as_str()!="abc"||out.cap!=cap: return 17
 0

bad_handle(path str) int uses io mem:
 f=fs.open(path) !open: return 31
 fd=f.fd
 // Nonzero and outside the Win32 handle table. It has no socket tag.
 f.fd=0x7ffffffc
 raw byte[1]
 _=f.read_into(raw[..]) !read { f.fd=fd; return 0 }
 f.fd=fd
 34

main() int uses io alloc mem:
 if arg(2)=="whole": whole(arg(1))
 elif arg(2)=="error": bad_handle(arg(1))
 else: stream(arg(1))
'''

HARNESS = r'''#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int win_error(const char *action, int status) {
    fprintf(stderr, "%s failed (Win32 error %lu)\n", action, (unsigned long)GetLastError());
    return status;
}

int main(int argc, char **argv) {
    if (argc != 3) return 40;
    char path[160], command[512];
    snprintf(path, sizeof(path), "\\\\.\\pipe\\qq_stdlib_eof_%lu", (unsigned long)GetCurrentProcessId());
    int len = snprintf(command, sizeof(command), "\"%s\" \"%s\" %s", argv[1], path, argv[2]);
    if (len < 0 || len >= (int)sizeof(command)) return 40;
    HANDLE pipe = CreateNamedPipeA(path, PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 64, 64, 1000, NULL);
    if (pipe == INVALID_HANDLE_VALUE) return 41;
    HANDLE job = CreateJobObjectA(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                         &limits, sizeof(limits))) return win_error("configure pipe child job", 46);
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    DWORD n = 0;
    si.cb = sizeof(si);
    if (!CreateProcessA(argv[1], command, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        return win_error("start pipe client", 42);
    }
    int rc = 46;
    // If a synchronous pipe call times out in Python, closing the job still ends the child.
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        win_error("assign pipe client to job", rc);
        TerminateProcess(pi.hProcess, rc);
    } else if (ResumeThread(pi.hThread) == (DWORD)-1) {
        win_error("resume pipe client", rc);
    } else {
        if (!ConnectNamedPipe(pipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) rc = 43;
        else if (!WriteFile(pipe, "abc", 3, &n, NULL) || n != 3) rc = 44;
        else if (!FlushFileBuffers(pipe) || !CloseHandle(pipe)) rc = 45;
        else {
            pipe = INVALID_HANDLE_VALUE;
            rc = 47;
            if (WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &n)) {
                printf("%s child exit %lu\n", argv[2], (unsigned long)n);
                rc = (int)n;
            }
        }
    }
    CloseHandle(pi.hThread);
    if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
    CloseHandle(job);
    WaitForSingleObject(pi.hProcess, 1000);
    CloseHandle(pi.hProcess);
    return rc;
}
'''


def run(cmd: list[str | Path], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run([str(item) for item in cmd], cwd=cwd, env=env,
                            capture_output=True, timeout=60)
    if result.returncode != 0:
        raise AssertionError((cmd, result.returncode, result.stdout, result.stderr))
    return result


def build_pipe_harness(cc: str, tmp: Path, env: dict[str, str]) -> Path:
    source = tmp / "pipe_harness.c"
    source.write_text(HARNESS, encoding="utf-8")
    harness = tmp / "pipe_harness.exe"
    run([cc, "-std=c11", "-O2", source, "-o", harness], tmp, env)
    return harness


def check_pipe_reads(binary: Path, harness: Path, tmp: Path, env: dict[str, str],
                     runner: tuple[Path, ...] = ()) -> None:
    for mode in ("stream", "whole"):
        result = run([*runner, harness, binary, mode], tmp, env)
        if result.stdout.splitlines() != [f"{mode} child exit 0".encode()]:
            raise AssertionError((mode, result.stdout, result.stderr))
    run([*runner, binary, "NUL", "error"], tmp, env)


def check_windows_eof(binary: Path, tmp: Path) -> None:
    if not binary.is_file():
        raise AssertionError(f"win-x64: missing binary {binary}")
    cc = shutil.which("clang")
    if cc is None:
        raise AssertionError("Win64 named-pipe EOF check requires clang")
    env = dict(os.environ)
    check_pipe_reads(binary, build_pipe_harness(cc, tmp, env), tmp, env)


def test_file_read_eof(qq: Path = ROOT / "bin/qq", std: Path = ROOT / "std") -> None:
    if platform.system() != "Linux":
        return
    wine = Path(shutil.which("wine64") or "/usr/lib/wine/wine64")
    gcc = shutil.which("x86_64-w64-mingw32-gcc")
    if not wine.is_file() or gcc is None:
        print("SKIP Win64 read EOF requires Wine64 and MinGW")
        return
    with tempfile.TemporaryDirectory(prefix="qq_win_read_eof_") as raw:
        tmp = Path(raw)
        env = dict(os.environ, QQ_STD=str(std), QQ_NO_CACHE="1", WINEDEBUG="-all", DISPLAY="")
        source = tmp / "read_eof.qq"
        source.write_text(PROGRAM)
        exe = tmp / "read_eof.exe"
        run([qq, "build", "--release", "-t", "x86_64-windows", "--verify-output", "-o", exe, source], tmp, env)
        harness = build_pipe_harness(gcc, tmp, env)
        server = wine.with_name("wineserver64")
        if not server.is_file():
            server = shutil.which("wineserver")
        case_env = dict(env, WINEARCH="win64", WINEPREFIX=str(tmp / "prefix"))
        try:
            check_pipe_reads(exe, harness, tmp, case_env, runner=(wine,))
            print("PASS Win64 stream EOF, whole-file EOF and invalid-handle reads under Wine64")
        finally:
            if server:
                subprocess.run([str(server), "-k"], cwd=tmp, env=case_env,
                               capture_output=True, timeout=10, check=False)


if __name__ == "__main__":
    test_file_read_eof()
