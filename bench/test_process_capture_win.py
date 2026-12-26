#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify literal Windows capture arguments under Wine, or classify the old restrictions."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

from test_sys_stdlib import run

ROOT = Path(__file__).resolve().parent.parent
CHILD = r'''import std/io
import std/os
import std/str
main() int uses io alloc:
 out=str.buf_new()
 out.push("argc|"); out.push_u64(os.argc()); out.push_byte('\n')
 digits="0123456789abcdef"
 for i..os.argc():
  s=os.argv(i)
  out.push_u64(i); out.push_byte('|'); out.push_u64(s.len); out.push_byte('|')
  for c in s { out.push_byte(digits[c>>4]); out.push_byte(digits[c&15]) }
  out.push_byte('\n')
 io.print(out.as_str())
 0
'''
PARENT = r'''import std/io
import std/os
import std/str
import std/vec
main() int uses io alloc:
 if os.argc()<2: return 2
 av=vec.with_cap<str>(os.argc()-1)
 for i in 1..os.argc(): av.push(os.argv(i))
 res=os.capture(av.as_slice(),65536) !exec { io.println("ERR exec"); return 10 } !io { io.println("ERR io"); return 11 } !limit { io.println("ERR limit"); return 12 }
 io.println(f"STATUS {res.code}")
 io.println(f"STDOUT {res.stdout.len}")
 io.print(res.stdout.as_str())
 io.println(f"STDERR {res.stderr.len}")
 digits="0123456789abcdef"; err=str.buf_new()
 for c in res.stderr.as_str() { err.push_byte(digits[c>>4]); err.push_byte(digits[c&15]) }
 io.println(err.as_str())
 0
'''
STDIN_CHILD = r'''import std/io
main() int uses io alloc:
 data=io.read_stdin() !read: return 2
 io.print(data.as_str())
 0
'''


def winpath(path: Path) -> str:
    return "Z:" + str(path.resolve()).replace("/", "\\")


def child_output(program: str, args: list[str]) -> bytes:
    values = [program, *args]
    return (f"argc|{len(values)}\n" + "".join(f"{i}|{len(v.encode())}|{v.encode().hex()}\n" for i, v in enumerate(values))).encode()


def parse_capture(result: subprocess.CompletedProcess) -> dict:
    assert result.stderr == b"", ("capture host stderr", result.stderr)
    if result.returncode in (10, 11, 12):
        kind = {10: "exec", 11: "io", 12: "limit"}[result.returncode]
        assert result.stdout == f"ERR {kind}\n".encode(), result.stdout
        return {"kind": kind}
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    status, rest = result.stdout.split(b"\n", 1)
    size, rest = rest.split(b"\n", 1)
    assert status.startswith(b"STATUS ") and size.startswith(b"STDOUT ")
    length = int(size[7:])
    assert 0 <= length <= 65536, length
    stdout, tail = rest[:length], rest[length:]
    errsize, errhex = tail.split(b"\n", 1)
    assert errsize.startswith(b"STDERR ") and errhex.endswith(b"\n"), tail
    stderr = bytes.fromhex(errhex.decode().strip())
    assert len(stdout) == length and len(stderr) == int(errsize[7:])
    return {"kind": "output", "code": int(status[7:]), "stdout_hex": stdout.hex(), "stderr_hex": stderr.hex()}


def run_stdin(cmd: list, cwd: Path, env: dict, payload: bytes) -> subprocess.CompletedProcess:
    return subprocess.run([str(value) for value in cmd], cwd=cwd, env=env, input=payload,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)


def cases() -> list[tuple]:
    # Expected baseline errors match std/os._win_arg_safe and temp-file setup.
    return [
        ("plain", ["alpha"], "argv_hex.exe", "tmp", "output"),
        ("empty-values", ["", "", "alpha", "", ""], "argv_hex.exe", "tmp", "output"),
        ("whitespace", ["a b", " ", "a\tb"], "argv_hex.exe", "tmp", "output"),
        ("interior-backslash", [r"a\b", r"C:\dir\name"], "argv_hex.exe", "tmp", "output"),
        ("quotes", ['a"b', '""'], "argv_hex.exe", "tmp", "exec"),
        ("slash-before-quote", ["x" + "\\" * n + '"y' for n in range(9)], "argv_hex.exe", "tmp", "exec"),
        ("trailing-slash", ["x" + "\\" * n for n in range(9)], "argv_hex.exe", "tmp", "exec"),
        ("space-trailing-slash", ["x y" + "\\" * n for n in range(9)], "argv_hex.exe", "tmp", "exec"),
        ("control-bytes", ["a\nb", "a\rb"], "argv_hex.exe", "tmp", "exec"),
        ("metacharacters", [f"a{c}b" for c in "&|<>^!();,="], "argv_hex.exe", "tmp", "exec"),
        ("percent", ["%QQ_CAPTURE_WIN_SENTINEL%", "100%"], "argv_hex.exe", "tmp", "exec"),
        ("program-spaces", ["", "a b"], "program with spaces/argv_hex.exe", "tmp", "output"),
        ("program-spaces-quotes", ['a"b', "x y\\", "&"], "program with spaces/argv_hex.exe", "tmp", "exec"),
        ("program-ampersand", ["alpha"], "program&literal/argv_hex.exe", "tmp", "exec"),
        ("temp-spaces", ["alpha"], "argv_hex.exe", "tmp with spaces", "output"),
        ("temp-ampersand", ["alpha"], "argv_hex.exe", "tmp&literal", "exec"),
        ("temp-trailing-slash", ["alpha"], "argv_hex.exe", "tmp/", "output"),
        ("temp-invalid-quote", ["alpha"], "argv_hex.exe", 'tmp"invalid', "io"),
        ("invalid-program-name", ["alpha"], '"argv_hex.exe"', "tmp", "exec"),
    ]


def check_cases(wine: Path, tmp: Path, env: dict, mode: str) -> list[dict]:
    results = []
    for name, args, relative, temp, baseline in cases():
        program = winpath(tmp / relative)
        settings = dict(env, TMPDIR=winpath(tmp / temp))
        if name == "temp-trailing-slash":
            settings["TMPDIR"] += "\\"
        # Prove launcher ingress independently from capture and its temporary path.
        direct_program = tmp / ("argv_hex.exe" if name == "invalid-program-name" else relative)
        direct = run([wine, direct_program, *args], tmp, env)
        assert direct.stderr == b"", (name, "direct host stderr", direct.stderr)
        expected = child_output(winpath(direct_program), args)
        assert direct.stdout == expected, (name, "direct argv ingress", direct.stdout, expected)
        captured = run([wine, tmp / "capture_argv.exe", program, *args], tmp, settings, expect=None)
        actual = parse_capture(captured)
        wanted = baseline if mode == "baseline" or name == "invalid-program-name" else "output"
        exact = actual["kind"] == wanted
        if wanted == "output":
            exact = exact and actual.get("code") == 0 and actual.get("stdout_hex") == child_output(program, args).hex() and actual.get("stderr_hex") == ""
        results.append({"case": name, "expected": wanted, "actual": actual, "pass": exact})
        print(f"{'PASS' if exact else 'FAIL'} {mode} {name} expected={wanted} actual={actual['kind']}", flush=True)
    return results


def check_high_status(prefix: list, tmp: Path, settings: dict, label: str) -> dict:
    # cmd.exe returns the full DWORD. A qq entry point limits its exit status to one byte.
    commands = "echo stdout marker&echo stderr marker 1>&2&exit /b -15"
    captured = run([*prefix, "cmd.exe", "/d", "/c", commands], tmp, settings, expect=None)
    actual = parse_capture(captured)
    wanted = {"kind": "output", "code": 0xFFFFFFF1, "stdout_hex": b"stdout marker\r\n".hex(),
              "stderr_hex": b"stderr marker \r\n".hex()}
    exact = actual == wanted
    print(f"{'PASS' if exact else 'FAIL'} {label} high exit status got={actual.get('code')}", flush=True)
    return {"case": f"high-status-{label}", "expected": wanted, "actual": actual, "pass": exact}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--std", type=Path, default=ROOT / "std")
    ap.add_argument("--wine", type=Path)
    ap.add_argument("--qqc-win", type=Path, help="also check a Windows Stage 0 interpreter")
    ap.add_argument("--mode", choices=("baseline", "literal"), default="literal")
    ap.add_argument("--report", type=Path)
    args = ap.parse_args()
    wine = args.wine or shutil.which("wine64") or "/usr/lib/wine/wine64"
    if platform.system() != "Linux" or not Path(wine).is_file():
        print("SKIP Windows capture execution needs Linux Wine64")
        return
    wine = Path(wine).resolve()
    settings = dict(os.environ, QQ_STD=str(args.std.resolve()))
    with tempfile.TemporaryDirectory(prefix="qq_capture_win_") as directory:
        tmp = Path(directory)
        for name, source in (("argv_hex", CHILD), ("capture_argv", PARENT),
                             ("stdin_echo", STDIN_CHILD)):
            path = tmp / f"{name}.qq"
            path.write_text(source)
            run([args.qq.resolve(), "check", "--dead", path], tmp, settings)
            run([args.qq.resolve(), "build", "--release", "-t", "x86_64-windows", "--verify-output", "-o", tmp / f"{name}.exe", path], tmp, settings)
        for name in ("program with spaces", "program&literal"):
            (tmp / name).mkdir()
            shutil.copyfile(tmp / "argv_hex.exe", tmp / name / "argv_hex.exe")
        for name in ("tmp", "tmp with spaces", "tmp&literal"):
            (tmp / name).mkdir()
        settings.update(WINEPREFIX=str(tmp / "wineprefix"), WINEARCH="win64", WINEDEBUG="-all", QQ_CAPTURE_WIN_SENTINEL="expanded_sentinel")
        try:
            # Prefix initialization can print Wine diagnostics before measurements.
            warmup = run([wine, tmp / "argv_hex.exe", "warmup"], tmp, settings)
            assert warmup.stdout == child_output(winpath(tmp / "argv_hex.exe"), ["warmup"])
            results = check_cases(wine, tmp, settings, args.mode)
            if args.mode == "literal":
                results.append(check_high_status([wine, tmp / "capture_argv.exe"], tmp, settings, "direct"))
                if args.qqc_win:
                    interp = [wine, args.qqc_win.resolve(), "run", "-t", "interp", "capture_argv.qq", "--"]
                    results.append(check_high_status(interp, tmp, dict(settings, QQ_STD=winpath(args.std)), "stage0"))
            payload = b"qq-inherited-stdin-probe\n"
            direct = run_stdin([wine, tmp / "stdin_echo.exe"], tmp, settings, payload)
            assert direct.returncode == 0 and direct.stdout == payload and direct.stderr == b"", (
                "direct stdin fixture", direct.returncode, direct.stdout, direct.stderr)
            captured = run_stdin([wine, tmp / "capture_argv.exe", winpath(tmp / "stdin_echo.exe")],
                                 tmp, settings, payload)
            actual = parse_capture(captured)
            exact = (actual.get("kind") == "output" and actual.get("code") == 0
                     and actual.get("stdout_hex") == payload.hex() and actual.get("stderr_hex") == "")
            results.append({"case": "stdin-inheritance", "expected": "echo",
                            "actual": actual, "pass": exact})
            print(f"{'PASS' if exact else 'FAIL'} {args.mode} stdin-inheritance expected=echo actual={actual['kind']}",
                  flush=True)
        finally:
            server = wine.with_name("wineserver64")
            if not server.is_file():
                found = shutil.which("wineserver")
                server = Path(found) if found else None
            if server:
                run([server, "-k"], tmp, settings, expect=None)
                run([server, "-w"], tmp, settings)
        if args.report:
            metadata = dict(mode=args.mode, compiler=str(args.qq.resolve()), stdlib=str(args.std.resolve()),
                            compiler_sha256=hashlib.sha256(args.qq.resolve().read_bytes()).hexdigest(),
                            std_sha256={name: hashlib.sha256((args.std / name).read_bytes()).hexdigest() for name in ("os.qq", "fs.qq")},
                            execution="Wine on Linux", results=results)
            args.report.write_text(json.dumps(metadata, indent=2) + "\n")
        failures = sum(not row["pass"] for row in results)
        assert failures == 0, f"{failures}/{len(results)} Windows capture cases failed in {args.mode} mode"
    print(f"PASS {len(results)}/{len(results)} Windows capture cases via Wine on Linux ({args.mode})")


if __name__ == "__main__":
    main()
