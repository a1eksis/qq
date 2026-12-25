#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check executable modes, PATH limits, symlink denial and File inheritance."""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE = '''import std/fs
import std/io
import std/os
_opened(path,kind str) fs.File!open uses io:
 if kind=="open": return fs.open(path)?
 if kind=="open_rw": return fs.open_rw(path)?
 if kind=="create": return fs.create(path)?
 if kind=="append": return fs.open_append(path)?
 if kind=="exclusive": return fs.create_excl(path)?
 fail open
main() int uses io alloc:
 if os.argc()<3: return 90
 kind=os.argv(1); path=os.argv(2)
 if kind=="exec_path": return os.exec(["qq_probe"])
 if kind=="make_exec":
  fs.make_exec(path) !io { io.println("denied"); return 4 }
  io.println("accepted")
  return 0
 if os.argc()!=5: return 90
 f=_opened(path,if kind=="closed": "open" else: kind) !open: return 91
 if kind=="closed":
  f.close()
  return os.exec([arg(3),arg(4),path])
 rc=os.exec([arg(3),arg(4),path])
 // Keep the File live across child execution.
 _=f.stat() !io: return 92
 f.close()
 rc
'''
# Match our fixture's identity without reading any descriptor's contents.
CHILD = '''import json
import os
import sys
wanted = os.stat(sys.argv[1])
key = wanted.st_dev, wanted.st_ino
matches = []
for name in os.listdir("/proc/self/fd"):
    try:
        item = os.stat("/proc/self/fd/" + name)
    except FileNotFoundError:
        continue
    if (item.st_dev, item.st_ino) == key:
        matches.append(int(name))
print(json.dumps(dict(device=key[0], inode=key[1], matches=sorted(matches))))
raise SystemExit(41 if matches else 0)
'''
TARGETS = ("native", "x86_64-linux", "interp", "wasm32", "aarch64-linux", "riscv64-linux")
EMULATORS = {"x86_64-linux": "qemu-x86_64", "aarch64-linux": "qemu-aarch64",
             "riscv64-linux": "qemu-riscv64"}
PATH_EXEC_TARGETS = {"native", "x86_64-linux", "aarch64-linux", "riscv64-linux"}


def host_direct() -> str | None:
    return {"x86_64": "x86_64-linux", "amd64": "x86_64-linux",
            "aarch64": "aarch64-linux", "arm64": "aarch64-linux",
            "riscv64": "riscv64-linux"}.get(platform.machine().lower())


def command(argv: list, work: Path, environment: dict, pass_fds: tuple = ()) -> dict:
    proc = subprocess.Popen(list(map(str, argv)), cwd=work, env=environment, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, pass_fds=pass_fds)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate(timeout=5)
    return dict(code=proc.returncode, stdout=stdout, stderr=stderr, timed_out=timed_out)


def observed(name: str, run: dict, fixed: bool, baseline: bool, **details) -> dict:
    clean = not run["timed_out"] and run["stderr"] == ""
    return dict(case=name, fixed_pass=clean and fixed, baseline_match=clean and baseline,
                **details, **run)


def fixture(path: Path, mode: int = 0o600) -> None:
    path.write_bytes(b"qq private fixture\n")
    path.chmod(mode)


def path_stat(path: Path):
    try:
        return path.stat()
    except FileNotFoundError:
        return None


def same_inode(before, after) -> bool:
    if before is None or after is None:
        return before is None and after is None
    return (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)


def mode_case(prefix: list, work: Path, settings: dict, name: str, supplied: str,
              target: Path, wanted: int | None, link: Path | None = None, reader=None) -> dict:
    before = path_stat(target)
    owned_reader = reader is None
    if reader is None and before is not None and stat.S_ISREG(before.st_mode):
        reader = target.open("rb")
    try:
        if reader is not None:
            reader.seek(0)
        contents = reader.read() if reader is not None else None
        run = command([*prefix, "make_exec", supplied], work, settings)
        after = path_stat(target)
        actual = stat.S_IMODE(after.st_mode) if after is not None else None
        if reader is not None:
            reader.seek(0)
        unchanged = same_inode(before, after) and (reader is None or reader.read() == contents)
    finally:
        if owned_reader and reader is not None:
            reader.close()
    accepted = run["code"] == 0 and run["stdout"] == "accepted\n"
    denied = run["code"] == 4 and run["stdout"] == "denied\n"
    is_link = link is not None
    intact = not is_link or link.is_symlink()
    fixed = intact and unchanged and actual == wanted and (denied if is_link else accepted)
    old = intact and unchanged and ((denied and actual is None) if wanted is None else accepted and actual == 0o755)
    return observed(name, run, fixed, old, supplied=supplied, wanted_mode=wanted,
                    actual_mode=actual, symlink_intact=intact, target_preserved=unchanged)


def inode_report(run: dict, path: Path) -> dict | None:
    try:
        data = json.loads(run["stdout"])
        wanted = path.stat()
        if type(data) is not dict or set(data) != {"device", "inode", "matches"}:
            return None
        matches = data["matches"]
        if (type(data["device"]) is not int or type(data["inode"]) is not int
                or data["device"] != wanted.st_dev or data["inode"] != wanted.st_ino
                or not isinstance(matches, list)
                or any(type(fd) is not int or fd < 0 for fd in matches)
                or matches != sorted(set(matches))):
            return None
        return data
    except (ValueError, TypeError, KeyError, FileNotFoundError):
        return None


def file_case(prefix: list, work: Path, settings: dict, child: Path, kind: str,
              old_inherited: bool) -> dict:
    path = work / ("fd_" + kind)
    if kind != "exclusive":
        fixture(path)
    before = path_stat(path)
    reader = path.open("rb") if before is not None else None
    try:
        contents = reader.read() if reader is not None else b""
        run = command([*prefix, kind, path, sys.executable, child], work, settings)
        after = path_stat(path)
        stable_inode = kind == "exclusive" or same_inode(before, after)
        wanted_contents = b"" if kind in ("create", "exclusive") else contents
        preserved = after is not None and path.read_bytes() == wanted_contents
    finally:
        if reader is not None:
            reader.close()
    report = inode_report(run, path)
    closed = report is not None and report["matches"] == [] and run["code"] == 0
    inherited = report is not None and bool(report["matches"]) and run["code"] == 41
    old = inherited if old_inherited and kind != "closed" else closed
    return observed("cloexec_" + kind, run, closed and stable_inode and preserved,
                    old and stable_inode and preserved, inode_report=report,
                    fixture_inode_preserved=stable_inode, fixture_contents_preserved=preserved)


def oracle_controls(work: Path, settings: dict, child: Path) -> list[dict]:
    path = work / "oracle_control"
    fixture(path)
    results = []
    for inherited in (False, True):
        fd = os.open(path, os.O_RDONLY)
        try:
            run = command([sys.executable, child, path], work, settings,
                          pass_fds=(fd,) if inherited else ())
        finally:
            os.close(fd)
        report = inode_report(run, path)
        good = report is not None and bool(report["matches"]) == inherited
        good = good and run["code"] == (41 if inherited else 0)
        results.append(observed("oracle_inherited" if inherited else "oracle_clean", run,
                                good, good, inode_report=report))
    return results


def exec_path_cases(prefix: list, work: Path, settings: dict) -> list[dict]:
    component = work / "path_exact"
    component.mkdir()
    while 4086 - len(str(component)) > 255:
        component = component / ("x" * 200)
        component.mkdir()
    remaining = 4086 - len(str(component)) - 1
    component = component / ("z" * remaining)
    component.mkdir()
    if len(str(component)) != 4086:
        raise RuntimeError(f"bad exact PATH component length {len(str(component))}")
    fallback = work / "path_fallback"
    fallback.mkdir()
    for directory, status in ((component, 41), (fallback, 42)):
        executable = directory / "qq_probe"
        executable.write_text(f"#!/bin/sh\nexit {status}\n", encoding="utf-8")
        executable.chmod(0o755)
    exact_bytes = len(str(component)) + 1 + len("qq_probe") + 1
    if exact_bytes != 4096:
        raise RuntimeError(f"bad exact executable path length {exact_bytes}")
    if prefix and str(prefix[0]).startswith("qemu-"):
        emulator = shutil.which(str(prefix[0]))
        if emulator is None:
            raise RuntimeError("missing emulator " + str(prefix[0]))
        prefix = [emulator, *prefix[1:]]
    results = []
    for name, first, old_status, fixed_status in (
            ("path_exact_limit", str(component), 41, 41),
            ("path_overlong_stops", "x" * 4087, 42, 255)):
        environment = dict(settings, PATH=first + os.pathsep + str(fallback))
        run = command([*prefix, "exec_path", "unused"], work, environment)
        results.append(observed(name, run, run["code"] == fixed_status,
                                run["code"] == old_status,
                                first_component_bytes=len(first),
                                candidate_nul_bytes=len(first) + 10,
                                expected_fixed_status=fixed_status,
                                expected_baseline_status=old_status))
    return results


def run_cases(prefix: list, work: Path, settings: dict, child: Path,
              old_inherited: bool, backend: str) -> list[dict]:
    results = []
    for mode in (0o600, 0o640, 0o644, 0o660, 0o666, 0o700, 0o755, 0o400, 0o200, 0, 0o611):
        path = work / f"mode_{mode:o}"
        fixture(path)
        # Keep an inspection handle usable when the fixture becomes unreadable.
        with path.open("rb") as reader:
            path.chmod(mode)
            results.append(mode_case(prefix, work, settings, f"mode_{mode:o}", str(path),
                                     path, mode | ((mode & 0o444) >> 2), reader=reader))
    links = [("relative_file", ""), ("absolute_file", ""), ("dangling", ""),
             ("directory", ""), ("directory", "/"), ("directory", "//"), ("directory", "/.")]
    for number, (kind, suffix) in enumerate(links):
        target = work / f"target_{number}"
        wanted = None if kind == "dangling" else 0o700 if kind == "directory" else 0o600
        if kind == "directory":
            target.mkdir(mode=0o700)
        elif wanted is not None:
            fixture(target)
        link = work / f"link_{number}"
        link.symlink_to(target if kind == "absolute_file" else target.name)
        name = "symlink_" + kind + ("_" + str(number) if suffix else "")
        # Keep the exact spelling. Path would normalize some trailing components.
        results.append(mode_case(prefix, work, settings, name, str(link) + suffix,
                                 target, wanted, link))
    directory = work / "actual_parent"
    directory.mkdir(mode=0o700)
    fixture(directory / "file")
    parent = work / "parent_link"
    parent.symlink_to(directory.name)
    results.append(mode_case(prefix, work, settings, "parent_component_symlink",
                             str(parent / "file"), directory / "file", 0o700))
    for kind in ("open", "open_rw", "create", "append", "exclusive", "closed"):
        results.append(file_case(prefix, work, settings, child, kind, old_inherited))
    results.extend(oracle_controls(work, settings, child))
    if backend in PATH_EXEC_TARGETS:
        results.extend(exec_path_cases(prefix, work, settings))
    return results


def runner(qq: Path, target: str, work: Path, settings: dict, source: Path,
           stage0: bool) -> list:
    if target == "interp":
        strict = [] if stage0 else ["--strict-borrows"]
        return [qq, "run", "-t", target, *strict, source, "--"]
    if target == "wasm32":
        return [qq, "run", "-t", target, "--release", source, "--"]
    binary = work / ("probe_" + target)
    flags = [] if target == "native" else ["--verify-output"]
    built = command([qq, "build", "--release", "-t", target, *flags, "-o", binary, source], work, settings)
    if built["code"] != 0:
        raise RuntimeError("build failed " + json.dumps(built))
    emulator = EMULATORS.get(target) if target != host_direct() else None
    if emulator and not shutil.which(emulator):
        raise RuntimeError("missing emulator " + emulator)
    return [emulator, binary] if emulator else [binary]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    parser.add_argument("--targets", help="comma-separated targets, default native and host direct")
    parser.add_argument("--stage0", action="store_true", help="omit the unavailable interpreter strict flag")
    parser.add_argument("--expect", choices=("fixed", "baseline", "report"), default="fixed")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    defaults = ["native", "interp"] if args.stage0 else ["native"] + ([host_direct()] if host_direct() else [])
    targets = args.targets.split(",") if args.targets else defaults
    if sys.platform != "linux" or not Path("/proc/self/fd").is_dir():
        parser.error("this runner requires Linux permissions, symlinks and /proc/self/fd")
    if any(target not in TARGETS for target in targets):
        parser.error("unsupported target")
    qq = args.qq.resolve()
    settings = dict(os.environ, QQ_STD=str(args.std.resolve()))
    entries = []
    with tempfile.TemporaryDirectory(prefix="qq_fs_exec_") as directory:
        work = Path(directory)
        source = work / "fs_exec.qq"
        source.write_text(PROBE)
        child = work / "inode_child.py"
        child.write_text(CHILD)
        checked = command([qq, "check", "--dead", "--warn-leaks", source], work, settings)
        if checked["code"] != 0:
            raise RuntimeError("check failed " + json.dumps(checked))
        for target in targets:
            prefix = runner(qq, target, work, settings, source, args.stage0)
            with tempfile.TemporaryDirectory(prefix=target + "_", dir=work) as fixture_dir:
                inherited = target != "wasm32" and not (args.stage0 and target == "interp")
                results = run_cases(prefix, Path(fixture_dir), settings, child, inherited, target)
            entries.append(dict(target=target, strict=target == "interp" and not args.stage0,
                                emulated=target in EMULATORS and target != host_direct(), cases=results))
            fixed = sum(r["fixed_pass"] for r in results)
            baseline = sum(r["baseline_match"] for r in results)
            print(f"{target} fixed {fixed}/{len(results)}, baseline {baseline}/{len(results)}", flush=True)
            key = "baseline_match" if args.expect == "baseline" else "fixed_pass"
            for result in results:
                if not result[key]:
                    print(json.dumps(result, sort_keys=True), flush=True)
    if args.json_out:
        args.json_out.write_text(json.dumps(dict(expect=args.expect, qq=str(qq), uid=os.geteuid(), results=entries), indent=2) + "\n")
    if args.expect != "report":
        key = "baseline_match" if args.expect == "baseline" else "fixed_pass"
        if any(not case[key] for entry in entries for case in entry["cases"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
