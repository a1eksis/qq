#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check live per-stream capture caps, concurrent draining and child cleanup."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import resource
import signal
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIRECT = {"x86_64": "x86_64-linux", "aarch64": "aarch64-linux", "riscv64": "riscv64-linux"}
WORKER_FAULT_CASES = {"worker_exit", "worker_error", "worker_idle_exit", "worker_boot_error",
                      "worker_repeated_start_exit", "worker_constructor_error",
                      "worker_child_exit", "worker_stream_error"}
PROBE = '''import std/bytes
import std/fs
import std/io
import std/os
import std/str
import std/vec
_one(av const []str,cap uint) uses io alloc:
 res=os.capture(av,cap) !limit { io.print("limit\\n"); return } !exec { io.print("exec\\n"); return } !io { io.print("io\\n"); return }
 io.print(f"ok {res.code} {res.stdout.len} {bytes.crc32_bytes(res.stdout[..])} {res.stderr.len} {bytes.crc32_bytes(res.stderr[..])}\\n")
main() int uses io alloc:
 cap=str.parse_u64(arg(1)) !_: return 90
 repeats=str.parse_u64(arg(2)) !_: return 91
 check_fds=true
 end=args_len()
 if end>3&&arg(end-1)=="--qq-skip-fd-check":
  check_fds=false
  end-=1
 av=vec.new<str>()
 for i in 3..end: av.push(arg(i))
 before=0
 fd_dir=f"/proc/{os.pid()}/fd"
 for i in 0..repeats:
  _one(av.as_slice(),cap)
  if check_fds&&repeats>1&&i==0:
   fds=fs.list_dir(fd_dir.as_str()) !_: return 92
   before=fds.len()
 if check_fds&&repeats>1:
  fds=fs.list_dir(fd_dir.as_str()) !_: return 93
  if fds.len()!=before: return 94
 0
'''
CHILD = '''import os
import signal
import sys
import time
mode, path = sys.argv[1:3]
with open("/proc/self/stat") as stat:
    birth = stat.read().rsplit(")", 1)[1].split()[19]
with open(path, "a") as marker:
    marker.write(f"{os.getpid()} {birth}\\n")
def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]
if mode == "empty":
    sys.exit(7)
if mode in ("signaled", "exit_143"):
    write_all(1, b"stdout marker")
    write_all(2, b"stderr marker")
    if mode == "signaled":
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTERM)
        sys.exit(99)
    sys.exit(143)
if mode == "dual":
    import threading
    out = bytes(range(256)) * 4096
    err = out[::-1]
    a = threading.Thread(target=write_all, args=(1, out))
    b = threading.Thread(target=write_all, args=(2, err))
    a.start()
    b.start()
    a.join()
    b.join()
    sys.exit(23)
if mode.startswith("early_"):
    closed = 1 if mode == "early_stdout" else 2
    os.close(closed)
    write_all(3 - closed, bytes(range(256)) * 4096)
    sys.exit(23)
if "ignore_term" in mode:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
fd = 2 if "stderr" in mode else 1
size = 1 if "zero" in mode else 4097 if mode.startswith(("over", "live")) else 4096
write_all(fd, b"x" * size)
if mode.startswith("delayed"):
    time.sleep(0.1)
    sys.exit(23)
if mode.startswith("live"):
    time.sleep(10)
    with open(path + ".finished", "w") as finished:
        finished.write("finished")
'''


def command_result(command: list[str], directory: Path, environment: dict, timeout: float,
                   nofile: bool = False) -> dict:
    def limit_descriptors() -> None:
        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        soft = 64 if hard == resource.RLIM_INFINITY else min(64, hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    started = time.monotonic()
    proc = subprocess.Popen(command, cwd=directory, env=environment, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True,
                            preexec_fn=limit_descriptors if nofile else None)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate(timeout=5)
    return dict(code=proc.returncode, stdout=stdout.decode("utf-8", "replace"),
                stderr=stderr.decode("utf-8", "replace"), timed_out=timed_out,
                seconds=time.monotonic() - started, process_group=proc.pid,
                remaining_processes=group_processes(proc.pid))


def snapshot(out: bytes, err: bytes, code: int = 0) -> str:
    return f"ok {code} {len(out)} {zlib.crc32(out)} {len(err)} {zlib.crc32(err)}\n"


def live_process(pid: int, birth: str) -> bool:
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return fields[19] == birth


def stop_process(pid: int, birth: str) -> None:
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        if live_process(pid, birth):
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        os.close(descriptor)


def group_processes(group: int) -> list[tuple[int, str]]:
    # An empty private group has no members for the /proc scan to find.
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return []
    except PermissionError:
        pass
    matches = []
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if int(fields[2]) == group:
            matches.append((int(path.name), fields[19]))
    return matches


def cleanup_group(group: int) -> None:
    for pid, birth in group_processes(group):
        stop_process(pid, birth)
    deadline = time.monotonic() + 2
    while True:
        try:
            pid, _ = os.waitpid(-group, os.WNOHANG)
        except ChildProcessError:
            pid = 0
        if pid:
            continue
        if not group_processes(group):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("private capture process group did not exit")
        time.sleep(0.005)


def run_cases(prefix: list[str], work: Path, environment: dict, label: str,
              selected: set[str] | None = None) -> list[dict]:
    helper = work / "capture_child.py"
    payload = bytes(range(256)) * 4096
    cases = [
        ("empty", 0, snapshot(b"", b"", 7)),
        ("signaled", 64, snapshot(b"stdout marker", b"stderr marker", -signal.SIGTERM)),
        ("exit_143", 64, snapshot(b"stdout marker", b"stderr marker", 143)),
        ("no_tempdir", 0, snapshot(b"", b"", 7)),
        ("zero_stdout", 0, "limit\n"),
        ("zero_stderr", 0, "limit\n"),
        ("exact_stdout", 4096, snapshot(b"x" * 4096, b"")),
        ("exact_stderr", 4096, snapshot(b"", b"x" * 4096)),
        ("over_stdout", 4096, "limit\n"),
        ("over_stderr", 4096, "limit\n"),
        ("dual", len(payload), snapshot(payload, payload[::-1], 23)),
        ("early_stdout", len(payload), snapshot(b"", payload, 23)),
        ("early_stderr", len(payload), snapshot(payload, b"", 23)),
        ("delayed_stdout", 4096, snapshot(b"x" * 4096, b"", 23)),
        ("delayed_stderr", 4096, snapshot(b"", b"x" * 4096, 23)),
        ("descriptor_reuse_empty", 0, snapshot(b"", b"", 7) * 96),
        ("descriptor_reuse_limit", 0, "limit\n" * 96),
        ("live_stdout", 4096, "limit\n"),
        ("live_stderr", 4096, "limit\n"),
        ("live_zero_stdout", 0, "limit\n"),
        ("live_zero_stderr", 0, "limit\n"),
        ("live_ignore_term_stdout", 4096, "limit\n"),
        ("live_ignore_term_stderr", 4096, "limit\n"),
    ]
    results = []
    for name, cap, expected in cases:
        if selected is not None and name not in selected:
            continue
        marker = work / f"pid_{label}_{name}"
        stress = name.startswith("descriptor_reuse")
        timeout = 2.0 if name.startswith("live") else 20.0 if stress else 10.0
        mode = (("empty" if name.endswith("empty") else "zero_stdout") if stress
                else "empty" if name == "no_tempdir" else name)
        # The child uses only the standard library. Skip site setup for each launch.
        command = [*prefix, str(cap), str(96 if stress else 1), sys.executable, "-S",
                   str(helper), mode, str(marker)]
        child_environment = (dict(environment, TMPDIR=str(work / "missing_capture_directory"))
                             if name == "no_tempdir" else environment)
        if name == "no_tempdir" and label == "wasm32":
            # qq run needs a valid build directory before Node starts the guest.
            preload = work / "capture_tmpdir.cjs"
            preload.write_text(f"process.env.TMPDIR={json.dumps(str(work / 'missing_capture_directory'))}\n")
            child_environment = dict(environment, NODE_OPTIONS=f"--require {json.dumps(str(preload))}")
        got = command_result(command, work, child_environment, timeout, nofile=stress)
        identities = [line.split() for line in marker.read_text().splitlines()] if marker.exists() else []
        valid = all(len(identity) == 2 and all(s.isdecimal() for s in identity) for identity in identities)
        alive = []
        if valid:
            alive = [int(pid) for pid, birth in identities if live_process(int(pid), birth)]
        if valid:
            for pid, birth in identities:
                if int(pid) in alive:
                    stop_process(int(pid), birth)
        leftovers = sorted(p.name for p in (work / "capture_tmp").iterdir())
        passed = (valid and len(identities) == (96 if stress else 1) and not alive
                  and not got["remaining_processes"] and not got["timed_out"]
                  and got["code"] == 0 and got["stdout"] == expected and got["stderr"] == "")
        if name.startswith("live"):
            passed = passed and not alive and not marker.with_suffix(marker.suffix + ".finished").exists()
        passed = passed and not leftovers
        results.append(dict(target=label, case=name, passed=passed, expected=expected,
                            children_alive_after_return=alive, child_markers=len(identities),
                            capture_leftovers=leftovers, **got))
        cleanup_group(got["process_group"])
        print(f"{'PASS' if passed else 'FAIL'} {label} {name} {got['seconds']:.3f}s", flush=True)
        for leftover in (work / "capture_tmp").iterdir():
            leftover.unlink()
    return results


def run_worker_fault_case(prefix: list[str], work: Path, environment: dict,
                          case: str, marker: str | None, replacement: str,
                          expected: str | tuple[str, ...], child_argv: list[str] | None = None,
                          repeats: int = 2, timeout: float = 2.0,
                          ready_marker: Path | None = None,
                          inject_count: int = 1,
                          constructor_error: bool = False) -> dict:
    preload = work / "capture_worker_exit.cjs"
    preload.write_text('''
const wt = require('node:worker_threads')
const OriginalWorker = wt.Worker
let injected = 0
wt.Worker = class extends OriginalWorker {
  constructor(source, options) {
    if (injected < __INJECT_COUNT__ && typeof source === 'string' && options && options.eval) {
      injected++
      if (__CONSTRUCTOR_ERROR__) throw new Error('injected Worker constructor error')
      const marker = __MARKER__
      if (marker !== null) {
        if (!source.includes(marker)) throw new Error('capture worker source marker missing')
        source = source.replace(marker, __REPLACEMENT__)
      }
    }
    super(source, options)
  }
}
'''.replace("__INJECT_COUNT__", str(inject_count))
    .replace("__CONSTRUCTOR_ERROR__", "true" if constructor_error else "false")
    .replace("__MARKER__", json.dumps(marker))
    .replace("__REPLACEMENT__", json.dumps(replacement)))
    child_environment = dict(environment, NODE_OPTIONS=f"--require {json.dumps(str(preload))}")
    argv = child_argv or [sys.executable, "-c", "pass"]
    command = [*prefix, "4096", str(repeats), *argv, "--qq-skip-fd-check"]
    got = command_result(command, work, child_environment, timeout)
    before_cleanup = got["remaining_processes"]
    live_before_cleanup = []
    for pid, birth in before_cleanup:
        try:
            fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if fields[19] == birth and fields[0] != "Z":
            live_before_cleanup.append((pid, birth))
    child_started = (ready_marker is None or ready_marker.is_file()
                     and ready_marker.read_text().strip().isdecimal())
    capture_leftovers = sorted(p.name for p in (work / "capture_tmp").iterdir())
    cleanup_group(got["process_group"])
    got["remaining_processes"] = group_processes(got["process_group"])
    expected_outputs = (expected,) if isinstance(expected, str) else expected
    passed = (not got["timed_out"] and got["code"] == 0
              and got["stdout"] in expected_outputs
              and got["stderr"] == "" and child_started and not live_before_cleanup
              and not got["remaining_processes"] and not capture_leftovers)
    result = dict(target="wasm32", case=case, passed=passed,
                  expected=expected, child_started=child_started,
                  live_processes_before_cleanup=live_before_cleanup,
                  processes_before_cleanup=before_cleanup,
                  capture_leftovers=capture_leftovers, **got)
    print(f"{'PASS' if passed else 'FAIL'} wasm32 {case} {got['seconds']:.3f}s", flush=True)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    host_target = DIRECT.get(platform.machine())
    parser.add_argument("--targets", default=f"native,{host_target}" if host_target else "native")
    parser.add_argument("--cases", help="run only these comma-separated case names")
    parser.add_argument("--stage0", action="store_true", help="omit unsupported interpreter strict flag")
    parser.add_argument("--label", default="candidate")
    parser.add_argument("--expect", choices=("fixed", "baseline"), default="fixed")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("this harness requires Linux process groups and Python child execution")
    targets = args.targets.split(",")
    selected = set(args.cases.split(",")) if args.cases else None
    if selected is not None and not selected:
        parser.error("--cases must name existing capture cases")
    if selected and selected & WORKER_FAULT_CASES:
        if targets != ["wasm32"] or args.expect != "fixed":
            parser.error("worker fault cases require --targets wasm32 --expect fixed")
    # Reap this harness's orphaned descendants after a failed runtime returns.
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
        parser.error("cannot enable the Linux child subreaper")
    qq = args.qq.resolve()
    std = args.std.resolve()
    environment = dict(os.environ, QQ_STD=str(std))
    results = []
    with tempfile.TemporaryDirectory(prefix="qq_capture_probe_") as directory:
        work = Path(directory)
        (work / "capture_tmp").mkdir()
        child_environment = dict(environment, TMPDIR=str(work / "capture_tmp"))
        source = work / "capture_probe.qq"
        source.write_text(PROBE)
        (work / "capture_child.py").write_text(CHILD)
        subprocess.run([qq, "check", "--dead", "--warn-leaks", source], cwd=work,
                       env=environment, check=True, timeout=30)
        for target in targets:
            if target == "interp":
                flags = [] if args.stage0 else ["--strict-borrows"]
                prefix = [str(qq), "run", "-t", "interp", *flags, str(source), "--"]
            elif target == "wasm32":
                prefix = [str(qq), "run", "-t", "wasm32", "--release", str(source), "--"]
            else:
                binary = work / f"capture_{target}"
                flags = ["--verify-output"] if target != "native" else []
                subprocess.run([qq, "build", "--release", "-t", target, *flags, "-o", binary, source],
                               cwd=work, env=environment, check=True, timeout=30)
                emulators = {"x86_64-linux": "qemu-x86_64", "aarch64-linux": "qemu-aarch64",
                             "riscv64-linux": "qemu-riscv64"}
                runner = [emulators[target]] if target in emulators and target != host_target else []
                prefix = [*runner, str(binary)]
            capture_selected = None if selected is None else selected - WORKER_FAULT_CASES
            target_results = []
            if capture_selected is None or capture_selected:
                target_results = run_cases(prefix, work, child_environment, target, capture_selected)
            if ((capture_selected is None and not target_results)
                    or (capture_selected and capture_selected != {r["case"] for r in target_results})):
                parser.error("--cases must name existing capture cases")
            results.extend(target_results)
            def add_fault_case(case: str, *fault_args, **fault_kwargs) -> None:
                if selected is None or case in selected:
                    results.append(run_worker_fault_case(
                        prefix, work, child_environment, case, *fault_args, **fault_kwargs))

            if target == "wasm32" and args.expect == "fixed":
                message = "parentPort.on('message',({argv,max,env})=>{let ch;"
                add_fault_case(
                    "worker_exit", message,
                    "parentPort.on('message',()=>process.exit(0));" + message,
                    "io\nok 0 0 0 0 0\n")
                add_fault_case(
                    "worker_error", message,
                    "parentPort.on('message',()=>{throw new Error('injected worker error')});"
                    + message, "io\nok 0 0 0 0 0\n")
                fin = "rp.postMessage(r);if(Atomics.compareExchange(sig,0,PENDING,COMPLETE)===PENDING)Atomics.notify(sig,0);"
                add_fault_case(
                    "worker_idle_exit", fin,
                    fin + "process.exit(0);",
                    ("ok 0 0 0 0 0\nok 0 0 0 0 0\nok 0 0 0 0 0\n",
                     "ok 0 0 0 0 0\nio\nok 0 0 0 0 0\n"),
                    repeats=3)
                add_fault_case(
                    "worker_boot_error", "Atomics.compareExchange(sig,0,STARTING,READY);",
                    "throw new Error('injected bootstrap error');",
                    ("io\nok 0 0 0 0 0\n", "ok 0 0 0 0 0\nok 0 0 0 0 0\n"),
                    timeout=8.0)
                ready = "Atomics.compareExchange(sig,0,STARTING,READY);"
                add_fault_case(
                    "worker_repeated_start_exit", ready,
                    "process.exit(0);" + ready, "io\n", repeats=1, inject_count=2)
                add_fault_case(
                    "worker_constructor_error", None,
                    "", "io\nok 0 0 0 0 0\n", constructor_error=True)
                after_spawn = "const out=[],err=[];let ol=0n"
                child_ready = work / "worker_child_started"
                child_code = "import os,sys,time;open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(10)"
                wait_for_child = (
                    "const fs=require('node:fs'),deadline=Date.now()+1000;"
                    f"while(!fs.existsSync({json.dumps(str(child_ready))})&&Date.now()<deadline){{}}"
                    "process.exit(0);"
                )
                add_fault_case(
                    "worker_child_exit", after_spawn,
                    wait_for_child + after_spawn, "io\n",
                    [sys.executable, "-c", child_code, str(child_ready)],
                    repeats=1, ready_marker=child_ready)
                stream_error = "ch.stdout.on('data',d=>{ol+=BigInt(d.length);"
                add_fault_case(
                    "worker_stream_error", stream_error,
                    "ch.once('spawn',()=>setImmediate(()=>ch.stdout.emit('error',new Error('injected stream error'))));"
                    + stream_error, "io\n",
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    repeats=1)
    if args.json_out:
        hashes = {name: hashlib.sha256((std / name).read_bytes()).hexdigest()
                  for name in ("os.qq", "fs.qq")}
        metadata = dict(label=args.label, compiler=str(qq), std=str(std),
                        harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                        compiler_sha256=hashlib.sha256(qq.read_bytes()).hexdigest(),
                        std_sha256=hashes, stage0=args.stage0,
                        host=platform.platform(), machine=platform.machine(), results=results)
        args.json_out.write_text(json.dumps(metadata, indent=2) + "\n")
    controls = [r for r in results if not r["case"].startswith("live") and r["case"] != "no_tempdir"]
    live = [r for r in results if r["case"].startswith("live")]
    temp = [r for r in results if r["case"] == "no_tempdir"]
    if args.expect == "baseline":
        assert all(r["passed"] for r in controls), "baseline control failure"
        assert all(r["timed_out"] for r in live), "baseline did not reproduce delayed cap enforcement"
        assert all(r["stdout"] == "io\n" and r["code"] == 0 and not r["timed_out"]
                   and r["stderr"] == "" and r["child_markers"] == 0 for r in temp), "baseline tempfile setup mismatch"
        print(f"PASS baseline controls {len(controls)}, live-cap failures {len(live)}, tempfile failures {len(temp)}")
    else:
        assert all(r["passed"] for r in results), "capture verification failure"
        print(f"PASS bounded capture {len(results)} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
