#!/usr/bin/env python3
"""Check qq-data, prepare seven clean builds, then measure byte-checked, interleaved runs."""
import argparse
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import fixtures
from build import PROGRAMS, ROOT, build, digest, qq_build, snapshot
from apps.flagship import order

MIN_BYTES = 500 * 1024**2
MAX_RSS_KIB = 64 * 1024
BLOCK = 2 * len(PROGRAMS)
LABELS = {"qq-direct": "qq (direct)", "qq-native": "qq (C11 + Clang)"}


def command(work, program, folder):
    return [work / "bin" / program, "keyed", *(folder / name for name in fixtures.INPUTS)]


def check(work, programs):
    cases = list(fixtures.controls(work / "controls"))
    for name in programs:
        for folder, expected in cases:
            cmd = command(work, name, folder)
            result = subprocess.run(cmd, capture_output=True, timeout=15)
            if expected is None:
                ok = result.returncode > 0 and not result.stdout
            else:
                ok = result.returncode == 0 and result.stdout == expected
            if not ok:
                raise ValueError(f"{name} failed {folder.name}: exit {result.returncode}, "
                                 f"stdout {result.stdout[:160]!r}, stderr {result.stderr[:160]!r}")
        cmd = command(work, name, cases[0][0])
        for bad in ([cmd[0], "fast", *cmd[2:]], cmd[:-1], [*cmd[:-1], work / "absent"]):
            result = subprocess.run(bad, capture_output=True, timeout=15)
            if result.returncode <= 0 or result.stdout:
                raise ValueError(f"{name} failed to reject {bad}")
    print(f"{len(cases) + 3} controls passed for each of {', '.join(programs)}", flush=True)
    return [folder.name for folder, _ in cases] + ["mode", "missing-argument", "missing-file"]


def inputs(work):
    return {name: dict(bytes=(work / name).stat().st_size, sha256=digest(work / name))
            for name in (*fixtures.INPUTS, "expected.out")}


def prepare(args, qq):
    work = args.directory.resolve()
    if not 1 <= args.rows <= 10_000_000 or not 1 <= args.services <= 65_536:
        raise ValueError("Expected 1..10000000 rows and 1..65536 services")
    work.mkdir(parents=True, exist_ok=True)
    if any(work.iterdir()):
        raise ValueError("Prepare requires an empty directory")
    info = build(work, qq, args.cdeps)
    info["controls"] = check(work, PROGRAMS)
    print(f"Generating and independently reading {args.rows:,} rows", flush=True)
    expected = fixtures.generate(work, args.rows, args.services, args.seed)
    (work / "expected.out").write_bytes(expected)
    data = json.loads(expected.split(b"\n", 1)[0])
    if data["rows"] != args.rows:
        raise ValueError("Unexpected row count")
    info["workload"] = dict(rows=args.rows, seed=args.seed, service_pool=args.services,
                            groups=len(data["services"]), invalid=data["invalid"], selected=data["selected"])
    info["inputs"] = inputs(work)
    info["stream_bytes"] = sum(info["inputs"][file]["bytes"] for file in fixtures.INPUTS[1:])
    (work / "prepared.json").write_text(json.dumps(info, indent=2) + "\n")
    print(f"{info['stream_bytes']:,} stream bytes, expected SHA-256 {info['inputs']['expected.out']['sha256']}")


def sample(work, cpu, name, expected):
    cmd = ["taskset", "-c", str(cpu), work / "sample", *command(work, name, work)]
    p = subprocess.run(cmd, capture_output=True, timeout=130)
    if p.returncode or p.stdout != expected:
        raise ValueError(f"{name} failed byte comparison or exited {p.returncode}: {p.stderr[:200]!r}")
    ns, kib, switches = map(int, p.stderr.split())
    if ns <= 0 or not 0 <= kib < MAX_RSS_KIB:
        raise ValueError(f"{name} exceeded the RSS limit or failed timing: {ns} ns, {kib} KiB")
    return dict(program=name, ns=ns, peak_kib=kib or None, involuntary_switches=switches)


def verify(work, info):
    if set(info["programs"]) != set(PROGRAMS):
        raise ValueError("Incomplete program set")
    if info["stream_bytes"] != sum(info["inputs"][f]["bytes"] for f in fixtures.INPUTS[1:]):
        raise ValueError("Incorrect stream size")
    direct = info["programs"]["qq-direct"]
    receipt = json.loads((work / "receipt.json").read_text())
    if receipt != info["receipt"] or not receipt["backend_verified"] or receipt["artifact_sha256"] != direct["sha256"]:
        raise ValueError("Direct receipt does not match the measured executable")
    if snapshot() != info["sources"] or inputs(work) != info["inputs"]:
        raise ValueError("Source, input or reference changed since prepare")
    if digest(work / "sample") != info["launcher_sha256"]:
        raise ValueError("Timing launcher changed since prepare")
    for name in PROGRAMS:
        if digest(work / "bin" / name) != info["programs"][name]["sha256"]:
            raise ValueError(f"Executable changed since prepare: {name}")


def host(cpu):
    cpuinfo = Path("/proc/cpuinfo").read_text().splitlines()
    model = next(s.split(":", 1)[1].strip() for s in cpuinfo if s.startswith("model name"))
    topo = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
    governor = topo.parent / "cpufreq/scaling_governor"
    return dict(model=model, kernel=platform.release(), arch=platform.machine(), cpu=cpu,
                governor=governor.read_text().strip() if governor.is_file() else None,
                siblings=(topo / "thread_siblings_list").read_text().strip(), gomaxprocs=1)


def measure(args):
    work = args.directory.resolve()
    if args.cpu not in os.sched_getaffinity(0):
        raise ValueError("Choose a CPU in the allowed affinity mask")
    if args.rounds < BLOCK or args.rounds % BLOCK:
        raise ValueError(f"Use complete blocks of {BLOCK} rounds")
    path = args.json or work / "results.json"
    if path.exists():
        raise ValueError(f"Refusing to overwrite {path}")
    info = json.loads((work / "prepared.json").read_text())
    verify(work, info)
    expected = (work / "expected.out").read_bytes()
    info["host"] = host(args.cpu)
    info["labels"] = LABELS
    info["started_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    info["warmup"] = [sample(work, args.cpu, name, expected) for name in PROGRAMS]
    rounds = []
    for i in range(args.rounds):
        rounds.append([sample(work, args.cpu, name, expected) for name in order(PROGRAMS, i)])
        print(f"Completed round {i + 1}/{args.rounds}", flush=True)
    verify(work, info)
    info["rounds"] = rounds
    full = info["stream_bytes"] >= MIN_BYTES
    if full and any(s["peak_kib"] is None for s in info["warmup"]):
        raise ValueError("Missing warmup RSS")
    result = {}
    for name in PROGRAMS:
        observations = [s for row in rounds for s in row if s["program"] == name]
        ms = [s["ns"] / 1e6 for s in observations]
        q1, median, q3 = statistics.quantiles(ms, n=4, method="inclusive")
        peaks = [s["peak_kib"] for s in observations]
        if full and None in peaks:
            raise ValueError(f"{name} missing peak RSS")
        result[name] = dict(median_ms=median, q1_ms=q1, q3_ms=q3, iqr_ms=q3-q1,
                            mib_s=info["stream_bytes"] * 1000 / (1024**2 * median),
                            peak_kib=max(peaks) if None not in peaks else None)
    info["summary"] = result
    info["full_size"] = full
    with path.open("x") as out:
        json.dump(info, out, indent=2)
        out.write("\n")
    print("Full workload" if full else "Small smoke run below 500 MiB")
    print("program           median_ms    IQR_ms     MiB/s   peak_KiB      bytes  build_s  prod_o200k")
    for name, row in result.items():
        exe = info["programs"][name]
        tokens = info["sizes"][exe["source"]]["prod_o200k"]
        print(f"{LABELS.get(name, name):17} {row['median_ms']:9.2f} {row['iqr_ms']:9.2f}"
              f" {row['mib_s']:9.2f} {row['peak_kib'] or 'n/a':>10}"
              f" {exe['bytes']:10} {exe['compile_ns']/1e9:8.3f} {tokens:11}")
    print("Each program has test_o200k = 0 for language-specific tests.")
    print(f"Shared fixture and oracle use {info['sizes']['shared_fixture_o200k']} o200k_base tokens")
    print(f"qq_pretty_prod_o200k = {info['sizes']['qq']['qq_pretty_prod_o200k']}")
    print(path)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    smoke = sub.add_parser("check", help="run both qq backends against shared controls")
    prep = sub.add_parser("prepare", help="build all programs and generate a reference result")
    for parser in (smoke, prep):
        parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    prep.add_argument("directory", type=Path)
    prep.add_argument("--cdeps", type=Path, help="pre-downloaded, digest-checked C sources")
    prep.add_argument("--rows", type=int, default=7_000_000)
    prep.add_argument("--services", type=int, default=4096)
    prep.add_argument("--seed", type=int, default=139)
    timing = sub.add_parser("measure", help="run and verify an existing preparation")
    timing.add_argument("directory", type=Path)
    timing.add_argument("--cpu", type=int, required=True)
    timing.add_argument("--rounds", type=int, default=BLOCK, help=f"Positive multiple of {BLOCK}")
    timing.add_argument("--json", type=Path, help="new output path, defaults to DIRECTORY/results.json")
    args = p.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        p.error("The pilot currently measures Linux x86-64")
    os.environ["GOMAXPROCS"] = "1"
    if args.command == "measure":
        measure(args)
    elif args.command == "prepare":
        prepare(args, args.qq.resolve())
    else:
        with tempfile.TemporaryDirectory() as tmp:
            programs, _, _ = qq_build(Path(tmp), args.qq.resolve())
            check(Path(tmp), programs)


if __name__ == "__main__":
    main()
