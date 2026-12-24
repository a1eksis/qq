"""Time whole command-line programs. Validate every byte before accepting a sample."""
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import fixtures

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from agent_cost.compare_langs import tokenize_batch
from measure import ROOT, RUN_A64, require_tools, round_orders, run

TASKS = {"reports": fixtures.reports, "stacks": fixtures.stacks,
         "terrain": fixtures.terrain, "links": fixtures.links}
LANGS = {"qq": "qq", "Rust": "rs", "Go": "go", "Python": "py"}


def direct_target():
    if RUN_A64:
        return "aarch64"
    if sys.platform == "linux":
        return {"x86_64": "x86_64-linux", "aarch64": "aarch64-linux"}.get(platform.machine())


def build(src, tmp, qq, targets, env):
    commands = {}
    for lang, backend in targets.items():
        exe = tmp / ("qq-native" if backend == "native" else "qq")
        run([qq, "build", "-t", backend, "--release", "-O3", src["qq"], "-o", exe], env=env)
        commands[lang] = [exe]
    run(["rustc", "--edition=2024", "-O", src["Rust"], "-o", tmp / "rust"])
    run(["go", "build", "-o", tmp / "go", src["Go"]])
    return {**commands, "Rust": [tmp / "rust"], "Go": [tmp / "go"], "Python": [sys.executable, src["Python"]]}


def measure(commands, path, expected, runs):
    samples = {lang: [] for lang in commands}
    outputs = dict.fromkeys(commands, expected)
    for i, order in enumerate(round_orders(commands, runs, warmup=1)):
        for lang in order:
            cmd = [*commands[lang], path]
            start = time.perf_counter_ns()
            result = subprocess.run(cmd, check=False, capture_output=True, cwd=ROOT, timeout=60)
            ns = time.perf_counter_ns() - start
            if i == 0 and path.name == "links" and not result.returncode:
                # Object key order and escape spellings vary. Freeze each verified serialization.
                if json.loads(result.stdout) != json.loads(expected):
                    raise RuntimeError(f"Wrong links or form fields from {lang}")
                outputs[lang] = result.stdout
            if result.returncode or result.stdout != outputs[lang]:
                detail = result.stderr.decode(errors="replace").strip()
                raise RuntimeError(f"{path.name} / {lang} failed on run {i}. Exit {result.returncode}, "
                                   f"got {len(result.stdout)} bytes, expected {len(outputs[lang])}. {detail}")
            if i:
                samples[lang].append(ns)
    return samples, outputs


def sha(data):
    return hashlib.sha256(data).hexdigest()


def benchmark(names, runs, target):
    paired = target == "both"
    targets = {"qq (direct)": direct_target(), "qq (C11+Clang)": "native"} if paired else {"qq": target}
    binary = "bin/qq" if RUN_A64 or paired else "target/release/qqc"
    qq = os.environ.get("QQ_BIN", str(Path(ROOT) / binary))
    require_tools(qq, "rustc", "go")
    # The downloadable benchmark archive uses the caller’s SDK.
    std = Path(ROOT) / "std"
    env = dict(os.environ, QQ_STD=str(std)) if std.is_dir() else None
    versions = {"qq": run([qq, "--version"], env=env).stdout.strip(), "Rust": run(["rustc", "-V"]).stdout.split(" (")[0],
                "Go": run(["go", "version"]).stdout.split()[2], "Python": platform.python_version()}
    if "native" in targets.values():
        versions["Clang"] = run(["clang", "--version"]).stdout.splitlines()[0]
    system = "macOS" if sys.platform == "darwin" else platform.system()
    report = {"platform": system + " " + platform.machine(), "target": target, "versions": versions, "tasks": {}}
    if paired:
        cpu = platform.processor() or platform.machine()
        if RUN_A64:
            cpu = run(["sysctl", "-n", "machdep.cpu.brand_string"]).stdout.strip()
        elif Path("/proc/cpuinfo").is_file():
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                key, _, value = line.partition(":")
                if key.strip() == "model name":
                    cpu = value.strip()
                    break
        report.update(qq_targets=targets, cpu=cpu, os_version=platform.mac_ver()[0] if RUN_A64 else platform.release(),
                      date=datetime.now(timezone.utc).date().isoformat(), runs=runs, warmup=1)
        if hasattr(os, "sched_getaffinity"):
            report["cpu_affinity"] = sorted(os.sched_getaffinity(0))
    sources = {}
    for name in names:
        folder = (HERE.parent if name == "links" else HERE) / name
        sources[name] = {lang: folder / f"{name}.{ext}" for lang, ext in LANGS.items()}
    texts = {p.name: p.read_text(encoding="utf-8") for files in sources.values() for p in files.values()}
    tokens = tokenize_batch(texts)
    for name, paths in sources.items():
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            commands = build(paths, tmp, qq, targets, env)
            path = tmp / name
            expected = TASKS[name](path)
            samples, outputs = measure(commands, path, expected, runs)
            rows = {}
            for lang in commands:
                p = paths["qq" if lang in targets else lang]
                text = texts[p.name]
                rows[lang] = {"lines": len(text.splitlines()), "o200k": tokens[p.name]["o200k"] if tokens else None,
                              "sha256": sha(text.encode()), "ns": samples[lang]}
                if name == "links":
                    rows[lang].update(output_bytes=len(outputs[lang]), output_sha256=sha(outputs[lang]))
            report["tasks"][name] = {"input_bytes": path.stat().st_size, "input_sha256": sha(path.read_bytes()),
                                     "output_bytes": len(expected), "output_sha256": sha(expected), "programs": rows}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, help="measured runs after one warmup (10 for both, otherwise 12)")
    parser.add_argument("--only", choices=TASKS)
    targets = ("aarch64", "native") if RUN_A64 else ("native",)
    if direct_target():
        targets += ("both",)
    parser.add_argument("--target", choices=targets, default=targets[0], help="qq backend or both in one run")
    parser.add_argument("--json", action="store_true", help="include raw nanoseconds and checksums")
    args = parser.parse_args()
    if args.runs is None:
        args.runs = 10 if args.target == "both" else 12
    if args.runs < 1:
        parser.error("--runs must be positive")
    data = benchmark([args.only] if args.only else TASKS, args.runs, args.target)
    if args.json:
        print(json.dumps(data, indent=2))
        return
    print(data["platform"], data["target"], data["versions"])
    print(f"Median of {args.runs} runs after one warmup. Startup, input and output included.")
    for task, info in data["tasks"].items():
        print(f"\n{task} · {info['input_bytes']:,} bytes in · {info['output_bytes']:,} reference bytes verified")
        print("Program           Median ms   Lines   o200k_base")
        for lang, row in info["programs"].items():
            ms = statistics.median(row["ns"]) / 1e6
            if lang == "qq":
                lang = "qq (C11+Clang)" if args.target == "native" else "qq (direct)"
            print(f"{lang:<15} {ms:11.2f} {row['lines']:7} {row['o200k'] or '—':>12}")


if __name__ == "__main__":
    main()
