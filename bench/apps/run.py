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
from pathlib import Path

import fixtures

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from agent_cost.compare_langs import tokenize_batch
from measure import ROOT, RUN_A64, require_tools, run

TASKS = {"reports": fixtures.reports, "stacks": fixtures.stacks,
         "terrain": fixtures.terrain, "links": fixtures.links}
LANGS = {"qq": "qq", "Rust": "rs", "Go": "go", "Python": "py"}


def build(src, tmp, qq, target, env):
    run([qq, "build", "-t", target, "--release", "-O3", src["qq"], "-o", tmp / "qq"],
        env=env)
    run(["rustc", "--edition=2024", "-O", src["Rust"], "-o", tmp / "rust"])
    run(["go", "build", "-o", tmp / "go", src["Go"]])
    return {"qq": [tmp / "qq"], "Rust": [tmp / "rust"], "Go": [tmp / "go"],
            "Python": [sys.executable, src["Python"]]}


def measure(commands, path, expected, runs):
    samples = {lang: [] for lang in commands}
    outputs = dict.fromkeys(commands, expected)
    order = list(commands)
    for i in range(runs + 1):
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
        order = order[1:] + order[:1]
    return samples, outputs


def sha(data):
    return hashlib.sha256(data).hexdigest()


def benchmark(names, runs, target):
    qq = os.environ.get("QQ_BIN", str(Path(ROOT) / ("bin/qq" if RUN_A64 else "target/release/qqc")))
    require_tools(qq, "rustc", "go")
    env = dict(os.environ, QQ_STD=str(Path(ROOT) / "std"))
    versions = {"qq": run([qq, "--version"], env=env).stdout.strip(), "Rust": run(["rustc", "-V"]).stdout.split(" (")[0],
                "Go": run(["go", "version"]).stdout.split()[2], "Python": platform.python_version()}
    if target == "native":
        versions["Clang"] = run(["clang", "--version"]).stdout.splitlines()[0]
    system = "macOS" if sys.platform == "darwin" else platform.system()
    report = {"platform": system + " " + platform.machine(), "target": target, "versions": versions, "tasks": {}}
    sources = {}
    for name in names:
        folder = (HERE.parent if name == "links" else HERE) / name
        sources[name] = {lang: folder / f"{name}.{ext}" for lang, ext in LANGS.items()}
    texts = {p.name: p.read_text(encoding="utf-8") for files in sources.values() for p in files.values()}
    tokens = tokenize_batch(texts)
    for name, paths in sources.items():
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            commands = build(paths, tmp, qq, target, env)
            path = tmp / name
            expected = TASKS[name](path)
            samples, outputs = measure(commands, path, expected, runs)
            rows = {}
            for lang, p in paths.items():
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
    parser.add_argument("--runs", type=int, default=12, help="measured runs per program after one warmup")
    parser.add_argument("--only", choices=TASKS)
    targets = ("aarch64", "native") if RUN_A64 else ("native",)
    parser.add_argument("--target", choices=targets, default=targets[0], help="qq backend to measure")
    parser.add_argument("--json", action="store_true", help="include raw nanoseconds and checksums")
    args = parser.parse_args()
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
        print("Language    Median ms   Lines   o200k_base")
        for lang, row in info["programs"].items():
            ms = statistics.median(row["ns"]) / 1e6
            print(f"{lang:<8} {ms:12.2f} {row['lines']:7} {row['o200k'] or '—':>12}")


if __name__ == "__main__":
    main()
