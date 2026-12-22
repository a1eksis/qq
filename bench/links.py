"""Compare static HTML extraction and an HTTP/1.1 round trip in four languages."""
import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if __package__:
    from .measure import ROOT, RUN_A64, bench_group, fmt_rss, host, peak_rss, require_tools, round_orders, run
else:
    from measure import ROOT, RUN_A64, bench_group, fmt_rss, host, peak_rss, require_tools, round_orders, run

SRC = Path(ROOT) / "bench" / "links"
PAGE = SRC / "fixture.html"
PARSES = 3000
REQUESTS = 50


def build(tmp):
    qq = os.environ.get("QQ_BIN", os.path.join(ROOT, "bin/qq" if RUN_A64 else "target/release/qqc"))
    require_tools(qq, "go", "rustc")
    target = "aarch64" if RUN_A64 else "native"
    run([qq, "build", "-t", target, "--release", "-O3", SRC / "links.qq", "-o", tmp / "qq"],
        env=dict(os.environ, QQ_STD=os.path.join(ROOT, "std")))
    run(["rustc", "--edition=2021", "-O", SRC / "links.rs", "-o", tmp / "rust"])
    run(["go", "build", "-o", tmp / "go", SRC / "links.go"])
    print(host())
    print(f"{run([qq, '--version']).stdout.strip()} ({target}), "
          f"{run(['rustc', '-V']).stdout.split(' (')[0]}, "
          f"{run(['go', 'version']).stdout.split()[2]}, Python {sys.version.split()[0]}")
    return {"QQ": [tmp / "qq"], "Rust": [tmp / "rust"], "Go": [tmp / "go"],
            "Python": [sys.executable, SRC / "links.py"]}


def check(cmd, expected):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if p.returncode:
        raise RuntimeError(f"{cmd} exited with {p.returncode}\n{p.stderr}")
    actual = json.loads(p.stdout)
    if actual != expected:
        raise RuntimeError(f"Wrong output from {cmd}\nExpected {expected}\nGot {actual}")
    return p.stderr


def live(apps, tmp):
    page = tmp / "example.html"
    start = time.perf_counter()
    run(["curl", "-q", "-fsSLg", "--proto", "=https", "--max-time", "15",
         "--max-filesize", "4194304", "-o", page, "https://example.com/"])
    ms = (time.perf_counter() - start) * 1000
    expected = json.loads(run([*apps["Python"], page]).stdout)
    for cmd in apps.values():
        check([*cmd, "--loopback", page], expected)
    print(f"One shared example.com download in {ms:.1f} ms, {page.stat().st_size} bytes")
    print(json.dumps(expected, ensure_ascii=False))


def measure(apps, runs):
    expected = json.loads(PAGE.with_suffix(".json").read_text(encoding="utf-8"))
    for cmd in apps.values():
        check([*cmd, PAGE], expected)
        check([*cmd, "--loopback", PAGE], expected)
    print(f"All outputs match for {PAGE.stat().st_size} bytes, "
          f"{len(expected['links'])} links and {len(expected['fields'])} fields")
    print(f"Median over {runs} measured batches after one warmup, "
          f"{PARSES} extractions or {REQUESTS} separate HTTP connections per batch.", flush=True)
    timings = {name: ([], []) for name in apps}
    for sample, order in enumerate(round_orders(apps, runs, warmup=1)):
        for name in order:
            for times, flags, count in zip(timings[name], [[], ["--loopback"]], [PARSES, REQUESTS]):
                ns = int(check([*apps[name], *flags, PAGE, str(count)], expected))
                if sample:
                    times.append(ns / count / 1000)
    files = bench_group({name: [*cmd, PAGE] for name, cmd in apps.items()}, runs=runs, warmup=1)
    print("App       Parse+JSON   HTTP+parse+JSON   HTTP min–max (µs)   Requests/s   File CLI   HTTP peak RSS")
    for name, cmd in apps.items():
        parse, http = map(statistics.median, timings[name])
        samples = timings[name][1]
        spread = f"{min(samples):.1f}–{max(samples):.1f}"
        cli, _, result = files[name]
        if json.loads(result.stdout) != expected:
            raise RuntimeError(f"Wrong file output from {name}")
        rss = peak_rss([*cmd, "--loopback", PAGE])
        print(f"{name:<8} {parse:8.2f} µs {http:13.2f} µs {spread:>18} {1e6/http:12,.0f} "
              f"{cli:8.2f} ms {fmt_rss(rss):>12}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--live", action="store_true", help="also check one shared example.com download")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        apps = build(tmp)
        measure(apps, args.runs)
        if args.live:
            live(apps, tmp)


if __name__ == "__main__":
    main()
