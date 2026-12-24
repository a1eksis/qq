"""Verify and summarize a completed Linux qq-http run."""

import argparse
import json
from pathlib import Path
from statistics import median, quantiles

from build import digest
from check import require
from load import PERCENTILES
from run import read, schedule, seal, verify, verify_controls, verify_rows


def spread(values):
    available = [x for x in values if x is not None]
    if not available:
        return {"n": 0}
    q1, _, q3 = quantiles(available, n=4, method="inclusive") if len(available) > 1 else available * 3
    return dict(n=len(available), median=median(available), q1=q1, q3=q3, low=min(available), high=max(available))


def summarize(manifest, cfg, rows):
    for n in cfg["workers"]:
        for c in cfg["connections"]:
            for name, arm in manifest["arms"].items():
                selected = [row for row in rows if row["id"][1:] == [c, n, name]]
                require(len(selected) == cfg["rounds"], (n, c, name))
                result = dict(name=name, workers=n, connections=c, binary_sha256=arm["binary_sha256"])
                for k in ("rps", "peak_kib", "end_kib", "span_s", "max_dial_ms", "first_wave_ms", "after_first_wave",
                          "avg_inflight", "startup_fraction"):
                    result[k] = spread([row[k] for row in selected])
                for p in PERCENTILES:
                    result[p] = spread([row["latency_us"][p] for row in selected])
                yield result


def fmt(group, key, precision=0, scale=1):
    data = group[key]
    if not data["n"]:
        return "–"
    mid, lo, hi = [data[k] * scale for k in ("median", "q1", "q3")]
    if data["n"] == 1:
        return f"{mid:,.{precision}f}"
    return f"{mid:,.{precision}f} [{lo:,.{precision}f}–{hi:,.{precision}f}]"


def markdown(manifest, cfg, rows, results, control, sample_hash, note=""):
    hw = cfg["hardware"]
    arms = manifest["arms"]
    tools = manifest["tools"]
    labels = {name: row["label"] for name, row in arms.items()}
    count = cfg["rounds"]
    total = len(rows) * cfg["requests"]
    lines = []

    def line(s=""):
        lines.append(s)

    def table(names):
        line("| " + " | ".join(names) + " |")
        line("| " + " | ".join(["---"] + ["---:"] * (len(names) - 1)) + " |")

    def item(values):
        line("| " + " | ".join(map(str, values)) + " |")

    line("# qq-http " + ("smoke check" if cfg["smoke"] else "private pilot"))
    line()
    line(f'{total:,} HTTP/1.1 requests in {len(rows)} batches of {cfg["requests"]:,}, {count} interleaved rounds per configuration. The order rotates within each concurrency and worker group.')
    line()
    if cfg["profile"] == "hot":
        line("Every batch updates one account and one region. The pair and increment change each round. Both independent atomic counters are hot.")
    else:
        line("oha randomly chooses from the same 54 account and region pairs for every implementation in a round. Each pair has its own increment. Counter probes recover each observed frequency. The random draw sequence can differ across batches.")
    line()
    line(f'{hw["model"]}, Linux {hw["kernel"]}. Server workers use the first one through {len(hw["server_cpus"])} CPUs of {hw["server_cpus"]}. {cfg["oha"]["version"]} runs on {hw["load_cpus"]}. These are distinct physical cores. Worker counts specify the runtime budget. A runtime can also create helper threads.')
    line()
    if note:
        line(note)
        line()
    line("## Throughput and latency")
    line()
    line("Closed-loop batches include connection establishment. Throughput uses the span from the first request start to the last response completion. Each latency is the complete batch’s zero-based order statistic at floor(p × N), in microseconds. Cells show the median across batches and the inclusive 25th–75th percentiles in brackets.")
    line()
    table(["Server", "Workers", "C", "Requests/s"] + [p + " µs" for p in PERCENTILES])
    for row in results:
        item([labels[row["name"]], row["workers"], row["connections"], fmt(row, "rps")] +
             [fmt(row, p, 1) for p in PERCENTILES])
    line()
    line("## Connections and memory")
    line()
    line("The generator starts clients without a synchronized barrier. In flight is summed request duration divided by batch span. Startup counts requests that began before every connection had returned its first response. The last dial column gives the longest individual DNS plus connect duration.")
    line()
    missing = sum(r["peak_kib"] is None for r in rows)
    lower = sum(r["peak_kib"] is not None and r["end_kib"] is not None and r["peak_kib"] < r["end_kib"] for r in rows)
    line(f"A static C launcher isolates each server under wait4. Linux can undercount small resident sets. {missing} peak readings were zero and are excluded as unavailable. {lower} positive peaks fell below the final smaps_rollup snapshot. Each memory column reports KiB and the count of available batches. The snapshot is sampled after the state checks.")
    line()
    table(["Server", "Workers", "C", "In flight", "Startup %", "First replies ms", "Longest dial ms",
           "wait4 peak KiB (n)", "End RSS KiB (n)"])
    for row in results:
        item([labels[row["name"]], row["workers"], row["connections"], fmt(row, "avg_inflight", 1),
              fmt(row, "startup_fraction", 2, 100), fmt(row, "first_wave_ms", 2), fmt(row, "max_dial_ms", 2)] +
             [f'{fmt(row, k)} ({row[k]["n"]})' for k in ("peak_kib", "end_kib")])
    line()
    line("## Build and source")
    line()
    line("Build time is one observation with dependencies already available. The source token counts use o200k_base. The common test file is counted separately for every implementation. Executable sizes and hashes are measured after stripping.")
    line()
    table(["Server", "Build ms", "Bytes", "prod_o200k", "test_o200k", "qq_pretty_prod_o200k", "Binary SHA-256"])
    for row in arms.values():
        item([row["label"], f'{row["compile_ms"]:,.1f}', f'{row["stripped_bytes"]:,}', row["prod_o200k"],
              row["test_o200k"], row["qq_pretty_prod_o200k"] or "–", '`' + row["binary_sha256"] + '`'])
    line()
    for name, arm in arms.items():
        line(f'- {labels[name]} was built with `{" ".join(arm["build"])}`.')
        for path, sha in arm["files"].items():
            line(f'  - `{path}` has SHA-256 `{sha}`.')
    line()
    line(f'The source checkout is `{manifest["base_commit"]}`. The build manifest SHA-256 is `{cfg["build"]}`.')
    line()
    if "qq" in tools:
        qq, safety = tools["qq"], tools["qq"]["safety"]
        root = "root_extern" if "root_extern" in safety else "extern"
        line(f'qq receipt source SHA-256 is `{qq["source_sha256"]}`. The root reports {safety["root_unsafe_blocks"]} trust blocks and {safety["root_uses_mem"]} memory effects. The compiler reports `{root} = {safety[root]}` and {safety["reachable_trust_count"]} reachable trust sites including the standard library.')
        line()
        if qq.get("revision"):
            line(f'The recorded compiler revision is `{qq["revision"]}`.')
            line()
    for name, rec in {**tools, "oha": cfg["oha"]}.items():
        if "sha256" in rec:
            line(f'- {name} runs `{rec["version"]}`, SHA-256 `{rec["sha256"]}`.')
    for name, rec in tools.get("archives", {}).items():
        line(f'- `{name}.a` version {rec["version"]} has SHA-256 `{rec["sha256"]}`.')
    line()
    line(f'Control digest `{control}`. Sample log SHA-256 `{sample_hash}`.')
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--json", action="store_true", help="show per-condition statistics as JSON")
    parser.add_argument("--pause-file", type=Path)
    args = parser.parse_args()
    build, out = args.build, args.out
    cfg = read(out / "settings.json")
    require(cfg["build"] == digest(build / "build.json"), "build manifest changed")
    manifest = read(build / "build.json")
    verify(build, manifest)
    names = list(manifest["arms"])
    jobs = list(schedule(names, cfg["connections"], cfg["workers"], cfg["rounds"]))
    final = read(out / "complete.json")
    require(final == seal(out, len(jobs)), "completion record mismatch")
    controls = verify_controls(out, names, cfg["workers"])
    rows = verify_rows(out, cfg, manifest, jobs, full=True, pause=args.pause_file)
    require(final == seal(out, len(jobs)), "sample log changed during replay")
    results = list(summarize(manifest, cfg, rows))
    if args.json:
        print(json.dumps(results, sort_keys=True))
    else:
        print(markdown(manifest, cfg, rows, results, next(iter(controls.values())), final["samples"]), end="")


if __name__ == "__main__":
    main()
