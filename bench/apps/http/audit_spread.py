"""Replay a completed spread pilot without importing its runner."""

import csv
import argparse
import gzip
from hashlib import sha256
import json
import math
from pathlib import Path
import random
import shutil

HERE = Path(__file__).resolve().parent

ARMS = ["qq", "hyper", "nethttp", "fasthttp", "c", "blood"]
CONNECTIONS = [64, 512, 4096]
WORKERS = [1, 2]
PERCENTILES = {"p50": 5000, "p99": 9900, "p99.9": 9990, "p99.99": 9999}
HEADER = ["request-start", "DNS", "DNS+dialup", "Response-delay", "request-duration", "bytes", "status"]


def fail(note):
    raise ValueError(note)


def require(test, note):
    if not test:
        fail(note)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def workload(round_index):
    return [(10 + (13 * i + 5 * round_index) % 54,
             10 + (17 * i + 37 * round_index + 7) % 54,
             100 + (13 * i + 47 * round_index) % 900)
            for i in range(54)]


def bodies(tasks):
    return b"".join(json.dumps({"account": a, "region": r, "units": u},
                              separators=(",", ":")).encode("ascii") + b"\n"
                    for a, r, u in tasks)


def schedule(names, rounds):
    rng = random.Random(20261224)
    cells = [(c, w) for c in CONNECTIONS for w in WORKERS]
    orders = {cell: rng.sample(names, len(names)) for cell in cells}
    for iteration in range(rounds):
        rng.shuffle(cells)
        for c, workers in cells:
            order = orders[(c, workers)]
            offset = iteration % len(order)
            for name in order[offset:] + order[:offset]:
                yield [iteration, c, workers, name]


def digit_sum(start, step, count):
    total = count
    power = 10
    final = start + count * step
    while power <= final:
        first = max(1, (power - start + step - 1) // step)
        total += max(0, count - first + 1)
        power *= 10
    return total


def expected_bytes(tasks, hits, requests):
    require(len(tasks) == len(hits) and sum(hits) == requests, "pair frequencies")
    total = 0
    for (account, region, units), count in zip(tasks, hits):
        require(count > 0, "empty pair")
        fixed = len(f'{{"account":{account},"region":{region},"account_units":0,"region_units":0}}') - 2
        total += count * fixed + digit_sum(23, units, count) + digit_sum(89, units, count)
    return total


def replay_csv(path, row, tasks):
    compressed = path.read_bytes()
    require(sha256(compressed).hexdigest() == row["raw_sha256"], (path, "gzip hash"))
    raw = gzip.decompress(compressed)
    require(sha256(raw).hexdigest() == row["csv_sha256"], (path, "CSV hash"))
    lines = list(csv.reader(raw.decode("ascii").splitlines()))
    require(len(lines) == row["requests"] + 1 and lines[0] == HEADER, (path, "CSV shape"))
    starts = []
    durations = []
    dials = []
    total = 0
    last_dial = 0.0
    last_first = 0.0
    end = 0.0
    start = math.inf
    for values in lines[1:]:
        require(len(values) == 7, (path, "CSV fields"))
        t, dns, dial, delay, elapsed = (float(values[i]) for i in range(5))
        size = int(values[5])
        require(0 <= t and 0 <= dns <= dial <= delay <= elapsed and elapsed > 0,
                (path, values))
        require(values[6] == "200" and size > 0, (path, "response"))
        require(math.isfinite(t + elapsed), (path, "finite timing"))
        starts.append(t)
        durations.append(elapsed)
        total += size
        start = min(start, t)
        end = max(end, t + elapsed)
        if dial:
            dials.append(dial)
            last_dial = max(last_dial, t + dial)
            last_first = max(last_first, t + elapsed)
    expected = expected_bytes(tasks, row["hits"], row["requests"])
    require(total == expected == row["response_bytes"], (path, "body bytes"))
    require(len(dials) == row["connections"], (path, "dials"))
    span = end - start
    require(row["span_s"] == span and row["rps"] == row["requests"] / span,
            (path, "span"))
    require(row["max_dial_ms"] == max(dials) * 1000, (path, "dial"))
    require(row["first_wave_ms"] == (last_first - start) * 1000, (path, "wave"))
    after = sum(t >= last_first for t in starts)
    require(row["after_first_wave"] == after, (path, "wave count"))
    require(row["startup_fraction"] == 1 - after / len(starts), (path, "startup fraction"))
    require(row["after_last_dial"] == sum(t >= last_dial for t in starts), (path, "dial count"))
    require(row["avg_inflight"] == math.fsum(durations) / span, (path, "in flight"))
    durations.sort()
    expected_quantiles = {key: durations[rank * row["requests"] // 10000] * 1e6
                          for key, rank in PERCENTILES.items()}
    require(row["latency_us"] == expected_quantiles, (path, "quantiles"))


def verify_qq_receipt(build, manifest):
    receipt_path = build / "qq.json"
    tool = manifest["tools"]["qq"]
    arm = manifest["arms"]["qq"]
    require(arm["label"] == "qq" and arm["build"][1:3] == ["build", "--release"], "qq command")
    require(digest(receipt_path) == arm["receipt_sha256"], "qq receipt hash")
    receipt = read(receipt_path)
    require(receipt["schema"] == 1 and "qq " + receipt["compiler"] == tool["version"], "qq version")
    require(receipt["source_sha256"] == tool["source_sha256"], "qq source hash")
    exe = build / "qq.unstripped"
    require(receipt["artifact_sha256"] == digest(exe) and receipt["artifact_bytes"] == exe.stat().st_size,
            "qq artifact")
    require(receipt["release"] is True and receipt["target"] == "native", "qq release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--oha", default="oha", help="the exact oha executable used for the run")
    args = parser.parse_args()
    build, out = args.build, args.out
    settings = read(out / "settings.json")
    manifest = read(build / "build.json")
    complete = read(out / "complete.json")
    require(settings["profile"] == "spread" and settings["rounds"] == 9, "settings")
    require(settings["connections"] == CONNECTIONS and settings["workers"] == WORKERS, "grid")
    require(settings["build"] == digest(build / "build.json"), "manifest hash")
    require(complete["settings"] == digest(out / "settings.json"), "settings seal")
    require(complete["controls"] == digest(out / "controls.json"), "control seal")
    require(complete["samples"] == digest(out / "samples.ndjson"), "sample seal")
    require(manifest["build_cpus"] == [28, 29], "build CPUs")
    names = list(manifest["arms"])
    require(names and set(names) <= set(ARMS), "servers")
    verify_qq_receipt(build, manifest)
    require(settings["hardware"]["server_cpus"] == [28, 29], "server CPUs")
    require(settings["hardware"]["load_cpus"] == [30, 31], "load CPUs")
    oha = Path(shutil.which(args.oha) or args.oha).absolute()
    require(oha.is_file() and settings["oha"]["sha256"] == digest(oha), "oha")
    for field in ("root_unsafe_blocks", "root_uses_mem", "ownership_errors", "possible_leaks"):
        require(manifest["tools"]["qq"]["safety"][field] == 0, field)
    require(manifest["tools"]["qq"]["safety"].get("root_extern", manifest["tools"]["qq"]["safety"].get("extern")) == 0,
            "root extern")
    for path, expected in manifest["harness"].items():
        require(digest(HERE / path) == expected, (path, "harness"))
    for name, arm in manifest["arms"].items():
        require(digest(build / name) == arm["binary_sha256"], (name, "binary"))
        for path, expected in arm["files"].items():
            require(digest(HERE / path) == expected, (name, path))
    controls = read(out / "controls.json")
    require(set(controls) == {f"{name}-{workers}" for name in names for workers in WORKERS}, "controls")
    require(len(set(controls.values())) == 1, "control values")
    payloads = [bodies(workload(i)) for i in range(settings["rounds"])]
    for index, payload in enumerate(payloads):
        path = out / f"bodies-{index:02d}.jsonl"
        require(path.read_bytes() == payload and sha256(payload).hexdigest() == settings["inputs"][index],
                (path, "input"))
    records = [json.loads(line) for line in (out / "samples.ndjson").read_text().splitlines()]
    jobs = list(schedule(names, settings["rounds"]))
    per_round = len(CONNECTIONS) * len(WORKERS) * len(names)
    require(len(records) == len(jobs) == complete["count"] == per_round * settings["rounds"], "sample count")
    require([row["id"] for row in records] == jobs, "schedule")
    for index, row in enumerate(records):
        iteration, connections, workers, name = jobs[index]
        require(row["binary_sha256"] == manifest["arms"][name]["binary_sha256"], (index, "binary"))
        require(row["input_sha256"] == settings["inputs"][iteration], (index, "input digest"))
        require(row["server_cpus"] == [28, 29][:workers] and row["load_cpus"] == [30, 31],
                (index, "CPU sets"))
        require(row["connections"] == connections and row["requests"] == settings["requests"],
                (index, "load"))
        replay_csv(out / f"{index:04d}.csv.gz", row, workload(iteration))
        if (index + 1) % per_round == 0:
            print(index + 1, "of", len(records), "independently replayed", flush=True)
    require({path.name for path in out.glob("*.csv.gz")} == {f"{i:04d}.csv.gz" for i in range(len(records))},
            "raw files")
    print("Verified", len(records), "rows and", len(records) * settings["requests"], "HTTP replies")


if __name__ == "__main__":
    main()
