"""Run an interleaved Linux loopback pilot against a pinned set of binaries."""

import argparse
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import random
import resource
import shutil
import sys

from build import digest, fingerprints, tool
from check import bodies, require, response_bytes, workload
from load import metrics, sample, validate


def physical(cpu):
    topology = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
    return (topology / "thread_siblings_list").read_text().strip()


def hardware(server, client):
    cpus = server + client
    require(len(set(cpus)) == len(cpus) and set(cpus) <= os.sched_getaffinity(0), ("CPU affinity", cpus))
    groups = [physical(cpu) for cpu in cpus]
    require(len(groups) == len(set(groups)), ("shared physical core", groups))
    model = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                  if s.startswith("model name")), platform.machine())
    return dict(model=model, kernel=platform.release(), server_cpus=server, load_cpus=client, siblings=groups,
                somaxconn=int(Path("/proc/sys/net/core/somaxconn").read_text()))


def verify(build, manifest):
    require(manifest["harness"] == fingerprints(manifest["harness"]), "harness changed after build")
    require(digest(build / "measure") == manifest["launcher_sha256"], "launcher changed after build")
    for name, row in manifest["arms"].items():
        if "receipt_sha256" in row:
            require(digest((build / name).with_suffix(".json")) == row["receipt_sha256"], "receipt changed")
            receipt = read(build / (name + ".json"))
            require(receipt["source_sha256"] == manifest["tools"]["qq"]["source_sha256"], name)
            require(receipt["artifact_sha256"] == digest(build / (name + ".unstripped")), name)
        require(row["files"] == fingerprints(row["files"]), f"{name} source changed after build")
        require(digest(build / name) == row["binary_sha256"], f"{name} executable changed after build")


def schedule(names, connections, workers, rounds):
    """Rotate each implementation through each starting position before repeating."""
    rng = random.Random(20261224)
    cells = [(c, w) for c in connections for w in workers]
    orders = {cell: rng.sample(names, len(names)) for cell in cells}
    for i in range(rounds):
        rng.shuffle(cells)
        for cell in cells:
            order = orders[cell]
            offset = i % len(order)
            for name in order[offset:] + order[:offset]:
                yield (i, *cell, name)


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, sort_keys=True) + "\n")
    temp.replace(path)


def checkpoint(pause):
    if pause and pause.exists():
        sys.exit(75)


def seal(out, count):
    return dict(count=count, samples=digest(out / "samples.ndjson"), controls=digest(out / "controls.json"),
                settings=digest(out / "settings.json"))


def inputs(out, r):
    return out / f"bodies-{r:02d}.jsonl"


def raw_file(out, index):
    return out / f"{index:04d}.csv.gz"


def recorded(out):
    log = out / "samples.ndjson"
    if not log.is_file():
        return []
    lines = log.read_bytes()
    require(not lines or lines.endswith(b"\n"), "incomplete sample log")
    return [json.loads(s) for s in lines.splitlines()]


def verify_rows(out, cfg, manifest, jobs, *, full, pause=None):
    records = recorded(out)
    require([tuple(row["id"]) for row in records] == jobs[:len(records)], "sample sequence changed")
    if full:
        require(len(jobs) == len(records), "incomplete run")
        require(set(out.glob("*.csv.gz")) == {raw_file(out, i) for i in range(len(jobs))}, "CSV set")
    hw = cfg["hardware"]
    for r, expected in enumerate(cfg["inputs"]):
        data = inputs(out, r).read_bytes()
        require(sha256(data).hexdigest() == expected and bodies(workload(cfg["profile"], r)) == data, "input changed")
    previous = None
    for index, row in enumerate(records):
        checkpoint(pause)
        r, c, n, name = jobs[index]
        started = datetime.fromisoformat(row["started"])
        require(started.tzinfo == timezone.utc and (not previous or started > previous), (index, "timestamp"))
        previous = started
        require(row["binary_sha256"] == manifest["arms"][name]["binary_sha256"], (index, "binary changed"))
        require(row["input_sha256"] == cfg["inputs"][r], (index, "input digest"))
        require(row["server_cpus"] == hw["server_cpus"][:n] and row["load_cpus"] == hw["load_cpus"], "CPU sets")
        require(row["requests"] == cfg["requests"] and row["connections"] == c, (index, "load settings"))
        for tag in ("peak_kib", "end_kib"):
            require(row[tag] is None or (type(row[tag]) is int and row[tag] > 0), (index, tag))
        expected = response_bytes(workload(cfg["profile"], r), row["hits"], cfg["requests"])
        data = raw_file(out, index).read_bytes()
        require(sha256(data).hexdigest() == row["raw_sha256"], (index, "raw CSV changed"))
        if full:
            calculated = metrics(gzip.decompress(data), c, cfg["requests"], expected)
            for k, v in calculated.items():
                require(row[k] == v, (index, k, row[k], v))
    return records


def verify_controls(out, names, workers):
    data = read(out / "controls.json")
    require(set(data) == {f"{name}-{n}" for name in names for n in workers}, "incomplete controls")
    require(len(set(data.values())) == 1, ("response mismatch", data))
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--oha", default="oha")
    parser.add_argument("--server-cpus", type=int, nargs="+", required=True)
    parser.add_argument("--load-cpus", type=int, nargs="+", required=True)
    parser.add_argument("--profile", choices=["hot", "spread"], default="spread")
    parser.add_argument("--requests", type=int, default=100_000)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--smoke", action="store_true", help="one short validation round")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--pause-file", type=Path, help="yield between samples if this file is present")
    args = parser.parse_args()
    out, build = args.out.resolve(), args.build.resolve()
    connections = (64, 512, 4096)
    workers = range(1, len(args.server_cpus) + 1)
    if args.smoke:
        args.rounds, args.requests = 1, 12_000
    else:
        require(args.rounds >= 9 and args.requests >= 100_000, "use --smoke for a shorter run")
    require(resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= max(connections) + 128, "raise the open file limit")
    oha = Path(shutil.which(args.oha) or args.oha).absolute()
    manifest = read(build / "build.json")
    verify(build, manifest)
    names = list(manifest["arms"])
    payloads = [bodies(workload(args.profile, i)) for i in range(args.rounds)]
    settings = dict(hardware=hardware(args.server_cpus, args.load_cpus), build=digest(build / "build.json"),
                    oha=tool(oha), rounds=args.rounds, requests=args.requests, connections=list(connections),
                    workers=list(workers), smoke=args.smoke, profile=args.profile,
                    inputs=[sha256(data).hexdigest() for data in payloads])
    if args.resume:
        require(read(out / "settings.json") == settings, "run configuration changed")
        require(not (out / "complete.json").exists(), "run already complete")
    else:
        out.mkdir(parents=True)
        save(out / "settings.json", settings)
        for i, data in enumerate(payloads):
            inputs(out, i).write_bytes(data)
    jobs = list(schedule(names, connections, workers, args.rounds))
    done = verify_rows(out, settings, manifest, jobs, full=False, pause=args.pause_file)
    measure = build / "measure"
    controls = {}
    for n in workers:
        for name in names:
            checkpoint(args.pause_file)
            controls[f"{name}-{n}"] = validate(measure, build / name, args.server_cpus[:n])
    require(len(set(controls.values())) == 1, ("response mismatch", controls))
    if done or (out / "controls.json").exists():
        require(verify_controls(out, names, workers) == controls, "control responses changed")
    else:
        save(out / "controls.json", controls)
    print(f"Verified {len(controls)} controls and {len(done)} prior samples out of {len(jobs)}.", flush=True)
    with (out / "samples.ndjson").open("a") as stream:
        for index, job in enumerate(jobs[len(done):], len(done)):
            checkpoint(args.pause_file)
            r, c, n, name = job
            binary = digest(build / name)
            require(binary == manifest["arms"][name]["binary_sha256"], name)
            require(digest(inputs(out, r)) == settings["inputs"][r], "load inputs changed")
            start = datetime.now(timezone.utc).isoformat()
            row = sample(measure, build / name, args.server_cpus[:n], oha, args.load_cpus,
                         workload(args.profile, r), inputs(out, r), c, args.requests, raw_file(out, index))
            row.update(id=job, started=start, binary_sha256=binary, input_sha256=settings["inputs"][r])
            stream.write(json.dumps(row) + "\n")
            stream.flush()
            print(index+1, job, f'{row["rps"]:.0f} req/s', flush=True)
    print("Replaying every CSV before finalization", flush=True)
    final = seal(out, len(jobs))
    verify_rows(out, settings, manifest, jobs, full=True, pause=args.pause_file)
    verify(build, manifest)
    require(digest(oha) == settings["oha"]["sha256"], "load generator changed during run")
    require(settings["build"] == digest(build / "build.json"), "build manifest changed during run")
    require(read(out / "settings.json") == settings and read(out / "controls.json") == controls, "run inputs changed")
    require(seal(out, len(jobs)) == final, "sample log changed during replay")
    save(out / "complete.json", final)


if __name__ == "__main__":
    main()
