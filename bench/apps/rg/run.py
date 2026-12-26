#!/usr/bin/env python3
"""Build, check and time the parallel Linux source search pilot."""
import argparse
import json
import os
import platform
import statistics
import subprocess
import tempfile
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from build import HERE, ROOT, SOURCES, build, build_qq, digest, snapshot
from apps.flagship import order, verify_receipts
import checks
import fixtures

TIERS = {"byte": checks.BYTE, "repo": checks.REPO}
CACHES = ("warm", "cold")
# Seven rotations and their reversals also balance the two repository programs.
BLOCK = 2 * len(checks.BYTE)


def executables(work, info):
    return {name: work / "bin" / name for name in info}


def prepare(args):
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    if any(work.iterdir()):
        raise ValueError("Use an empty work directory")
    info = build(work, args.qq.resolve(), args.pcre2_header)
    info["checks"] = checks.check(work / "controls", executables(work, info["programs"]))
    print("Projecting Linux 6.12 and computing the independent Python results", flush=True)
    fixtures.extract(work, args.archive)
    info["corpus"] = fixtures.reference(work)
    info["coverage"] = checks.check_coverage(work, executables(work, info["programs"]), TIERS)
    (work / "prepared.json").write_text(json.dumps(info, indent=2) + "\n")
    for mode, stats in info["corpus"]["tiers"].items():
        print(f"{mode} searches {stats['files']:,} files and {stats['bytes']:,} bytes")


def read_prepared(path):
    data = path.read_bytes()
    return json.loads(data), sha256(data).hexdigest()


def verify(work, info):
    if set(info["programs"]) != set(checks.BYTE):
        raise ValueError("Incomplete program set")
    verify_receipts(work, info, HERE / SOURCES["qq"][0])
    if snapshot() != info["sources"] or digest(work / "sample") != info["launcher_sha256"]:
        raise ValueError("Source or timing launcher changed")
    if digest(Path(info["pcre2"]["path"])) != info["pcre2"]["sha256"]:
        raise ValueError("PCRE2 library changed")
    for name, exe in executables(work, info["programs"]).items():
        if digest(exe) != info["programs"][name]["sha256"]:
            raise ValueError(f"Executable changed for {name}")
    if fixtures.fingerprint(work / "linux") != info["corpus"]["tree_sha256"]:
        raise ValueError("The prepared corpus changed")
    if info["corpus"]["queries"] != {k: list(v) for k, v in fixtures.QUERIES.items()}:
        raise ValueError("Search queries changed")
    for mode, programs in TIERS.items():
        data = info["corpus"]["tiers"][mode]
        coverage = info.get("coverage", {}).get(mode, {})
        workers = coverage.get("workers")
        if (set(data["results"]) != set(fixtures.REFERENCE_CASES)
                or coverage.get("programs") != list(programs)
                or type(workers) is not int or not 1 <= workers <= 4):
            raise ValueError(f"Incomplete full-tree coverage check for {mode}")
        for k, result in data["results"].items():
            if digest(work / f"{mode}-{k}.out") != result["sha256"]:
                raise ValueError(f"Reference changed for {mode} {k}")


def host(cpus, work):
    cpuinfo = Path("/proc/cpuinfo").read_text().splitlines()
    model = next(s.split(":", 1)[1].strip() for s in cpuinfo if s.startswith("model name"))
    siblings = [Path(f"/sys/devices/system/cpu/cpu{i}/topology/thread_siblings_list").read_text().strip()
                for i in cpus]
    policy = [Path(f"/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_governor") for i in cpus]
    governor = [path.read_text().strip() if path.is_file() else None for path in policy]
    volume = subprocess.check_output(["findmnt", "-n", "-o", "SOURCE,FSTYPE", "-T", work], text=True)
    return dict(cpus=cpus, model=model, governor=governor, volume=volume.strip(), kernel=platform.release(), machine=platform.machine(),
                siblings=siblings, pagesize=os.sysconf("SC_PAGE_SIZE"))


def pcre2_runtime(work):
    """Resolve the dynamic dependency from the same directory as the samples."""
    cwd = work / "linux"
    prefix = "libpcre2-8.so.0 => "
    libraries = {}
    for name in ("c", "zig"):
        exe = work / "bin" / name
        lines = subprocess.check_output(["ldd", exe], cwd=cwd, text=True,
                                        env=dict(os.environ, LC_ALL="C"), timeout=15).splitlines()
        paths = [line.strip()[len(prefix):].rpartition(" (0x")[0]
                 for line in lines if line.strip().startswith(prefix)]
        if len(paths) != 1 or not paths[0]:
            raise ValueError(f"Cannot resolve the runtime PCRE2 library for {name}")
        path = (cwd / paths[0]).resolve(strict=True)
        libraries[name] = dict(path=str(path), sha256=digest(path))
    return libraries


def sample(work, name, mode, query, cache, cpus, expected, file_count):
    exe = work / "bin" / name
    command = checks.command(exe, name, len(cpus), mode, fixtures.QUERIES[query])
    args = ["taskset", "-c", ",".join(map(str, cpus)), work / "sample", cache, *command]
    p = subprocess.run(args, cwd=work / "linux", capture_output=True, timeout=240)
    if p.returncode:
        raise ValueError(f"{name} exit {p.returncode} in {cache} {mode}/{query}, {p.stderr[:240]!r}")
    checks.compare(p.stdout, expected, f"{cache} {mode}/{query} {name}")
    ns, kib, switches, blocks, files, pages, resident = map(int, p.stderr.split())
    if files != file_count:
        raise ValueError("Unexpected corpus size")
    data = dict(name=name, ns=ns, peak_kib=kib or None, involuntary_switches=switches,
                input_blocks=blocks, resident=resident, pages=pages)
    validate_sample(data, cache)
    return data


def validate_sample(data, cache):
    resident, pages = data["resident"], data["pages"]
    if data["ns"] <= 0 or pages <= 0 or not 0 <= resident <= pages:
        raise ValueError("Invalid timing or page counts")
    if (resident if cache == "cold" else pages - resident) > pages // 100:
        raise ValueError(f"Failed to establish {cache} page-cache state, {resident}/{pages} resident")


def record(work, info, cohort, mode, query, cache, rounds, batch):
    programs = TIERS[mode]
    expected = (work / f"{mode}-{query}.out").read_bytes()
    files = info["corpus"]["tiers"]["byte"]["files"] + len(fixtures.RULES)
    dest = work / "runs" / f"{mode}-{query}-{cache}.jsonl"
    done = read_rounds(dest, cohort, programs)
    stop = min(rounds, len(done) + batch)
    pending = []
    for i in range(len(done), stop):
        names = order(programs, i)
        stamp = datetime.now(timezone.utc).isoformat()
        data = [sample(work, name, mode, query, cache, cohort["host"]["cpus"], expected, files)
                for name in names]
        row = dict(cohort=cohort, index=i, start=stamp, mode=mode, query=query, cache=cache, samples=data)
        pending.append(row)
        print(f"{mode} {query} {cache} {i + 1}/{rounds}", flush=True)
    return dest, done, pending


def read_rounds(path, cohort, programs):
    rows = []
    if path.exists():
        for index, line in enumerate(path.read_text().splitlines()):
            row = json.loads(line)
            names = [s["name"] for s in row["samples"]]
            case = f"{row['mode']}-{row['query']}-{row['cache']}"
            if (case != path.stem or row["index"] != index or row["cohort"] != cohort or
                    names != order(programs, index)):
                raise ValueError(f"Inconsistent measurement at {path} round {index}")
            for entry in row["samples"]:
                validate_sample(entry, row["cache"])
            rows.append(row)
    return rows


def measure(args):
    work = args.work.resolve()
    cpus = list(map(int, args.cpus.split(",")))
    if not 1 <= len(cpus) <= 64 or len(set(cpus)) != len(cpus) or not set(cpus) <= os.sched_getaffinity(0):
        raise ValueError("Choose 1 to 64 distinct CPUs in the process affinity mask")
    # Keep the output reader in the same CPU budget as the timed process.
    os.sched_setaffinity(0, cpus)
    if args.blocks < 1 or args.batch <= 0:
        raise ValueError("Use positive block and batch counts")
    prepared = work / "prepared.json"
    info, prepared_sha256 = read_prepared(prepared)
    rounds = dict.fromkeys(TIERS, args.blocks * BLOCK)
    cohort = dict(host=host(cpus, work), prepared_sha256=prepared_sha256, rounds=rounds)
    verify(work, info)
    cohort["pcre2_runtime"] = pcre2_runtime(work)
    os.environ.update(GOMAXPROCS=str(len(cpus)), BLOOD_THREADS=str(len(cpus)))
    (work / "runs").mkdir(exist_ok=True)
    for path in (work / "runs").glob("*.jsonl"):
        read_rounds(path, cohort, TIERS[path.name.split("-", 1)[0]])
    records = []
    for mode in [args.tier] if args.tier else TIERS:
        for query in [args.query] if args.query else fixtures.QUERIES:
            for cache in [args.cache] if args.cache else CACHES:
                records.append(record(work, info, cohort, mode, query, cache, rounds[mode], args.batch))
    verify(work, info)
    if digest(prepared) != cohort["prepared_sha256"]:
        raise ValueError("Prepared manifest changed during measurement")
    if pcre2_runtime(work) != cohort["pcre2_runtime"]:
        raise ValueError("Runtime PCRE2 libraries changed during measurement")
    for dest, done, pending in records:
        if not pending:
            continue
        with tempfile.NamedTemporaryFile("w", dir=dest.parent, delete=False) as f:
            for row in done + pending:
                f.write(json.dumps(row) + "\n")
        os.replace(f.name, dest)


def report(args):
    work = args.work.resolve()
    prepared = work / "prepared.json"
    info, prepared_sha256 = read_prepared(prepared)
    verify(work, info)
    first = work / "runs/byte-literal-warm.jsonl"
    if not first.is_file():
        raise ValueError("Run the byte literal warm case before reporting")
    cohort = json.loads(first.read_text().splitlines()[0])["cohort"]
    rounds = cohort["rounds"]["byte"]
    if (cohort["prepared_sha256"] != prepared_sha256 or rounds < BLOCK or rounds % BLOCK
            or cohort["rounds"] != dict.fromkeys(TIERS, rounds)):
        raise ValueError("Incompatible measurements")
    if cohort.get("pcre2_runtime") != pcre2_runtime(work):
        raise ValueError("Runtime PCRE2 libraries differ from the measurement cohort")
    results = []
    for mode, programs in TIERS.items():
        for k in fixtures.QUERIES:
            for cache in CACHES:
                path = work / f"runs/{mode}-{k}-{cache}.jsonl"
                rows = read_rounds(path, cohort, programs)
                if len(rows) != cohort["rounds"][mode]:
                    raise ValueError(f"Expected {cohort['rounds'][mode]} complete rounds in {path}")
                for name in programs:
                    data = [s for r in rows for s in r["samples"] if s["name"] == name]
                    times = [s["ns"] / 1e6 for s in data]
                    q1, median, q3 = statistics.quantiles(times, n=4, method="inclusive")
                    rss = [s["peak_kib"] for s in data if s["peak_kib"]]
                    peak = max(rss, default=None)
                    fractions = [s["resident"] / s["pages"] for s in data]
                    results.append(dict(tier=mode, query=k, cache=cache, name=name,
                                        median_ms=median, iqr_ms=q3 - q1, peak_kib=peak, rss_samples=len(rss),
                                        min_resident=min(fractions), max_resident=max(fractions)))
                    print(f"{mode:4} {k:7} {cache} {name:10} {median:9.2f} ms  "
                          f"IQR {q3-q1:7.2f}  KiB {peak} ({len(rss)}/{len(data)})")
    out = dict(cohort=cohort, results=results)
    (work / "summary.json").write_text(json.dumps(out, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    for action in ("check", "prepare", "measure", "report"):
        p = subs.add_parser(action)
        if action != "check":
            p.add_argument("work", type=Path)
        if action in ("check", "prepare"):
            p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
        if action == "prepare":
            p.add_argument("--archive", type=Path)
            p.add_argument("--pcre2-header", type=Path, default=Path("/usr/include/pcre2.h"))
        if action == "measure":
            p.add_argument("--cpus", required=True, help="Comma-separated Linux CPU numbers")
            p.add_argument("--tier", choices=TIERS)
            p.add_argument("--query", choices=fixtures.QUERIES)
            p.add_argument("--cache", choices=CACHES)
            p.add_argument("--blocks", type=int, default=1, help=f"{BLOCK} rounds per tier in each block")
            p.add_argument("--batch", type=int, default=1000, help="Maximum new rounds per selected case")
    args = parser.parse_args()
    if args.action == "check":
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            programs, _, _ = build_qq(work, args.qq.resolve(), HERE / "search.qq")
            checks.check(work / "controls", executables(work, programs))
    else:
        {"prepare": prepare, "measure": measure, "report": report}[args.action](args)


if __name__ == "__main__":
    main()
