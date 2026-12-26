#!/usr/bin/env python3
"""Build, check and measure the streaming qq-hash flagship workload."""
import argparse
import hashlib
import json
import os
import platform
import random
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import hash_report
from pathlib import Path
from fixtures import check_worker_count

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
BIN_NAMES = ("qq", "c", "go", "rust", "zig-fast", "zig-safe", "blood")
MODES = ("--no-fsync", "--durable")
TREATMENTS = tuple((name, mode) for name in BIN_NAMES for mode in MODES)
BLOCK = len(TREATMENTS)
SCHEDULE = f"Williams-{BLOCK}"
VARIANTS = ("small", "large", "edge")
tree_fingerprint = hash_report.tree_fingerprint


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def source_snapshot():
    names = ("hash.qq", "hash.c", "hash.go", "rust/hash.rs", "rust/Cargo.toml", "rust/Cargo.lock", "hash.zig", "hash.blood",
             "package.blood", "fixtures.py", "run.py", "hash_report.py", "timer.c", "README.md")
    paths = [HERE / name for name in names] + sorted((REPO / "std").rglob("*.qq"))
    return {str(path.relative_to(REPO)): digest(path) for path in paths}


def source_tokens(qq):
    for directory in (None, os.environ.get("QQ_TIKTOKEN_PATH")):
        if directory:
            root = Path(directory)
            if root.name == "tiktoken" and not (root / "tiktoken").is_dir():
                root = root.parent
            sys.path.insert(0, str(root))
        try:
            import tiktoken
            if hasattr(tiktoken, "get_encoding"):
                break
        except ImportError:
            pass
        sys.modules.pop("tiktoken", None)
    else:
        raise RuntimeError("install tiktoken or set QQ_TIKTOKEN_PATH for o200k_base counts")
    encoding = tiktoken.get_encoding("o200k_base")
    files = {"qq": (HERE / "hash.qq",),
             "c": (HERE / "hash.c",), "go": (HERE / "hash.go",),
             "rust": (HERE / "rust/hash.rs",), "zig-fast": (HERE / "hash.zig",),
             "zig-safe": (HERE / "hash.zig",), "blood": (HERE / "hash.blood",)}
    counts = {name: sum(len(encoding.encode(path.read_text())) for path in paths)
              for name, paths in files.items()}
    pretty = execute([qq, "fmt", "--pretty", HERE / "hash.qq"])
    return {"prod_o200k": counts,
            "qq_pretty_prod_o200k": len(encoding.encode(pretty)),
            "tokenizer_version": getattr(tiktoken, "__version__", "unknown")}


def execute(args, cwd=None, timeout=300, env=None):
    done = subprocess.run([str(a) for a in args], cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=timeout)
    if done.returncode:
        message = (f"command failed ({done.returncode}): {shlex.join(map(str, args))}\n"
                   f"{done.stderr[-4000:]}\n{done.stdout[-1000:]}")
        raise RuntimeError(message)
    return done.stdout


def host_info():
    versions = {"python": sys.version.splitlines()[0]}
    tools = {}
    for name, command in (("clang", ["clang", "--version"]), ("go", ["go", "version"]),
                          ("rustc", ["rustc", "--version"]), ("cargo", ["cargo", "--version"]),
                          ("zig", ["zig", "version"]),
                          ("blood", ["blood", "-V"]), ("openssl", ["openssl", "version"]),
                          ("strip", ["strip", "--version"])):
        try:
            versions[name] = execute(command, timeout=10).splitlines()[0]
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            versions[name] = "unavailable"
        path = shutil.which(name)
        if path:
            resolved = Path(path).resolve()
            tools[name] = {"name": resolved.name, "sha256": digest(resolved)}
    try:
        cpu_model = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                         if line.startswith("model name"))
    except (OSError, StopIteration):
        cpu_model = "unavailable"
    return {"system": platform.platform(), "machine": platform.machine(),
            "processor": platform.processor(), "cpu_model": cpu_model,
            "versions": versions, "tools": tools}


def runtime_libraries(binary):
    done = subprocess.run(["ldd", str(binary)], capture_output=True, text=True, timeout=20)
    output = done.stdout + done.stderr
    if done.returncode and "not a dynamic executable" in output:
        return {}
    if done.returncode:
        raise RuntimeError(f"ldd failed for {binary}: {output[-2000:]}")
    libraries = {}
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        if "=>" in fields:
            index = fields.index("=>")
            if index + 1 >= len(fields) or not fields[index + 1].startswith("/"):
                continue
            name, path_text = fields[0], fields[index + 1]
        elif fields[0].startswith("/"):
            path_text = fields[0]
            name = Path(path_text).name
        else:
            continue
        path = Path(path_text).resolve()
        if path.is_file():
            libraries[name] = {"sha256": digest(path), "bytes": path.stat().st_size}
    return libraries


def build_all(work, qq):
    out = work / "bin"
    out.mkdir(parents=True)
    env = os.environ.copy()
    env["QQ_STD"] = str(REPO / "std")
    env["QQ_CACHE"] = str(work / "cache" / "qq")
    env["GOCACHE"] = str(work / "cache" / "go")
    env["GOMAXPROCS"] = "2"
    env["ZIG_LOCAL_CACHE_DIR"] = str(work / "cache" / "zig")
    env["ZIG_GLOBAL_CACHE_DIR"] = str(work / "cache" / "zig-global")
    manifest = HERE / "rust/Cargo.toml"
    target = work / "cache" / "rust"
    execute(["cargo", "fetch", "--locked", "--manifest-path", manifest], env=env)
    commands = {
        "qq": [qq, "build", "--release", HERE / "hash.qq", "-o", out / "qq"],
        "c": ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O3", "-march=native",
              HERE / "hash.c", "-l:libcrypto.so.3", "-lz", "-pthread", "-o", out / "c"],
        "go": ["go", "build", "-p", "2", "-trimpath", "-o", out / "go", HERE / "hash.go"],
        "rust": ["cargo", "build", "--frozen", "--release", "--jobs", "2",
                 "--config", 'build.rustflags=["-C", "target-cpu=native"]',
                 "--manifest-path", manifest, "--target-dir", target],
        "zig-fast": ["zig", "build-exe", "-j2", "-O", "fast", "-mcpu", "native",
                     f"-femit-bin={out / 'zig-fast'}", HERE / "hash.zig"],
        "zig-safe": ["zig", "build-exe", "-j2", "-O", "safe", "-mcpu", "native",
                     f"-femit-bin={out / 'zig-safe'}", HERE / "hash.zig"],
        "blood": ["blood", "--db", work / "cache" / "blood", "--no-color", "build",
                  "--release", "-o", out / "blood"],
    }
    metadata = {}
    for name in BIN_NAMES:
        cmd = commands[name]
        start = time.perf_counter_ns()
        execute(cmd, cwd=HERE, timeout=600, env=env)
        build_ns = time.perf_counter_ns() - start
        if name == "rust":
            shutil.copy2(target / "release/qhash", out / name)
        stripped = out / "stripped" / name
        stripped.parent.mkdir(exist_ok=True)
        execute(["strip", "--strip-all", "-o", stripped, out / name])
        portable = ["$QQ_BIN" if str(arg) == str(qq) else
                    str(arg).replace(str(REPO), "$REPO").replace(str(work), "$WORK") for arg in cmd]
        metadata[name] = {"command": shlex.join(portable), "build_ns": build_ns,
                          "sha256": digest(out / name), "bytes": (out / name).stat().st_size,
                          "stripped_sha256": digest(stripped), "stripped_bytes": stripped.stat().st_size,
                          "runtime_libraries": runtime_libraries(out / name)}
        print(f"built {name} {(metadata[name]['build_ns'] / 1e6):.1f} ms", flush=True)
    execute(["clang", "-std=c11", "-O2", HERE / "timer.c", "-o", work / "timer"])
    return metadata


def run_binary(work, binary, root, dst, workers, mode, timeout=60, env=None):
    done = subprocess.run([work / "timer", binary, root, dst, str(workers), mode],
                          capture_output=True, text=True, timeout=timeout, env=env)
    if done.returncode or done.stderr or done.stdout.count(" ") != 2:
        raise RuntimeError(f"{binary.name} {mode} failed rc={done.returncode}: {done.stderr} {done.stdout}")
    ns, rss, faults = (int(x) for x in done.stdout.split())
    return ns, rss, faults


def check_all(work):
    bins = {name: work / "bin" / name for name in BIN_NAMES}
    cases = (("edge", 1), ("edge", 2), ("small", 1), ("small", 2), ("large", 1))
    with tempfile.TemporaryDirectory(dir=work) as td:
        directory = Path(td)
        dst = directory / "manifest"
        for name, binary in bins.items():
            for variant, workers in cases:
                root = work / "tree" / variant
                expected = (work / "reference" / f"{variant}.manifest").read_bytes()
                for mode in MODES:
                    dst.write_bytes(b"old-manifest")
                    timeout = 600 if variant == "large" else 60
                    ns, rss, _ = run_binary(work, binary, root, dst, workers, mode, timeout)
                    if dst.read_bytes() != expected or sorted(p.name for p in directory.iterdir()) != ["manifest"]:
                        raise AssertionError((name, variant, workers, mode, ns, rss))
            for bad_mode in ("durable", "--sync", ""):
                dst.write_bytes(b"invalid-mode-preserves-output")
                failed = subprocess.run([binary, work / "tree" / "edge", dst, "1", bad_mode],
                                        capture_output=True, timeout=20)
                if (failed.returncode == 0 or dst.read_bytes() != b"invalid-mode-preserves-output" or
                        sorted(p.name for p in directory.iterdir()) != ["manifest"]):
                    raise AssertionError((name, bad_mode, failed.returncode, "invalid mode was not rejected"))
    from fixtures import check_path_controls, check_worker_fallback
    check_path_controls(work, bins, MODES)
    check_worker_fallback(work, bins, run_binary, MODES)
    print(f"all {len(bins)} binaries match edge, 20,000-file and 1 GiB references and pass path controls in both modes", flush=True)


def prepare(args):
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    if any(work.iterdir()):
        raise ValueError("prepare requires an empty work directory")
    metadata = build_all(work, args.qq.resolve())
    from fixtures import prepare as make_fixtures
    make_fixtures(work)
    info = {"base": subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip(),
            "sources": source_snapshot(), "binaries": metadata, "fixtures": {},
            "test_o200k": 0, "host": host_info(),
            "host_cpus": sorted(os.sched_getaffinity(0)),
            "qq_compiler": {"name": args.qq.name,
                            "sha256": digest(args.qq.resolve()),
                            "version": execute([args.qq.resolve(), "--version"]).strip()},
            "timer_sha256": digest(work / "timer")}
    info.update(source_tokens(args.qq.resolve()))
    safety_env = dict(os.environ, QQ_STD=str(REPO / "std"))
    safety_cmd = [args.qq.resolve(), "safety", "--json", HERE / "hash.qq"]
    safety = json.loads(execute(safety_cmd, env=safety_env))
    safety_keys = ("root_unsafe_blocks", "root_uses_mem", "root_extern", "ownership_errors", "possible_leaks")
    for key in safety_keys:
        if safety.get(key) != 0:
            raise ValueError(f"qq app safety gate failed: {key}={safety.get(key)}")
    info["qq_safety"] = {key: safety[key] for key in safety_keys}
    for variant in VARIANTS:
        path = work / "reference" / f"{variant}.manifest"
        files = [p for p in (work / "tree" / variant).rglob("*") if p.is_file() and not p.is_symlink()]
        info["fixtures"][variant] = {"manifest_sha256": digest(path),
                                     "manifest_bytes": path.stat().st_size,
                                     "files": len(files),
                                     "input_bytes": sum(p.stat().st_size for p in files),
                                     "tree_sha256": tree_fingerprint(work / "tree" / variant)}
    check_all(work)
    (work / "prepared.json").write_text(json.dumps(info, indent=2) + "\n")
    print(f"prepared {work}", flush=True)


def schedule(rounds, seed):
    # For an even number of treatments, alternate offsets +1, -1, +2, -2 after zero.
    labels = list(range(BLOCK))
    base = [(i + 1) // 2 if i % 2 else -(i // 2) for i in labels]
    rng = random.Random(seed)
    rng.shuffle(labels)
    rows = []
    while len(rows) < rounds:
        block = [[labels[(x + shift) % BLOCK] for x in base] for shift in range(BLOCK)]
        rng.shuffle(block)
        rows.extend(block)
    return rows[:rounds]


def verified_binaries(work, info):
    if source_snapshot() != info["sources"] or digest(work / "timer") != info["timer_sha256"]:
        raise ValueError("source or timer changed after prepare")
    if set(info["binaries"]) != set(BIN_NAMES):
        raise ValueError("prepared binary set mismatch")
    for name in BIN_NAMES:
        path = work / "bin" / name
        details = info["binaries"][name]
        if digest(path) != details["sha256"]:
            raise ValueError(f"binary changed after prepare: {name}")
        if runtime_libraries(path) != details["runtime_libraries"]:
            raise ValueError(f"runtime libraries changed after prepare: {name}")
    return {name: details["sha256"] for name, details in info["binaries"].items()}


def verified_reference(work, info, variant):
    fixture = info["fixtures"][variant]
    if tree_fingerprint(work / "tree" / variant) != fixture["tree_sha256"]:
        raise ValueError(f"input tree changed after prepare: {variant}")
    expected = (work / "reference" / f"{variant}.manifest").read_bytes()
    if hashlib.sha256(expected).hexdigest() != fixture["manifest_sha256"]:
        raise ValueError(f"reference manifest changed after prepare: {variant}")
    return expected


def prepared_state(work):
    raw = (work / "prepared.json").read_bytes()
    info = json.loads(raw)
    host_cpus = info.get("host_cpus")
    if (not isinstance(host_cpus, list) or not host_cpus or
            any(type(cpu) is not int or cpu < 0 for cpu in host_cpus) or
            host_cpus != sorted(set(host_cpus)) or not isinstance(info.get("host"), dict)):
        raise ValueError("prepared host metadata is invalid")
    return info, {"prepared_sha256": hashlib.sha256(raw).hexdigest(), "sources": info["sources"],
                  "base": info["base"], "qq_compiler": info["qq_compiler"],
                  "binary_sha256": verified_binaries(work, info)}


def schedule_seed(variant, workers, rounds):
    return int(hashlib.sha256(f"qq-hash:{variant}:{workers}:{rounds}".encode()).hexdigest()[:16], 16)


def measure(args):
    work = args.work.resolve()
    if (not 1 <= args.workers <= 64 or len(args.cpus) != args.workers or
            len(set(args.cpus)) != len(args.cpus) or not set(args.cpus) <= os.sched_getaffinity(0)):
        raise ValueError("requested CPUs are unavailable")
    os.sched_setaffinity(0, args.cpus)
    effective_cpus = sorted(os.sched_getaffinity(0))
    if args.rounds < BLOCK or args.rounds % BLOCK:
        raise ValueError(f"rounds must be a positive multiple of {BLOCK} for balanced position coverage")
    variant = args.variant
    root = work / "tree" / variant
    info, state = prepared_state(work)
    check_worker_count(args.workers, info["fixtures"][variant].get("files"))
    if (effective_cpus != sorted(args.cpus) or
            not set(effective_cpus) <= set(info.get("host_cpus", []))):
        raise ValueError("effective CPUs disagree with prepared host")
    measurement_host = host_info()
    if measurement_host != info["host"]:
        raise ValueError("measurement host differs from prepared host")
    expected = verified_reference(work, info, variant)
    seed = schedule_seed(variant, args.workers, args.rounds)
    report = {**state, "variant": variant, "workers": args.workers, "cpus": effective_cpus,
              "rounds": args.rounds, "schedule": SCHEDULE, "seed": seed, "host": measurement_host,
              "reference_sha256": info["fixtures"][variant]["manifest_sha256"],
              "input_bytes": info["fixtures"][variant]["input_bytes"], "samples": []}
    rows = schedule(args.rounds, seed)
    with tempfile.TemporaryDirectory(dir=work) as td:
        dst = Path(td) / "manifest"
        for name, mode in TREATMENTS:
            dst.write_bytes(b"warmup")
            run_binary(work, work / "bin" / name, root, dst, args.workers, mode, timeout=180)
            if dst.read_bytes() != expected:
                raise AssertionError((name, mode, "warmup output mismatch"))
        for round_no, row in enumerate(rows):
            for position, index in enumerate(row):
                name, mode = TREATMENTS[index]
                dst.write_bytes(b"previous")
                ns, rss, faults = run_binary(work, work / "bin" / name, root, dst,
                                             args.workers, mode, timeout=180)
                if dst.read_bytes() != expected or sorted(p.name for p in Path(td).iterdir()) != ["manifest"]:
                    raise AssertionError((round_no, name, mode, "manifest mismatch or temporary leak"))
                sample = {"round": round_no, "position": position,
                          "binary": name, "mode": mode, "ns": ns,
                          "rss_kib": rss, "minor_faults": faults}
                report["samples"].append(sample)
    validate_sample_coverage(report)
    if digest(work / "prepared.json") != state["prepared_sha256"]:
        raise ValueError("prepared metadata changed during measurement")
    verified_binaries(work, info)
    verified_reference(work, info, variant)
    result_name = hash_report.write_report(work, report)
    print(work / "results" / result_name)
    print_summary(report)


def print_summary(data):
    print("language  " + "  ".join(f"{mode:>41}" for mode in MODES))
    print("          " + "  ".join(["   median ms      IQR ms     peak RSS KiB"] * len(MODES)))
    for name in BIN_NAMES:
        cells = []
        for mode in MODES:
            samples = [s for s in data["samples"] if s["binary"] == name and s["mode"] == mode]
            q1, med, q3 = statistics.quantiles([s["ns"] / 1e6 for s in samples], n=4, method="inclusive")
            peak = max(s["rss_kib"] for s in samples)
            cells.append(f"{med:12.3f}{q3-q1:12.3f}{peak:17}")
        print(f"{name:8}  " + "  ".join(cells))


def validate_sample_coverage(data):
    rounds = data.get("rounds")
    workers = data.get("workers")
    cpus = data.get("cpus")
    samples = data.get("samples")
    if (type(rounds) is not int or rounds < BLOCK or rounds % BLOCK or type(workers) is not int or
            not 1 <= workers <= 64 or not isinstance(samples, list)):
        raise ValueError("invalid round count or sample list")
    if (not isinstance(cpus, list) or len(cpus) != workers or
            any(type(cpu) is not int or cpu < 0 for cpu in cpus) or cpus != sorted(set(cpus))):
        raise ValueError("invalid CPU metadata")
    if len(samples) != rounds * BLOCK:
        raise ValueError("result has the wrong sample count")
    seed = schedule_seed(data["variant"], workers, rounds)
    if data.get("schedule") != SCHEDULE or data.get("seed") != seed:
        raise ValueError("schedule metadata mismatch")
    rows = schedule(rounds, seed)
    seen_slots = set()
    by_round = {round_no: set() for round_no in range(rounds)}
    treatment_positions = {(name, mode): [0] * BLOCK for name, mode in TREATMENTS}
    for sample in samples:
        round_no, position = sample.get("round"), sample.get("position")
        treatment = (sample.get("binary"), sample.get("mode"))
        if (type(round_no) is not int or round_no not in by_round or type(position) is not int or
                not 0 <= position < BLOCK or treatment not in treatment_positions):
            raise ValueError("invalid sample label")
        if treatment != TREATMENTS[rows[round_no][position]]:
            raise ValueError("sample treatment disagrees with its scheduled position")
        slot = (round_no, position)
        if slot in seen_slots or treatment in by_round[round_no]:
            raise ValueError("duplicate sample position or treatment")
        seen_slots.add(slot)
        by_round[round_no].add(treatment)
        treatment_positions[treatment][position] += 1
        if (type(sample.get("ns")) is not int or sample["ns"] <= 0 or
                type(sample.get("rss_kib")) is not int or sample["rss_kib"] <= 0 or
                type(sample.get("minor_faults")) is not int or sample["minor_faults"] < 0):
            raise ValueError("invalid sample measurement")
        if sample["rss_kib"] >= 65_536:
            raise ValueError("sample exceeds the 64 MiB RSS acceptance limit")
    expected_treatments = set(TREATMENTS)
    if any(treatments_seen != expected_treatments for treatments_seen in by_round.values()):
        raise ValueError("round is missing a treatment")
    expected_per_position = rounds // BLOCK
    if any(count != expected_per_position
           for counts in treatment_positions.values() for count in counts):
        raise ValueError("treatment position coverage is not balanced")


def report(args):
    work = args.work.resolve()
    prepared, state = prepared_state(work)
    checked = set()
    results = []
    records = hash_report.read_reports(work)
    for name, data in records:
        variant = data.get("variant")
        if variant not in VARIANTS:
            raise ValueError(f"invalid result variant in {name}")
        if Path(name).stem != f"{variant}-w{data.get('workers')}":
            raise ValueError(f"result filename mismatch in {name}")
        for key, value in state.items():
            if data.get(key) != value:
                raise ValueError(f"{key} mismatch in {name}")
        fixture = prepared["fixtures"][variant]
        if (data.get("reference_sha256") != fixture["manifest_sha256"] or
                data.get("input_bytes") != fixture["input_bytes"]):
            raise ValueError(f"fixture metadata mismatch in {name}")
        if data.get("host") != prepared.get("host"):
            raise ValueError(f"host metadata mismatch in {name}")
        host_cpus = prepared.get("host_cpus")
        if (not isinstance(host_cpus, list) or
                not set(data["cpus"]) <= set(host_cpus)):
            raise ValueError(f"CPU metadata mismatch in {name}")
        validate_sample_coverage(data)
        check_worker_count(data["workers"], fixture.get("files"))
        if variant not in checked:
            verified_reference(work, prepared, variant)
            checked.add(variant)
        results.append((name, data))
    for path, data in results:
        host = data["host"]
        print(f"{Path(path).stem} ref={data['reference_sha256']} rounds={data['rounds']} cpus={data['cpus']} "
              f"host={host['cpu_model']} {host['system']}")
        print_summary(data)
    print(f"prepared_host={prepared['host']['cpu_model']} {prepared['host']['system']}")
    print(f"compiler={prepared['qq_compiler']['version']} base={prepared['base']} "
          f"compiler_sha256={prepared['qq_compiler']['sha256']}")
    print(f"prod_o200k={prepared['prod_o200k']} test_o200k={prepared['test_o200k']}")
    print(f"qq_pretty_prod_o200k={prepared['qq_pretty_prod_o200k']}")
    print(f"o200k_tokenizer={prepared['tokenizer_version']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("work", type=Path)
    p.add_argument("--qq", type=Path, default=Path(os.environ.get("QQ_BIN", REPO / "bin" / "qq")))
    p = sub.add_parser("measure")
    p.add_argument("work", type=Path)
    p.add_argument("variant", choices=VARIANTS)
    p.add_argument("--workers", type=int, choices=range(1, 65), default=1)
    p.add_argument("--cpus", type=lambda s: [int(x) for x in s.split(",")], default=[28])
    p.add_argument("--rounds", type=int, default=BLOCK)
    p = sub.add_parser("report")
    p.add_argument("work", type=Path)
    args = parser.parse_args()
    {"prepare": prepare, "measure": measure, "report": report}[args.action](args)


if __name__ == "__main__":
    main()
