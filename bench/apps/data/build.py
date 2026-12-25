"""Build the seven Linux programs in a fresh work directory, outside the source tree."""
import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "bench"))
from apps.flagship import QQ_PROGRAMS, build_qq, compile_one, digest, source_sizes, source_snapshot
from measure import require_tools, run

QQ = "data.qq"
SOURCES = {
    "qq": [QQ],
    "c": ["data.c"],
    "rust": ["rust/data.rs"],
    "go": ["go/data.go"],
    "zig": ["data.zig"],
    "blood": ["blood/input.blood", "blood/main.blood", "blood/output.blood", "blood/policy.blood"],
}
MANIFESTS = ["rust/Cargo.toml", "rust/Cargo.lock", "go/go.mod", "go/go.sum", "blood/package.blood"]
DRIVER = ["../flagship.py", "../../measure.py", "../../agent_cost/compare_langs.py",
          "run.py", "build.py", "fixtures.py", "sample.c"]
PROGRAMS = (*QQ_PROGRAMS, "c", "rust", "go", "zig", "blood")
C_DEPS = {
    "yyjson": ("ibireme/yyjson/0.12.0/src",
               "ac2e9bbb2e2d9149d90878d40506a1d624fa0b33c979a11b61075c54782c6d6a",
               "175867c5493a5df648cec566717fa1c29aa2f6096f5f0cf1efad0b65e1f6d7b3"),
    "tomlc17": ("cktan/tomlc17/93f6a3eedeaeba594cd6b8831222e1e036823142/src",
                "41cedef3c1214a5bbfac750bd2017ac7ba2952429b436af50f2582decf6e29cf",
                "29c0909092f4b23c7edce705167064f4a90548db5334b4aa2cd95d7ad801adb9"),
    "siphash": ("veorq/SipHash/32d067603b93b47828700880649198e0bfbbcffa",
                "94b6c1f3a24072a8a5afc4fea7fb9e95c5fc2e99657b6b712d991029ffdaa88c",
                "30d4269093e5886cb9e7ea826899ef02daddac682e73c335c53dd748b9e20bfb"),
}


def snapshot():
    return source_snapshot(HERE, DRIVER, MANIFESTS, SOURCES)


def dependencies(work, local):
    directory = work / "cdeps"
    directory.mkdir()
    for name, (path, c, h) in C_DEPS.items():
        for file, expected in [(name + ".c", c), (name + ".h", h)]:
            target = directory / file
            if local:
                shutil.copyfile(local / file, target)
            else:
                url = f"https://raw.githubusercontent.com/{path}/{file}"
                with urlopen(url, timeout=60) as response:
                    target.write_bytes(response.read())
            if digest(target) != expected:
                raise ValueError(f"Unexpected digest for {file}")
    run(["cargo", "fetch", "--locked"], cwd=work / "rust")
    run(["go", "mod", "download"], cwd=work / "go")


def qq_build(work, qq):
    return build_qq(work, qq, HERE / QQ)


def build(work, qq, local):
    require_tools(qq, "clang", "ld.lld", "cargo", "rustc", "go", "zig", "blood", "node", "strip", "taskset")
    hashes = snapshot()
    compiler_hash = digest(qq)
    copies = MANIFESTS + [f for key in ("rust", "go", "blood") for f in SOURCES[key]]
    for file in copies:
        target = work / file
        target.parent.mkdir(exist_ok=True)
        shutil.copyfile(HERE / file, target)
    os.environ.update(GOCACHE=str(work / "gocache"), GOWORK="off", BLOOD_JOBS="2",
                      CARGO_INCREMENTAL="0", RUSTC_WRAPPER="", GOMAXPROCS="2",
                      ZIG_LOCAL_CACHE_DIR=str(work / "zig-local"), ZIG_GLOBAL_CACHE_DIR=str(work / "zig-global"))
    dependencies(work, local)
    tools = {"qq": qq, "clang": "clang", "rustc": "rustc", "cargo": "cargo", "go": "go", "zig": "zig",
             "blood": "blood", "strip": "strip", "lld": "ld.lld"}
    versions = {}
    for name, tool in tools.items():
        flag = "version" if name in ("go", "zig") else "--version"
        versions[name] = run([tool, flag], cwd=work / "go" if name == "go" else work).stdout.splitlines()[0]
    programs, proof, safety = qq_build(work, qq)
    deps = work / "cdeps"
    c = ["clang", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-DcROUNDS=1", "-DdROUNDS=3",
         "-O3", "-DNDEBUG", "-flto=thin", "-fuse-ld=lld", "-I", deps, HERE / "data.c",
         *(deps / (name + ".c") for name in C_DEPS), "-lm"]
    programs["c"] = compile_one(work, "c", c, work)
    rust = ["cargo", "build", "--frozen", "--release", "--jobs", "2", "--target-dir", work / "target"]
    programs["rust"] = compile_one(work, "rust", rust, work / "rust", work / "target/release/data")
    go = ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-p", "2",
          "-o", work / "go/data", "data.go"]
    programs["go"] = compile_one(work, "go", go, work / "go", work / "go/data")
    zig = ["zig", "build-exe", "-O", "fast", "-lc", HERE / "data.zig", f"-femit-bin={work / 'zig-data'}"]
    programs["zig"] = compile_one(work, "zig", zig, work, work / "zig-data")
    blood = ["blood", "--db", work / "blood-db", "build", "--release", "--opt", "3"]
    programs["blood"] = compile_one(work, "blood", blood, work / "blood")
    run(["clang", "-std=c17", "-O2", "-static", "-s", HERE / "sample.c", "-o", work / "sample"])
    os.environ["GOMAXPROCS"] = "1"
    sizes = source_sizes(qq, HERE, SOURCES, ["fixtures.py"])
    if tuple(programs) != PROGRAMS:
        raise ValueError("Incomplete build")
    if digest(qq) != compiler_hash or snapshot() != hashes or any(digest(work / f) != hashes[f] for f in copies):
        raise ValueError("Compiler, sources or manifests changed while building")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    return dict(base_revision=head.stdout.strip(), tools=versions, python=sys.version, qq_sha256=compiler_hash,
                sources=hashes, sizes=sizes, programs=programs, receipt=proof, safety=safety,
                launcher_sha256=digest(work / "sample"), build_cpus=sorted(os.sched_getaffinity(0)))
