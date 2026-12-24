"""Build the six Linux programs in a fresh work directory, outside the source tree."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "bench"))
from agent_cost.compare_langs import tokenize_batch
from measure import require_tools, run

QQ = "data.qq"
SOURCES = {
    "qq": [QQ],
    "c": ["data.c"],
    "rust": ["rust/data.rs"],
    "go": ["go/data.go"],
    "blood": ["blood/input.blood", "blood/main.blood", "blood/output.blood", "blood/policy.blood"],
}
MANIFESTS = ["rust/Cargo.toml", "rust/Cargo.lock", "go/go.mod", "go/go.sum", "blood/package.blood"]
DRIVER = ["run.py", "build.py", "fixtures.py", "sample.c"]
PROGRAMS = ("qq-direct", "qq-native", "c", "rust", "go", "blood")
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


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def snapshot():
    files = DRIVER + MANIFESTS + [p for names in SOURCES.values() for p in names]
    return {f: digest(HERE / f) for f in files}


def source_sizes(qq):
    sources = {p: (HERE / p).read_text(encoding="utf8") for names in SOURCES.values() for p in names}
    if any(len(source.splitlines()) > 500 for source in sources.values()):
        raise ValueError("An application source exceeds 500 lines")
    sources["pretty"] = run([qq, "fmt", "--pretty", HERE / QQ], cwd=ROOT).stdout
    sources["fixtures.py"] = (HERE / "fixtures.py").read_text(encoding="utf8")
    tokens = tokenize_batch(sources)
    if not tokens:
        raise RuntimeError("Install js-tiktoken and set QQ_TIKTOKEN_PATH to its directory")
    result = {}
    for lang, names in SOURCES.items():
        result[lang] = dict(loc=sum(len(sources[p].splitlines()) for p in names),
                            prod_o200k=sum(tokens[p]["o200k"] for p in names),
                            test_o200k=0, files=names)
    result["qq"]["qq_pretty_prod_o200k"] = tokens["pretty"]["o200k"]
    result["shared_fixture_o200k"] = tokens["fixtures.py"]["o200k"]
    return result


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


def compile_one(work, name, args, cwd, artifact=None):
    exe = work / "bin" / name
    if artifact is None:
        args = [*args, "-o", exe]
    print(f"Building {name}", flush=True)
    start = time.monotonic_ns()
    run(args, cwd=cwd)
    elapsed = time.monotonic_ns() - start
    if artifact:
        shutil.copyfile(artifact, exe)
        exe.chmod(0o755)
    original = digest(exe)
    if name != "qq-direct":
        run(["strip", "--strip-all", exe])
    return dict(argv=list(map(str, args)), cwd=str(cwd), compile_ns=elapsed,
                built_sha256=original, sha256=digest(exe), bytes=exe.stat().st_size,
                source="qq" if name.startswith("qq-") else name)


def qq_build(work, qq):
    os.environ["QQ_STD"] = str(ROOT / "std")
    os.environ["TMPDIR"] = str(work)
    (work / "bin").mkdir()
    programs = {}
    for name, target in zip(PROGRAMS[:2], ["x86_64-linux", "native"]):
        args = [qq, "build", "-t", target, "-O3", "--release", HERE / QQ]
        programs[name] = compile_one(work, name, args, ROOT)
    run([qq, "check", "--dead", "--warn-leaks", HERE / QQ], cwd=ROOT)
    run([qq, "fmt", "--check", HERE / QQ], cwd=ROOT)
    safety = json.loads(run([qq, "safety", "--json", HERE / QQ], cwd=ROOT).stdout)
    zero = ["root_unsafe_blocks", "root_uses_mem", "extern", "reachable_extern_count",
            "ownership_errors", "possible_leaks", "disproved"]
    if not safety["ok"] or any(safety[key] for key in zero):
        raise ValueError("qq safety gate failed")
    # Verify a second build outside compile timing and compare the actual measured bytes.
    receipt = work / "receipt.json"
    run([qq, "build", "-t", "x86_64-linux", "-O3", "--release", "--verify-output",
         "--receipt", receipt, "-o", work / "verified", HERE / QQ], cwd=ROOT)
    proof = json.loads(receipt.read_text())
    if (not proof["backend_verified"] or proof["artifact_sha256"] != programs["qq-direct"]["sha256"]
            or digest(work / "verified") != proof["artifact_sha256"]):
        raise ValueError("Direct build did not match the verified executable")
    return programs, proof, {k: v for k, v in safety.items() if isinstance(v, int)}


def build(work, qq, local):
    require_tools(qq, "clang", "ld.lld", "cargo", "rustc", "go", "blood", "node", "strip")
    hashes = snapshot()
    for file in MANIFESTS + [f for key in ("rust", "go", "blood") for f in SOURCES[key]]:
        target = work / file
        target.parent.mkdir(exist_ok=True)
        shutil.copyfile(HERE / file, target)
    os.environ.update(GOCACHE=str(work / "gocache"), GOWORK="off", BLOOD_JOBS="2",
                      CARGO_INCREMENTAL="0", RUSTC_WRAPPER="", GOMAXPROCS="2")
    dependencies(work, local)
    tools = {"qq": qq, "clang": "clang", "rustc": "rustc", "cargo": "cargo", "go": "go",
             "blood": "blood", "strip": "strip", "lld": "ld.lld"}
    versions = {k: run([tool, "version" if k == "go" else "--version"], cwd=work).stdout.splitlines()[0]
                for k, tool in tools.items()}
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
    blood = ["blood", "--db", work / "blood-db", "build", "--release", "--opt", "3"]
    programs["blood"] = compile_one(work, "blood", blood, work / "blood")
    run(["clang", "-std=c17", "-O2", "-static", "-s", HERE / "sample.c", "-o", work / "sample"])
    os.environ["GOMAXPROCS"] = "1"
    sizes = source_sizes(qq)
    if snapshot() != hashes or any(digest(work / f) != hashes[f] for f in MANIFESTS):
        raise ValueError("Sources or manifests changed while building")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    return dict(base_revision=head.stdout.strip(), tools=versions, python=sys.version, qq_sha256=digest(qq),
                sources=hashes, sizes=sizes, programs=programs, receipt=proof, safety=safety,
                launcher_sha256=digest(work / "sample"), build_cpus=sorted(os.sched_getaffinity(0)))
