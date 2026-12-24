"""Build equivalent search programs and record the inputs and executables."""
import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "bench"))
from apps.flagship import build_qq, compile_one, digest, source_sizes
from measure import require_tools, run
from checks import BYTE

SOURCES = {
    "qq": ["search.qq"], "c": ["search.c"], "rust": ["rust/search.rs"],
    "go": ["go/search.go"], "zig": ["search.zig"], "blood": ["blood/main.blood"],
}
MANIFESTS = ["rust/Cargo.toml", "rust/Cargo.lock", "blood/package.blood", "blood/package.lock"]
TESTS = ["fixtures.py", "checks.py"]
DRIVER = ["build.py", "run.py", "sample.c", "../flagship.py", "../../measure.py",
          "../../agent_cost/compare_langs.py", *TESTS]


def snapshot():
    files = DRIVER + MANIFESTS + [f for paths in SOURCES.values() for f in paths]
    hashes = {f: digest(HERE / f) for f in files}
    std = hashlib.sha256()
    for f in sorted((ROOT / "std").glob("*.qq")):
        std.update(f.name.encode() + b"\0" + bytes.fromhex(digest(f)))
    hashes["std/*.qq"] = std.hexdigest()
    return hashes


def compile_zig(work, header, lib):
    translated = work / "pcre2.zig"
    translate = ["zig", "translate-c", "-lc", "-DPCRE2_CODE_UNIT_WIDTH=8", str(header)]
    start = time.monotonic_ns()
    with translated.open("xb") as f:
        subprocess.run(translate, cwd=work, stdout=f, check=True)
    elapsed = time.monotonic_ns() - start
    exe = work / "zig-search"
    args = ["zig", "build-exe", "-O", "fast", "-lc", lib, "--dep", "pcre2",
            f"-Mroot={HERE / 'search.zig'}", f"-Mpcre2={translated}", f"-femit-bin={exe}"]
    result = compile_one(work, "zig", args, work, exe)
    result["compile_ns"] += elapsed
    result.update(translate_ns=elapsed, translate_argv=translate, binding_sha256=digest(translated))
    return result


def build(work, qq, header):
    require_tools(qq, "clang", "ld.lld", "rustc", "cargo", "go", "zig", "blood", "rg", "strip", "node")
    header = header.resolve(strict=True)
    lib = Path(run(["clang", "-print-file-name=libpcre2-8.so.0"]).stdout.strip()).resolve(strict=True)
    hashes = snapshot()
    copies = MANIFESTS + [f for k in ("rust", "blood") for f in SOURCES[k]]
    for file in copies:
        out = work / file
        out.parent.mkdir(exist_ok=True)
        shutil.copyfile(HERE / file, out)
    os.environ.update(GOWORK="off", GOCACHE=str(work / "gocache"), GOMAXPROCS="2",
                      CARGO_INCREMENTAL="0", RUSTC_WRAPPER="", BLOOD_JOBS="2",
                      ZIG_LOCAL_CACHE_DIR=str(work / "zig-local"), ZIG_GLOBAL_CACHE_DIR=str(work / "zig-global"))
    versions = {tool: run([tool, "version" if tool in ("go", "zig") else "--version"],
                          cwd=work).stdout.strip()
                for tool in ("clang", "ld.lld", "rustc", "cargo", "go", "zig", "blood", "rg", "strip")}
    versions["qq"] = run([qq, "--version"], cwd=work).stdout.strip()
    run(["cargo", "fetch", "--locked"], cwd=work / "rust")
    blood = ["blood", "--db", work / "blood-db"]
    # Resolve the locked regex package before the release build.
    run([*blood, "check"], cwd=work / "blood")
    programs, receipt, safety = build_qq(work, qq, HERE / "search.qq")
    c = ["clang", "-std=c17", "-pthread", "-O3", "-DNDEBUG", "-flto=thin", "-fuse-ld=lld",
         "-I", header.parent, HERE / "search.c", lib]
    programs["c"] = compile_one(work, "c", c, work)
    rust = ["cargo", "build", "--frozen", "--release", "--jobs", "2", "--target-dir", work / "target"]
    programs["rust"] = compile_one(work, "rust", rust, work / "rust", work / "target/release/search")
    go = ["go", "build", "-trimpath", "-buildvcs=false", "-p", "2", "-o", work / "go-search",
          HERE / "go/search.go"]
    programs["go"] = compile_one(work, "go", go, work, work / "go-search")
    programs["zig"] = compile_zig(work, header, lib)
    args = [blood[0], "--frozen", *blood[1:], "build", "--release", "--opt", "3"]
    programs["blood"] = compile_one(work, "blood", args, work / "blood")
    upstream = Path(shutil.which("rg")).resolve()
    installed = work / "bin/rg"
    shutil.copy2(upstream, installed)
    programs["rg"] = dict(source="installed", path=str(upstream), sha256=digest(installed),
                          bytes=installed.stat().st_size)
    run(["clang", "-std=c17", "-O2", "-static", "-s", HERE / "sample.c", "-o", work / "sample"])
    sizes = source_sizes(qq, HERE, SOURCES, TESTS)
    if snapshot() != hashes or any(digest(work / f) != hashes[f] for f in copies):
        raise ValueError("A source file changed during the build")
    if tuple(programs) != BYTE:
        raise ValueError("Incomplete build")
    return dict(base_revision=run(["git", "rev-parse", "HEAD"]).stdout.strip(), python=sys.version,
                tools=versions, sources=hashes, qq_sha256=digest(qq), sizes=sizes, programs=programs,
                receipt=receipt, safety=safety, build_cpus=sorted(os.sched_getaffinity(0)),
                header_sha256=digest(header), pcre2=dict(path=str(lib), sha256=digest(lib)),
                launcher_sha256=digest(work / "sample"))
