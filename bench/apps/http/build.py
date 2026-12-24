"""Build isolated Linux qq-http binaries and record their exact source inputs."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess as sp
import sys
import time

from check import require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "bench"))
from agent_cost.compare_langs import tokenize_batch

LABEL = {
    "direct": "qq (direct, zero-LLVM)",
    "native": "qq (C11+Clang)",
    "hyper": "Rust hyper + Tokio",
    "nethttp": "Go net/http",
    "fasthttp": "Go fasthttp",
    "c": "C libevent + Jansson",
    "blood": "Blood http",
}
QQ = ("direct", "native")
GO = ("nethttp", "fasthttp")


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def fingerprints(paths, base=HERE):
    return {name: digest(base / name) for name in paths}


def inputs(name):
    if name in QQ:
        return ["http.qq"], []
    if name in GO:
        handler = "http" if name == "nethttp" else "fast"
        return ["go/usage.go", f"go/{handler}.go"], ["go/go.mod", "go/go.sum"]
    if name == "hyper":
        return ["rust/src/main.rs"], ["rust/Cargo.toml", "rust/Cargo.lock"]
    if name == "blood":
        return ["blood/src/main.blood"], ["blood/package.blood", "blood/package.lock"]
    require(name == "c", name)
    return ["http.c"], []


def check_qq(qq, seed):
    src = HERE / "http.qq"
    sp.run([qq, "fmt", "--check", src], check=True)
    sp.run([qq, "check", "--dead", "--warn-leaks", src], check=True)
    if seed:
        sp.run([seed, "check", "--dead", src], check=True)
    safety = json.loads(sp.check_output([qq, "safety", "--json", src]))
    require(safety["ok"] is True, "qq safety failed")
    # Older compilers only emit the stronger whole-program extern count.
    counts = ["root_unsafe_blocks", "root_uses_mem", "ownership_errors", "possible_leaks"]
    counts.append("root_extern" if "root_extern" in safety else "extern")
    for field in counts:
        require(safety[field] == 0, (field, safety[field]))
    return {k: safety[k] for k in counts + ["reachable_trust_count", "reachable_extern_count"]}


def token_counts(qq, names):
    paths = {p for name in names for p in inputs(name)[0]} | {"check.py"}
    texts = {p: (HERE / p).read_text() for p in sorted(paths)}
    if "http.qq" in texts:
        texts["pretty"] = sp.check_output([qq, "fmt", "--pretty", HERE / "http.qq"], text=True)
    counts = tokenize_batch(texts)
    require(counts, "Set QQ_TIKTOKEN_PATH to the js-tiktoken package directory")
    return {k: v["o200k"] for k, v in counts.items()}


def tool(exe, flag="--version"):
    path = Path(shutil.which(exe) or exe).absolute()
    version = sp.check_output([path, flag], text=True).splitlines()[0]
    return {"version": version, "sha256": digest(path)}


def display_arg(value, out, qq, prefix):
    text = str(value)
    labels = [(out, "OUT"), (qq, "QQ"), (HERE, "APP"), (ROOT, "ROOT")]
    if prefix:
        labels.append((prefix, "PREFIX"))
    for path, label in sorted(labels, key=lambda item: len(str(item[0])), reverse=True):
        text = text.replace(str(path), label)
    return text


def rust_tool(name):
    # Hash the selected compiler, including on installations using rustup shims.
    path = Path(shutil.which(name)).resolve()
    if path.name == "rustup":
        path = Path(sp.check_output(["rustup", "which", name], cwd=HERE / "rust", text=True).strip())
    return path


def archives(prefix):
    result = {}
    for name in ("libevent_pthreads", "libevent", "libjansson"):
        if prefix:
            path = prefix / "lib" / (platform.machine() + "-linux-gnu") / (name + ".a")
        else:
            path = Path(sp.check_output(["clang", "-print-file-name=" + name + ".a"], text=True).strip())
        pc = path.parent / "pkgconfig" / (name.removeprefix("lib") if name == "libjansson" else name)
        lines = pc.with_suffix(".pc").read_text().splitlines()
        version = next(s.split(":", 1)[1].strip() for s in lines if s.startswith("Version:"))
        result[name] = dict(path=path.resolve(), version=version, sha256=digest(path))
    return result


def prepare(out, name, qq, cpus, prefix, libs):
    dest = out / name
    cwd = HERE
    if name in QQ:
        target = platform.machine().replace("arm64", "aarch64") + "-linux" if name == "direct" else "native"
        cmd = [qq, "build", "--release", "-O3", "-t", target]
        if name == "direct":
            cmd.append("--verify-output")
        cmd += ["--receipt", dest.with_suffix(".json"), "-o", dest, "http.qq"]
    elif name == "c":
        cmd = ["clang", "-std=c11", "-O3", "-pthread", "-Wall", "-Wextra", "-Werror"]
        if prefix:
            cmd += ["-I", prefix / "include"]
        cmd += ["http.c", *[entry["path"] for entry in libs.values()], "-o", dest]
    elif name in GO:
        cwd /= "go"
        os.environ["GOCACHE"] = str(out / f"cache-{name}")
        cmd = ["go", "build", "-p", str(len(cpus)), "-trimpath", "-mod=readonly", "-buildvcs=false"]
        if name == "fasthttp":
            cmd += ["-tags", "fasthttp"]
        cmd += ["-o", dest, "."]
    elif name == "hyper":
        cwd /= "rust"
        # Apply the same remapping to dependencies, including their embedded caller locations.
        cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
        os.environ["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([
            f"--remap-path-prefix={ROOT}=.", f"--remap-path-prefix={out}=./out",
            f"--remap-path-prefix={cargo_home}=./cargo",
        ])
        os.environ["RUSTC"] = str(rust_tool("rustc"))
        cmd = [rust_tool("cargo"), "build", "--release", "--frozen", "-j", str(len(cpus)), "--target-dir", out / "cargo"]
    else:
        cwd = out / "blood-src"
        for filename in sum(inputs(name), []):
            p = cwd / Path(filename).relative_to("blood")
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE / filename, p)
        sp.run(["blood", "pkg", "fetch", "--offline"], cwd=cwd, check=True)
        cmd = ["blood", "build", "--release", "-o", dest]
    return cwd, [str(arg) for arg in cmd]


def build(out, name, args, tokens, libs):
    sources, deps = inputs(name)
    files = fingerprints(sources + deps)
    cwd, cmd = prepare(out, name, args.qq, args.cpus, args.c_prefix, libs)
    cpu_list = ",".join(map(str, args.cpus))
    print(f"Building {LABEL[name]}", flush=True)
    start = time.monotonic_ns()
    sp.run(["taskset", "-c", cpu_list] + cmd, cwd=cwd, check=True)
    elapsed = (time.monotonic_ns() - start) / 1e6
    exe = out / name
    if name in QQ:
        receipt = json.loads(exe.with_suffix(".json").read_bytes())
        require(receipt["release"] is True and receipt["target"] == cmd[cmd.index("-t") + 1], name)
        require(receipt["artifact_sha256"] == digest(exe) and receipt["artifact_bytes"] == exe.stat().st_size,
                f"{name} receipt does not match the unstripped binary")
        require(name != "direct" or receipt["backend_verified"], "direct output verification")
        shutil.copyfile(exe, out / (name + ".unstripped"))
    if name == "hyper":
        shutil.copyfile(out / "cargo/release/usage-hyper", exe)
        exe.chmod(0o755)
    if name == "blood":
        for filename, expected in files.items():
            require(digest(cwd / Path(filename).relative_to("blood")) == expected, filename)
    require(files == fingerprints(sources + deps), f"{name} source changed during build")
    sp.run(["strip", "--strip-all", exe], check=True)
    forbidden = [str(ROOT).encode(), str(out).encode(), *[s.encode() for s in ("/home/", "/Users/", "/tmp/")]]
    data = exe.read_bytes()
    require(not any(p in data for p in forbidden), f"{name} contains a local build path")
    if args.c_prefix:
        cmd = [item.replace(str(args.c_prefix), "PREFIX") for item in cmd]
    return dict(label=LABEL[name], files=files, binary_sha256=digest(exe), stripped_bytes=exe.stat().st_size,
                compile_ms=elapsed, build=[Path(cmd[0]).name,
                                           *[display_arg(s, out, args.qq, args.c_prefix) for s in cmd[1:]]],
                prod_o200k=sum(tokens[p] for p in sources), test_o200k=tokens["check.py"],
                qq_pretty_prod_o200k=tokens["pretty"] if name in QQ else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--seed", type=Path)
    parser.add_argument("--compiler-revision", help="git commit used to build the selected qq compiler")
    parser.add_argument("--arms", nargs="+", choices=LABEL, default=list(LABEL))
    parser.add_argument("--cpus", nargs="+", type=int, required=True)
    parser.add_argument("--c-prefix", type=Path, help="Debian-style local include and library prefix")
    args = parser.parse_args()
    out = args.out.resolve()
    args.qq = args.qq.resolve()
    if args.c_prefix:
        args.c_prefix = args.c_prefix.resolve()
    require(len(args.arms) == len(set(args.arms)), "duplicate arm")
    require(len(set(args.cpus)) == len(args.cpus) and set(args.cpus) <= os.sched_getaffinity(0), args.cpus)
    out.mkdir(parents=True)
    os.environ["QQ_STD"] = str(ROOT / "std")
    tools = {"clang": tool("clang"), "strip": tool("strip")}
    libs = archives(args.c_prefix) if "c" in args.arms else {}
    if libs:
        tools["archives"] = {k: dict(version=v["version"], sha256=v["sha256"]) for k, v in libs.items()}
    if set(args.arms) & set(QQ):
        tools["qq"] = tool(args.qq)
        tools["qq"]["revision"] = args.compiler_revision
        tools["qq"]["safety"] = check_qq(args.qq, args.seed)
        tools["qq"]["std"] = fingerprints(sorted(p.name for p in (ROOT / "std").glob("*.qq")), ROOT / "std")
    if set(args.arms) & set(GO):
        tools["go"] = tool("go", "version")
    if "hyper" in args.arms:
        tools.update(rustc=tool(rust_tool("rustc"), "-V"), cargo=tool(rust_tool("cargo"), "-V"))
        tools["rustc"]["remap_path_prefix"] = ["ROOT=.", "OUT=./out", "CARGO_HOME=./cargo"]
    if "blood" in args.arms:
        tools["blood"] = tool("blood", "-V")
    tokens = token_counts(args.qq, args.arms)
    launcher = out / "measure"
    sp.run(["clang", "-O2", "-std=c11", "-static", "-Wall", "-Wextra", "-Werror",
            HERE / "measure.c", "-o", launcher], check=True)
    rows = {name: build(out, name, args, tokens, libs) for name in args.arms}
    if libs:
        require(libs == archives(args.c_prefix), "C archives changed during build")
    if "qq" in tools:
        sources = set()
        for name in QQ:
            if name in rows:
                receipt_path = (out / name).with_suffix(".json")
                rows[name]["receipt_sha256"] = digest(receipt_path)
                sources.add(json.loads(receipt_path.read_bytes())["source_sha256"])
        require(len(sources) == 1, "qq receipt source digests differ")
        tools["qq"]["source_sha256"] = sources.pop()
        require(tools["qq"]["sha256"] == digest(args.qq), "qq compiler changed during build")
        require(tools["qq"]["std"] == fingerprints(tools["qq"]["std"], ROOT / "std"), "SDK source changed")
    commit = sp.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
    files = fingerprints(["check.py", "build.py", "measure.c", "load.py", "run.py"])
    manifest = dict(base_commit=commit, tools=tools, arms=rows, build_cpus=args.cpus, harness=files,
                    launcher_sha256=digest(launcher))
    (out / "build.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
