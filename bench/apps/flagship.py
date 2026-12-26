"""Shared build, source accounting and executable checks for the flagship apps."""
import hashlib
import json
import os
import re
import shutil
import time
from fnmatch import fnmatchcase
from pathlib import Path

from agent_cost.compare_langs import tokenize_batch
from measure import run

ROOT = Path(__file__).resolve().parents[2]
QQ_PROGRAMS = ("qq",)
_CARGO_ENV_UNSET = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
                    "CARGO_TARGET_*_RUSTFLAGS", "CARGO_PROFILE_RELEASE_*")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def source_revision():
    # A source archive can be unpacked inside someone else's Git checkout.
    git_dir = ROOT / ".git"
    if not git_dir.exists():
        return None
    git_env = {key: value for key, value in os.environ.items() if key != "GIT_COMMON_DIR"}
    git = run(["git", "--git-dir", git_dir, "--work-tree", ROOT, "rev-parse", "--verify", "HEAD"],
              cwd=ROOT, env=git_env, ok_codes=(0, 128))
    return git.stdout.strip() if git.returncode == 0 else None


def source_snapshot(here, driver, manifests, sources):
    files = driver + manifests + [f for paths in sources.values() for f in paths]
    hashes = {f: digest(here / f) for f in files}
    std = hashlib.sha256()
    for f in sorted((ROOT / "std").glob("*.qq")):
        std.update(f.name.encode() + b"\0" + bytes.fromhex(digest(f)))
    hashes["std/*.qq"] = std.hexdigest()
    return hashes


def order(programs, index):
    # A Williams square balances positions and immediate predecessors. For
    # odd sizes, append the reversed square.
    n = len(programs)
    offsets = [j // 2 if j % 2 == 0 else n - 1 - j // 2 for j in range(n)]
    row = [programs[(index + offset) % n] for offset in offsets]
    return row[::-1] if n % 2 and index // n % 2 else row


def source_sizes(qq, here, files, shared_tests):
    sources = {p: (here / p).read_text(encoding="utf8") for names in files.values() for p in names}
    if any(len(source.splitlines()) > 500 for source in sources.values()):
        raise ValueError("An application source exceeds 500 lines")
    sources["pretty"] = run([qq, "fmt", "--pretty", here / files["qq"][0]], cwd=ROOT).stdout
    for p in shared_tests:
        sources[p] = (here / p).read_text(encoding="utf8")
    tokens = tokenize_batch(sources)
    if not tokens:
        raise RuntimeError("Install js-tiktoken and set QQ_TIKTOKEN_PATH to its directory")
    result = {}
    for lang, names in files.items():
        result[lang] = dict(loc=sum(len(sources[p].splitlines()) for p in names),
                            prod_o200k=sum(tokens[p]["o200k"] for p in names),
                            test_o200k=0, files=names)
    result["qq"]["qq_pretty_prod_o200k"] = tokens["pretty"]["o200k"]
    result["shared_fixture_o200k"] = sum(tokens[p]["o200k"] for p in shared_tests)
    return result


def compile_one(work, name, args, cwd, artifact=None):
    exe = work / "bin" / name
    if artifact is None:
        args = [*args, "-o", exe]
    cargo_release = Path(args[0]).name == "cargo" and "--release" in args
    build_env = None
    if cargo_release:
        # Unset the overrides so Cargo can still read its configuration files.
        build_env = {key: value for key, value in os.environ.items()
                     if not any(fnmatchcase(key, pattern) for pattern in _CARGO_ENV_UNSET)}
    print(f"Building {name}", flush=True)
    start = time.monotonic_ns()
    run(args, cwd=cwd, env=build_env)
    elapsed = time.monotonic_ns() - start
    if artifact:
        shutil.copyfile(artifact, exe)
        exe.chmod(0o755)
    original = digest(exe)
    run(["strip", "--strip-all", exe])
    result = dict(argv=list(map(str, args)), cwd=str(cwd), compile_ns=elapsed,
                  built_sha256=original, sha256=digest(exe), bytes=exe.stat().st_size,
                  source=name)
    if cargo_release:
        result["cargo_environment"] = dict(unset=list(_CARGO_ENV_UNSET))
    return result


def receipt(work, program, version):
    proof = json.loads((work / "receipt.json").read_bytes())
    exe, stripped = work / "release", work / "stripped"
    original = digest(exe)
    if (type(proof["schema"]) is not int or proof["schema"] != 1
            or "qq " + proof["compiler"] != version or proof["target"] != "native"
            or proof["release"] is not True or proof["backend_verified"] is not False
            or not re.fullmatch("[0-9a-f]{64}", proof["source_sha256"])
            or proof["artifact_bytes"] != exe.stat().st_size or proof["artifact_sha256"] != original
            or program["built_sha256"] != original or program["bytes"] != stripped.stat().st_size
            or program["sha256"] != digest(stripped)):
        raise ValueError("qq build did not match its receipt")
    return proof


def _qq_build_args(qq, source):
    return [qq, "build", "--release", source]


def verify_receipts(work, info, source):
    program = info["programs"]["qq"]
    argv, cwd = program.get("argv"), program.get("cwd")
    if (not isinstance(argv, list) or len(argv) != 6 or not all(isinstance(arg, str) for arg in argv)
            or not isinstance(cwd, str)):
        raise ValueError("Prepared command does not match qq build --release")
    compiler, output, checkout = Path(argv[0]), Path(argv[-1]), Path(cwd)
    # Prepared paths describe the original build. A copy still replays by digest.
    built_source = checkout / source.relative_to(ROOT)
    expected = [*_qq_build_args(compiler, built_source), "-o", output]
    if (any(not path.is_absolute() or ".." in path.parts for path in (compiler, output, checkout))
            or output.parts[-2:] != ("bin", "qq") or argv != list(map(str, expected))):
        raise ValueError("Prepared command does not match qq build --release")
    compiler_hash = info.get("qq_sha256")
    if compiler_hash is None:
        raise ValueError("Prepared build has no qq compiler digest. Run prepare again.")
    if compiler_hash != digest(compiler):
        raise ValueError("qq compiler changed since prepare")
    if receipt(work, program, info["tools"]["qq"]) != info["receipt"]:
        raise ValueError("Build receipt changed since prepare")


def build_qq(work, qq, source):
    os.environ["QQ_STD"] = str(ROOT / "std")
    os.environ["TMPDIR"] = str(work)
    (work / "bin").mkdir()
    args = _qq_build_args(qq, source)
    program = compile_one(work, "qq", args, ROOT)
    run([qq, "check", "--dead", "--warn-leaks", source], cwd=ROOT)
    run([qq, "fmt", "--check", source], cwd=ROOT)
    safety = json.loads(run([qq, "safety", "--json", source], cwd=ROOT).stdout)
    zero = ["root_unsafe_blocks", "root_uses_mem", "root_extern", "extern", "reachable_extern_count",
            "ownership_errors", "possible_leaks", "disproved"]
    if safety["ok"] is not True or any(type(safety[k]) is not int or safety[k] != 0 for k in zero):
        raise ValueError("qq safety gate failed")
    # Rebuild with a receipt outside the timer and compare before and after stripping.
    run([*args, "--receipt", work / "receipt.json", "-o", work / "release"], cwd=ROOT)
    run(["strip", "--strip-all", "-o", work / "stripped", work / "release"])
    proof = receipt(work, program, run([qq, "--version"], cwd=ROOT).stdout.strip())
    return {"qq": program}, proof, {k: v for k, v in safety.items() if isinstance(v, int)}
