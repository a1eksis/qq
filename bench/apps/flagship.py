"""Shared build, source accounting and direct executable checks for the flagship apps."""
import hashlib
import json
import os
import shutil
import time
from pathlib import Path

from agent_cost.compare_langs import tokenize_batch
from measure import run

ROOT = Path(__file__).resolve().parents[2]
QQ_PROGRAMS = ("qq-direct", "qq-native")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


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


def build_qq(work, qq, source):
    os.environ["QQ_STD"] = str(ROOT / "std")
    os.environ["TMPDIR"] = str(work)
    (work / "bin").mkdir()
    programs = {}
    for name, target in zip(QQ_PROGRAMS, ["x86_64-linux", "native"]):
        args = [qq, "build", "-t", target, "-O3", "--release", source]
        programs[name] = compile_one(work, name, args, ROOT)
    run([qq, "check", "--dead", "--warn-leaks", source], cwd=ROOT)
    run([qq, "fmt", "--check", source], cwd=ROOT)
    safety = json.loads(run([qq, "safety", "--json", source], cwd=ROOT).stdout)
    zero = ["root_unsafe_blocks", "root_uses_mem", "root_extern", "extern", "reachable_extern_count",
            "ownership_errors", "possible_leaks", "disproved"]
    if not safety["ok"] or any(safety[key] for key in zero):
        raise ValueError("qq safety gate failed")
    # Verify a second build outside compile timing and compare the actual measured bytes.
    receipt = work / "receipt.json"
    run([qq, "build", "-t", "x86_64-linux", "-O3", "--release", "--verify-output",
         "--receipt", receipt, "-o", work / "verified", source], cwd=ROOT)
    proof = json.loads(receipt.read_text())
    if (not proof["backend_verified"] or proof["artifact_sha256"] != programs["qq-direct"]["sha256"]
            or digest(work / "verified") != proof["artifact_sha256"]):
        raise ValueError("Direct build did not match the verified executable")
    return programs, proof, {k: v for k, v in safety.items() if isinstance(v, int)}
