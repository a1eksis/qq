"""Verify the JSON Lines submissions and emit JSONL for score.cjs."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RUST = HERE / "rust"


def cases():
    for name, rows, newline, final in [
        ("empty", [], "\n", False),
        ("all_rejected", [
            {"ok": False, "cost": 1_000_000_000},
            {"cost": 19, "ok": False},
        ], "\r\n", True),
        ("zero", [{"cost": 0, "ok": True}], "\n", False),
        ("mixed", [
            {"ok": True, "cost": 107},
            {"cost": 800, "ok": False},
            {"cost": 0, "ok": True},
            {"ok": True, "cost": 32},
        ], "\n", True),
        ("escaped", [
            {"note": '雪\t"ok":true, "cost":99\\\r\n', "ok": False, "cost": 41},
            {"cost": 73, "other_cost": -2.5, "tag": None, "ok": True},
            {"is_ok": False, "ok": True, "text": "}, {", "cost": 9},
        ], "\r\n", False),
        ("wide_sum", [
            *[{"ok": True, "cost": 1_000_000_000} for _ in range(5)],
            {"cost": 1, "ok": True},
        ], "\n", False),
    ]:
        accepted = [row["cost"] for row in rows if row["ok"]]
        expected = f"{sum(accepted)} {len(accepted)}\n".encode()
        lines = []
        for i, row in enumerate(rows):
            if i % 2:
                lines.append(json.dumps(row, separators=(",", ":")))
            else:
                lines.append("\t" + json.dumps(row, ensure_ascii=False, separators=(", ", " :\t")) + " ")
        data = newline.join(lines) + (newline if final else "")
        yield name, data.encode(), expected


def run(cmd, cwd, data=None):
    result = subprocess.run(cmd, cwd=cwd, input=b"" if data is None else data,
                            capture_output=True, timeout=120)
    if result.returncode:
        detail = (result.stdout + result.stderr).decode(errors="replace")
        raise SystemExit(f"{' '.join(map(str, cmd))} exited {result.returncode}\n{detail}")
    return result.stdout


def verify(work, program, failures=()):
    wrong = {}
    for name, data, expected in cases():
        path = work / f"{name}.jsonl"
        path.write_bytes(data)
        actual = run([*program, path], work)
        if actual != expected:
            wrong[name] = (expected, actual)
    if set(wrong) != set(failures):
        raise SystemExit(f"{program[-1]} expected failures {failures}, got (expected, actual) {wrong}")


def verify_rust(work, crate, failures=()):
    target = work / "target"
    run(["cargo", "build", "--release", "--offline", "--locked", "-j1", "--target-dir", target], crate)
    verify(work, [target / "release/sum-costs"], failures)


def submissions(work, qq):
    run([qq, "build", "--release", "-O3", "-o", work / "qq", HERE / "qq/main.qq"], work)
    verify(work, [work / "qq"])
    verify_rust(work, RUST)
    verify(work, [sys.executable, "-B", HERE / "python/main.py"])
    run(["go", "build", "-o", work / "go", HERE / "go/main.go"], work)
    verify(work, [work / "go"])
    return {
        "qq": [(HERE / "qq/main.qq").read_bytes()],
        "rust": [(RUST / "Cargo.toml").read_bytes() + (RUST / "src/main.rs").read_bytes()],
        "python": [(HERE / "python/main.py").read_bytes()],
        "go": [(HERE / "go/main.go").read_bytes()],
    }


def control(work):
    crate = work / "rust"
    (crate / "src").mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(RUST / name, crate / name)
    path = crate / "src/main.rs"
    good = (RUST / "src/main.rs").read_bytes()
    if good.count(b"if record.ok {") != 1:
        raise SystemExit("Expected one Rust acceptance condition")
    bad = good.replace(b"if record.ok {", b"if record.ok && record.cost > 0 {")
    path.write_bytes(bad)
    verify_rust(work, crate, ("mixed", "zero"))

    patch = b"".join(difflib.diff_bytes(difflib.unified_diff, bad.splitlines(True),
                                        good.splitlines(True), b"a/src/main.rs", b"b/src/main.rs"))
    run(["git", "apply", "--whitespace=error", "-"], crate, patch)
    if path.read_bytes() != good:
        raise SystemExit("Repair did not restore the original Rust source")
    verify_rust(work, crate)
    return {"synthetic-repair": [(crate / "Cargo.toml").read_bytes() + bad, patch]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq", metavar="PATH")
    parser.add_argument("--control", action="store_true", help="only replay the synthetic Rust repair")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory).resolve()
        os.environ.update(QQ_STD=str(ROOT / "std"), GOPROXY="off", GOTOOLCHAIN="local")
        rows = control(work) if args.control else submissions(work, args.qq.resolve())
    acceptance = "sha256:" + hashlib.sha256(
        (HERE / "task.txt").read_bytes() + Path(__file__).read_bytes()).hexdigest()
    for name, attempts in rows.items():
        print(json.dumps(dict(run=name, task="jsonl-pilot", result="pass",
                              acceptance=acceptance, retry_budget=1 if args.control else 0,
                              attempts=[source.decode() for source in attempts])))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
