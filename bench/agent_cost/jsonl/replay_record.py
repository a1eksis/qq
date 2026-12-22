"""Replay the exact source attempts retained in a JSON Lines pilot record."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from replay import HERE, ROOT, run, verify

EXPECTED_RUNS = {
    "qq_historical": 3,
    "qq_fresh": 3,
    "rust_fresh": 1,
    "go_fresh": 1,
    "python_fresh": 1,
}


def load_record(path: Path) -> dict[str, dict]:
    rows = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise SystemExit(f"{path}:{line_number}: {error}") from error
        name = row.get("run") if isinstance(row, dict) else None
        attempts = row.get("attempts") if isinstance(row, dict) else None
        if (
            not isinstance(name, str)
            or name in rows
            or not isinstance(attempts, list)
            or not attempts
            or not all(isinstance(source, str) and source.strip() for source in attempts)
        ):
            raise SystemExit(f"{path}:{line_number}: invalid or duplicate pilot row")
        rows[name] = row

    if set(rows) != set(EXPECTED_RUNS):
        raise SystemExit(f"pilot record runs differ from expected set: {sorted(rows)}")
    acceptance = "sha256:" + hashlib.sha256(
        (HERE / "task.txt").read_bytes() + (HERE / "replay.py").read_bytes()
    ).hexdigest()
    for name, row in rows.items():
        if (
            row.get("task") != "jsonl-six-case-v1"
            or row.get("result") != ("fail" if name == "qq_fresh" else "pass")
            or row.get("acceptance") != acceptance
            or row.get("retry_budget") != 2
            or len(row["attempts"]) != EXPECTED_RUNS[name]
        ):
            raise SystemExit(f"pilot record acceptance or retry metadata is invalid for {name}")
    return rows


def build_qq(work: Path, qq: Path, name: str, source: str, attempt: int):
    directory = work / name
    directory.mkdir(exist_ok=True)
    source_path = directory / f"attempt-{attempt}.qq"
    output = directory / f"program-{attempt}"
    source_path.write_text(source, encoding="utf-8")
    return subprocess.run(
        [str(qq), "build", "--release", "-O3", "-o", str(output), str(source_path)],
        check=False,
        cwd=directory,
        capture_output=True,
        timeout=120,
    ), output


def replay_record(work: Path, qq: Path, path: Path) -> None:
    rows = load_record(path)
    historical = rows["qq_historical"]
    result, program = build_qq(
        work, qq, "qq_historical", historical["attempts"][-1], len(historical["attempts"])
    )
    if result.returncode:
        detail = (result.stdout + result.stderr).decode(errors="replace")
        raise SystemExit(f"recorded qq source did not build\n{detail}")
    verify(work, [program])

    fresh = rows["qq_fresh"]
    for attempt, source in enumerate(fresh["attempts"], 1):
        result, _ = build_qq(work, qq, "qq_fresh", source, attempt)
        if result.returncode == 0:
            raise SystemExit(f"fresh qq attempt {attempt} unexpectedly compiled")

    rust_text = rows["rust_fresh"]["attempts"][0]
    marker = rust_text.find("\nuse ")
    if marker < 0:
        raise SystemExit("Rust pilot source has no manifest boundary")
    manifest = rust_text[:marker].rstrip() + "\n"
    rust_source = rust_text[marker + 1 :]
    fields = {}
    in_bin = False
    for line in manifest.splitlines():
        if line.strip() == "[[bin]]":
            in_bin = True
        elif line.startswith("["):
            in_bin = False
        if in_bin:
            key, separator, value = line.partition("=")
            if separator and key.strip() in ("name", "path"):
                fields[key.strip()] = json.loads(value.strip())
    if not fields.get("name") or not fields.get("path"):
        raise SystemExit("Rust pilot manifest must name one binary path")
    relative_source = Path(fields["path"])
    if relative_source.is_absolute() or ".." in relative_source.parts:
        raise SystemExit("Rust pilot source path must stay inside the replay directory")
    crate = work / "rust_fresh"
    source_path = crate / relative_source
    source_path.parent.mkdir(parents=True, exist_ok=True)
    (crate / "Cargo.toml").write_text(manifest, encoding="utf-8")
    source_path.write_text(rust_source, encoding="utf-8")
    target = crate / "target"
    run(["cargo", "build", "--release", "--offline", "-j1", "--target-dir", target], crate)
    verify(work, [target / "release" / fields["name"]])

    go_dir = work / "go_fresh"
    go_dir.mkdir()
    go_source = go_dir / "main.go"
    go_source.write_text(rows["go_fresh"]["attempts"][0], encoding="utf-8")
    go_bin = go_dir / "program"
    run(["go", "build", "-o", go_bin, go_source], go_dir)
    verify(work, [go_bin])

    python_dir = work / "python_fresh"
    python_dir.mkdir()
    python_source = python_dir / "main.py"
    python_source.write_text(rows["python_fresh"]["attempts"][0], encoding="utf-8")
    verify(work, [sys.executable, "-B", python_source])
    print("pilot record: 4 final sources pass all six cases, 3 fresh qq submissions fail to compile")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--record",
        type=Path,
        default=HERE.parent / "pilots/20261222_jsonl.jsonl",
        help="source-history JSONL record",
    )
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq", metavar="PATH")
    args = parser.parse_args()
    qq = args.qq.resolve()
    if not qq.is_file():
        parser.error(f"qq compiler does not exist: {qq}")
    os.environ.update(QQ_STD=str(ROOT / "std"), GOPROXY="off", GOTOOLCHAIN="local")
    with tempfile.TemporaryDirectory() as directory:
        replay_record(Path(directory).resolve(), qq, args.record.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
