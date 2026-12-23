"""Replay the exact source attempts retained in a JSON Lines pilot record."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from replay import HERE, ROOT, run, verify

EXPECTED_RUNS = {
    "qq_historical": 3,
    "qq_fresh": 3,
    "qq_fresh_repeat": 3,
    "rust_fresh": 1,
    "rust_fresh_repeat": 2,
    "go_fresh": 1,
    "python_fresh": 1,
}
EXPECTED_POST_VERIFICATION = {"rust_fresh_repeat": 1}
EXPECTED_FRESH_RUNS = {
    "go_blind_fresh_20261222_01": ("go", 1),
    "rust_blind_fresh_20261222_01": ("rust", 1),
    "python_blind_fresh_20261222_01": ("python", 1),
    "qq_blind_fresh_20261222_01": ("qq", 2),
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
        post_verification = row.get("post_verification_attempts", []) if isinstance(row, dict) else None
        if (
            not isinstance(name, str)
            or name in rows
            or not isinstance(attempts, list)
            or not attempts
            or not all(isinstance(source, str) and source.strip() for source in attempts)
            or not isinstance(post_verification, list)
            or not all(isinstance(source, str) and source.strip() for source in post_verification)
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
            or len(row.get("post_verification_attempts", [])) != EXPECTED_POST_VERIFICATION.get(name, 0)
            or row.get("post_verification_attempts") and row.get("result") != "pass"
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


def replay_qq_history(work: Path, qq: Path, name: str, attempts: list[str], compile_failures: set[int]) -> None:
    for attempt, source in enumerate(attempts, 1):
        result, program = build_qq(work, qq, name, source, attempt)
        should_fail = attempt in compile_failures
        if should_fail:
            if result.returncode == 0:
                raise SystemExit(f"{name} attempt {attempt} unexpectedly compiled")
            continue
        if result.returncode:
            detail = (result.stdout + result.stderr).decode(errors="replace")
            raise SystemExit(f"recorded {name} source did not build\n{detail}")
        verify(work, [program])


def rust_files(name: str, text: str) -> tuple[str, str, str, str]:
    marker = text.find("\nuse ")
    if marker < 0:
        raise SystemExit(f"{name}: Rust source has no manifest boundary")
    manifest = text[:marker].rstrip() + "\n"
    source = text[marker + 1 :]
    package_name = None
    fields = {}
    in_package = False
    in_bin = False
    for line in manifest.splitlines():
        if line.strip() == "[package]":
            in_package = True
            in_bin = False
        elif line.strip() == "[[bin]]":
            in_package = False
            in_bin = True
        elif line.startswith("["):
            in_package = False
            in_bin = False
        if in_package and line.startswith("name"):
            key, separator, value = line.partition("=")
            if separator and key.strip() == "name":
                package_name = json.loads(value.strip())
        if in_bin:
            key, separator, value = line.partition("=")
            if separator and key.strip() in ("name", "path"):
                fields[key.strip()] = json.loads(value.strip())
    if not fields:
        fields = {"name": package_name, "path": "src/main.rs"}
    if not fields.get("name"):
        fields["name"] = package_name
    if not fields.get("path"):
        fields["path"] = "src/main.rs"
    if not fields.get("name") or not fields.get("path"):
        raise SystemExit(f"{name}: manifest must identify a package binary")
    relative_source = Path(fields["path"])
    if relative_source.is_absolute() or ".." in relative_source.parts:
        raise SystemExit(f"{name}: source path must stay inside the replay directory")
    return manifest, source, fields["name"], str(relative_source)


def replay_rust(work: Path, name: str, attempts: list[str]) -> None:
    crate = work / name
    expected_format_failures = {1} if name == "rust_fresh_repeat" else set()
    target = crate / "target"
    for attempt, text in enumerate(attempts, 1):
        manifest, source, binary_name, relative_path = rust_files(name, text)
        source_path = crate / relative_path
        source_path.parent.mkdir(parents=True, exist_ok=True)
        (crate / "Cargo.toml").write_text(manifest, encoding="utf-8")
        source_path.write_text(source, encoding="utf-8")
        formatted = subprocess.run(
            ["cargo", "fmt", "--", "--check"],
            cwd=crate,
            capture_output=True,
            check=False,
            timeout=120,
        )
        expected_format_failure = attempt in expected_format_failures
        if (formatted.returncode != 0) != expected_format_failure:
            detail = (formatted.stdout + formatted.stderr).decode(errors="replace")
            raise SystemExit(
                f"{name} attempt {attempt} formatting result changed\n{detail}"
            )
        run(
            ["cargo", "build", "--release", "--offline", "-j1", "--target-dir", target],
            crate,
        )
        verify(work, [target / "release" / binary_name])


def replay_record(work: Path, qq: Path, path: Path) -> None:
    rows = load_record(path)
    replay_qq_history(work, qq, "qq_historical", rows["qq_historical"]["attempts"], {1, 2})
    replay_qq_history(work, qq, "qq_fresh", rows["qq_fresh"]["attempts"], {1, 2, 3})
    replay_qq_history(work, qq, "qq_fresh_repeat", rows["qq_fresh_repeat"]["attempts"], {1, 2})

    for name in ("rust_fresh", "rust_fresh_repeat"):
        replay_rust(work, name, rows[name]["attempts"])
    replay_rust(work, "rust_fresh_repeat_post", rows["rust_fresh_repeat"]["post_verification_attempts"])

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
    print("pilot record: all accepted sources pass six cases, qq failed-attempt histories replay, the Rust repeat is accepted at attempt two, and one post-verification Rust source is retained separately")


def load_fresh_record(path: Path) -> dict[str, dict]:
    rows = {}
    task_text = (HERE / "task.txt").read_text(encoding="utf-8").strip()
    acceptance = "sha256:" + hashlib.sha256(
        (HERE / "task.txt").read_bytes() + (HERE / "replay.py").read_bytes()
    ).hexdigest()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise SystemExit(f"{path}:{line_number}: {error}") from error
        name = row.get("run") if isinstance(row, dict) else None
        if not isinstance(name, str) or name in rows or name not in EXPECTED_FRESH_RUNS:
            raise SystemExit(f"{path}:{line_number}: unknown or duplicate fresh pilot run")
        attempts = row.get("attempts")
        inputs = row.get("inputs")
        if (
            not isinstance(attempts, list)
            or not attempts
            or not all(isinstance(source, str) and source.strip() for source in attempts)
            or not isinstance(inputs, list)
            or len(inputs) != len(attempts)
            or not all(isinstance(text, str) and text.strip() for text in inputs)
            or task_text not in inputs[0]
            or any("/tmp/" in text for text in inputs)
        ):
            raise SystemExit(f"{path}:{line_number}: invalid attempts, inputs or checkout path")
        _language, count = EXPECTED_FRESH_RUNS[name]
        if (
            row.get("task") != "jsonl-six-case-v1"
            or row.get("result") != "pass"
            or row.get("retry_budget") != 1
            or row.get("acceptance") != acceptance
            or len(attempts) != count
        ):
            raise SystemExit(f"{path}:{line_number}: mismatched task, acceptance or retry metadata")
        rows[name] = row
    if set(rows) != set(EXPECTED_FRESH_RUNS):
        raise SystemExit(f"fresh pilot runs differ from expected set: {sorted(rows)}")
    return rows


def matches_first_error(feedback: str, detail: str) -> bool:
    # The original pair became a single diagnostic at the same binding.
    pattern = r":(\d+:\d+): error\[(E\d+)\]: ([^\r\n]+)"
    recorded = re.findall(pattern, feedback)
    current = re.findall(pattern, detail)
    if [code for _, code, _ in recorded] != ["E112", "E116"]:
        return False
    if current == recorded:
        return True
    return (
        len(current) == 1
        and current[0][:2] == recorded[1][:2]
        and current[0][2].startswith("cannot use 'else' on a fallible expression")
    )


def replay_fresh_record(work: Path, qq: Path, path: Path) -> None:
    rows = load_fresh_record(path)
    for name, (language, _) in EXPECTED_FRESH_RUNS.items():
        attempts = rows[name]["attempts"]
        if language == "qq":
            for attempt, source in enumerate(attempts, 1):
                result, program = build_qq(work, qq, name, source, attempt)
                detail = (result.stdout + result.stderr).decode(errors="replace")
                if attempt == 1:
                    if result.returncode != 1 or not matches_first_error(rows[name]["inputs"][1], detail):
                        raise SystemExit(f"expected qq to reject 'else' on the fallible read\n{detail}")
                else:
                    if result.returncode:
                        raise SystemExit(f"qq repaired source did not build\n{detail}")
                    verify(work, [program])
            continue

        directory = work / name
        directory.mkdir()
        source = attempts[0]
        if language == "rust":
            manifest, body, binary, relpath = rust_files(name, source)
            source_path = directory / relpath
            source_path.parent.mkdir(parents=True, exist_ok=True)
            (directory / "Cargo.toml").write_text(manifest, encoding="utf-8")
            source_path.write_text(body, encoding="utf-8")
            target = work / f"{name}-target"
            run(["cargo", "build", "--release", "--offline", "-j1", "--target-dir", target], directory)
            verify(work, [target / "release" / binary])
        elif language == "go":
            source_path = directory / "main.go"
            source_path.write_text(source, encoding="utf-8")
            binary = directory / "program"
            run(["go", "build", "-o", binary, source_path], directory)
            verify(work, [binary])
        else:
            source_path = directory / "main.py"
            source_path.write_text(source, encoding="utf-8")
            verify(work, [sys.executable, "-B", source_path])
    print("fresh pilot record: four submissions checked, all four accepted, qq repair replayed, six cases each")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="replay the fresh-context JSON Lines pilot",
    )
    parser.add_argument(
        "--record",
        type=Path,
        help="source-history JSONL record",
    )
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq", metavar="PATH")
    args = parser.parse_args()
    qq = args.qq.resolve()
    if not qq.is_file():
        parser.error(f"qq compiler does not exist: {qq}")
    os.environ.update(QQ_STD=str(ROOT / "std"), GOPROXY="off", GOTOOLCHAIN="local")
    default_record = (
        HERE.parent / "pilots/20261222_jsonl_blind_fresh.jsonl"
        if args.fresh
        else HERE.parent / "pilots/20261222_jsonl.jsonl"
    )
    record = args.record.resolve() if args.record else default_record
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory).resolve()
        if args.fresh:
            replay_fresh_record(work, qq, record)
        else:
            replay_record(work, qq, record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
