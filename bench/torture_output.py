"""Capture and compare program output without newline conversion or lost bytes."""
from __future__ import annotations

import difflib
import os
from pathlib import Path
import signal
import subprocess
from typing import Sequence


def decode_output(data: bytes) -> str:
    # Preserve arbitrary qq strings, including non-UTF-8 bytes, for exact comparison.
    return data.decode("utf-8", "surrogateescape")


def run_cmd(
    cmd: Sequence[str], timeout_s: float, cwd: str | Path, env: dict[str, str] | None = None,
) -> tuple[int, str, str, bool]:
    try:
        proc = subprocess.Popen(
            cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=os.name == "posix",
        )
    except OSError as exc:
        return -1, "", f"cannot execute {cmd[0]}: {exc}", False
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, decode_output(out), decode_output(err), False
    except subprocess.TimeoutExpired:
        # qq run may have spawned a compiler or a target program with our pipes.
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            pass
        try:
            out, err = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired as exc:
            out, err = exc.stdout or b"", exc.stderr or b""
        return -9, decode_output(out), decode_output(err), True


def diff_lines(ref_name: str, ref_out: str, got_name: str, got_out: str, max_lines: int = 24) -> list[str]:
    def lines(text: str) -> list[str]:
        # Show the terminator, including its absence on the last line.
        return [repr(line) for line in text.encode("utf-8", "surrogateescape").splitlines(keepends=True)]

    diff = list(difflib.unified_diff(
        lines(ref_out), lines(got_out), fromfile=ref_name, tofile=got_name, n=2, lineterm="",
    ))
    if len(diff) > max_lines:
        diff = diff[:max_lines] + [f"... ({len(diff) - max_lines} more diff lines)"]
    return diff
