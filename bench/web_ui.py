#!/usr/bin/env python3
"""Replay web UI gestures in the compiler's Node runner and compare idle frames."""

import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def check(qq: Path, release: bool) -> None:
    # Each row ends with the pointer outside so hover colors cannot mask lost state.
    gestures = [
        ("gain", (280, 73)), ("offset", (297, 94)), ("channels", (297, 194)),
        ("cross", (24, 173), (24, 113)), ("reset", (78, 218)),
        ("volume", (180, 33), (245, 33)), ("fps", (297, 53)),
        ("dark", (24, 113)), ("mute", (24, 173)), ("apply", (30, 218)),
        ("edit", (150, 73)), ("restore", (78, 218)),
    ]
    events, frames = [], {}
    for key, start, *end in gestures:
        x, y = start
        a, b = end[0] if end else start
        events += [f"pointer:#ui=down,{x},{y}", f"pointer:#ui=move,{a},{b}",
                   f"pointer:#ui=up,{a},{b}", "pointer:#ui=move,0,0"]
        frames[key] = 3 + len(events)
    cmd = [qq, "run", "-t", "web", *(["--release"] if release else []), "examples/web_ui.qq"]
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_WEB_TRACE="1", QQ_WEB_EVENTS=";".join(events))
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and "WEB_UI_OK" in p.stdout, (p.stdout, p.stderr)
    trace, = [json.loads(line[10:]) for line in p.stderr.splitlines() if line.startswith("WEB_TRACE ")]
    canvas, = trace
    draws = canvas["draws"]
    assert canvas["id"] == "ui" and len(draws) == 4 + len(events)
    assert all(d["op"] == "blit" and d["len"] == 320 * 240 * 4 for d in draws)
    crc = [d["crc"] for d in draws]
    assert crc[0] == crc[1] != crc[3]
    idle = {"start": crc[3], **{name: crc[i] for name, i in frames.items()}}
    same = {"cross": "channels", "reset": "start", "apply": "mute", "restore": "apply"}
    prev = "start"
    for key in frames:
        if key in same:
            assert idle[key] == idle[same[key]], (key, idle)
        else:
            assert idle[key] != idle[prev], (key, idle)
        prev = key
    print("release" if release else "dev", len(gestures), "gestures,", len(draws), "frames passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    for mode in (False, True):
        check(args.qq.resolve(), mode)
