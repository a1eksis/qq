#!/usr/bin/env python3
"""Verify browser key state, blur reset and fixed-shape gamepad polling."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''import std/web

mut pad web.GamepadState

on_down(k word) uses io:
 if k == 65 && web.key_held(k): web.log("keydown-held")

on_up(k word) uses io:
 if k == 65 && !web.key_held(k): web.log("keyup-cleared")

after_blur(ts f64) uses io:
 if web.key_held(65): web.log("blur-held") else: web.log("blur-cleared")

pointer(kind word, x, y f64) uses io:
 if kind == web.PTR_UP: web.log("pointer-up")

main() uses io state:
 e = web.node(web.body(), "div", "probe")
 web.on_keydown(e, on_down)
 web.on_keyup(e, on_up)
 web.on_pointer(e, pointer)
 if web.gamepad_count() == 1: web.log("gamepad-count")
 if web.gamepad(0, &pad):
  if pad.buttons[1] == 0.0625: web.log("gamepad-button")
  if pad.axes[0] == 0.25: web.log("gamepad-axis")
 web.request_frame(after_blur)
'''


def run(qq: Path, source: Path, env: dict, events: str) -> str:
    result = subprocess.run(
        [str(qq), "run", "-t", "web", "--release", "--strict-borrows", str(source)],
        cwd=ROOT,
        env=dict(env, QQ_WEB_EVENTS=events),
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result.stdout


def check(qq: Path) -> None:
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-web-input-") as tmp:
        td = Path(tmp)
        source = td / "input.qq"
        source.write_text(SOURCE)
        out = td / "web"
        subprocess.run(
            [str(qq), "build", "-t", "web", "--release", "--strict-borrows", "--verify-output", "-o", str(out), str(source)],
            cwd=ROOT,
            env=env,
            check=True,
            timeout=60,
        )
        runtime = (out / "qq_web.js").read_text()
        subprocess.run(["node", ROOT / "bench/web_input.cjs", out / "qq_web.js"], check=True, timeout=30)
        assert "web_gamepad_count" in runtime and "web_gamepad(index,p)" in runtime
        output = run(qq, source, env, "keydown:#probe=65;blur:;frame:16;keyup:#probe=65;pointer:#probe=down,1,2;pointer:#probe=up,3,4")
        lines = set(output.splitlines())
        assert {"keydown-held", "blur-cleared", "keyup-cleared", "pointer-up", "gamepad-count", "gamepad-button", "gamepad-axis"} <= lines, output

        lean = td / "lean.qq"
        lean.write_text("import std/web\nmain() uses io: web.log(\"lean\")\n")
        lean_out = td / "lean-web"
        subprocess.run(
            [str(qq), "build", "-t", "web", "--release", "--strict-borrows", "--verify-output", "-o", str(lean_out), str(lean)],
            cwd=ROOT,
            env=env,
            check=True,
            timeout=60,
        )
        lean_runtime = (lean_out / "qq_web.js").read_text()
        assert "web_key_held" not in lean_runtime
        assert "web_gamepad_count" not in lean_runtime
    print("browser keyup, blur reset, held-key state and gamepad polling PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    check(parser.parse_args().qq)
