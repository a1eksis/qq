#!/usr/bin/env python3
"""Replay web UI gestures in the compiler's Node runner and compare idle frames."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check_input(qq: Path, release: bool) -> None:
    source = """import std/web
show(s str) uses io: web.log(s)
raw(p const *byte,n word) uses io: print_u(n as uint)
main() uses io:
 assert(946684800000 <= sys_unix_ms() < 4102444800000)
 e=web.node(web.body(),"input","q")
 web.on_text(e,show)
 web.on_input(e,raw)
 web.on_text(e,|s| web.log(s))
"""
    with tempfile.TemporaryDirectory() as tmp:
        app = Path(tmp) / "input.qq"
        app.write_text(source)
        cmd = [qq, "run", "-t", "web", *(["--release"] if release else []), app]
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_WEB_EVENTS="input:#q=AΩ🦊;input:#q=")
        p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
        assert p.returncode == 0 and p.stdout.splitlines() == ["AΩ🦊", "7", "AΩ🦊", "", "0", ""], (p.stdout, p.stderr)
        if not release:
            # The browser bindings use different host APIs from the Node runner.
            subprocess.run([qq, "build", "-t", "web", "-o", tmp, app], cwd=ROOT, env=env, check=True, timeout=30)
            js = (Path(tmp) / "qq_web.js").read_text() + """
import assert from "node:assert/strict";
let crypto, Date;
const mem = new WebAssembly.Memory({initial: 1});
const {env} = createWebImports({}, {mem});
assert.equal(env.sys_random(0, 0), 0);
for (crypto of [undefined, {}, {getRandomValues(){throw Error()}}])
    assert.equal(env.sys_random(4, 1), -1);
crypto = {getRandomValues(s){s.fill(42)}};
assert.equal(env.sys_random(4, 1), 0);
assert.equal(new Uint8Array(mem.buffer)[4], 42);
assert.equal(env.sys_unix_ms(), -1n);
for (const [t, result] of [[-2, -1n], [0, 0n], [1700000000123, 1700000000123n], [NaN, -1n], [2**53, -1n]]) {
    Date = {now: () => t};
    assert.equal(env.sys_unix_ms(), result);
}
"""
            subprocess.run(["node", "--input-type=module"], input=js, text=True, check=True, timeout=30)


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
        check_input(args.qq.resolve(), mode)
        check(args.qq.resolve(), mode)
