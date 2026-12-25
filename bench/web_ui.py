#!/usr/bin/env python3
"""Replay the same gestures on Canvas2D and WebGPU in the Node runner."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check_output(qq: Path, release: bool) -> None:
    # Write past a pipe buffer, reuse the storage and mix raw writes with lines.
    source = r"""import std/io
import std/os
import std/str
main() uses io alloc mem:
 // The Node runners reuse guest storage across lookups of different names.
 assert(os.env("toString")==none)
 assert((os.env("constructor") ?? "")=="own")
 plain=os.env("QQ_INPUT_TEXT") ?? ""
 empty=os.env("QQ_INPUT_EMPTY") ?? "missing"
 assert((os.env("\xef\xbb\xbfQQ_INPUT_TEXT") ?? "") == "leading")
 assert(plain=="plain"&&empty=="")
 assert(plain.ptr==(os.env("QQ_INPUT_TEXT") ?? "").ptr)
 assert(empty.ptr==(os.env("QQ_INPUT_EMPTY") ?? "missing").ptr)
 b=str.repeat("a",131072)
 io.print(b.as_str())
 for i..b.len: b[i]='b'
 io.println("\xff\x00")
 io.println("")
 io.eprint(b.as_str())
 io.eprintln("\xef\xbb\xbfΩ🦊")
 finish()?
finish()!overflow: fail overflow
"""
    with tempfile.TemporaryDirectory() as tmp:
        app = Path(tmp) / "output.qq"
        app.write_text(source, encoding="utf-8")
        for target in ("wasm32", "web"):
            cmd = [qq, "run", "-t", target, *(["--release"] if release else []), app]
            env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_INPUT_TEXT="plain", QQ_INPUT_EMPTY="")
            env.pop("TOSTRING" if os.name == "nt" else "toString", None)
            env["constructor"] = "own"
            env["\ufeffQQ_INPUT_TEXT"] = "leading"
            p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=30)
            assert p.returncode == 1 and p.stdout == b"a" * 131072 + b"\xff\0\n\n", (cmd, p.returncode, len(p.stdout))
            assert p.stderr == b"b" * 131072 + "\ufeffΩ🦊\nqq error: overflow\n".encode(), (cmd, len(p.stderr))


def check_input(qq: Path, release: bool) -> None:
    source = """import std/web
show(s str) uses io: web.log(s)
raw(s str) uses io: print_u(s.len as uint)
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
let input, next = 16;
const seen = [], live = [];
const body = {addEventListener(type, cb) {
    assert.equal(type, "input");
    input = value => cb({target: {value}});
}};
const bridge = createWebImports({body}, {mem, exports: {
    qq_alloc(n) {
        const p = next;
        next += n;
        if (next > mem.buffer.byteLength) mem.grow(Math.ceil(n / 65536));
        live.push(p);
        if (seen.length === 1 && live.length === 1) { input("nested"); mem.grow(1); }
        return p;
    },
    qq_free(p) { assert.equal(p, live.pop()); },
    __qq_tbl: {get: () => (cb, p, n) => seen.push(new TextDecoder().decode(new Uint8Array(mem.buffer, Number(p), Number(n))))}
}}).env;
bridge.web_on_text(bridge.web_body(), 1, 2);
const edge = "雪".repeat(65536);
input("warm");
input("outer");
input(edge);
input(edge + "!");
assert.deepEqual(seen.slice(0, 3), ["warm", "nested", "outer"]);
assert.ok(seen.length === 5 && seen[3] === edge && seen[4] === edge + "!");
assert.equal(live.length, 0);
assert.equal(env.sys_random(0, 0), 0);
for (crypto of [undefined, {}, {getRandomValues(){throw Error()}}])
    assert.equal(env.sys_random(4, 1), -1);
crypto = {getRandomValues(s){s.fill(42)}};
assert.equal(env.sys_random(4, 1), 0);
assert.equal(new Uint8Array(mem.buffer)[4], 42);
const unavailable = -(1n << 63n);
assert.equal(env.sys_unix_ms(), -1n);
assert.equal(env.sys_clock_ms(0), unavailable);
for (const [t, result] of [[-2, -1n], [-1, -1n], [0, 0n], [1700000000123, 1700000000123n], [NaN, -1n], [2**53, -1n]]) {
    Date = {now: () => t};
    assert.equal(env.sys_unix_ms(), result);
    assert.equal(env.sys_clock_ms(0), Number.isSafeInteger(t) ? BigInt(t) : unavailable);
    assert.equal(env.sys_clock_ms(1), unavailable);
}
"""
            subprocess.run(["node", "--input-type=module"], input=js, text=True, check=True, timeout=30)


def check_input_lifetime(qq: Path) -> None:
    source = """import std/web
mut held str
remember(s str) uses state: held=s
read_held() byte uses mem state:
 if held.len == 0: return 0
 held[0]
main() uses io state:
 e=web.node(web.body(),\"input\",\"q\")
 web.on_input(e,remember)
"""
    with tempfile.TemporaryDirectory() as tmp:
        app = Path(tmp) / "input_lifetime.qq"
        app.write_text(source, encoding="utf-8")
        p = subprocess.run([qq, "check", app], cwd=ROOT,
                           env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                           capture_output=True, text=True, timeout=30)
        assert p.returncode != 0 and "E122" in p.stderr, p.stderr


def check_boot(qq: Path) -> None:
    # The browser entry point starts once, even if WebGPU is present but unavailable.
    for app, gpu, marker in (("web_counter", False, "WEB_COUNTER_OK"), ("web_ui", True, "WEB_UI_OK crc1=")):
        with tempfile.TemporaryDirectory() as tmp:
            source = ROOT / "examples" / f"{app}.qq"
            exports = []
            if app == "web_counter":
                # The host can call rate with indices never passed by the app.
                extra = Path(tmp) / source.name
                extra.write_text(source.read_text() + """
rate(i uint) f64 uses panic:
 rates f64[2]=[64.0,128.0]
 rates[i]
update(dt f64) uses io alloc panic state: change((dt*rate(0)) as int)
""")
                source = extra
                exports = ["--export", "update", "--export", "rate"]
            subprocess.run([qq, "build", "-t", "web", "--release", *exports, "-o", tmp, source],
                           cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=30)
            js = (Path(tmp) / "qq_web.js").read_text()
            assert ("web_gpu_present(" in js) == gpu
            js = """
import {readFileSync} from "node:fs";
const wasm = readFileSync("app.wasm");
const fetch = async () => ({arrayBuffer: async () => wasm});
let probes = 0;
const OffscreenCanvas = class { transferToImageBitmap() {} };
const navigator = {gpu: {requestAdapter() { probes++; return Promise.resolve(null) }}};
const ids = new Map();
function element() {
    return {style: {}, appendChild() {}, setAttribute(k, v) { if (k === "id") ids.set(v, this) },
            addEventListener(k, f) { this[k] = f }, getContext(k) { if (k === "2d") return this },
            putImageData() {}, clearRect() {}, fillRect() {}, fillText() {}};
}
const window = {}, document = {body: element(), createElement: element, getElementById: k => ids.get(k)};
""" + js + """
const {instance} = await ready;
console.log("probes", probes);
"""
            if exports:
                js += """
import assert from "node:assert/strict";
const api = instance.exports;
assert(!("change" in api));
assert.equal(api.update(1 / 64), undefined);
api.update(1 / 16);
assert.equal(ids.get("count").textContent, "Count: 5");
assert.equal(api.rate(1n), 128);
assert.throws(() => api.rate(2n), e => e.qqTrap === 5);
"""
            p = subprocess.run(["node", "--input-type=module"], cwd=tmp, input=js, capture_output=True, text=True, timeout=30)
            assert p.returncode == 0 and p.stdout.count(marker) == 1 and f"probes {int(gpu)}" in p.stdout.splitlines(), (p.stdout, p.stderr)


def check(qq: Path, release: bool, gpu: bool) -> None:
    # Each row ends with the pointer outside so hover colors cannot mask lost state.
    gestures = [
        ("gain", (280, 73)), ("offset", (297, 94)), ("channels", (297, 194)),
        ("cross", (24, 173), (24, 113)), ("reset", (78, 218)),
        ("volume", (180, 33), (245, 33)),
        # A release can arrive beyond the last move of a captured drag.
        ("release", (180, 33), (210, 33), (245, 33)), ("fps", (297, 53)),
        ("dark", (24, 113)), ("mute", (24, 173)), ("apply", (30, 218)),
        ("edit", (150, 73)), ("restore", (78, 218)),
    ]
    events, frames = [], {}
    for key, start, *end in gestures:
        x, y = start
        a, b = end[0] if end else start
        u, v = end[-1] if end else start
        events += [f"pointer:#ui=down,{x},{y}", f"pointer:#ui=move,{a},{b}",
                   f"pointer:#ui=up,{u},{v}", "pointer:#ui=move,0,0"]
        frames[key] = 3 + len(events)
    cmd = [qq, "run", "-t", "web", "--strict-borrows", *(["--release"] if release else []), "examples/web_ui.qq"]
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_WEB_TRACE="1", QQ_WEB_EVENTS=";".join(events),
               QQ_WEB_GPU="1" if gpu else "0")
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and "WEB_UI_OK" in p.stdout, (p.stdout, p.stderr)
    trace, = [json.loads(line[10:]) for line in p.stderr.splitlines() if line.startswith("WEB_TRACE ")]
    if gpu:
        canvas, = trace
        draws = canvas["draws"]
        assert canvas["backend"] == "webgpu"
        assert canvas["pipelines"] == 1 and canvas["submits"] == len(draws)
        assert canvas["bitmapsCreated"] == canvas["bitmapsClosed"] == 0
        assert all(d["op"] == "gpu_draw" and d["verts"] == 4 and d["bytes"] == 64 * d["instances"] for d in draws)
        assert draws[3]["instances"] == draws[0]["instances"] + 1
    else:
        canvas, = trace
        draws = canvas["draws"]
        assert all(d["op"] == "blit" and d["len"] == 320 * 240 * 4 for d in draws)
    assert canvas["id"] == "ui" and len(draws) == 4 + len(events)
    # WebGPU hashes the submitted rectangles. Canvas2D hashes pixels.
    crc = [d["crc"] for d in draws]
    assert crc[0] == crc[1] != crc[3]
    idle = {"start": crc[3], **{name: crc[i] for name, i in frames.items()}}
    same = {"cross": "channels", "reset": "start", "release": "volume", "apply": "mute", "restore": "apply"}
    prev = "start"
    for key in frames:
        if key in same:
            assert idle[key] == idle[same[key]], (key, idle)
        else:
            assert idle[key] != idle[prev], (key, idle)
        prev = key
    print("release" if release else "dev", "WebGPU" if gpu else "Canvas2D",
          len(gestures), "gestures,", len(draws), "frames passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    check_boot(args.qq.resolve())
    check_input_lifetime(args.qq.resolve())
    for mode in (False, True):
        check_output(args.qq.resolve(), mode)
        check_input(args.qq.resolve(), mode)
        for gpu in (False, True):
            check(args.qq.resolve(), mode, gpu)
