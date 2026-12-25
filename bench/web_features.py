#!/usr/bin/env python3
"""Check browser host lifecycles with headless Chromium and real Wasm exports."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

import web_input

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/web
import std/rand
mut cv web.El
mut pointer_kind word = 99
mut pointer_x f64
mut pointer_y f64
mut pointer_calls word
mut multi_kind word = 99
mut multi_id word
mut multi_x f64
mut multi_y f64
mut multi_p f64
mut multi_tx f64
mut multi_ty f64
mut multi_calls word
mut click_calls word
mut last_body_kind word = 99
mut motion_x f64
mut motion_y f64
mut motion_calls word
mut copied bool
mut copied_called bool
pointer(kind word, x, y f64) uses state:
 pointer_kind = kind; pointer_x = x; pointer_y = y
 pointer_calls++
multi_pointer(kind, id word, x, y, p, tx, ty f64) uses state:
 multi_kind = kind; multi_id = id; multi_x = x; multi_y = y
 multi_p = p; multi_tx = tx; multi_ty = ty; multi_calls++
body_pointer(kind word, x, y f64) uses state:
 last_body_kind = kind
click_probe() uses state: click_calls++
motion(x, y f64) uses state:
 motion_x = x; motion_y = y; motion_calls++
copy_done(ok bool) uses state:
 copied = ok; copied_called = true
kind() word uses state: pointer_kind
x() f64 uses state: pointer_x
y() f64 uses state: pointer_y
pointer_count() word uses state: pointer_calls
mkind() word uses state: multi_kind
mid() word uses state: multi_id
mx() f64 uses state: multi_x
my() f64 uses state: multi_y
mp() f64 uses state: multi_p
mtx() f64 uses state: multi_tx
mty() f64 uses state: multi_ty
mcount() word uses state: multi_calls
click_count() word uses state: click_calls
body_kind() word uses state: last_body_kind
motion_count() word uses state: motion_calls
dx() f64 uses state: motion_x
dy() f64 uses state: motion_y
copy_ok() bool uses state: copied
copy_called() bool uses state: copied_called
frame(mode word) bool uses io state:
 pixels byte[16] = [255,0,0,255,0,255,0,255,0,0,255,255,255,255,255,255]
 if mode == 1: return web.gl_blit_rgba(cv, pixels[..12], 3, 1)
 if mode == 2: return web.gl_blit_rgba(cv, pixels[..11], 3, 1)
 if mode == 3: return web.gl_blit_rgba(cv, pixels[..], 2, 1)
 web.gl_blit_rgba(cv, pixels[..], 2, 2)
alpha() bool uses io:
 e = web.by_id("alpha")
 px byte[4] = [217,33,0,128]
 web.gl_init(e, true) && !web.gl_init(e) && web.gl_blit_rgba(e, px[..], 1, 1)
try_2d() bool uses io state: web.canvas_ctx(cv, 99, 77).valid()
sound() bool uses io: web.tone(440, 25, 0.2)
tone(hz, ms f64) bool uses io: web.tone(hz, ms)
stop() uses io: web.stop_tones()
lock() bool uses io state: web.pointer_lock(cv)
locked() bool uses io state: web.pointer_locked(cv)
unlock() uses io: web.pointer_unlock()
copy() uses io state:
 copied_called = false
 web.copy_text("copy Ω🦊", copy_done)
download() bool uses io:
 data byte[6] = [0,1,2,127,128,255]
 web.download("probe.bin", "application/octet-stream", data[..])
main() uses io state:
 assert(!sound())
 cv = web.node(web.body(), "canvas", "probe")
 _ = web.node(web.body(), "canvas", "alpha")
 web.set_style(cv, "width", "200px")
 web.set_style(cv, "height", "200px")
 web.on_pointer(cv, pointer)
 mt = web.node(web.body(), "div", "multi-touch")
 web.set_style(mt, "width", "100px")
 web.set_style(mt, "height", "100px")
 web.on_pointer_multi(mt, multi_pointer)
 web.on_pointer(web.body(), body_pointer)
 web.button(web.body(), "pointer-child", "Click", click_probe)
 web.on_motion(cv, motion)
 data byte[131073]
 rand.fill_random(data[..]) !_: assert(false)
"""
EXPORTS = ["kind", "x", "y", "pointer_count", "mkind", "mid", "mx", "my", "mp", "mtx", "mty", "mcount", "click_count", "body_kind", "motion_count", "dx", "dy",
           "copy_ok", "copy_called", "frame", "alpha", "try_2d", "sound", "tone", "stop", "lock", "locked", "unlock", "copy", "download"]


def check_pruning(qq: Path, root: Path, env: dict) -> None:
    hosts = {
        "gpu": ("_ = web.gpu_ready(web.El{})", "SDF_WGSL"),
        "gl": ("data byte[4]; px const []byte = data[..]; "
               "if !web.gl_blit_rgba(web.El{}, px, 1, 1): web.blit_rgba(web.Ctx2d{}, px, 1, 1)", "web_gl_blit_rgba("),
        "rect": ("px byte[4]; _ = web.gl_blit_rgba_rect(web.El{}, px[..], 1, 1, 0, 0, 1, 1)", "web_gl_blit_rgba_rect:"),
        "init": ("_ = web.gl_init(web.El{})", "web_gl_init("),
        "release_gl": ("web.gl_release(web.El{})", "web_gl_release("),
        "stop": ("web.stop_tones()", "web_stop_tones("),
        "audio": ("_ = web.tone(440, 10)", "web_tone("),
        "webgl": ("_ = webgl.open(web.El{})", "webgl_open("),
        "pixels": ("v f32[4]; webgl.Context{}.tex_image_2d_typed(0, 0, 0, 1, 1, 0, 0, 5126, v[..])", "const glPixels="),
        "uniform": ("v f32[4]; webgl.Context{}.uniform4fv(webgl.Uniform{}, v[..])", "const glF32="),
        "webaudio": ("_ = webaudio.open()", "webaudio_open("),
        "pcm": ("v f32[4]; _ = webaudio.pcm(v[..], 22050.0)", "webaudio_buffer_copy_to_channel("),
        "global_message": ("_ = webaudio.Context{}.on_message(|s| {})", "webaudio_context_on_message("),
        "node_message": ("_ = webaudio.Node{}.on_message(|s| {})", "webaudio_node_on_message("),
        "process": ("n = webaudio.Node{}; _ = n.on_audio_process(|src,dst,t| {})", "webaudio_node_on_audio_process("),
        "pointer": ("web.on_pointer(web.El{}, |kind,x,y| {})", "const onPointer="),
        "pointer_multi": ("web.on_pointer_multi(web.El{}, |k,id,x,y,p,tx,ty| {})", "const onPointerMulti="),
        "keydown": ("web.on_keydown(web.El{}, |k| {})", "web_on_keydown("),
        "keyup": ("web.on_keyup(web.El{}, |k| {})", "web_on_keyup("),
        "held": ("_ = web.key_held(16)", "web_key_held("),
        "lock": ("_ = web.pointer_locked(web.El{})", "web_pointer_locked("),
        "clipboard": ('web.copy_text("x", |ok| {})', "web_copy_text("),
        "download": ('px byte[1]; _ = web.download("x", "", px[..])', "web_download("),
    }
    for feature, (body, marker) in hosts.items():
        source = root / f"{feature}.qq"
        source.write_text(f"import std/web\nimport std/webgl\nimport std/webaudio\nmain() uses io {{ {body} }}\n")
        output = root / feature
        subprocess.run([qq, "build", "-t", "web", "--release", "-o", output, source], cwd=ROOT, env=env, check=True, timeout=60)
        runtime = (output / "qq_web.js").read_text()
        for other, (_, token) in hosts.items():
            assert (token in runtime) == (other == feature), (feature, other)
        assert ("const ptrPos=" in runtime) == (feature in ("pointer", "pointer_multi")), feature
        assert ("const auPort=" in runtime) == (feature == "global_message")
        assert ("const auListen=" in runtime) == (feature in ("global_message", "node_message"))
        assert "const glRelease=" not in runtime
        # Process callbacks release temporary handles. PCM also cleans up after a failed copy.
        assert ("const auProcess=" in runtime) == (feature == "process")
        assert ("const auRelease=" in runtime) == (feature in ("process", "pcm"))
        assert "webgl_create_buffer(" not in runtime and "webaudio_context_render(" not in runtime
    print("each optional browser host emitted only when reached")
    source = root / "core.qq"
    source.write_text("import std/web\nmain() uses io: _ = web.gpu_ready(web.El{})\n")
    output = root / "core"
    subprocess.run([qq, "build", "-t", "web", "--release", "-o", output, source], cwd=ROOT, env=env, check=True, timeout=60)
    runtime = (output / "qq_web.js").read_text()
    for marker in ("web_body(", "web_set_attr(", "web_on_text:", "web_fill_text(", "web_log(", "web_now_ms("):
        assert marker not in runtime, marker
    print("unused core browser helpers omitted")


def check_bindings(qq: Path, root: Path, env: dict) -> None:
    for api in ("webgl", "webaudio"):
        declarations = (ROOT / f"std/{api}_abi.qq").read_text() + (ROOT / f"std/{api}.qq").read_text()
        emitter = (ROOT / f"selfhost/src/wasm_{api}.qq").read_text()
        imports = re.findall(r'^extern "(\w+)" \w+\((.*)\) (?:\w+ )?uses io mem$', declarations, re.M)
        bindings = re.findall(r'^  "(\w+)": \((?:"\w*", )?"([\w,]+)", "', emitter, re.M)
        args = {f"{api}_{name}": params for name, params in bindings}
        assert len(imports) == declarations.count('extern "') == len(bindings) == len(args), api
        for link, params in imports:
            # Commas in a callback signature do not separate host arguments.
            params = re.sub(r'fn\((?:[^()]|\([^()]*\))*\)', 'fn', params)
            assert args.pop(link) == ",".join(p.split()[0] for p in params.split(",")), link
    source = root / "lifetime.qq"
    for kind in ("Context", "Node"):
        source.write_text(f"""import std/webaudio
mut held str
remember(s str) uses state: held = s
main() uses io state:
 _ = webaudio.{kind}{{}}.on_message(remember)
""")
        p = subprocess.run([qq, "check", source], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
        assert p.returncode != 0 and "E122" in p.stderr, (kind, p.stderr)
    source.write_text("""import std/webgl
import std/webaudio
gl() webgl.Buffer: webgl.Buffer{id=7}
au() webaudio.Context: webaudio.Context{id=3}
main() {}
""")
    p = subprocess.run([qq, "check", source], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode != 0 and p.stderr.count("E105") == 2, p.stderr
    for call in ("buffer_data(0, vertices[..], 0)", "read_pixels_typed(0, 0, 1, 1, 0, 0, vertices[..])"):
        source.write_text(f"""import std/webgl
struct Vertex: x, y f32
main() uses io:
 vertices Vertex[3]
 webgl.Context{{}}.{call}
""")
        for mode in ([], ["--release"]):
            p = subprocess.run([qq, "run", "-t", "web", *mode, source], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
            assert p.returncode == 1 and "qq trap 0x1" in p.stderr, p


def check_views(runtime: Path, probe: str) -> None:
    subprocess.run(["node", "--input-type=module", "-e", r"""
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const js = readFileSync(process.argv[1]).toString('base64');
const {createWebImports, boot_offscreen} = await import('data:text/javascript;base64,' + js);
const mem = new WebAssembly.Memory({initial:1});
""" + probe, runtime], check=True, timeout=30)


def check_random(runtime: Path) -> None:
    check_views(runtime, r"""
import {webcrypto} from 'node:crypto';
mem.grow(2);
const {sys_random} = createWebImports({}, {mem}).env;
const calls = [];
Object.defineProperty(globalThis, 'crypto', {value:{getRandomValues(s) {
  calls.push([s.buffer === mem.buffer, s.byteOffset, s.length]);
  return webcrypto.getRandomValues(s);
}}});
assert.equal(sys_random(1, 0), 0);
assert.equal(sys_random(65536, 131073), -1);
assert.deepEqual(calls, []);
assert.equal(sys_random(7, 131073), 0);
assert.deepEqual(calls, [[true,7,65536],[true,65543,65536],[true,131079,1]]);
crypto.getRandomValues = s => { if (s.byteOffset > 7) throw Error('unavailable'); };
assert.equal(sys_random(7, 65537), -1);
""")


def check_worker_failure(runtime: Path) -> None:
    check_views(runtime, r"""
import {getEventListeners} from 'node:events';
globalThis.Worker = class {};
globalThis.OffscreenCanvas = class { getContext() { return {}; } };
for (const reason of ['qqWorkerError', 'error', 'messageerror', 'timeout', 'postMessage']) {
  const el = new EventTarget(), worker = new EventTarget(), doc = new EventTarget();
  el.ownerDocument = doc;
  doc.defaultView = new EventTarget();
  el.transferControlToOffscreen = () => new OffscreenCanvas();
  worker.postMessage = () => { if (reason === 'postMessage') throw Error('cannot transfer'); };
  const start = boot_offscreen('./app.wasm', el, {worker, timeout:5});
  if (reason === 'postMessage') await assert.rejects(start, /cannot transfer/);
  else {
    const {ready} = await start;
    el.dispatchEvent(new Event('pointerdown'));
    if (reason === 'qqWorkerError') worker.dispatchEvent(new MessageEvent('message', {data:{qqWorkerError:'start failed'}}));
    else if (reason !== 'timeout') worker.dispatchEvent(new Event(reason));
    await assert.rejects(ready, new RegExp(reason === 'qqWorkerError' ? 'start failed' : reason));
  }
  for (const event of ['message','error','messageerror']) assert.equal(getEventListeners(worker,event).length, 0, reason);
  for (const t of [el, doc]) for (const event of ['pointerdown','pointermove','pointerup','pointercancel','lostpointercapture'])
    assert.equal(getEventListeners(t,event).length, 0, reason);
  assert.equal(getEventListeners(doc.defaultView,'blur').length, 0, reason);
}
""")


def check_pcm_views(runtime: Path) -> None:
    check_views(runtime, r"""
const {env} = createWebImports({}, {mem});
const make = (owner, n) => env.webaudio_context_create_buffer(owner, 1, n, 22050);
globalThis.AudioBuffer = undefined;
assert.equal(make(0, 4), 0);
const calls = [];
globalThis.AudioBuffer = class {
  constructor(opts) { Object.assign(this, opts); }
  copyToChannel(...args) { calls.push(args); }
};
const id = make(0, 4);
assert(id > 0);
assert.equal(make(id, 4), 0);
assert.equal(make(0, 0x40000000), 0);
const copy = (p, n, offset = 0) => env.webaudio_buffer_copy_to_channel(id, p, n, 0, offset);
for (const pages of [0, 1, 0]) {
  mem.grow(pages);
  const end = mem.buffer.byteLength;
  for (const p of [12, end-16]) {
    assert.equal(copy(p, 4), 1);
    const [view, channel, offset] = calls.pop();
    assert(view instanceof Float32Array && view.buffer === mem.buffer);
    assert.deepEqual([view.byteOffset, view.length, channel, offset], [p, 4, 0, 0]);
  }
  assert.equal(copy(12, 4, 1), 1);
  const [view, channel, offset] = calls.pop();
  assert(view instanceof Float32Array && view.buffer === mem.buffer);
  assert.deepEqual([view.byteOffset, view.length, channel, offset], [12, 3, 0, 1]);
  for (const args of [[13, 4], [end-12, 4], [12, -1]]) assert.equal(copy(...args), 0);
  assert.equal(calls.length, 0);
}
env.webaudio_buffer_release(id);
assert.equal(copy(12, 4), 0);
assert.equal(make(id, 4), 0);
""")


def check_gl_views(runtime: Path) -> None:
    check_views(runtime, r"""
import vm from 'node:vm';
const calls = [];
const gl = {uniform4fv: (_, ...args) => calls.push(args), vertexAttrib4fv: (...args) => calls.push(args), getError: () => 0};
gl.getBufferSubData = (target, src, dst, start = 0) => calls.push([dst, start]);
gl.readPixels = (...args) => calls.push(args[6]);
gl.texImage2D = gl.texSubImage2D = (...args) => calls.push(args[8]);
const brands = new WeakSet();
class OffscreenCanvas {
  constructor() { brands.add(this); this._width = 1; this._height = 1; }
  get width() { if (!brands.has(this)) throw TypeError(); return this._width; }
  set width(v) { if (!brands.has(this)) throw TypeError(); this._width = v; }
  get height() { if (!brands.has(this)) throw TypeError(); return this._height; }
  set height(v) { if (!brands.has(this)) throw TypeError(); this._height = v; }
  getContext() { return gl; }
  addEventListener() {}
}
globalThis.OffscreenCanvas = OffscreenCanvas;
const body = new OffscreenCanvas();
const doc = {body};
const {env} = createWebImports(doc, {mem});
const id = env.webgl_open(env.web_body(), 0, 0);
const upload = source => {
  doc.body = source;
  const sourceId = env.web_body();
  env.webgl_tex_image_2d_element(id, 3553, 0, 32856, 1, 1, 0, 6408, 5121, sourceId);
  const error = env.webgl_get_error(id);
  doc.body = body;
  return error;
};
env.webgl_tex_image_2d_element(id, 3553, 0, 32856, 1, 1, 0, 6408, 5121, env.web_body());
assert.equal(calls.pop(), body);
const foreign = vm.runInNewContext(`class ForeignOffscreenCanvas { constructor() { brands.add(this); this._width = 1; this._height = 1; } get width() { if (!brands.has(this)) throw TypeError(); return this._width; } set width(v) { if (!brands.has(this)) throw TypeError(); this._width = v; } get height() { if (!brands.has(this)) throw TypeError(); return this._height; } set height(v) { if (!brands.has(this)) throw TypeError(); this._height = v; } getContext() { return gl; } addEventListener() {} } new ForeignOffscreenCanvas()`, {brands, gl});
assert.equal(upload(foreign), 0);
assert.equal(calls.pop(), foreign);
const tagged = {};
Object.defineProperty(tagged, Symbol.toStringTag, {value: 'OffscreenCanvas'});
const taggedBytes = new Uint8Array([7, 8, 9, 255]);
Object.defineProperty(taggedBytes, Symbol.toStringTag, {value: 'OffscreenCanvas'});
const protoOnly = Object.create(OffscreenCanvas.prototype);
const proxy = new Proxy(body, {});
for (const fake of [tagged, taggedBytes, protoOnly, proxy]) {
  assert.equal(upload(fake), 0x0502);
  assert.equal(calls.length, 0);
}
const savedOffscreen = globalThis.OffscreenCanvas;
delete globalThis.OffscreenCanvas;
const absent = {getContext: () => gl, addEventListener() {}};
const absentEnv = createWebImports({body: absent}, {mem}).env;
const absentId = absentEnv.webgl_open(absentEnv.web_body(), 0, 0);
absentEnv.webgl_tex_image_2d_element(absentId, 3553, 0, 32856, 1, 1, 0, 6408, 5121, absentEnv.web_body());
assert.equal(absentEnv.webgl_get_error(absentId), 0x0502);
assert.equal(calls.length, 0);
globalThis.OffscreenCanvas = savedOffscreen;
const send = (p, n) => env.webgl_uniform4fv(id, 0, p, n);
const attrib = (p, n) => env.webgl_vertex_attrib4fv(id, 0, p, n);
const image = (kind, p, n) => env.webgl_tex_image_2d(id, 3553, 0, kind === 5126 ? 34836 : 32856, 1, 1, 0, 6408, kind, p, n);
env.webgl_read_pixels(id, 0, 0, 1, 1, 6408, 36269, 32, 8);
const packed = calls.pop();
assert(packed instanceof Uint32Array && packed.buffer === mem.buffer && packed.byteOffset === 32 && packed.byteLength === 8);
for (const pages of [0, 1, 0]) {
  mem.grow(pages);
  const end = mem.buffer.byteLength;
  const values = new Float32Array(mem.buffer);
  values[8] = 1.25;
  values[9] = -2.5;
  attrib(32, 4);
  attrib(32, 4);
  attrib(36, 2);
  const [[, attr_first], [, attr_again], [, attr_short]] = calls.splice(0);
  assert(attr_first instanceof Float32Array && attr_first.buffer === mem.buffer);
  assert.deepEqual([attr_first.byteOffset, attr_first.length, attr_first[0], attr_first[1], attr_short.byteOffset, attr_short.length], [32, 4, 1.25, -2.5, 36, 2]);
  assert.equal(attr_first, attr_again);
  send(12, 4);
  send(end-16, 4);
  send(end, 0);
  const [[view, start, n], [next, last], [empty, offset]] = calls.splice(0);
  assert(view instanceof Float32Array && view.buffer === mem.buffer && view === next);
  assert.deepEqual([start, n, last, empty.length, offset], [3, 4, end/4-4, 0, 0]);
  env.webgl_get_buffer_sub_data(id, 0, 0, end-13, 13);
  const [dst, dstOffset] = calls.pop();
  assert.equal(dst.buffer, mem.buffer);
  assert.deepEqual([dst.byteOffset, dst.byteLength, dstOffset], [end-13, 13, 0]);
  // Alternate two texels, then change the element type at the same address.
  image(5126, 32, 16);
  image(5126, end-16, 16);
  env.webgl_tex_sub_image_2d(id, 3553, 0, 0, 0, 1, 1, 6408, 5126, 32, 16);
  image(5121, 32, 16);
  image(5121, 32, 12);
  image(5126, 32, 0);
  const [first, tail, again, bytes, shorter, allocate] = calls.splice(0);
  assert(first instanceof Float32Array && first.buffer === mem.buffer && first === again);
  assert(bytes instanceof Uint8Array && bytes.buffer === mem.buffer);
  assert.deepEqual([first.byteOffset, first.length, tail.byteOffset, bytes.length, shorter.length, allocate],
                   [32, 4, end-16, 16, 12, null]);
  for (const [fn, bad] of [
    [send, [[5, 0], [5, 4], [end-12, 4], [0, -1]]],
    [(p,n) => image(5126, p, n), [[33, 16], [32, 15], [end-12, 16], [0, -4]]],
  ]) for (const [p, count] of bad) {
    fn(p, count);
    assert.equal(env.webgl_get_error(id), 0x0501);
    assert.equal(calls.length, 0);
  }
}
""")


def check_mixer(wasm: Path) -> None:
    subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const code = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const {exports: api} = new WebAssembly.Instance(code, {env:{trap(n){throw Error('trap '+n)}}});
for (const n of [128, 4097, 288000, 117]) {
  const start = api.prepare(n) >>> 0;
  const data = new Float32Array(api.memory.buffer, start, 2*n);
  for (let i=0; i<n; i++) {
    data[i] = i%37;
    data[n+i] = i%23;
  }
  api.mix(0.75);
  assert.equal(api.memory.buffer, data.buffer);
  for (let i=0; i<n; i++) {
    assert.equal(data[i], (i%37)*0.75 + (i%23)*0.25);
    assert.equal(data[n+i], i%23);
  }
}
""", wasm], check=True, timeout=30)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--playwright-module", default="playwright")
    parser.add_argument("--browser", default="")
    browser_mode = parser.add_mutually_exclusive_group()
    browser_mode.add_argument("--firefox", action="store_true", help="also check media in Playwright Firefox")
    browser_mode.add_argument("--node-only", action="store_true", help="run builds, Node and binding checks without Playwright")
    args = parser.parse_args()
    qq = args.qq.resolve()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-web-features-") as tmp:
        td = Path(tmp)
        source = td / "probe.qq"
        source.write_text(SOURCE)
        capture = td / "capture.qq"
        capture.write_text('import std/os\nmain() int uses io alloc:\n _ = os.capture(["node", "--version"]) !exec { return 0 } !_ { return 1 }\n 2\n')
        exports = [arg for name in EXPORTS for arg in ("--export", name)]
        for release in (False, True):
            mode = ["--strict-borrows"] + (["--release"] if release else [])
            subprocess.run([qq, "run", "-t", "web", *mode, capture], cwd=ROOT, env=env, check=True, timeout=60)
            plain, checked = td / "plain", td / "checked"
            for out, extra in ((plain, []), (checked, ["--verify-output", "--receipt", str(td / "receipt.json")])):
                subprocess.run([qq, "build", "-t", "web", *mode, *exports, *extra, "-o", out, source], cwd=ROOT, env=env, check=True, timeout=60)
            for name in ("app.wasm", "qq_web.js", "index.html"):
                assert (plain / name).read_bytes() == (checked / name).read_bytes(), name
            runtime = (plain / "qq_web.js").read_text()
            assert "web_gl_blit_rgba(" in runtime and "web_tone(" in runtime and "SDF_WGSL" not in runtime
            for name in ("graphics", "sound"):
                probe = ROOT / f"bench/web_{name}.qq"
                lifecycle = ["--export", "abandon", "--export", "offsets", "--export", "region", "--export", "layer"] if name == "graphics" else []
                subprocess.run([qq, "build", "-t", "web", *mode, "--verify-output", "--export", "finished",
                                *lifecycle, "-o", plain / name, probe], cwd=ROOT, env=env, check=True, timeout=60)
                result = subprocess.check_output([qq, "run", "-t", "web", *mode, probe], cwd=ROOT, env=env, timeout=60)
                assert result.strip() == b"UNAVAILABLE", result
            check_random(plain / "qq_web.js")
            check_worker_failure(plain / "graphics/qq_web.js")
            check_gl_views(plain / "graphics/qq_web.js")
            check_pcm_views(plain / "sound/qq_web.js")
            simd = ["--wasm-simd"] if release else []
            subprocess.run([qq, "build", "-t", "wasm32", *mode, *simd, "--verify-output", "--export", "prepare",
                            "--export", "mix", "-o", plain / "mix.wasm", ROOT / "bench/web_mixer.qq"],
                           cwd=ROOT, env=env, check=True, timeout=60)
            check_mixer(plain / "mix.wasm")
            subprocess.run([qq, "build", "-t", "web", *mode, "--verify-output", "-o", plain / "wave",
                            ROOT / "examples/web_wave.qq"], cwd=ROOT, env=env, check=True, timeout=60)
            if args.node_only:
                continue
            browsers = ["--firefox"] if args.firefox else []
            subprocess.run(["node", str(ROOT / "bench/web_features.cjs"), str(plain), args.playwright_module,
                            args.browser, *browsers], check=True, timeout=120)
            subprocess.run(["node", str(ROOT / "bench/webgl_source.cjs"), str(plain / "graphics/qq_web.js"),
                            args.playwright_module, args.browser], check=True, timeout=60)
            print("release" if release else "dev", "browser host lifecycle passed")
        lean = td / "lean"
        subprocess.run([qq, "build", "-t", "web", "-o", lean, ROOT / "examples/web_counter.qq"], cwd=ROOT, env=env, check=True, timeout=60)
        runtime = (lean / "qq_web.js").read_text()
        for name in ("web_gl_blit_rgba(", "web_gl_blit_rgba_rect:", "web_tone(", "webgl_", "webaudio_", "web_copy_text(", "web_download(", "web_pointer_lock(", "const ptrPos=", "const onPointer=", "const onPointerMulti=", "boot_worker", "SDF_WGSL"):
            assert name not in runtime, name
        print("unused optional browser hosts omitted")
        check_pruning(qq, td, env)
        check_bindings(qq, td, env)
        web_input.check(qq)


if __name__ == "__main__":
    main()
