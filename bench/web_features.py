#!/usr/bin/env python3
"""Check browser host lifecycles with headless Chromium and real Wasm exports."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/web
mut cv web.El
mut pointer_kind word = 99
mut pointer_x f64
mut pointer_y f64
mut pointer_calls word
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
 web.gl_blit_rgba(cv, pixels[..], 2, 2)
try_2d() bool uses io state: web.canvas_ctx(cv, 99, 77).valid()
sound() bool uses io: web.tone(440, 25, 0.2)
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
 cv = web.node(web.body(), "canvas", "probe")
 web.set_style(cv, "width", "200px")
 web.set_style(cv, "height", "200px")
 web.on_pointer(cv, pointer)
 web.on_pointer(web.body(), body_pointer)
 web.button(web.body(), "pointer-child", "Click", click_probe)
 web.on_motion(cv, motion)
"""
EXPORTS = ["kind", "x", "y", "pointer_count", "click_count", "body_kind", "motion_count", "dx", "dy", "copy_ok", "copy_called", "frame", "try_2d", "sound", "lock", "locked", "unlock", "copy", "download"]


def check_pruning(qq: Path, root: Path, env: dict) -> None:
    hosts = {
        "gpu": ("_ = web.gpu_ready(web.El{})", "SDF_WGSL"),
        "gl": ("px byte[4]; _ = web.gl_blit_rgba(web.El{}, px[..], 1, 1)", "web_gl_blit_rgba("),
        "audio": ("_ = web.tone(440, 10)", "web_tone("),
        "pointer": ("web.on_pointer(web.El{}, |kind,x,y| {})", "const onPointer="),
        "lock": ("_ = web.pointer_locked(web.El{})", "web_pointer_locked("),
        "clipboard": ('web.copy_text("x", |ok| {})', "web_copy_text("),
        "download": ('px byte[1]; _ = web.download("x", "", px[..])', "web_download("),
    }
    for feature, (body, marker) in hosts.items():
        source = root / f"{feature}.qq"
        source.write_text(f"import std/web\nmain() uses io {{ {body} }}\n")
        output = root / feature
        subprocess.run([qq, "build", "-t", "web", "--release", "-o", output, source], cwd=ROOT, env=env, check=True, timeout=60)
        runtime = (output / "qq_web.js").read_text()
        for other, (_, token) in hosts.items():
            assert (token in runtime) == (other == feature), (feature, other)
    print("each optional browser host emitted only when reached")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--playwright-module", default="playwright")
    parser.add_argument("--browser", default="")
    args = parser.parse_args()
    qq = args.qq.resolve()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-web-features-") as tmp:
        td = Path(tmp)
        source = td / "probe.qq"
        source.write_text(SOURCE)
        exports = [arg for name in EXPORTS for arg in ("--export", name)]
        for release in (False, True):
            mode = ["--release"] if release else []
            plain, checked = td / "plain", td / "checked"
            for out, extra in ((plain, []), (checked, ["--verify-output", "--receipt", str(td / "receipt.json")])):
                subprocess.run([qq, "build", "-t", "web", *mode, *exports, *extra, "-o", out, source], cwd=ROOT, env=env, check=True, timeout=60)
            for name in ("app.wasm", "qq_web.js", "index.html"):
                assert (plain / name).read_bytes() == (checked / name).read_bytes(), name
            runtime = (plain / "qq_web.js").read_text()
            assert "web_gl_blit_rgba(" in runtime and "web_tone(" in runtime and "SDF_WGSL" not in runtime
            subprocess.run(["node", str(ROOT / "bench/web_features.cjs"), str(plain), args.playwright_module, args.browser], check=True, timeout=120)
            print("release" if release else "dev", "browser host lifecycle passed")
        lean = td / "lean"
        subprocess.run([qq, "build", "-t", "web", "-o", lean, ROOT / "examples/web_counter.qq"], cwd=ROOT, env=env, check=True, timeout=60)
        runtime = (lean / "qq_web.js").read_text()
        for name in ("web_gl_blit_rgba(", "web_tone(", "web_copy_text(", "web_download(", "web_pointer_lock(", "const onPointer=", "SDF_WGSL"):
            assert name not in runtime, name
        print("unused optional browser hosts omitted")
        check_pruning(qq, td, env)


if __name__ == "__main__":
    main()
