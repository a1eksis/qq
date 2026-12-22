#!/usr/bin/env python3
"""Check managed render surfaces in headless Chromium with visible WebGPU pixels."""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = """import std/web
import std/gfx

mut managed web.El
mut plain web.El
mut text_target web.El
mut saved_managed web.Ctx2d
mut saved_plain web.Ctx2d
mut mx f64
mut my f64
mut px f64
mut py f64
mut mk word
mut pk word
mut clicks word

managed_pointer(kind word, x, y f64) uses state:
 mk=kind; mx=x; my=y
plain_pointer(kind word, x, y f64) uses state:
 pk=kind; px=x; py=y
clicked() uses state: clicks++
get_mx() f64 uses state: mx
get_my() f64 uses state: my
get_px() f64 uses state: px
get_py() f64 uses state: py
get_mk() word uses state: mk
get_pk() word uses state: pk
get_clicks() word uses state: clicks

choose(which word) web.El uses state: if which==0: managed else: plain
init(which, w, h word) bool uses io state: web.gpu_init(choose(which),w,h)
ready(which word) bool uses io state: web.gpu_ready(choose(which))
context(which, w, h word) word uses io state: web.canvas_ctx(choose(which),w,h).id
saved_context(which word) word uses state: if which==0: saved_managed.id else: saved_plain.id
present(which, w, h, color word) bool uses io state:
 empty gfx.SdfRect[0]
 web.gpu_present(choose(which),empty[..],w,h,color)
draw_rect(which, color word) bool uses io state mem:
 rects gfx.SdfRect[1]
 rects[0]=gfx.SdfRect{x=20.0,y=10.0,w=40.0,h=20.0,fill=color,clip_wh=0xffff_ffff}
 web.gpu_present(choose(which),rects[..],80,40,0xff2f170b)
software(which, color word) uses io state:
 ctx=if which==0: saved_managed else: saved_plain
 web.fill_rect(ctx,0,0,65536,65536,color)
clear_one(which word) uses io state:
 ctx=if which==0: saved_managed else: saved_plain
 web.clear_rect(ctx,0,0,1,1)
clear_managed() uses io state: web.clear(managed)
init_text() bool uses io state: web.gpu_init(text_target,80,40)
present_text() bool uses io state:
 empty gfx.SdfRect[0]
 web.gpu_present(text_target,empty[..],80,40,0xff2f170b)
ready_text() bool uses io state: web.gpu_ready(text_target)
replace_text() uses io state: web.set_text(text_target,"retired")

main() uses io state:
 managed=web.surface(web.body(),80,40,"managed")
 plain=web.node(web.body(),"canvas","plain")
 text_target=web.surface(web.body(),80,40,"text-surface")
 saved_managed=web.canvas_ctx(managed,80,40)
 saved_plain=web.canvas_ctx(plain,80,40)
 web.on_pointer(managed,managed_pointer)
 web.on_pointer(plain,plain_pointer)
 web.on_click(managed,clicked)
 web.set_style(plain,"border","0")
 web.set_style(plain,"border-radius","0")
"""
EXPORTS = ["get_mx", "get_my", "get_px", "get_py", "get_mk", "get_pk", "get_clicks", "init", "ready", "context", "saved_context", "present", "draw_rect", "software", "clear_one", "clear_managed", "init_text", "present_text", "ready_text", "replace_text"]


def run(command: list[str], env: dict[str, str]) -> None:
    subprocess.run(command, cwd=ROOT, env=env, check=True, timeout=180)


def check_pruning(qq: str, work: Path, env: dict[str, str]) -> None:
    cases = {
        "dom": ('_ = web.node(web.body(), "div")', False, False),
        "surface": ('_ = web.surface(web.body(), 8, 8)', True, False),
        "software": ('s = web.surface(web.body(), 8, 8); _ = web.canvas_ctx(s, 8, 8)', True, False),
        "ordinary": ('c = web.node(web.body(), "canvas"); _ = web.gpu_init(c, 8, 8)', False, True),
    }
    for name, (body, surface, gpu) in cases.items():
        source, output = work / f"prune_{name}.qq", work / f"prune_{name}"
        source.write_text(f"import std/web\nmain() uses io {{ {body} }}\n")
        run([qq, "build", "-t", "web", "--release", "--verify-output", "-o", str(output), str(source)], env)
        runtime = (output / "qq_web.js").read_text()
        assert ("const surfaces=" in runtime) == surface, name
        assert ("const SDF_WGSL=" in runtime) == gpu, name
        if not surface:
            assert "surfaceContexts" not in runtime, name
    print("managed surface helpers and GPU assets follow reachable imports")


def check(qq: str, work: Path, args: argparse.Namespace, env: dict[str, str]) -> None:
    source = work / "surface.qq"
    source.write_text(PROBE)
    exports = [arg for name in EXPORTS for arg in ("--export", name)]
    for release in (False, True):
        output = work / ("release" if release else "dev")
        run([qq, "build", "-t", "web", *(["--release"] if release else []), "--verify-output", *exports, "-o", str(output), str(source)], env)
    run([args.node, str(ROOT / "bench/web_surface.cjs"), str(work), args.playwright, str(args.chromium.resolve(strict=True))], env)
    check_pruning(qq, work, env)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--node", default="node")
    parser.add_argument("--playwright", required=True, help="Node Playwright module or absolute package path")
    parser.add_argument("--chromium", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, help="Keep bundles and the JSON browser report in this directory")
    args = parser.parse_args()
    qq = str(args.qq.resolve(strict=True))
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    if args.artifacts:
        work = args.artifacts.resolve()
        work.mkdir(parents=True, exist_ok=True)
        check(qq, work, args, env)
    else:
        with tempfile.TemporaryDirectory(prefix="qq-web-surface-") as directory:
            check(qq, Path(directory), args, env)


if __name__ == "__main__":
    main()
