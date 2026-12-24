#!/usr/bin/env python3
"""Validate WGSL, GPU layout, visible pixels, resource limits and browser recovery."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE = """import std/web
import std/gfx
mut cv web.El
mut other web.El
mut clicks word
mut started_gpu bool
on_click() uses state: clicks++
probe_clicks() word uses state: clicks
probe_started_gpu() bool uses state: started_gpu
probe_ready() bool uses io state: web.gpu_ready(cv)
probe_other_ready() bool uses io state: web.gpu_ready(other)
probe_init(w, h word) bool uses io state: web.gpu_init(cv,w,h)
probe_other_init(w, h word) bool uses io state: web.gpu_init(other,w,h)
probe_context(w, h word) word uses io state: web.canvas_ctx(cv,w,h).id
present(e web.El, n, w, h word) bool uses io mem:
 if n > 513: return false
 records gfx.SdfRect[513]
 for i..(n as uint):
  records[i]=gfx.SdfRect{x=2 y=2 w=8 h=8 fill=web.rgb(221,37,19) clip_wh=0xffff_ffff}
 web.gpu_present(e,records[..n as uint],w,h,web.rgb(11,23,47))
probe_present(n, w, h word) bool uses io mem state: present(cv,n,w,h)
probe_other_present(n, w, h word) bool uses io mem state: present(other,n,w,h)
probe_raw(p, n, w, h word) bool uses io mem state:
 ptr=trust { (p as uint) as const *byte }
 web.gpu_present_raw(cv,ptr,n,w,h,web.rgb(11,23,47))
raster(e web.El, w, h word) bool uses io alloc:
 fb=gfx.fb_new(w as uint,h as uint)
 fb.clear(web.rgb(11,23,47))
 dl=gfx.draw_list_new()
 dl.rect(2,2,8,8,web.rgb(221,37,19))
 fb.rasterize(&dl)
 ctx=web.canvas_ctx(e,w,h)
 web.blit(ctx,&fb)
 ctx.valid()
probe_glyphs() bool uses io alloc state:
 bg=web.rgb(11,23,47)
 fg=web.rgb(221,37,19)
 use dl=gfx.draw_list_new(16)
 dl.text(0.501,0,"H!",fg)
 dl.text(-0.499,8.501,"aX7q",fg,0.9)
 dl.text(-0.501,15.501,"Y5_Hi",fg,1.2)
 use fb=gfx.fb_new(32,24)
 fb.clear(bg)
 fb.rasterize(&dl)
 web.blit(web.canvas_ctx(other,32,24),&fb)
 web.gpu_present(cv,dl.as_rects(),32,24,bg)
probe_fallback(w, h word) bool uses io alloc state: raster(cv,w,h)
probe_other_fallback(w, h word) bool uses io alloc state: raster(other,w,h)
main() uses io alloc mem state:
 cv=web.node(web.body(),"canvas","probe")
 other=web.node(web.body(),"canvas","other")
 web.on_click(cv,on_click)
 started_gpu=web.gpu_init(cv,16,16)
 if started_gpu: assert(probe_present(1,16,16))
 else: assert(probe_fallback(16,16))
"""


def run(args: list[str]) -> str:
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"{' '.join(args)} failed\n{result.stdout}{result.stderr}")
    return result.stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--naga", default="naga")
    parser.add_argument("--node", default="node")
    parser.add_argument("--playwright", required=True, help="Node Playwright module or absolute package path")
    parser.add_argument("--chromium", required=True, type=Path)
    args = parser.parse_args()
    qq = args.qq.resolve(strict=True)
    os.environ["QQ_STD"] = str(ROOT / "std")
    chromium = args.chromium.resolve(strict=True)
    for tool in (args.naga, args.node):
        if shutil.which(tool) is None:
            parser.error(f"required tool is unavailable {tool}")
    local = ROOT / ".local"
    local.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="web_gpu_", dir=local) as tmp:
        work = Path(tmp)
        for release in (False, True):
            mode = "release" if release else "dev"
            output = work / mode
            output.mkdir()
            flags = ["--release"] if release else []
            run([str(qq), "build", "-t", "web", *flags, "--verify-output", "-o", str(output / "ui"), "examples/web_ui.qq"])
            probe = output / "probe.qq"
            probe.write_text(PROBE)
            names = ["probe_started_gpu", "probe_clicks", "probe_ready", "probe_other_ready", "probe_init", "probe_other_init", "probe_context", "probe_present", "probe_other_present", "probe_raw", "probe_glyphs", "probe_fallback", "probe_other_fallback"]
            exports = [arg for name in names for arg in ("--export", name)]
            run([str(qq), "build", "-t", "web", *flags, "--verify-output", *exports, "-o", str(output / "probe"), str(probe)])
            source = (output / "ui/qq_web.js").read_text()
            match = re.search(r"const SDF_WGSL=`\n(.*?)\n`;", source, re.S)
            if match is None:
                raise RuntimeError("generated WebGPU bundle contains no SDF shader")
            shader = output / "sdf.wgsl"
            shader.write_text(match[1])
            run([args.naga, str(shader)])
            metadata = json.loads(run([str(qq), "sigs", "--json", "--layout", "--no-deps", "std/gfx.qq"]))
            record = next(item for item in metadata["modules"][0]["structs"] if item["name"] == "SdfRect")
            (output / "layout.json").write_text(json.dumps(record))
            report = run([args.node, str(ROOT / "bench/web_gpu.cjs"), str(output), args.playwright, str(chromium)])
            print(mode, report.strip())
    print(run([args.naga, "--version"]).strip())


if __name__ == "__main__":
    main()
