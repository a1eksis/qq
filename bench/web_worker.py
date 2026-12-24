#!/usr/bin/env python3
"""Build a minimal WebGL2 app and exercise its generated worker host."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/web
import std/webgl
extern sin(x f64) f64
extern cos(x f64) f64
extern atan2(y,x f64) f64
extern roundf(x f32) f32
mut payload byte[8]
mut short_payload byte[7]
main() uses io mem state:
 assert(0.499 < atan2(sin(0.5), cos(0.5)) < 0.501 && roundf(-0.5) == -1)
 short_payload[0] = 91
 assert(web.worker_data(short_payload[..]) == 0 && short_payload[0] == 91)
 assert(web.worker_data(payload[..]) == 8)
 assert(web.worker_data(payload[..]) == 0)
 assert(payload[0] == 0 && payload[1] == 127 && payload[2] == 255 && payload[7] == 42)
 e = web.by_id(\"screen\")
 _ = webgl.open(e)
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", default=str(ROOT / "bin/qq"))
    parser.add_argument("--playwright", default="playwright")
    args = parser.parse_args()
    env = os.environ.copy()
    env["QQ_STD"] = str(ROOT / "std")
    with tempfile.TemporaryDirectory(prefix="qq-web-worker-") as tmp:
        src = Path(tmp) / "worker_probe.qq"
        out = Path(tmp) / "web"
        src.write_text(SOURCE)
        subprocess.run([args.qq, "build", "-t", "web", "--release", "--strict-borrows", "--verify-output", "-o", str(out), str(src)],
                       cwd=ROOT, env=env, check=True, timeout=60)
        # The worker only needs the four scalar imports above.
        assert "Math.sinh" not in (out / "qq_web.js").read_text()
        subprocess.run(["node", str(ROOT / "bench/web_worker.cjs"), str(out), args.playwright],
                       cwd=ROOT, check=True, timeout=60)
    print("OffscreenCanvas worker, pointer forwarding and main fallback PASS")


if __name__ == "__main__":
    main()
