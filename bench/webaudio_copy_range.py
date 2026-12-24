#!/usr/bin/env python3
"""Check Web Audio channel copies clip at the AudioBuffer boundary."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/webaudio
main() uses io:
 b = webaudio.Context{}.create_buffer(1, 4, 22050.0)
 v f32[4]
 assert(b.copy_to_channel(v[..], 0, 3))
 assert(b.copy_from_channel(v[..], 0, 3))
"""
NODE = r"""
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const js = readFileSync(process.argv[1]).toString('base64');
const {createWebImports} = await import('data:text/javascript;base64,' + js);
const mem = new WebAssembly.Memory({initial: 1});
const calls = [];
globalThis.AudioBuffer = class {
  constructor(opts) { this.length = opts.length; this.numberOfChannels = opts.numberOfChannels; }
  copyToChannel(view, channel, offset) {
    if (channel >= this.numberOfChannels) throw Error('channel');
    calls.push(['to', view, channel, offset, this.length]);
  }
  copyFromChannel(view, channel, offset) {
    if (channel >= this.numberOfChannels) throw Error('channel');
    calls.push(['from', view, channel, offset, this.length]);
  }
};
const {env} = createWebImports({}, {mem});
const id = env.webaudio_context_create_buffer(0, 1, 4, 22050);
assert(id > 0);
const copyTo = (p, n, channel = 0, offset = 0) =>
  env.webaudio_buffer_copy_to_channel(id, p, n, channel, offset);
const copyFrom = (p, n, channel = 0, offset = 0) =>
  env.webaudio_buffer_copy_from_channel(id, p, n, channel, offset);
const check = (kind, result, length, offset, expected = 1) => {
  assert.equal(result, expected);
  const [tag, view, channel, at, total] = calls.pop();
  assert.equal(tag, kind);
  assert(view instanceof Float32Array && (!length || view.buffer === mem.buffer),
         `${kind} view ${view?.constructor?.name} ${view?.length} ${view?.byteOffset} at=${at} total=${total}`);
  assert.deepEqual([view.length, channel, at], [length, 0, offset]);
};
check('to', copyTo(65532, 4, 0, 3), 1, 3);
check('from', copyFrom(65532, 4, 0, 3), 1, 3);
check('to', copyTo(0xffffffff, 4, 0, 4), 0, 4);
check('from', copyFrom(0xffffffff, 4, 0, 5), 0, 5);
check('to', copyTo(0xffffffff, 4, 0, -1), 0, 0xffffffff);
check('from', copyFrom(0xffffffff, 4, 0, -2147483648), 0, 0x80000000);
assert.equal(copyTo(0x100000000, 1, 0, 0), 0);
assert.equal(copyTo(65532, 0x100000000, 0, 0), 0);
assert.equal(copyTo(65532, 1, 0x100000000, 0), 0);
assert.equal(copyTo(65532, 1, 0, 0x100000001), 0);
assert.equal(copyFrom(0x100000000, 1, 0, 0), 0);
assert.equal(copyFrom(65532, 0x100000000, 0, 0), 0);
assert.equal(copyFrom(65532, 1, 0x100000000, 0), 0);
assert.equal(copyFrom(65532, 1, 0, 0x100000001), 0);
check('to', copyTo(0xffffffff, 0, 0, 2), 0, 2);
check('from', copyFrom(0xffffffff, 0, 0, 4), 0, 4);
assert.equal(copyTo(12, 0, 1, 4), 0);
assert.equal(copyFrom(12, 0, 1, 4), 0);
assert.equal(copyTo(12, -1, 0, 0), 0);
assert.equal(copyFrom(12, -1, 0, 0), 0);
"""


def run(command: list[str], env: dict[str, str]) -> None:
    subprocess.run(command, cwd=ROOT, env=env, check=True, timeout=120)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--node", default="node")
    args = parser.parse_args()
    qq = args.qq.resolve(strict=True)
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-webaudio-copy-") as tmp:
        work = Path(tmp)
        source = work / "probe.qq"
        source.write_text(SOURCE)
        for release in (False, True):
            output = work / ("release" if release else "dev")
            flags = ["--release"] if release else []
            run([str(qq), "build", "-t", "web", *flags,
                 "--verify-output", "-o", str(output), str(source)], env)
            run([args.node, "--input-type=module", "-e", NODE, str(output / "qq_web.js")], env)
            print("release" if release else "dev", "channel copy ranges passed")


if __name__ == "__main__":
    main()
