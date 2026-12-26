#!/usr/bin/env python3
"""Check WebAssembly streaming fallback for page and worker startup."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/web
mut payload word
mut calls word
mut bytes byte[3]

read_payload() word uses state: payload
call_count() word uses state: calls

main() uses io mem state:
 calls++
 if web.worker_data(bytes[..]) == 3:
  payload = (bytes[0] as word) << 16 | (bytes[1] as word) << 8 | (bytes[2] as word)
"""

CHECK = r"""
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {boot, boot_worker} from './runtime.mjs'

const wasm = readFileSync(new URL('./app.wasm', import.meta.url))
const invalid = new Uint8Array([0, 1, 2, 3])
const url = 'https://example.invalid/app.wasm'
const wasmType = 'application/wasm'
const otherType = 'application/octet-stream'
const stream = WebAssembly.instantiateStreaming
const fetch = globalThis.fetch
const cases = [
  {name: 'valid MIME', type: wasmType, requests: 1},
  {name: 'wrong MIME', type: otherType, requests: 1},
  {name: 'streaming unavailable', type: otherType, stream: 'off', requests: 1},
  {name: 'consumed response', type: wasmType, stream: 'read', requests: 2},
  {name: 'locked response', type: wasmType, stream: 'lock', requests: 2},
  {name: 'fetch rejection', type: wasmType, reject: true, requests: 2},
  {name: 'HTTP failure', type: wasmType, status: 503, requests: 2},
  {name: 'no response body', type: wasmType, empty: true, requests: 2},
  {name: 'invalid Wasm', type: otherType, invalid: true, requests: 1},
]

async function check(entry, scenario) {
  let requests = 0
  let reader
  const payload = new Uint8Array([99, 18, 52, 86, 99]).subarray(1, 4)
  const canvas = {width: 1, height: 1, getContext() {}, dispatchEvent() {}}
  const listeners = new Set()
  const port = {
    addEventListener(type, fn) {
      assert.equal(type, 'message')
      listeners.add(fn)
    },
    removeEventListener(type, fn) {
      assert.equal(type, 'message')
      assert(listeners.delete(fn))
    },
  }
  const previous = {}
  globalThis.qqWorkerCanvas = previous
  globalThis.fetch = async requested => {
    assert.equal(requested, url)
    requests++
    assert(requests <= 2, 'unexpected additional fetch')
    if (requests === 1 && scenario.reject) throw new TypeError('simulated fetch rejection')
    const empty = requests === 1 && scenario.empty
    return new Response(empty ? null : scenario.invalid ? invalid : wasm, {
      status: empty ? 204 : (requests === 1 && scenario.status) || 200,
      headers: {'Content-Type': scenario.type},
    })
  }
  if (scenario.stream === 'off') WebAssembly.instantiateStreaming = undefined
  if (scenario.stream === 'read') {
    WebAssembly.instantiateStreaming = async input => {
      await (await input).arrayBuffer()
      throw new WebAssembly.CompileError('simulated streaming failure after read')
    }
  }
  if (scenario.stream === 'lock') {
    WebAssembly.instantiateStreaming = async input => {
      const response = await input
      reader = response.body.getReader()
      assert.equal(response.bodyUsed, false)
      throw new WebAssembly.CompileError('simulated streaming failure after lock')
    }
  }
  const start = () => entry === 'page'
    ? boot(url, {}, payload)
    : boot_worker(url, canvas, 'screen', port, payload)
  try {
    if (scenario.invalid) {
      await assert.rejects(start, WebAssembly.CompileError)
      assert.equal(globalThis.qqWorkerCanvas, previous)
    } else {
      const started = await start()
      const exports = started.instance.exports
      assert.equal(exports.read_payload(), 0x123456)
      assert.equal(exports.call_count(), 1)
      assert.equal(started.state.workerData, null)
      if (entry === 'worker') {
        assert.equal(globalThis.qqWorkerCanvas, canvas)
        assert.equal(listeners.size, 1)
        started.stop()
      }
    }
    assert.equal(listeners.size, 0)
    assert.equal(requests, scenario.requests, 'fetch count')
  } finally {
    reader?.releaseLock()
    WebAssembly.instantiateStreaming = stream
    globalThis.fetch = fetch
    delete globalThis.qqWorkerCanvas
  }
}

const failures = []
for (const entry of ['page', 'worker']) {
  for (const scenario of cases) {
    try {
      await check(entry, scenario)
    } catch (error) {
      failures.push(entry + ' ' + scenario.name + ' - ' + error.stack)
    }
  }
}
assert.equal(failures.length, 0, failures.join('\n'))
console.log('WebAssembly fetch fallback passed in page and worker startup')
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--node", default="node")
    args = parser.parse_args()
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-web-wasm-fetch-") as tmp:
        work = Path(tmp)
        source = work / "fetch.qq"
        source.write_text(SOURCE, encoding="utf-8")
        app = work / "web"
        subprocess.run(
            [args.qq.resolve(), "build", "-t", "web", "--release", "--strict-borrows",
             "--verify-output", "--export", "read_payload", "--export", "call_count",
             "-o", app, source],
            cwd=ROOT, env=settings, check=True, timeout=60,
        )
        shutil.copyfile(app / "qq_web.js", app / "runtime.mjs")
        runner = app / "check.mjs"
        runner.write_text(CHECK, encoding="utf-8")
        subprocess.run([args.node, runner], cwd=ROOT, check=True, timeout=30)


if __name__ == "__main__":
    main()
