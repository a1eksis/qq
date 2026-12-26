#!/usr/bin/env python3
"""Check split UTF-8 output at the browser WebAssembly boundary."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXPORTS = ("emit_start", "emit_finish", "emit_flush", "emit_lines", "emit_bom", "emit_log", "emit_tail")
SOURCE = r'''
import std/io
import std/web

emit_start() uses io:
 assert(io.write_all_fd(1, "\xf0\x9f"))
 assert(io.write_all_fd(2, "\xce"))

emit_finish() uses io:
 assert(io.write_all_fd(1, "\xa6\x8a"))
 assert(io.write_all_fd(2, "\xa9"))

emit_flush() uses io:
 emit_start()
 io.flush()
 io.eflush()
 emit_finish()

emit_lines() uses io:
 emit_start()
 io.println("\xa6\x8a")
 io.eprintln("\xa9")
 io.print("\xe2")
 io.eprintln("")
 print_u(17)
 io.print("\xe2")
 print_i(-17)
 io.print("\xe2")
 print_f(2.5)

emit_bom() uses io:
 io.print("\xef")
 io.print("\xbb\xbf")

emit_log() uses io:
 emit_start()
 web.log("debug")
 emit_finish()

emit_tail() uses io:
 io.print("start \xe2")
 io.print("ASCII")
 io.print("🦊")
 io.print("\xf0\x9f")
 io.print("\xa6\x8a!")
 io.eprint("\xce")
 io.eprint("\xa9!")

main() uses io:
 _ = web.button(web.body(), "complete", "Complete output", emit_finish)
 emit_start()
'''

BROWSER = r'''
const assert = require('node:assert/strict')
const fs = require('node:fs')
const http = require('node:http')
const {createRequire} = require('node:module')
const path = require('node:path')
const [dir, playwright, executablePath] = process.argv.slice(2)
const { chromium } = createRequire(path.join(process.cwd(), 'package.json'))(playwright)
const resources = {
  '/': ['text/html', '<!doctype html><title>Wasm output</title>'],
  '/app.wasm': ['application/wasm', fs.readFileSync(path.join(dir, 'app.wasm'))],
  '/qq_web.js': ['text/javascript', fs.readFileSync(path.join(dir, 'qq_web.js'))],
}
const server = http.createServer((req, res) => {
  const resource = resources[new URL(req.url, 'http://localhost').pathname]
  if (!resource) { res.writeHead(404).end(); return }
  res.writeHead(200, {'Content-Type': resource[0]}).end(resource[1])
})

async function main() {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  let browser
  try {
    browser = await chromium.launch({executablePath: executablePath || undefined})
    const page = await browser.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(String(error)))
    await page.goto('http://127.0.0.1:' + server.address().port)
    const boot = await page.evaluate(async () => {
      const {boot} = await import('/qq_web.js?manual=1')
      globalThis.bootOutput = []
      console.log = s => globalThis.bootOutput.push(['out', s])
      console.error = s => globalThis.bootOutput.push(['err', s])
      await boot()
      return globalThis.bootOutput
    })
    await page.locator('#complete').click()
    const click = await page.evaluate(() => globalThis.bootOutput)
    const direct = await page.evaluate(async () => {
      const {createWebImports} = await import('/qq_web.js?manual=1')
      const mod = await WebAssembly.compileStreaming(fetch('/app.wasm'))
      const make = async (onOut = () => {}) => {
        const output = []
        const state = {
          out: s => { output.push(['out', s]); onOut(state) },
          err: s => { output.push(['err', s]) },
        }
        const instance = await WebAssembly.instantiate(mod, createWebImports(document, state))
        state.exports = instance.exports
        state.mem = instance.exports.memory
        if (typeof state.exports.__qq_init === "function") state.exports.__qq_init()
        return {output, state, run: name => instance.exports[name]()}
      }
      const first = await make()
      const second = await make()
      first.run('emit_start')
      second.run('emit_finish')
      first.run('emit_finish')
      let reentered = false
      const nested = await make(state => {
        if (reentered) return
        reentered = true
        state.mem.grow(1)
        state.exports.emit_bom()
      })
      const before = nested.state.mem.buffer.byteLength
      nested.run('emit_flush')
      const other = await make()
      for (const name of ['emit_lines', 'emit_log', 'emit_tail']) other.run(name)
      return {
        first: first.output, second: second.output, nested: nested.output,
        grown: nested.state.mem.buffer.byteLength - before, other: other.output,
      }
    })
    assert.deepEqual(errors, [])
    const pair = [['out', '🦊'], ['err', 'Ω']]
    assert.deepEqual({boot, click, ...direct}, {
      boot: [], click: pair, first: pair, second: [['out', '��'], ['err', '�']],
      nested: [pair[0], ['out', '\ufeff'], pair[1]], grown: 65536,
      other: [...pair, ['err', ''], ['out', '�17'], ['out', '�-17'], ['out', '�2.5'],
              ['out', 'debug'], ...pair, ['out', 'start '], ['out', '�ASCII'],
              ['out', '🦊'], ['out', '🦊!'], ['err', 'Ω!']],
    })
    console.log('PASS Chromium ' + browser.version() + ' split WebAssembly output')
  } finally {
    if (browser) await browser.close()
    await new Promise(resolve => server.close(resolve))
  }
}

main().catch(error => { console.error(error); process.exitCode = 1 })
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--playwright-module", default="playwright")
    parser.add_argument("--browser", default="")
    args = parser.parse_args()
    env = dict(os.environ, QQ_STD=os.environ.get("QQ_STD", str(ROOT / "std")))
    with tempfile.TemporaryDirectory(prefix="qq-web-output-") as tmp:
        work = Path(tmp)
        src = work / "split_output.qq"
        src.write_text(SOURCE, encoding="utf-8")
        browser = work / "test.cjs"
        browser.write_text(BROWSER, encoding="utf-8")
        out = work / "web"
        exports = [arg for name in EXPORTS for arg in ("--export", name)]
        subprocess.run([str(args.qq.resolve()), "build", "-t", "web", "--release", "--strict-borrows",
                        "--verify-output", *exports, "-o", str(out), str(src)],
                       cwd=ROOT, env=env, check=True, timeout=90)
        subprocess.run(["node", str(browser), str(out), args.playwright_module, args.browser],
                       cwd=ROOT, check=True, timeout=60)


if __name__ == "__main__":
    main()
