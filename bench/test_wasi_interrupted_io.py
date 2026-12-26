#!/usr/bin/env python3
"""Exercise WASI Preview 1 transfers interrupted before making progress."""

import argparse
from pathlib import Path
import shutil
import tempfile

from wasm_wasi import ROOT, build, run


def check_interrupted_io(qq, node, root, release):
    wasm, _ = build(qq, root, "interrupted_io", '''
main() int uses io mem:
 data byte[4]
 if read_fd(0,data.ptr,data.len)!=2: return 21
 if pread_fd(4,&data[2],2,7)!=1: return 22
 if (data[..3] as str)!="abc": return 23
 if write_fd(1,data.ptr,3)!=2: return 24
 if pwrite_fd(4,data.ptr,3,11)!=1: return 25
 puts("line")
 0
''', release)
    source = r'''
const assert = require('node:assert/strict')
const {readFileSync} = require('node:fs')
const mod = new WebAssembly.Module(readFileSync(process.argv[1]))
const steps = [
  ['read', 0, 4, null, [97, 98], 2, 2],
  ['pread', 4, 2, 7n, [99], 1, 2],
  ['write', 1, 3, null, 'abc', 2, 2],
  ['pwrite', 4, 3, 11n, 'abc', 1, 2],
  ['write', 1, 5, null, 'line\n', 2, 0],
  ['write', 1, 3, null, 'ne\n', 3, 2],
]
let inst, firstPtr, step = 0, attempt = 0
function transfer(kind, fd, iov, count, out, offset = null) {
  const [expectedKind, expectedFd, size, expectedOffset, data, done, interrupts] = steps[step]
  const view = new DataView(inst.exports.memory.buffer)
  const ptr = view.getUint32(iov, true)
  assert.deepEqual([kind, fd, count, view.getUint32(iov + 4, true), offset],
                   [expectedKind, expectedFd, 1, size, expectedOffset])
  if (attempt === 0) firstPtr = ptr
  else assert.equal(ptr, firstPtr)
  assert.equal(view.getUint32(out, true), 0)
  const bytes = new Uint8Array(view.buffer, ptr, size)
  if (typeof data === 'string') assert.deepEqual(Buffer.from(bytes), Buffer.from(data))
  if (attempt++ < interrupts) {
    view.setUint32(out, 0xffffffff, true)
    return 27
  }
  if (Array.isArray(data)) bytes.set(data)
  view.setUint32(out, done, true)
  step++
  attempt = 0
  return 0
}
const wasi_snapshot_preview1 = {
  fd_read: (fd, iov, count, out) => transfer('read', fd, iov, count, out),
  fd_write: (fd, iov, count, out) => transfer('write', fd, iov, count, out),
  fd_pread: (fd, iov, count, off, out) => transfer('pread', fd, iov, count, out, off),
  fd_pwrite: (fd, iov, count, off, out) => transfer('pwrite', fd, iov, count, out, off),
  proc_exit(code) { assert.fail('unexpected exit ' + code) }
}
inst = new WebAssembly.Instance(mod, {wasi_snapshot_preview1})
assert.equal(inst.exports.main(), 0n)
assert.equal(step, steps.length)
'''
    result = run([node, "-e", source, str(wasm)])
    assert result.returncode == 0, result.stderr.decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--node", default=shutil.which("node"))
    args = parser.parse_args()
    if not args.node:
        parser.error("node is required")
    with tempfile.TemporaryDirectory(prefix="qq_wasi_interrupt_") as directory:
        root = Path(directory)
        for release in (False, True):
            check_interrupted_io(args.qq.resolve(), args.node, root, release)
    print("WASI checked and release interrupted transfers passed")


if __name__ == "__main__":
    main()
