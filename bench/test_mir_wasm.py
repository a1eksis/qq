#!/usr/bin/env python3
"""Run the verified scalar plans with a wasm32 host and a byte-addressed view table."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from test_shared_mir import DATA, ROOT, SOURCE, expected, run

HOST = """
const fs = require('fs')
const [data, rows] = JSON.parse(fs.readFileSync(process.argv[1]))
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]))
const f = new WebAssembly.Instance(mod).exports
const v = new DataView(f.memory.buffer)
const out = 3, args = 17, views = 65, end = v.byteLength
const sentinel = 0xabcdecba12345678n
function put(at, x) { v.setBigUint64(at, BigInt(x), true) }
function check(i, xs, status, value, table = views, count = 2, argv = args) {
  xs.forEach((x, j) => put(args + j * 8, x))
  put(out, sentinel)
  let got = f['f' + i](out, argv, table, count)
  if (got !== status || v.getBigUint64(out, true) !== (status ? sentinel : BigInt(value)))
    throw Error('wrong status or output for f' + i + '(' + xs + '), status ' + got)
}
v.setUint32(views, end - data.length, true)
v.setUint32(views + 4, data.length, true)
new Uint8Array(f.memory.buffer).set(data, end - data.length)
for (const row of rows) check(...row)
// Reject a truncated 64-bit view ID and out-of-range linear memory before any load.
check(7, [1n << 32n], 3)
check(7, [0], 3, 0, views, 2, end - 7)
check(7, [0], 3, 0, end - 8)
check(7, [0], 3, 0, views, 0x20000000)
if (f.f7(end - 7, args, views, 2) !== 3) throw Error('invalid output accepted')
v.setUint32(views, 0xfffffffe, true)
check(7, [0], 3)
"""


def execute(driver, tmp):
    src, wasm, cases = (tmp / name for name in ("sample.qq", "scalar.wasm", "cases.json"))
    rows = [(i, list(map(str, xs)), status, str(value)) for i, xs, status, value in expected()]
    cases.write_text(json.dumps((list(DATA), rows)))
    src.write_text(SOURCE + "unsupported(x int) int: x\n")
    if run(driver, src, 0, status=1):
        raise ValueError("partial Wasm emission")
    src.write_text(SOURCE)
    for regs in (0, 1, 2, 8, 64):
        with wasm.open("wb") as out:
            subprocess.run([driver, src, str(regs)], cwd=ROOT, check=True, stdout=out, timeout=90)
        run("node", "-e", HOST, cases, wasm)
        print(f"{regs} registers passed {len(rows)} Wasm comparisons and 6 address checks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    if direct_runner("x86_64-linux", ROOT) != () or not shutil.which("node"):
        print("The Wasm MIR harness requires native x86_64 Linux and Node.js")
        return
    with tempfile.TemporaryDirectory(prefix="qq_mir_wasm_") as td:
        tmp = Path(td)
        driver = tmp / "driver"
        run(args.qq.resolve(), "build", "--release", "--verify-output", "-t", "x86_64-linux",
            "-o", driver, "selfhost/mir/mir_wasm.qq")
        execute(driver, tmp)


if __name__ == "__main__":
    main()
