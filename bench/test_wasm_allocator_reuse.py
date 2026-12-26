#!/usr/bin/env python3
"""Check that Wasm reuses an interior free block during ordinary allocation."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from wasm_abi import ROOT, SOURCE, build


PROBE = r"""
import assert from "node:assert/strict"
import {readFileSync} from "node:fs"
import {pathToFileURL} from "node:url"

const [wasm, bindings, mode] = process.argv.slice(2)
assert(mode === "reuse" || mode === "hold-fit")
const {bindExports} = await import(pathToFileURL(bindings))
const {instance} = await WebAssembly.instantiate(readFileSync(wasm), {
    env: {trap(code) { throw new Error("qq trap " + code) }},
})
const {memory, __qq_init} = instance.exports
__qq_init()
const {resize, release_block} = bindExports(instance)
const smallSize = 16 * 1024
const fitSize = 48 * 1024
const guardSize = 32
const allocate = (size) => {
    const pointer = resize(0n, size)
    assert.notEqual(pointer, 0n, "allocation returned null")
    return pointer
}
const bytes = (pointer, size) => new Uint8Array(memory.buffer, Number(pointer), size)
const pages = () => memory.buffer.byteLength / 65536
const held = []
const releaseFit = (pointer) => {
    if (mode === "hold-fit") held.push(pointer)
    else release_block(pointer)
}

const firstSmall = allocate(smallSize)
const left = allocate(guardSize)
const firstFit = allocate(fitSize)
const right = allocate(guardSize)
bytes(left, guardSize).fill(41)
bytes(right, guardSize).fill(73)

const before = pages()
releaseFit(firstFit)
release_block(firstSmall)
for (let round = 0; round < 8; round++) {
    const fit = allocate(fitSize)
    if (mode === "reuse") assert.equal(fit, firstFit, "interior fit was skipped")
    const small = allocate(smallSize)
    bytes(fit, fitSize).fill(91)
    bytes(small, smallSize).fill(29)
    assert(bytes(fit, fitSize).every((value) => value === 91), "live blocks overlap")
    assert(bytes(left, guardSize).every((value) => value === 41), "left guard changed")
    assert(bytes(right, guardSize).every((value) => value === 73), "right guard changed")
    releaseFit(fit)
    release_block(small)
}
const after = pages()

for (const pointer of held) release_block(pointer)
release_block(left)
release_block(right)
console.log(before, after)
"""


def read_pages(node: str, script: Path, wasm: Path, mode: str) -> tuple[int, int]:
    result = subprocess.run(
        [node, str(script), str(wasm), str(wasm.with_suffix(".mjs")), mode],
        cwd=wasm.parent,
        capture_output=True,
        text=True,
        timeout=30,
    )
    sizes = re.fullmatch(r"([1-9][0-9]*) ([1-9][0-9]*)\n", result.stdout)
    if result.returncode or not sizes or result.stderr:
        raise ValueError(f"Node {mode} rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}")
    return int(sizes[1]), int(sizes[2])


def check(qq: Path, node: str, root: Path, script: Path, target: str) -> None:
    work = root / target
    work.mkdir()
    source = work / "allocator.qq"
    source.write_text(SOURCE, encoding="utf-8")
    out = work / ("bundle" if target == "web" else "app.wasm")
    build(qq, target, True, out, source, exports=("resize", "release_block"), verify=True)
    wasm = out / "app.wasm" if target == "web" else out
    before, after = read_pages(node, script, wasm, "reuse")
    if before != after:
        raise ValueError(f"{target} allocations grew memory from {before} to {after} pages")
    # Keep valid allocations live so the runner can observe the cost of skipping reuse.
    held_before, held_after = read_pages(node, script, wasm, "hold-fit")
    if held_before != before or held_after <= held_before:
        raise ValueError(f"{target} lost-fit control returned {held_before} to {held_after} pages")
    print(f"PASS {target} interior reuse keeps {before} pages with guards intact "
          f"(holding fits grows to {held_after})", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--node", default="node")
    args = parser.parse_args()
    qq = args.qq.resolve()
    if not qq.is_file():
        parser.error(f"compiler missing at {qq}")
    node = shutil.which(args.node)
    if not node:
        parser.error(f"Node executable missing at {args.node}")
    node = str(Path(node).resolve())
    try:
        with tempfile.TemporaryDirectory(prefix="qq-wasm-reuse-") as directory:
            root = Path(directory)
            script = root / "check.mjs"
            script.write_text(PROBE, encoding="utf-8")
            for target in ("wasm32", "web"):
                check(qq, node, root, script, target)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"FAIL Wasm allocator reuse {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
