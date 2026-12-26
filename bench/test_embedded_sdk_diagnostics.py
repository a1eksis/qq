#!/usr/bin/env python3
"""Check SDK import diagnostics in a compiler embedded in Wasm."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r"""import ast

main() int uses alloc mem io:
 source="import std/maht\nmain(): _=1\n"
 use ctx=ast.ctx_new()
 ctx.quiet=true
 ctx.files.push(ast.File{path="main.qq" src=source})
 use toks=lex.lex_vec(&ctx,0,source)
 use parser=prs.scratch_new()
 _=prs.parse_module_with(&ctx,"main",0,&toks,&parser)
 use typed=chk.check(&ctx)
 if ctx.diags.len!=1: return 1
 d=ctx.diags[0]
 if d.code!="E108"||d.line!=1||d.col!=1: return 2
 if d.msg!="unknown module 'std/maht' (list modules with 'qq std')": return 3
 0
"""
CHECK = """import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
const mod = new WebAssembly.Module(readFileSync(process.argv[2]))
const imports = WebAssembly.Module.imports(mod)
const allowed = new Set(['eprint_str', 'sys_hash_seed', 'trap'])
assert.deepEqual(imports.filter(i => i.module !== 'env' || !allowed.has(i.name) || i.kind !== 'function'), [])
const env = {eprint_str() { assert.fail('unexpected output') }, sys_hash_seed() { return 0n }, trap() { assert.fail('unexpected trap') }}
const {exports} = new WebAssembly.Instance(mod, {env})
exports.__qq_init()
assert.equal(exports.main(), 0n)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--node", default="node")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-embedded-sdk-") as tmp:
        work = Path(tmp)
        src = work / "src"
        shutil.copytree(ROOT / "selfhost/src", src)
        fixture = src / "embedded_check.qq"
        fixture.write_text(SOURCE, encoding="utf-8")
        check = work / "check.mjs"
        check.write_text(CHECK, encoding="utf-8")
        wasm = work / "check.wasm"
        settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE_DIR=str(work / "cache"))
        subprocess.run([args.qq.resolve(), "build", "-t", "wasm32", "-o", wasm, fixture],
                       cwd=work, env=settings, check=True, timeout=60)
        subprocess.run([args.node, check, wasm], cwd=work, check=True, timeout=30)
    print("Embedded SDK diagnostic and Wasm imports passed")


if __name__ == "__main__":
    main()
