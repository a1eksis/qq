#!/usr/bin/env python3
"""Verify generated scalar Wasm bindings at JavaScript's numeric boundaries."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SCALARS = (("flag", "bool"), ("byte", "byte"), ("signed_byte", "i8"),
           ("half", "half"), ("signed_half", "i16"), ("word", "word"),
           ("signed_word", "i32"), ("wide", "uint"), ("signed_wide", "int"),
           ("single", "f32"), ("double", "f64"))
SOURCE = "mut _seed int=41\n" + "".join(f"as_{name}(x {ty}) {ty}: x\n" for name, ty in SCALARS) + """
seed() int uses state: _seed
set_seed(x int) uses state: _seed=x
main() {}
"""
EXPORTS = [f"as_{name}" for name, _ in SCALARS] + ["seed", "set_seed"]


def build(qq: Path, target: str, release: bool, out: Path, source: Path, exports=EXPORTS, verify=False):
    command = [str(qq), "build", "-t", target]
    if release:
        command.append("--release")
    if verify:
        command.append("--verify-output")
    for name in exports:
        command += ["--export", name]
    command += ["-o", str(out), str(source)]
    subprocess.run(command, cwd=ROOT, check=True, timeout=60)


def node_check(wasm: Path):
    script = r"""
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {abi, bindExports} from BINDINGS;
const bytes=readFileSync(WASM),mod=new WebAssembly.Module(bytes);
const sections=WebAssembly.Module.customSections(mod,'qq.abi');
assert.equal(sections.length,1);
assert.equal(new TextDecoder().decode(sections[0]),readFileSync(MANIFEST,'utf8'));
assert.deepEqual(abi,JSON.parse(readFileSync(MANIFEST,'utf8')));
assert.equal(abi.schema,1);
assert.equal(abi.initialize,'__qq_init');
assert.deepEqual(abi.exports.map(f=>f.name),EXPORTS);
const instance=new WebAssembly.Instance(mod,{env:{trap(c){throw {qqTrap:c}}}});
const api=bindExports(instance);
assert.equal(Object.getPrototypeOf(api),null);
assert(Object.isFrozen(api));
assert.equal(api.seed(),0n);
instance.exports.__qq_init();
assert.equal(api.seed(),41n);
api.set_seed(43);
assert.equal(bindExports(instance).seed(),43n);
assert.throws(()=>bindExports({}),TypeError);
assert.equal(api.as_flag(true),true);
assert.equal(api.as_flag(false),false);
for(const value of [0,1,'true',null,undefined])assert.throws(()=>api.as_flag(value),TypeError);
const narrow=[['byte',0,255],['signed_byte',-128,127],['half',0,65535],
 ['signed_half',-32768,32767],['word',0,4294967295],['signed_word',-2147483648,2147483647]];
for(const [name,lo,hi] of narrow){
 const f=api['as_'+name];for(const v of [lo,0,hi])assert.equal(f(v),v);
 for(const v of [lo-1,hi+1])assert.throws(()=>f(v),RangeError);
 for(const v of [1.5,NaN,Infinity,1n,'1'])assert.throws(()=>f(v),TypeError);
}
for(const [name,lo,hi] of [['wide',0n,(1n<<64n)-1n],['signed_wide',-(1n<<63n),(1n<<63n)-1n]]){
 const f=api['as_'+name];for(const v of [lo,0n,hi,9007199254740993n])assert.equal(f(v),v);
 for(const v of [0,Number.MAX_SAFE_INTEGER])assert.equal(f(v),BigInt(v));
 for(const v of [lo-1n,hi+1n])assert.throws(()=>f(v),RangeError);
 for(const v of [2**53,-(2**53),1.5,NaN,Infinity,'1',true])assert.throws(()=>f(v),TypeError);
}
assert.equal(api.as_signed_wide(-Number.MAX_SAFE_INTEGER),-BigInt(Number.MAX_SAFE_INTEGER));
assert.throws(()=>api.as_wide(-1),RangeError);
for(const name of ['single','double']){
 const f=api['as_'+name];assert(Number.isNaN(f(NaN)));assert.equal(f(Infinity),Infinity);
 assert(Object.is(f(-0),-0));assert.throws(()=>f(1n),TypeError);assert.throws(()=>f('1'),TypeError);
}
assert.equal(api.as_single(1+2**-24),Math.fround(1+2**-24));
assert.equal(api.as_double(1+2**-24),1+2**-24);
assert.equal(api.set_seed(99n),undefined);assert.equal(api.seed(),99n);
assert.throws(()=>api.as_wide(),TypeError);assert.throws(()=>api.as_wide(1n,2n),TypeError);
console.log('scalar ABI edge cases passed');
"""
    replacements = {"BINDINGS": json.dumps(wasm.with_suffix(".mjs").as_uri()),
                    "MANIFEST": json.dumps(str(wasm.with_suffix(".abi.json"))),
                    "WASM": json.dumps(str(wasm)), "EXPORTS": json.dumps(EXPORTS)}
    for token, value in replacements.items():
        script = script.replace(token, value)
    subprocess.run(["node", "--input-type=module"], input=script, text=True, check=True, timeout=30)


def typescript_check(wasm: Path, tsc: Path):
    consumer = wasm.parent / "consumer.mts"
    consumer.write_text("""import { bindExports } from BINDINGS;
declare const instance: WebAssembly.Instance;
const api = bindExports(instance);
const wide: bigint = api.as_wide(9007199254740993n);
const safe: bigint = api.as_wide(Number.MAX_SAFE_INTEGER);
// @ts-expect-error uint parameters reject strings
api.as_wide('1');
// @ts-expect-error generated declarations reject missing exports
api.missing_export();
""".replace("BINDINGS", json.dumps("./" + wasm.with_suffix(".mjs").name)))
    for resolution, module in (("NodeNext", "NodeNext"), ("Bundler", "ESNext")):
        subprocess.run([str(tsc), "--strict", "--noEmit", "--target", "ES2022",
                        "--module", module, "--moduleResolution", resolution,
                        "--lib", "ES2022,DOM", str(consumer)],
                       cwd=wasm.parent, check=True, timeout=30)
        print(resolution, "strict TypeScript bindings passed")


def check(qq: Path, target: str, release: bool, tsc: Path | None = None):
    with tempfile.TemporaryDirectory() as temp:
        roots = [Path(temp) / "first", Path(temp) / "second"]
        outputs = []
        for root in roots:
            root.mkdir()
            source = root / "app.qq"
            source.write_text(SOURCE)
            out = root / ("bundle" if target == "web" else "app.wasm")
            build(qq, target, release, out, source, verify=True)
            outputs.append(out / "app.wasm" if target == "web" else out)
        node_check(outputs[0])
        if tsc:
            typescript_check(outputs[0], tsc)
        for suffix in (".wasm", ".abi.json", ".mjs", ".d.mts", ".d.ts"):
            first, second = [out.with_suffix(suffix).read_bytes() for out in outputs]
            assert first == second, (target, release, suffix)
            assert b"/tmp/" not in first, (target, release, suffix)
        source = roots[0] / "app.qq"
        plain = roots[0] / "plain.wasm"
        build(qq, "wasm32", release, plain, source, exports=[])
        assert not any(plain.with_suffix(suffix).exists() for suffix in (".abi.json", ".mjs", ".d.mts", ".d.ts"))
        subprocess.run(["node", "-e", "const fs=require('fs'),m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));if(WebAssembly.Module.customSections(m,'qq.abi').length)process.exit(1)", str(plain)], check=True)
    print(target, "release" if release else "dev", "metadata, bindings and reproducibility passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--web", action="store_true", help="also verify browser bundle sidecars")
    parser.add_argument("--tsc", type=Path, help="also check declarations with this TypeScript compiler")
    args = parser.parse_args()
    compiler = args.qq.resolve()
    for target in (["wasm32", "web"] if args.web else ["wasm32"]):
        for release in (False, True):
            check(compiler, target, release, args.tsc.resolve() if args.tsc else None)
