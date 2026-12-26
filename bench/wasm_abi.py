#!/usr/bin/env python3
"""Verify generated scalar Wasm bindings and Wasm optimizer load/trap preservation."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SCALARS = (("flag", "bool"), ("byte", "byte"), ("signed_byte", "i8"),
           ("half", "half"), ("signed_half", "i16"), ("word", "word"),
           ("signed_word", "i32"), ("wide", "uint"), ("signed_wide", "int"),
           ("single", "f32"), ("double", "f64"))
SOURCE = "import std/math\nmut _seed int=41\n" + "".join(f"as_{name}(x {ty}) {ty}: x\n" for name, ty in SCALARS) + """
resize(p uint,n word) uint uses alloc: trust { realloc(p as *byte,n as uint) as uint }
release_block(p uint) uses alloc: trust { free(p as *byte) }
seed() int uses state: _seed
set_seed(x int) uses state: _seed=x
mag64(b uint) uint: math.f64_bits(math.abs(math.f64_from_bits(b)))
mag32(b word) word:
 x f32=0
 trust { memcpy(&x,&b,4) }
 x=math.abs_f32(x)
 trust { memcpy(&b,&x,4) }
 b
main() {}
"""
EXPORTS = [f"as_{name}" for name, _ in SCALARS] + ["resize", "release_block", "seed", "set_seed", "mag64", "mag32"]


def build(qq: Path, target: str, release: bool, out: Path, source: Path, exports=EXPORTS, verify=False, simd=False):
    command = [str(qq), "build", "-t", target]
    if release:
        command.append("--release")
    if verify:
        command.append("--verify-output")
    if simd:
        command.append("--wasm-simd")
    for name in exports:
        command += ["--export", name]
    command += ["-o", str(out), str(source)]
    subprocess.run(command, cwd=ROOT, check=True, timeout=60)


def check_receipt(qq: Path, node: str, target: str):
    # An exported entry is callable even when main does not reference it.
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source = root / "probe.qq"
        source.write_text("""import std/web
read(i word) f64 uses io mem panic:
 values f64[2] = [1.0,2.0]
 values[i as uint] + web.now_ms()
unused() uses io: web.log("dead")
main() {}
""")
        for enabled in (False, True):
            exports = ["--export", "read"] if enabled else []
            raw = subprocess.check_output([qq, "build", "-t", target, "--release", "--verify-output",
                                           "--receipt", "-", *exports, "-o", root / "app", source],
                                          cwd=ROOT, timeout=60)
            receipt = json.loads(raw)
            assert receipt["reachable_extern_count"] == int(enabled), receipt
            assert (receipt["reachable_trust_count"] > 0) == enabled, receipt
            assert receipt["bounds_retained"] == int(enabled), receipt
        # Only the exported table reaches read(). Its argument keeps at()'s
        # bounds check live even though main() calls at() with a constant.
        source.write_text("""extern "web_now_ms" host() f64
at(i uint) uint:
 values uint[2] = [11,22]
 values[i]
read(i uint) uint: at(i) + (trust { host() }) as uint
mut entry fn(uint) uint = read
main(): assert(at(0)==11)
""")
        raw = subprocess.check_output([qq, "build", "-t", target, "--release", "--verify-output",
                                       "--receipt", "-", "-o", root / "callback", source], cwd=ROOT, timeout=60)
        receipt = json.loads(raw)
        assert receipt["reachable_extern_count"] == 1 and receipt["reachable_trust_count"] == 1, receipt
        assert receipt["bounds_retained"] == 1, receipt
        wasm = root / "callback"
        if target == "web":
            wasm /= "app.wasm"
        subprocess.run([node, "-e", """
const assert = require("node:assert/strict");
const mod = new WebAssembly.Module(require("node:fs").readFileSync(process.argv[1]));
const env = {web_now_ms: () => 0, trap: c => { throw Error("qq trap " + c) }};
const e = new WebAssembly.Instance(mod, {env}).exports;
e.__qq_init();
const read = e.__qq_tbl.get(0);
assert.equal(read(1n), 22n);
assert.throws(() => read(2n), /qq trap 5/);
""", wasm], cwd=ROOT, check=True, timeout=30)


def check_simd(qq: Path, node: str, target: str):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source = root / "mix.qq"
        source.write_text("""mut marker byte
mut src f32[65]
mut dst f32[66]
mut ones f32[66]
mut small f32[13]
reset() uses state:
 for i..65: src[i] = i as f32
 for i..small.len: small[i] = i as f32
 for i..66 { dst[i] = -1.0; ones[i] = 1.0 }
mix(n word) uses state:
 for i..(n as uint): dst[i] = src[i] * 0.75 + ones[i] * 0.25
short(n word) uses state:
 for i..(n as uint): dst[i] = small[i] + ones[i]
window(n word) uses state:
 for i..(n as uint): dst[i] *= small[i]
 for i..(n as uint): dst[i] = 0.5 + dst[i] * 0.75
fixed() uses state:
 for i..48: dst[i] = src[i] + ones[i]
 block f32[12]
 for i..block.len: block[i] = dst[i] - ones[i] * 2.0
 for i..block.len: dst[i] = block[i]
 // In-place addition catches lanes skipped or processed twice at either boundary.
 for i..29: dst[i] = dst[i] + ones[i]
 for i..45: dst[i] = dst[i] + ones[i] * 2.0
 dst[48] = 99.0
prefix(a const []f32) uses state:
 for i..45: dst[i] = a[i] + ones[i]
limited(n word) uses state: prefix(src[..(n as uint)])
scale(d []f32, a,b const []f32, k f32):
 for i..d.len: d[i] = k * a[i] + b[i]
shift(gap, count word) uses state mem:
 g = gap as uint; n = count as uint
 trust { scale(dst[g..g+n], dst[..n], ones[..n], 1.0) }
at(i word) f32 uses state: dst[i as uint]
span() uint uses state mem: ((&src[0]) as uint) - ((&marker) as uint)
main() uses state mem:
 reset()
 mix(65)
 _ = span()
""")
        # Tracing must keep the interpreter's layout, including observable padding.
        subprocess.run([qq, "test", "--trace", "--release", "--wasm-simd", "-t", target, source],
                       cwd=ROOT, timeout=30, check=True)
        p = subprocess.run([qq, "build", "--wasm-simd", "-t", target, "-o", root / "bad", source],
                           cwd=ROOT, timeout=30, capture_output=True, text=True)
        assert p.returncode == 2 and "--wasm-simd requires --release" in p.stderr, p
        for enabled in (False, True):
            out = root / "app"
            exports = ["reset", "mix", "short", "window", "fixed", "limited", "shift", "at"]
            build(qq, target, True, out, source, exports, verify=True, simd=enabled)
            wasm = out / "app.wasm" if target == "web" else out
            # Only the 12-element .len loop subtracts.
            code = wasm.read_bytes()
            assert (b"\xfd\xe5\x01" in code) == enabled  # f32x4.sub
            assert (b"\xfd\xe6\x01" in code) == enabled  # f32x4.mul
            subprocess.run([node, "-e", r"""
const assert = require('node:assert/strict');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const api = new WebAssembly.Instance(mod, {env:{trap(code){throw Error('trap '+code)}}}).exports;
api.reset();
api.fixed();
for (let i = 0; i < 66; ++i) {
  const initial = i < 12 ? i-1 : i < 48 ? i+1 : i === 48 ? 99 : -1;
  assert.equal(api.at(i), initial + (i < 29 ? 1 : 0) + (i < 45 ? 2 : 0));
}
for (const n of [0, 3, 4, 12, 13, 14, 0xffffffff]) {
  api.reset();
  if (n > 13) assert.throws(() => api.short(n), /trap 5/);
  else api.short(n);
  for (let i = 0; i < 66; ++i) assert.equal(api.at(i), i < Math.min(n, 13) ? i+1 : -1);
  api.reset();
  if (n > 13) assert.throws(() => api.window(n), /trap 5/);
  else api.window(n);
  for (let i = 0; i < 66; ++i) {
    const written = i < Math.min(n, 13);
    assert.equal(api.at(i), !written ? -1 : n > 13 ? -i : 0.5 - 0.75*i);
  }
}
for (const n of [11, 31, 44, 45]) {
  api.reset();
  if (n < 45) assert.throws(() => api.limited(n), /trap 5/);
  else api.limited(n);
  for (let i = 0; i < 66; ++i) assert.equal(api.at(i), i < n ? i+1 : -1);
}
for (let n = 0; n <= 66; ++n) {
  api.reset();
  if (n === 66) assert.throws(() => api.mix(n), /trap 5/);
  else api.mix(n);
  for (let i = 0; i < 66; ++i) assert.equal(api.at(i), i < Math.min(n,65) ? i*.75+.25 : -1);
}
for (const n of [4, 13, 16, 29, 45, 49]) for (let gap = 0; gap <= 17; ++gap) {
  api.reset();
  api.shift(gap, n);
  for (let i = 0; i < n; ++i) assert.equal(api.at(i+gap), gap ? Math.floor(i/gap) : 0);
}
""", str(wasm)], check=True, timeout=30)
            if enabled:
                # Dynamic bounds also vectorize. Check folding against the equivalent literal.
                literal = root / "literal.qq"
                original = source.read_text()
                assert "..block.len:" in original
                literal.write_text(original.replace("..block.len:", "..12:"))
                build(qq, target, True, out, literal, exports, verify=True, simd=True)
                assert wasm.read_bytes() == code, "fixed array length did not fold to 12"
    print(target, "scalar and SIMD128 tails, bounds traps and forward overlap passed")


def node_check(wasm: Path, node: str):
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
// A smaller free block must not prevent tail growth across a page boundary.
const tiny=api.resize(0n,32),p=api.resize(0n,17),mem=instance.exports.memory;
api.release_block(tiny);
new Uint8Array(mem.buffer)[Number(p)]=91;
for(let n=4096;n<=262144;n+=4096)assert.equal(api.resize(p,n),p);
assert.throws(()=>api.resize(p,0xffffffff),e=>e.qqTrap===0x12);
assert.equal(new Uint8Array(mem.buffer)[Number(p)],91);
const q=api.resize(0n,48); assert(q>=p+262144n);
api.release_block(q);
api.release_block(p);
const reused=api.resize(0n,262144); assert.equal(reused,p,'reuse released tail'); api.release_block(reused);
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
// Pass raw bits so JS cannot quiet a signaling NaN at the call boundary.
assert.equal(api.mag64(0x8000000000000000n),0n);
assert.equal(api.mag64(0xfff0000000000123n),0x7ff0000000000123n);
assert.equal(api.mag32(0x80000000),0);
assert.equal(api.mag32(0xff800000),0x7f800000);
assert.equal(api.mag32(0xff800123),0x7fc00123);
assert.equal(api.mag32(0x80000001),1);
assert.equal(api.set_seed(99n),undefined);assert.equal(api.seed(),99n);
assert.throws(()=>api.as_wide(),TypeError);assert.throws(()=>api.as_wide(1n,2n),TypeError);
console.log('scalar ABI edge cases passed');
"""
    replacements = {"BINDINGS": json.dumps(wasm.with_suffix(".mjs").as_uri()),
                    "MANIFEST": json.dumps(str(wasm.with_suffix(".abi.json"))),
                    "WASM": json.dumps(str(wasm)), "EXPORTS": json.dumps(EXPORTS)}
    for token, value in replacements.items():
        script = script.replace(token, value)
    subprocess.run([node, "--input-type=module"], input=script, text=True, check=True, timeout=30)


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


def check(qq: Path, node: str, target: str, release: bool, tsc: Path | None = None):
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
        node_check(outputs[0], node)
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
        subprocess.run([node, "-e", "const fs=require('fs'),m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));if(WebAssembly.Module.customSections(m,'qq.abi').length)process.exit(1)", str(plain)], check=True, timeout=30)
    print(target, "release" if release else "dev", "metadata, bindings and reproducibility passed")


LOAD_TRAP_OPS = {0x29: 3, 0x30: 0, 0x31: 0, 0x32: 1, 0x33: 1, 0x34: 2, 0x35: 2}
LOAD_TRAP_SHAPES = {
    "direct": ([], [], [0xA7]),
    "local": ([0x7E], [0x21, 1, 0x20, 1], [0xA7]),
    "tee": ([0x7E], [0x22, 1], [0xA7, 0x20, 1, 0xA7, 0x73]),
}
LOAD_TRAP_DRIVER = r'''
import wasm_enc.*; import wasm_peep.*; import wasm_opt
import std/fs

_partial(code *Buf,out *Buf,mode str) uses alloc mem:
 p=code.ptr as const *byte; pos=0
 assert(r_uleb(p,&pos,code.len)==1)
 size=r_uleb(p,&pos,code.len); end=pos+size
 groups=r_uleb(p,&pos,end)
 use locals=vec.new<byte>(); locals.push(I32 as byte)
 for _..groups:
  count=r_uleb(p,&pos,end); ty=trust { p[pos] }; pos++
  for _..count: locals.push(ty)
 use ins=vec.new<WInsn>(); use temporary=vec.new<WInsn>()
 use tables=vec.new<uint>(); use blocks=vec.new<byte>()
 assert(decode_body(p,pos,end,&ins,&tables))
 if mode=="peep": _=pass_peep(&ins,&temporary,&blocks)
 else: _=pass_spec_locals(&ins,1,&locals,&blocks)
 use body=str.buf_new()
 uleb(&body,locals.len-1)
 for i in 1..locals.len { uleb(&body,1); body.push_byte(locals[i]) }
 encode_insns(&body,&ins,&tables)
 use optimized=str.buf_new(); uleb(&optimized,1); put_body(&optimized,&body)
 out.push_byte(SEC_CODE as byte); uleb(out,optimized.len); out.push(optimized.as_str())

main() uses io alloc mem:
 for i in 1..args_len():
  path=arg(i)
  in_buf=fs.read_all(path) catch {_: str.buf_new()}
  input=in_buf.as_str()
  assert(input.len>=8)
  for mode in ["peep","spec","full"]:
   use output=str.buf_new(); output.push(input[..8])
   use code=str.buf_new()
   pos=8
   while pos<input.len:
    start=pos; id=input[pos]; pos++
    length=r_uleb(input.ptr,&pos,input.len); end=pos+length
    assert(end<=input.len)
    if id==SEC_CODE: code.push(input[pos..end])
    else: output.push(input[start..end])
    pos=end
   if mode=="full": wasm_opt.opt_code_section(&output,&code)
   else: _partial(&code,&output,mode)
   fs.write_all(f"{path}.{mode}.wasm",output.as_str()) !_: assert(false)
'''
LOAD_TRAP_NODE = r'''
const assert=require('node:assert/strict');
const fs=require('node:fs');
const root=process.argv[1];
const fixtures=JSON.parse(fs.readFileSync(root+'/fixtures.json','utf8'));
let validations=0,calls=0,mismatches=0;
const byMode={peep:0,spec:0,full:0},byShape={direct:0,local:0,tee:0};
function instantiate(bytes){
 assert(WebAssembly.validate(bytes));validations++;
 return new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports;
}
function result(exports,address){
 try{return {value:exports.f(address)};}
 catch(error){assert(error instanceof WebAssembly.RuntimeError);return {trap:true};}
}
for(const fixture of fixtures){
 const input=fs.readFileSync(fixture.path);
 for(const mode of ['peep','spec','full']){
  const original=instantiate(input);
  const optimized=instantiate(fs.readFileSync(fixture.path+'.'+mode+'.wasm'));
  for(const pages of [1,2]){
   if(pages===2){original.memory.grow(1);optimized.memory.grow(1);}
   for(const guest of [original,optimized]){
    const bytes=new Uint8Array(guest.memory.buffer);
    for(let i=0;i<bytes.length;i++)bytes[i]=(i*37+101)&255;
   }
   const end=pages*65536;
   const addresses=new Set([0,1,0xfffffff8,0xffffffff]);
   for(let i=0;i<=9;i++)addresses.add((end-fixture.offset-i)>>>0);
   for(const address of addresses){
    const before=result(original,address),after=result(optimized,address);calls++;
    if(JSON.stringify(before)!==JSON.stringify(after)){
     mismatches++;byMode[mode]++;byShape[fixture.shape]++;
     if(mismatches<=12)console.error(JSON.stringify({...fixture,mode,pages,address,before,after}));
    }
   }
  }
 }
}
console.log(JSON.stringify({fixtures:fixtures.length,validations,calls,mismatches,byMode,byShape}));
assert.equal(mismatches,0,'optimizer changed a load value or WebAssembly trap');
'''


def _leb(value):
    output = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        output.append(byte | (128 if value else 0))
        if not value:
            return output


def _wasm_section(kind, payload):
    return bytes([kind]) + _leb(len(payload)) + bytes(payload)


def _load_trap_module(op, alignment, offset, shape):
    local_types, before_wrap, tail = LOAD_TRAP_SHAPES[shape]
    body = bytearray(_leb(len(local_types)))
    for local_type in local_types:
        body += bytes([1, local_type])
    body += bytes([0x20, 0, op, alignment]) + _leb(offset)
    body += bytes(before_wrap + tail + [0x0B])
    return (b"\0asm\x01\0\0\0" + _wasm_section(1, [1, 0x60, 1, 0x7F, 1, 0x7F])
            + _wasm_section(3, [1, 0]) + _wasm_section(5, [1, 0, 1])
            + _wasm_section(7, [2, 1, 102, 0, 0, 6, 109, 101, 109, 111, 114, 121, 2, 0])
            + _wasm_section(10, bytes([1]) + _leb(len(body)) + body))


def check_load_traps(qq: Path, node: str, target: str, root: Path):
    fixtures = []
    for op, max_alignment in LOAD_TRAP_OPS.items():
        for alignment in range(max_alignment + 1):
            for offset in (0, 17, 0xFFFFFFF8):
                for shape in LOAD_TRAP_SHAPES:
                    path = root / f"{op}_{alignment}_{offset}_{shape}.wasm"
                    path.write_bytes(_load_trap_module(op, alignment, offset, shape))
                    fixtures.append({"op": op, "alignment": alignment, "offset": offset,
                                     "shape": shape, "path": str(path)})
    (root / "fixtures.json").write_text(json.dumps(fixtures))
    driver = root / "load_traps.qq"
    driver.write_text(LOAD_TRAP_DRIVER)
    binary = root / "load_traps"
    command = [str(qq), "build", "-t", target, "-o", str(binary), str(driver),
               str(ROOT / "selfhost/src/wasm_peep.qq")]
    environment = dict(os.environ, QQ_STD=str(ROOT / "std"))
    subprocess.run(command, cwd=ROOT, env=environment, check=True, timeout=60)
    subprocess.run([str(binary), *(item["path"] for item in fixtures)],
                   cwd=ROOT, env=environment, check=True, timeout=60)
    subprocess.run([node, "-e", LOAD_TRAP_NODE, str(root)], cwd=ROOT, env=environment,
                   check=True, timeout=60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--web", action="store_true", help="also verify browser bundle sidecars")
    parser.add_argument("--tsc", type=Path, help="also check declarations with this TypeScript compiler")
    parser.add_argument("--node", default="node", help="Node.js executable for verification")
    parser.add_argument("--target", default="native", help="driver build target for load-trap verification")
    parser.add_argument("--skip-load-traps", action="store_true", help="skip optimizer load-trap preservation checks")
    args = parser.parse_args()
    compiler = args.qq.resolve()
    for target in (["wasm32", "web"] if args.web else ["wasm32"]):
        check_receipt(compiler, args.node, target)
        check_simd(compiler, args.node, target)
        for release in (False, True):
            check(compiler, args.node, target, release, args.tsc.resolve() if args.tsc else None)
    if not args.skip_load_traps:
        local = ROOT / ".local"
        local.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="wasm_load_traps_", dir=local) as temporary:
            check_load_traps(compiler, args.node, args.target, Path(temporary))
