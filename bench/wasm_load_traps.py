#!/usr/bin/env python3
"""Check Wasm load values, alignment and traps through the actual optimizer."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
LOADS = {0x29: 3, 0x30: 0, 0x31: 0, 0x32: 1, 0x33: 1, 0x34: 2, 0x35: 2}
SHAPES = {
    "direct": ([], [], [0xA7]),
    "local": ([0x7E], [0x21, 1, 0x20, 1], [0xA7]),
    "tee": ([0x7E], [0x22, 1], [0xA7, 0x20, 1, 0xA7, 0x73]),
}
DRIVER = r'''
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
  input=fs.read_all(path) catch {_: ""}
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
  trust { free(input.ptr as *byte) }
'''
NODE = r'''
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


def leb(value):
    output = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        output.append(byte | (128 if value else 0))
        if not value:
            return output


def section(kind, payload):
    return bytes([kind]) + leb(len(payload)) + bytes(payload)


def module(op, alignment, offset, shape):
    local_types, before_wrap, tail = SHAPES[shape]
    body = bytearray(leb(len(local_types)))
    for local_type in local_types:
        body += bytes([1, local_type])
    body += bytes([0x20, 0, op, alignment]) + leb(offset)
    body += bytes(before_wrap + tail + [0x0B])
    return (b"\0asm\x01\0\0\0" + section(1, [1, 0x60, 1, 0x7F, 1, 0x7F])
            + section(3, [1, 0]) + section(5, [1, 0, 1])
            + section(7, [2, 1, 102, 0, 0, 6, 109, 101, 109, 111, 114, 121, 2, 0])
            + section(10, bytes([1]) + leb(len(body)) + body))


def check(qq, node, target, root):
    fixtures = []
    for op, max_alignment in LOADS.items():
        for alignment in range(max_alignment + 1):
            for offset in (0, 17, 0xFFFFFFF8):
                for shape in SHAPES:
                    path = root / f"{op}_{alignment}_{offset}_{shape}.wasm"
                    path.write_bytes(module(op, alignment, offset, shape))
                    fixtures.append({"op": op, "alignment": alignment, "offset": offset,
                                     "shape": shape, "path": str(path)})
    (root / "fixtures.json").write_text(json.dumps(fixtures))
    driver = root / "load_traps.qq"
    driver.write_text(DRIVER)
    binary = root / "load_traps"
    command = [str(qq), "build", "-t", target, "-o", str(binary), str(driver),
               str(ROOT / "selfhost/src/wasm_peep.qq")]
    environment = {"QQ_STD": str(ROOT / "std"), "PATH": "/usr/local/bin:/usr/bin:/bin"}
    subprocess.run(command, cwd=ROOT, env=environment, check=True, timeout=60)
    subprocess.run([str(binary), *(item["path"] for item in fixtures)],
                   cwd=ROOT, env=environment, check=True, timeout=60)
    subprocess.run([node, "-e", NODE, str(root)], cwd=ROOT, env=environment,
                   check=True, timeout=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--node", default="node")
    parser.add_argument("--target", default="native")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        check(args.qq.resolve(), args.node, args.target, args.output.resolve())
    else:
        local = ROOT / ".local"
        local.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="wasm_load_traps_", dir=local) as temporary:
            check(args.qq.resolve(), args.node, args.target, Path(temporary))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
