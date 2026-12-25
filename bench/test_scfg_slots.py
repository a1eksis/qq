#!/usr/bin/env python3
"""Check exact SCFG argument effects across the inline mask and byte boundaries."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import compare

ROOT = Path(__file__).resolve().parents[1]


def cases(padding):
    names = ",".join(f"p{i}" for i in range(padding))
    prefix = names + " uint,"
    zeros = "0," * padding
    params = prefix + "x,y,z str"
    for owner in "xyz":
        # Only one argument aliases the growing buffer. The middle one never escapes.
        args = zeros + ",".join("buf.as_str()" if owner == item else '"safe"' for item in "xyz")
        returned = ["E130"] if owner in "xz" else []
        setup = 'f(b bool) uint uses alloc:\n buf=str.repeat("a",1)\n'
        read = "\n buf.reserve(100)\n v.len\n"
        # The aggregate bit is set before late's second source propagates through mid.
        slices = prefix + "x,y,z const []uint,i uint"
        actual = zeros + ",".join("a[:]" if item == owner else "d[:]" for item in "xyz")
        yield "named_" + owner, returned, f"""relay({slices}) const []uint: if i==0: x else: mid({names},i=i,z=y,x=x,y=z)
mid({slices}) const []uint: if i==1: x else: late({names},x,y,z,i)
late({slices}) const []uint: y
f(i uint) uint:
 a=[1,2]
 d=[4,5]
 v=relay({actual},i)
 a[0]=3
 v[0]
"""
        yield "fnptr_" + owner, returned, f"""left({params}) str: x
right({params}) str: z
{setup} cb fn({"uint," * padding}str,str,str) str=left
 if b: cb=right
 v=cb({args}){read}"""
        # Sharing the signature does not make right reachable through a fixed field.
        # The mutable local above still joins the two targets after reassignment.
        yield "fixed_" + owner, ["E130"] if owner == "x" else [], f"""struct Callbacks: pick,other fn({"uint," * padding}str,str,str) str
left({params}) str: x
right({params}) str: z
{setup} pair=Callbacks{{left,right}}
 copy=pair
 v=copy.pick({args}){read}"""
        # With no root main, an external implementation can return any view argument.
        iface_returned = ["E130"] if owner == "y" else returned
        yield "iface_" + owner, iface_returned, f"""iface Select: pick({params}) str
struct L: n uint
struct R: n uint
L.pick({params}) str: x
R.pick({params}) str: z
{setup} a=L{{}}
 c=R{{}}
 r Select=if b: &a else: &c
 v=r.pick({args}){read}"""
        if owner == "z":
            continue
        invalidated = ["E130"] if owner == "x" else []
        yield "global_" + owner, ["E122"] if owner == "x" else [], f"""mut saved=""
save({params}) uses state: saved=x
f() uses state alloc:
 buf=str.repeat("a",1)
 save({args})
"""
        yield "mutate_" + owner, invalidated, f"""import std/str
change({prefix}x,y *str.Buf) uses alloc: x.reserve(100)
f() uint uses alloc:
 x=str.repeat("a",1)
 y=str.repeat("b",1)
 v={owner}.as_str()
 change({zeros}&x,&y)
 v.len
"""
        yield "close_" + owner, ["E123"] if owner == "x" else [], f"""struct D: n uint
D.close(): _=0
end({prefix}x,y *D): x.close()
f() uint:
 x=D{{}}
 y=D{{}}
 end({zeros}&x,&y)
 {owner}.n
"""
        # The receiver may name the owner or an interface descriptor. Reversing
        # the slots at the forwarding call must close only the second argument.
        for ty, init in (("D", ""), ("Closable", " a Closable=&x\n b Closable=&y\n")):
            actual = "&a,&b" if init else "&x,&y"
            yield f"deref_{ty}_{owner}", ["E123"] if owner == "y" else [], f"""iface Closable: close()
struct D: n uint
D.close(): _=n
end({prefix}x,y *{ty}): (*x).close()
relay({prefix}x,y *{ty}): end({names},y,x)
f() uint:
 x=D{{}}
 y=D{{}}
{init} relay({zeros}{actual})
 {owner}.n
"""
        pools = """f() uint uses alloc:
 use x=mem.arena_new(64)
 use y=mem.arena_new(64)
"""
        yield "reset_" + owner, invalidated, f"""import std/mem
rewind({prefix}x,y *mem.Arena): x.reset()
{pools} v={owner}.dup("a") else return 0
 rewind({zeros}&x,&y)
 v.len
"""
        yield "arena_" + owner, invalidated, f"""import std/mem
copy({prefix}x,y *mem.Arena) ?str uses alloc: x.dup("a")
{pools} v=copy({zeros}&x,&y) else return 0
 {owner}.reset()
 v.len
"""
        # Open targets can mutate x but their const y has no mutable handles.
        ptrs = "x *str.Buf,y const *str.Buf"
        for kind, decl, cb, call in (
            ("fn", "", f'cb fn({"uint," * padding}*str.Buf,const *str.Buf) uint,', "cb"),
            ("iface", f"iface Worker: step({prefix}{ptrs}) uint\n", "r Worker,", "r.step"),
        ):
            yield f"open_{kind}_{owner}", invalidated, f"""import std/str
{decl}f({cb}{ptrs}) uint uses mem:
 v={owner}.as_str()
 _={call}({zeros}x,y)
 v.len
"""
        ext_ptrs = "x *Buf,y const *Buf"
        yield f"open_extern_{owner}", invalidated, f"""struct Buf: data byte[16]
extern "step" step({prefix}{ext_ptrs}) uint uses mem
f({ext_ptrs}) uint uses mem:
 v={owner}.data[..]
 _=step({zeros}x,y)
 v.len
"""


def shadow(binary, source):
    result = subprocess.run([binary, "check", "--json", "--safety-cfg-shadow", source],
                            cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                            capture_output=True, text=True, timeout=30)
    if result.returncode not in (0, 1):
        raise AssertionError((binary, result.returncode, result.stderr))
    data = json.loads(result.stdout)
    # Ordinary checks conservatively merge overflow arguments. Reject unrelated errors.
    unexpected = [e for e in data.get("errors", []) if e["code"] not in ("E122", "E123", "E130")]
    if unexpected:
        raise AssertionError(unexpected)
    report = data["safety_cfg_shadow"]
    if not report["fns_solved"] or report["fns_widened"]:
        raise AssertionError((binary, report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    failures = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_slots_", dir=ROOT / "target") as folder:
        for padding in (62, 255):
            for name, expected, program in cases(padding):
                total += 1
                path = Path(folder) / f"{name}_{padding}.qq"
                path.write_text(program)
                try:
                    reports = [shadow(binary, path.relative_to(ROOT)) for binary in binaries]
                    compare(*reports)
                    actual = [f["code"] for f in reports[0]["findings"]]
                    if actual != expected:
                        raise AssertionError((actual, expected))
                except AssertionError as error:
                    failures += 1
                    print("FAIL", path.stem, error)
    print(f"Exact argument effects {total - failures}/{total} paired cases passed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
