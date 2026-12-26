#!/usr/bin/env python3
"""Verify deep and cyclic SCFG dependencies in both compilers."""
import argparse
from pathlib import Path
import tempfile

from safety_cfg_parity import ROOT, compare, run


def chain(depth, root, ty="", prefix="p"):
    lines = []
    for i in range(1, depth + 1):
        annotation = " " + "const *" * i + ty if ty else ""
        value = root if i == 1 else f"{prefix}{i - 1}"
        lines.append(f" {prefix}{i}{annotation}=&{value}")
    return "\n".join(lines)


def cases(n, bad):
    stars = "*" * n
    ptr = f"p{n}"
    read = "const *" * n
    other = "x" if bad else "y"
    alias = chain(n, "x")
    if n == 3:
        if bad:
            yield "stored_escape", "E122", """put(out *[2]str, name, local str):
 (*out)[0]=name
 (*out)[1]=local
relay(out *[2]str) *[2]str: out
f(out *[2]str, name str):
 a byte[2]=[65,66]
 put(relay(out),name,a as str)
"""
        else:
            yield "stored_strings", "", """put(out, src *[2]str, name str):
 (*src)[0]="stored"
 (*out)[0]=name
 (*out)[1]=(*src)[0]
f(out, src *[2]str, name str) uint:
 put(out,src,name)
 name.len
"""
    if n == 3 and bad:
        yield "repeated_slot", "E132", """put(out *[2]str, part *str):
 (*out)[0]="new"
 *part="part"
lookup():
 out=["",""]
 put(&out,&out[0])
"""
    yield "argument", "E132", f"""mix(a {read}uint,b *uint) uint {{ *b=2; {stars}a }}
f(x,y uint) uint:
{chain(n, 'x', 'uint')}
 mix({ptr},&{other})
"""
    yield "literal", "E132", f"""struct Mix: a {read}uint,b *uint
f(x,y uint):
{chain(n, 'x', 'uint')}
 _=Mix{{{ptr},&{other}}}
"""
    yield "cycle", "E132", f"""struct Node: link ?const *Node,p const *uint
mix(a {read}Node,b *uint) uint:
 *b=2
 k=({stars[:-1]}a).link ?? ({stars[:-1]}a)
 *k.p
f() uint:
 x=1; y=2; z=3
 a=Node{{none,&x}}
 b=Node{{none,&y}}
 a.link=&b
 b.link=&a
{chain(n, 'b', 'Node')}
 mix({ptr},&{'x' if bad else 'z'})
"""
    yield "lhs", "E132", f"""touch(p *uint) uint {{ *p=2; 1 }}
f(x,y uint):
{alias}
 {stars}{ptr}=touch(&{other})
"""
    yield "index", "E132", f"""touch(p {stars}uint[2]) uint {{ {stars}p=[6,7]; 0 }}
f() uint:
 x=[1,2]; y=[3,4]
{alias}
 {other}[touch({ptr})]
"""
    yield "nested", "E132", f"""read(a const *uint[2],i uint) uint: (*a)[i]
touch(p {stars}uint[2]) uint {{ {stars}p=[6,7]; 0 }}
f() uint:
 x=[1,2]; y=[3,4]
{alias}
 read(&{other},touch({ptr}))
"""
    setup = f"""f(out *str):
 a byte[3]=[65,66,67]
 keep=""; own=&keep
{chain(n, 'out' if bad else 'own')}
"""
    yield "escape", "E122", setup + f" *{stars}{ptr}=a as str\n"
    setter = f"set(dst *{stars}str,s str): *{stars}dst=s\n"
    yield "store", "E122", setter + setup + f" set({ptr},a as str)\n"
    yield "retained", "E130", f"""import std/str
relay(a *str) *str: a
save(dst {stars}str,s str): {stars}dst=s
f() uint uses alloc:
 x="x"; y="y"; b=str.buf_from("hi")
{alias.replace('p1=&x', 'p1=relay(&x)')}
 save({ptr},b.as_str())
 b.push("!")
 {other}.len
"""
    yield "update", "E130", f"""change(p {stars}uint[2]): {stars}p=[8,9]
f(flag bool) uint:
 x=[1,2]; y=[3,4]
{alias}
{chain(n, 'y', prefix='q')}
 t=x[:]
 {ptr}=q{n}
 if flag: {ptr}=&{'p' if bad else 'q'}{n - 1}
 change({ptr})
 t[0]
"""


def replacements():
    yield "repeated_input", "", """struct Entry: name str
struct Names: entries Entry[2]
put(out *[2]str,name str): (*out)[0]=name
read(names *Names) uint:
 out=["",""]
 for i..2:
  put(&out,names.entries[i].name)
 out[0].len
"""
    # An offset from the reader participates in the copy without lending its storage.
    yield "displacement", "", """struct Reader: pos uint
struct Out: len uint
Reader.refill(): pos++
copy(r *Reader,b []byte,n *uint):
 i=*n+r.pos%2
 if i==0 || i>=b.len: return
 k=1+r.pos%i
 trust { d=b.ptr+i; memcpy(d,d-k,1) }
 *n=i+1
run(r *Reader,b []byte,out *Out) uint:
 copy(r,b,&out.len)
 r.refill()
 out.len
"""
    # The old pointee is a parameter. Replacing the pointer slot is local.
    setup = """set(p ***uint,v **uint): *p=v
f(x uint):
 y=2
 p=&x
 q=&p
 r=&q
 other=&y
"""
    for i, store in enumerate(("*r=&other", "set(r,&other)")):
        yield f"replace_{i}", "", setup + f" {store}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    total = failed = 0
    with tempfile.TemporaryDirectory(prefix="scfg_reach_", dir=ROOT / "target") as folder:
        for depth in (3, 12):
            for bad in (False, True):
                rows = list(cases(depth, bad))
                if not bad and depth == 3:
                    rows.extend(replacements())
                for tag, code, source in rows:
                    total += 1
                    path = Path(folder) / f"{tag}_{depth}_{bad}.qq"
                    path.write_text(source)
                    pair = [run(binary, path.relative_to(ROOT), not bad)[0] for binary in binaries]
                    compare(*pair)
                    assert pair[0]["fns_solved"] and not pair[0]["fns_widened"], path.name
                    actual = [(f["code"], *(f[k]["line"] for k in ("primary", "origin", "invalidation")))
                              for f in pair[0]["findings"]]
                    end = len(source.splitlines())
                    spans = (end, end - 4, end - 1) if tag == "update" else (end,) * 3
                    if tag == "retained":
                        spans = end, end - 2, end - 1
                    expected = [(code, *spans)] if bad else []
                    if actual != expected:
                        print("FAIL", path.stem, actual, expected)
                        failed += 1
    print(f"Transitive dependencies {total - failed}/{total} paired cases passed")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
