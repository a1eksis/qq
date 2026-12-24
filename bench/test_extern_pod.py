#!/usr/bin/env python3
"""Round-trip plain records and views through separately compiled C functions."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = """
struct Pair: x,y f64
packed struct Wire: tag byte, n word, buf byte[3]
struct Triplet: v f32[3]
struct Parcel: flag byte, p Pair, t half[3], last uint
extern "pod_scalar" scalar(a uint,b i32,c f64) bool
extern "pod_weigh" weigh(a Pair,k uint,b Pair) uint
extern "pod_flip" flip(a Pair) Pair
extern "pod_wire" wire(x Wire) Wire
extern "pod_wrap" wrap(a Pair,n uint,b Pair,t half) Parcel
extern "pod_sum" sum(a Parcel,n uint,b Parcel) uint
extern "pod_rotate" rotate(t Triplet) Triplet
extern "pod_tail" tail(v const []word) const []word
extern "pod_text" text(s str,v const []word) str
main() int uses mem:
 if !scalar(7,-11,1.5): return 11
 a=Pair{1.5,-2.25}
 b=Pair{4.0,3.5}
 if weigh(a,17,b)!=139: return 12
 f=flip(a)
 if f.x!=-2.25 || f.y!=1.5: return 13
 w=wire(Wire{tag=3 n=0x12345678 buf=[1,2,3]})
 if w.tag!=4 || w.n!=0x12345679 || w.buf[2]!=8: return 14
 p=wrap(a,81,b,500)
 if p.flag!=7 || p.p.x!=5.5 || p.p.y!=1.25 || p.t[2]!=502 || p.last!=81: return 15
 q=wrap(b,27,a,400)
 if sum(p,77,q)!=1085 || p.last!=81: return 16
 xs word[3]=[9,12,15]
 s=text("hello",xs[..])
 if s!="ello": return 17
 v=tail(xs[..])
 if v.len!=2 || v[0]!=12 || v[1]!=15: return 18
 t=rotate(Triplet{v=[1.25,2.5,-3.75]})
 if t.v[0]!=2.5 || t.v[1]!=-3.75 || t.v[2]!=1.25: return 19
 0
"""

# Leave argument classification, field padding and hidden result pointers to C.
NATIVE = """
#include <stdint.h>
#include <stdbool.h>
typedef struct {double x,y;} Pair;
typedef struct {float v[3];} Triplet;
typedef struct __attribute__((packed)){uint8_t tag; uint32_t n; uint8_t buf[3];} Wire;
typedef struct {uint8_t flag; Pair p; uint16_t t[3]; uint64_t last;} Parcel;
typedef struct {const uint8_t *ptr; uint64_t len;} Text;
typedef struct {const uint32_t *ptr; uint64_t len;} Words;
bool pod_scalar(uint64_t a,int32_t b,double c){return a==7 && b==-11 && c==1.5;}
uint64_t pod_weigh(Pair a,uint64_t k,Pair b){
    return a.x==1.5 && a.y==-2.25 && k==17 && b.x==4.0 && b.y==3.5 ? 139 : 0;
}
Pair pod_flip(Pair a){return (Pair){a.y,a.x};}
Wire pod_wire(Wire x){x.tag++; x.n++; x.buf[2]+=5; return x;}
Parcel pod_wrap(Pair a,uint64_t n,Pair b,uint16_t t) {
    return (Parcel){7,{a.x+b.x,a.y+b.y},{t,t+1,t+2},n};
}
uint64_t pod_sum(Parcel a,uint64_t n,Parcel b){
    return a.last+n+b.last+a.t[0]+b.t[0];
}
Text pod_text(Text s,Words v){
    if(s.len!=5 || v.len!=3 || v.ptr[1]!=12 || s.ptr[0]!='h') return (Text){0};
    return (Text){s.ptr+1,s.len-1};
}
Triplet pod_rotate(Triplet t){ return (Triplet){{t.v[1],t.v[2],t.v[0]}}; }
Words pod_tail(Words v){
    if(v.len!=3) return (Words){0};
    return (Words){v.ptr+1,v.len-1};
}
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    p.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    p.add_argument("--cc", default="clang")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        source, oracle = tmp / "call.qq", tmp / "oracle.c"
        output, exe = tmp / "call.c", tmp / "test.exe"
        source.write_text(PROGRAM)
        oracle.write_text(NATIVE)
        for compiler in (args.qq, args.qqc):
            for flags in ([], ["--release"]):
                subprocess.run([compiler.resolve(), "build", "-t", "c11", *flags, "-o", output, source],
                               env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
                subprocess.run([args.cc, "-std=c11", "-O2", "-fstrict-aliasing", "-pedantic-errors", output, oracle,
                                "-lm", "-o", exe], check=True, timeout=30)
                rc = subprocess.run([exe], timeout=10).returncode
                if rc:
                    raise SystemExit(f"{compiler.name} {flags} {args.cc} extern ABI check returned {rc}")
            print("PASS", compiler.name, args.cc, "C11 extern arguments and results in debug and release")


if __name__ == "__main__":
    main()
