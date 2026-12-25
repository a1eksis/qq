#!/usr/bin/env python3
"""Round-trip records, views and callbacks through separately compiled C functions."""

import argparse
import os
from pathlib import Path
import sys
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = """
packed struct Wire: tag byte, n word, buf byte[3]
struct Pair: x,y f64
struct Triplet: v f32[3]
struct Parcel: flag byte, p Pair, t half[3][2], last uint
extern "pod_scalar" scalar(a uint,b i32,c f64) bool
extern "pod_wire" wire(x Wire) Wire
extern "pod_weigh" weigh(a Pair,k uint,b Pair) uint
extern "pod_flip" flip(a Pair) Pair
extern "pod_wrap" wrap(a Pair,n uint,b Pair,t half) Parcel
extern "pod_sum" sum(a Parcel,n uint,b Parcel) uint
extern "pod_rotate" rotate(t Triplet) Triplet
extern "pod_tail" tail(v const []word) const []word
extern "pod_text" text(s str,v const []word) str
struct Packet: p Pair, tag uint, op fn(Pair) Pair
extern "cb_save" save(f,g fn(Pair,f64) Pair) bool
extern "cb_get" get(i word) fn(Pair,f64) Pair
extern "cb_same" same(f fn(Pair,f64) Pair,i word) bool
extern "cb_packet" packet(f fn(Packet,uint) Packet) fn(Packet,uint) Packet
shift(p Pair,k f64) Pair: Pair{p.y+k,p.x-k}
scale(p Pair,k f64) Pair: Pair{p.x*k,p.y*k}
swap(p Pair) Pair: Pair{p.y,p.x}
step(a Packet,n uint) Packet:
 op=a.op
 Packet{op(a.p),a.tag+n,op}
_callbacks() int uses mem:
 if !save(shift,scale): return 21
 f=get(0)
 g=get(1)
 h=get(2)
 if f!=shift || g!=scale || h!=get(2): return 25
 if !same(f,0) || !same(g,1) || !same(h,2) || !same(shift,0): return 22
 p=Pair{1.5,4.0}
 a=f(p,2.0)
 b=g(p,2.0)
 c=h(p,2.0)
 if a.x!=6.0 || a.y!=-0.5 || b.x!=3.0 || b.y!=8.0 || c.x!=3.5 || c.y!=6.0: return 23
 run=packet(step)
 r=run(Packet{p,88,swap},9)
 if r.p.x!=1.5 || r.p.y!=4.0 || r.tag!=79 || r.op!=swap: return 24
 0

main() int uses mem:
 rc=_callbacks()
 if rc!=0: return rc
 if !scalar(7,-11,1.5): return 11
 a=Pair{1.5,-2.25}
 b=Pair{4.0,3.5}
 if weigh(a,17,b)!=139: return 12
 f=flip(a)
 if f.x!=-2.25 || f.y!=1.5: return 13
 w=wire(Wire{tag=3 n=0x12345678 buf=[1,2,3]})
 if w.tag!=4 || w.n!=0x12345679 || w.buf[2]!=8: return 14
 p=wrap(a,81,b,500)
 if p.flag!=7 || p.p.x!=5.5 || p.p.y!=1.25 || p.t[1][2]!=505 || p.last!=81: return 15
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
typedef struct Pair {double x,y;} Pair;
typedef struct Triplet {float v[3];} Triplet;
typedef struct __attribute__((packed)) Wire {uint8_t tag; uint32_t n; uint8_t buf[3];} Wire;
typedef struct Parcel {uint8_t flag; Pair p; uint16_t t[2][3]; uint64_t last;} Parcel;
typedef struct {const uint8_t *ptr; uint64_t len;} Text;
typedef struct {const uint32_t *ptr; uint64_t len;} Words;
bool pod_scalar(uint64_t a,int32_t b,double c){return a==7 && b==-11 && c==1.5;}
uint64_t pod_weigh(Pair a,uint64_t k,Pair b){
    return a.x==1.5 && a.y==-2.25 && k==17 && b.x==4.0 && b.y==3.5 ? 139 : 0;
}
Pair pod_flip(Pair a){return (Pair){a.y,a.x};}
Wire pod_wire(Wire x){x.tag++; x.n++; x.buf[2]+=5; return x;}
Parcel pod_wrap(Pair a,uint64_t n,Pair b,uint16_t t) {
    return (Parcel){7,{a.x+b.x,a.y+b.y},{{t,t+1,t+2},{t+3,t+4,t+5}},n};
}
uint64_t pod_sum(Parcel a,uint64_t n,Parcel b){
    return a.last+n+b.last+a.t[0][0]+b.t[0][0];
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
typedef struct Packet {Pair p; uint64_t tag; Pair (*op)(Pair);} Packet;
typedef Pair (*Map)(Pair,double);
typedef Packet (*Step)(Packet,uint64_t);
static Pair add(Pair p,double k){return (Pair){p.x+k,p.y+k};}
static Map saved[3]={0,0,add};
bool cb_save(Map f,Map g){
    saved[0]=f;
    saved[1]=g;
    Pair p={1.25,-2.5}, a=f(p,0.5), b=g(p,0.5);
    return f!=g && a.x==-2.0 && a.y==0.75 && b.x==0.625 && b.y==-1.25;
}
Map cb_get(uint32_t i){return saved[i];}
bool cb_same(Map f,uint32_t i){return f==saved[i];}
static Packet adjust(Packet a,uint64_t n){a.tag-=n;return a;}
Step cb_packet(Step f){
    Packet a=f((Packet){{2.5,1.0},77,pod_flip},33);
    return a.p.x==1.0 && a.p.y==2.5 && a.tag==110 && a.op==pod_flip ? adjust : f;
}
"""

# Clang checks tags on indirect calls. Check the members too, including
# array dimensions which must survive lowering without private wrappers.
CHECKED = """
#include "call.c"
_Static_assert(_Generic(((struct Pair*)0)->x, double:1, default:0), "Pair.x");
_Static_assert(_Generic(&((struct Triplet*)0)->v, float (*)[3]:1, default:0), "Triplet.v");
_Static_assert(_Generic(&((struct Wire*)0)->buf, uint8_t (*)[3]:1, default:0), "Wire.buf");
_Static_assert(_Generic(&((struct Parcel*)0)->t, uint16_t (*)[2][3]:1, default:0), "Parcel.t");
_Static_assert(_Generic(((struct Packet*)0)->p, struct Pair:1, default:0), "Packet.p");
_Static_assert(_Generic(((struct Packet*)0)->op, struct Pair (*)(struct Pair):1, default:0), "Packet.op");
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    p.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    p.add_argument("--cc", default="clang")
    p.add_argument("--runner", help="optional target executable runner")
    p.add_argument("--runner-arg", action="append", default=[], help="argument passed to the runner")
    p.add_argument("--sanitize", action="store_true", help="run ASan and UBSan (Clang checks indirect calls)")
    args = p.parse_args()
    if args.runner_arg and not args.runner:
        p.error("--runner-arg requires --runner")
    san = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"] if args.sanitize else []
    run_env = os.environ.copy()
    if args.sanitize:
        leak = "detect_leaks=1:" if sys.platform == "linux" else ""
        run_env.update(ASAN_OPTIONS=f"{leak}abort_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        source, oracle = tmp / "call.qq", tmp / "oracle.c"
        output, exe = tmp / "call.c", tmp / "test.exe"
        checked = tmp / "checked.c"
        checked.write_text(CHECKED)
        source.write_text(PROGRAM)
        oracle.write_text(NATIVE)
        for compiler in (args.qq, args.qqc):
            for flags in ([], ["--release"]):
                output.unlink(missing_ok=True)
                exe.unlink(missing_ok=True)
                subprocess.run([compiler.resolve(), "build", "-t", "c11", *flags, "-o", output, source],
                               env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
                subprocess.run([args.cc, "-std=c11", "-O2", "-fstrict-aliasing", "-pedantic-errors", *san,
                                checked, oracle, "-lm", "-o", exe], check=True, timeout=60)
                command = ([args.runner, *args.runner_arg, str(exe)]
                           if args.runner else [str(exe)])
                rc = subprocess.run(command, env=run_env, timeout=30).returncode
                if rc:
                    raise SystemExit(f"{compiler.name} {flags} {args.cc} extern ABI check returned {rc}")
            runner = args.runner or "native"
            print("PASS", compiler.name, args.cc, runner,
                  "C11 extern arguments and results in debug and release")


if __name__ == "__main__":
    main()
