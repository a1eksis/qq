#!/usr/bin/env python3
"""Cross-build x64 probes. Native hosts run both. Runners start with arithmetic only."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from validate_bins import validate_elf64, validate_pe64

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
ARITHMETIC = """\
mix(x,y uint) uint: umulh(x,y)
carry_mul(a0,a1,b0,b4 uint) uint:
 b4_19=b4*19; lo=a0*b0; hi=umulh(a0,b0)
 p=a1*b4_19; lo+=p; hi+=umulh(a1,b4_19)+((lo<p) as uint)
 (lo>>51)|(hi<<13)
bump(p *uint) uint { n=*p; *p+=1; n }
adjust(e int,p uint,neg bool) int:
 e+=if neg: -(p as int) else: p as int
 e max= if neg: -9 else: 2
 e min= if neg: -2 else: 9
 e
// Promoting a 32-byte payload to ?Quad crosses the inline copy threshold.
struct Quad: a,b,c,d uint
// The indexed load stays live across the copy used by the branch.
choose(a []Quad,i uint,limit Quad) uint:
 n=a[i].a
 spare=1
 if n<limit.a: spare=n+5
 else: spare=n-1
 spare
quad(x uint) ?Quad:
 y=x+1
 Quad{y,y+1,y+2,y+3}
struct Wide: buf byte[33]
branch(x uint) ?Wide:
 y=x+1
 if y==8: Wide{} else: none
enum Record: A(uint,byte), B(byte[120],byte,uint), End
read(v *Record,x,y,m,n uint) uint:
 match v { .A(q,k) | .B(_,k,q): q+(k as uint)+x+y+m+n, _: x+y+m+n }
main() uses io:
 x=0xdeadbeef0d15ea5e
 for i..2048:
  x=x*6364136223846793005+1
  y=(x<<32)^(i-0x12345678)
  print_u(mix(x,y)); print_u(umulh(x,0xaaaaaaaaaaaaaaab)); print_u(umulh(x+1,y*3))
 p=0xffffffffffffffff
 print_u(umulh(bump(&p),bump(&p)+0xc000000000000000))
 print_u(p)
 for i..4:
  print_i(adjust(0,i*4,true))
  print_i(adjust(0,i*4,false))
 items=[Quad{8},Quad{5}]
 print_u(choose(items[..],1,Quad{7}))
 print_u(choose(items[..],0,Quad{7}))
 q=quad(7) else return
 print_u(q.a+q.b+q.c+q.d)
 print_u((branch(7)!=none) as uint)
 print_u((branch(8)==none) as uint)
 pad byte[120]
 a=Record.A(42,3)
 b=Record.B(pad,7,53)
 c=Record.End
 print_u(read(&a,3,5,7,11))
 print_u(read(&b,3,5,7,11))
 print_u(read(&c,1,2,3,4))
 print_u(carry_mul(0x123456789abcd,0x23456789abcde,0x6789abcdef012,0x3333333333333))
"""

RUNTIME = r"""
import std/fs
import std/os
main() uint uses io alloc panic:
 if os.argc()==1: trap()
 if os.argc()==2:
  if os.argv(1)=="QQ_PROBE=argv":
   if _=os.env("QQ_PROB"): assert(false)
   assert(os.env_or("QQ_PROB","missing")=="missing")
   assert((os.env("QQ_PROBE_EMPTY") ?? "missing")=="")
   assert(os.env_or("QQ_PROBE_EMPTY","missing")=="")
   assert(os.env_or("QQ_PROBE","missing")=="a=b")
   puts("ARM_ENV_OK")
   return 0
  for i..1 inv i<1: _=i
 if os.argc()==3 { a=[1,2]; return a[os.argc()] }
 assert(os.env_or("QQ_X64_TEST","")=="a=b c")
 if os.argc()==24 || os.argc()==25:
  assert(os.argv(1)=="one two" && os.argv(2)=="" && os.argv(3)=="a\"b\\c" && os.argv(4)=="tail \\")
  assert(os.argv(os.argc()-1)=="log")
  if os.argc()==25:
   msg byte[9]=['c','h','i','l','d',' ','o','u','t']
   puts(msg); eputs("child err"); exit(0x17f)
  return 0x17f
 assert(os.argc()==4 && cpu_count()>0)
 assert(os.temp_dir()==os.argv(1))
 use ls=fs.list_dir(os.argv(1)) !_: trap()
 assert(ls.len()==1 && ls.name(0)=="a b")
 path=fs.real_path(os.argv(2)) !_: trap()
 use buf=fs.read_all(path.as_str()) !_: trap()
 assert(buf.as_str()=="qq")
 // The two launches straddle the small-argument allocation threshold.
 av str[25]
 for i,s in [os.argv(0),"one two","","a\"b\\c","tail \\"]: av[i]=s
 for i in 5..av.len: av[i]="log"
 print_i(os.exec(av[..24]))
 print_i(os.exec_stderr(av[..]))
 av[0]=os.argv(3)
 print_i(os.exec(av[..24]))
 print_i(os.exec_stderr(av[..]))
 0
"""

# Both return and exit expose the low byte (127), distinct from launch failure.
RUNTIME_STDOUT = "127\n127\n-1\n-1"
RUNTIME_STDERR = "child out\nchild err"


def runtime_files(directory):
    data = directory / "input files"
    data.mkdir()
    sample = data / "a b"
    sample.write_bytes(b"qq")
    return data, sample, data / "absent"


def expected_results():
    x = 0xDEADBEEF0D15EA5E
    for i in range(2048):
        x = (x * 6364136223846793005 + 1) & MASK
        y = ((x << 32) ^ (i - 0x12345678)) & MASK
        yield x * y >> 64
        yield x * 0xAAAAAAAAAAAAAAAB >> 64
        yield ((x + 1) & MASK) * ((y * 3) & MASK) >> 64
    yield 0xBFFFFFFFFFFFFFFF
    yield 1
    yield from (-2, 2, -4, 4, -8, 8, -9, 9)
    yield from (10, 7, 38, 1, 1)
    yield from (71, 86, 10)
    yield 4974820708380858


def build(args, target, directory, name, source):
    windows = target == "x64-windows"
    src = directory / f"{name}.qq"
    src.write_text(source)
    exe = directory / (name + ".exe" if windows else name)
    subprocess.run([args.qq, "build", "-t", target, "-o", exe, src], check=True)
    if shutil.which("file") and shutil.which("objdump"):
        label = f"{target} {name}"
        print(validate_pe64(exe, label) if windows else validate_elf64(exe, 62, label))
    return exe


def check(args, target, directory):
    arithmetic = build(args, target, directory, "arithmetic", ARITHMETIC)
    runtime = None
    if not args.runner or args.runtime:
        runtime = build(args, target, directory, "runtime probe", RUNTIME)
    native = platform.machine().lower() in ("amd64", "x86_64") and platform.system() == (
        "Windows" if target == "x64-windows" else "Linux")
    if not native and not args.runner:
        print(f"{target} cross-built only")
        return
    runner = [args.runner] if args.runner else []
    out = subprocess.check_output([*runner, arithmetic], timeout=30).splitlines()
    expected = [str(v).encode() for v in expected_results()]
    if len(out) != len(expected):
        raise AssertionError((target, len(out), len(expected)))
    for i, (got, want) in enumerate(zip(out, expected)):
        if got != want:
            raise AssertionError((target, i, got, want))
    print(f"{target} {len(out)} arithmetic results passed")

    if runtime is None:
        return
    for n, code in enumerate((4, 6, 5)):
        run = subprocess.run([*runner, runtime, *(["x"] * n)], capture_output=True, timeout=30)
        if run.returncode != 1 or run.stderr != f"qq trap 0x{code:02x}\n".encode():
            raise AssertionError((target, code, run))
    data, sample, absent = runtime_files(directory)
    cmd = [*runner, runtime, data, sample, absent]
    env = dict(os.environ, QQ_X64_TEST="a=b c", TMPDIR=str(data))
    if target == "x64-windows":
        env.pop("TMPDIR")
        env["TMP"] = str(data)
    run = subprocess.run(cmd, env=env, capture_output=True, check=True, timeout=30)
    if (run.stdout.splitlines() != RUNTIME_STDOUT.encode().splitlines() or
            run.stderr.splitlines() != RUNTIME_STDERR.encode().splitlines()):
        raise AssertionError((target, run.stdout, run.stderr))
    print(f"{target} arguments, environment, CPU, files and process launch passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", default=ROOT / "bin/qq")
    parser.add_argument("--target", choices=("x64-linux", "x64-windows"))
    parser.add_argument("--runner", help="executable that runs a cross-built binary")
    parser.add_argument("--runtime", action="store_true", help="also run file and process checks with --runner")
    opts = parser.parse_args()
    if opts.runtime and not opts.runner:
        parser.error("--runtime requires --runner. Native hosts run both probes automatically.")
    if opts.runner and not opts.target:
        parser.error("--runner requires --target")
    os.environ.setdefault("QQ_STD", str(ROOT / "std"))
    with tempfile.TemporaryDirectory() as td:
        for t in ([opts.target] if opts.target else ("x64-linux", "x64-windows")):
            check(opts, t, Path(td))
