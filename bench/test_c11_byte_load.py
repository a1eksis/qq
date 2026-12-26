#!/usr/bin/env python3
"""Check unaligned C11 loads, result width, byte order and a checked short read."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
LE = '(p[i] as uint)|((p[i+1] as uint)<<8)|((p[i+2] as uint)<<16)|((p[i+3] as uint)<<24)|((p[i+4] as uint)<<32)|((p[i+5] as uint)<<40)|((p[i+6] as uint)<<48)|((p[i+7] as uint)<<56)'
PROGRAM = """
struct View: p const *byte
View.be(o uint) uint uses mem:
 ((p[o] as uint)<<24)|((p[o+1] as uint)<<16)|((p[o+2] as uint)<<8)|(p[o+3] as uint)
le(p const *byte,i uint) uint uses mem:
 @LE@
crc(p const *byte,i uint) word uses mem:
 crc32_u64(0,@LE@)
small(s str,i uint) uint:
 (s[i] as uint)|((s[i+1] as uint)<<8)|((s[i+2] as uint)<<16)|((s[i+3] as uint)<<24)
wide(p str,i uint) uint:
 @LE@
offset(p const []byte,i uint) uint:
 (p[i+4] as uint)|((p[i+3] as uint)<<8)|((p[i+2] as uint)<<16)|((p[i+1] as uint)<<24)
main() uses io:
 src="0123456789"
 n=args_len()
 if n==6:
  p=arg(1)
  a byte[1]
  i=0
  trust { memzero(a.ptr+((@LE@)&0),0) }
  return
 if n==5 { print_u(small(src[..n-2],0)); return }
 if n==4 { print_u(wide(src,n-5)); return }
 if n==3 { print_u(wide(src,n)); return }
 if n==2 { print_u(small(src,n+5)); return }
 trust:
  r=View{p=src.ptr}
  print_u(r.be(n)<<32)
  print_u(crc(src.ptr,n))
  print_u(le(src.ptr,n))
 print_u(small(src,n))
 print_u(wide(src,n+1))
 print_u(offset(src as const []byte,n-2))
""".replace("@LE@", LE)


def check(qq, cc, tmp):
    src, c, exe = tmp / "read.qq", tmp / "read.c", tmp / "read"
    src.write_text(PROGRAM)
    subprocess.run([qq, "build", "--release", "-t", "c11", "-o", c, src], check=True, timeout=60)
    code = c.read_text()
    if not all(name in code for name in ("qq_le32(&", "qq_le64(&", "qq_crc_le64(&", "qq_idx(")):
        raise SystemExit("Expected separate unaligned word, CRC and checked loads")
    if code.count(".ptr[qq_idx(") != 4:
        raise SystemExit("Expected one range check for each of the four checked word loads")
    expect = [int.from_bytes(b"1234", "big") << 32, zlib.crc32(b"12345678", 0xffffffff) ^ 0xffffffff,
              int.from_bytes(b"12345678", "little"),
              int.from_bytes(b"1234", "little"), int.from_bytes(b"23456789", "little"),
              int.from_bytes(b"0123", "big")]
    subprocess.run([cc, "-std=c11", "-O3", c, "-o", exe], check=True, timeout=30)
    if list(map(int, subprocess.check_output([exe], timeout=10).split())) != expect:
        raise SystemExit("Wrong byte order or result width")
    for n, case in enumerate(("short word", "short double word", "wrapped end", "short slice", "unused argument"), 1):
        result = subprocess.run([exe] + ["x"] * n, capture_output=True, timeout=10)
        if not result.returncode or b"qq trap 0x5" not in result.stderr:
            raise SystemExit(f"Missing bounds trap for {case} {result!r}")
    print("PASS unaligned loads, both byte orders, wrapped start and checked short reads")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        check(args.qq.resolve(), args.cc, Path(work))
