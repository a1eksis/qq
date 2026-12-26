#!/usr/bin/env python3
"""Check exact small clears and retained argument evaluation on x86-64 Linux."""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIDTHS = range(66)
PROGRAM = r'''
mut order uint = 0
struct ClearSize: data byte[23]
NamedWidth uint = 15

mark_dest(p *byte) *byte uses state:
 order = order * 10 + 1
 p
mark_len(n uint) uint uses state:
 order = order * 10 + 2
 n
fixed_array() byte[7] uses state:
 order = order * 10 + 2
 a byte[7]
 a

wipe_named(p *byte): trust { memzero(p, NamedWidth) }
wipe_layout(p *byte): trust { memzero(p, ClearSize.size) }
wipe_dynamic(p *byte, n uint): trust { memzero(p, n) }

reset(a []byte):
 for i..a.len: a[i] = 0xa5
check(a []byte, n uint):
 for i..a.len:
  expected byte = if i >= 3 && i < n + 3: 0 else: 0xa5
  assert(a[i] == expected)
'''
CONTROLS = r'''
 reset(a[..]); wipe_named(trust { a.ptr + 3 }); check(a[..], 15)
 reset(a[..]); wipe_layout(trust { a.ptr + 3 }); check(a[..], 23)
 reset(a[..]); wipe_dynamic(trust { a.ptr + 3 }, 29); check(a[..], 29)
 reset(a[..]); trust { memzero(mark_dest(a.ptr + 3), 0) }
 check(a[..], 0); assert(order == 1)
 order = 0; trust { memzero(mark_dest(a.ptr + 3), mark_len(17)) }
 check(a[..], 17); assert(order == 12)
 order = 0; reset(a[..]); trust { memzero(mark_dest(a.ptr + 3), fixed_array().len) }
 check(a[..], 7); assert(order == 12)
 0
'''


def source() -> str:
    helpers = (f"wipe_{n}(p *byte): trust {{ memzero(p, {n}) }}\n" for n in WIDTHS)
    calls = (f" reset(a[..]); wipe_{n}(trust {{ a.ptr + 3 }}); check(a[..], {n})\n" for n in WIDTHS)
    return (PROGRAM + "".join(helpers) + "\nmain() int uses state:\n a byte[80]\n"
            + "".join(calls) + CONTROLS)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = ap.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("SKIP x86-64 Linux execution required")
        return 0
    qq = args.qq.resolve()
    with tempfile.TemporaryDirectory(prefix="qq_x64_memzero_") as tmp:
        p = Path(tmp)
        src, exe, receipt = (p / name for name in ("clear.qq", "clear", "receipt.json"))
        src.write_text(source())
        subprocess.run([qq, "build", "--release", "-g", "-O3", "-t", "x86_64-linux",
                        "--verify-output", "--receipt", receipt, "-o", exe, src], cwd=ROOT,
                       env={**os.environ, "QQ_STD": str(ROOT / "std")}, check=True, timeout=60)
        if not json.loads(receipt.read_text())["backend_verified"]:
            raise AssertionError("output verifier did not run")
        subprocess.run([exe], check=True, timeout=10)
        print("PASS all 66 widths, unaligned canaries and argument effects", flush=True)
        asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=10)
        parts = re.split(r"^[0-9a-f]+ <([^>]+)>:\s*$", asm, flags=re.M)
        functions = dict(zip(parts[1::2], parts[2::2]))
        expected_calls = {f"wipe_{n}": int(n == 65) for n in WIDTHS}
        expected_calls.update(wipe_named=0, wipe_layout=0, wipe_dynamic=1)
        for name, count in expected_calls.items():
            calls = len(re.findall(r"\bcallq?\b", functions[name]))
            if calls != count:
                raise AssertionError(f"{name} emitted {calls} calls, expected {count}")
        print("PASS constant clears inline and wide or dynamic clears call the runtime")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
