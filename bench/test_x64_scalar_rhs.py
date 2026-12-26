#!/usr/bin/env python3
"""Exercise nested integer expressions in direct x64 code generation."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
PROGRAM = '''\
pack(length, distance uint) uint:
 (length & 0x3fff) | ((distance & 0x3ffff) << 14)

signed_value(a, b, c, d int) uint:
 ((a * b) - (((a - c) >> 33) ^ ((c - d) * ((b + d) - a)))) as uint

mutate(p *uint) uint:
 *p = (*p * 2) ^ 1234
 *p + 2

main() uses io:
 for i in [0, 1, 2, 0x3fff, 0x4000, 0x3ffff, 0x40000, 0xffff_ffff_ffff_ffff]:
  print_u(pack(i, 0xffff_ffff_ffff_ffff - i))
 for i in [0, 1, -1, 9223372036854775807, -9223372036854775808, -9223372036854775807]:
  print_u(signed_value(i, i, 13, -17))
 a = 99
 n = 11
 p = (mutate(&a) * 3) - ((a * 37) ^ (n - (a ^ (n + 13))))
 print_u(p)
 print_u(a)
'''


def signed(x):
    x &= MASK
    return x - 2**64 if x >= 2**63 else x


def expected():
    values = (0, 1, 2, 0x3fff, 0x4000, 0x3ffff, 0x40000, MASK)
    packed = [(i & 0x3fff) | (((MASK - i) & 0x3ffff) << 14) for i in values]
    values = (0, 1, -1, 2**63 - 1, -2**63, -2**63 + 1)
    arithmetic = [((i * i) - ((signed(i - 13) >> 33) ^ ((13 + 17) * ((i - 17) - i)))) & MASK for i in values]
    a = (99 * 2) ^ 1234
    p = ((a + 2) * 3 - ((a * 37) ^ (11 - (a ^ 24)))) & MASK
    return ''.join(f'{v}\n' for v in (*packed, *arithmetic, p, a)).encode()


def check_registers(binary, objdump):
    asm = subprocess.check_output([objdump, '-d', '-M', 'intel', '--no-show-raw-insn', binary], text=True)
    # pack is the first function in the source. Release output has no symbols.
    body = re.search(r'^[0-9a-f]+ <\.text>:\n(.*?\bret\b[^\n]*\n)', asm, re.MULTILINE | re.DOTALL)
    assert body and re.search(r'\b0x3fff\b', body[1]) and re.search(r'\b0x3ffff\b', body[1]), asm[:1200]
    assert not re.search(r'\[(?:r|e)(?:bp|sp)[\s\-+\]]', body[1], re.IGNORECASE), body[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    parser.add_argument('--objdump', default=_objdump_cmd())
    args = parser.parse_args()
    target = 'x86_64-linux'
    runner = direct_runner(target, ROOT)
    if runner is None:
        raise SystemExit('A native x86-64 Linux or Blink runner is required')
    with TemporaryDirectory(prefix='qq-x64-scalar-rhs-') as directory:
        tmp = Path(directory)
        source = tmp / 'probe.qq'
        source.write_text(PROGRAM, encoding='utf-8')
        child_env = dict(os.environ)
        child_env.setdefault('QQ_STD', str(ROOT / 'std'))
        for mode in ('dev', 'release'):
            out = tmp / mode
            receipt = out.with_suffix('.json')
            flag = ['--release'] if mode == 'release' else []
            subprocess.run([args.qq.resolve(), 'build', '-t', target, '--verify-output', *flag,
                            '--receipt', receipt, '-o', out, source], check=True, env=child_env)
            data = json.loads(receipt.read_text())
            assert data['backend_verified'] and data['artifact_sha256'] == sha256(out.read_bytes()).hexdigest(), data
            assert subprocess.check_output([*runner, out]) == expected(), mode
            if mode == 'release':
                check_registers(out, args.objdump)
    print('PASS direct x64 nested scalar operands in dev and release')


if __name__ == '__main__':
    main()
