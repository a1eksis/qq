#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that exact cards show the declaration's effects across instantiations."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(qq, qqc, sdk, root):
    env = dict(os.environ, QQ_STD=str(sdk))

    def run(exe, *args, status=0):
        proc = subprocess.run([exe, *args], cwd=root, env=env, capture_output=True, text=True, timeout=20)
        assert proc.returncode == status and not proc.stderr, (args, proc)
        return proc.stdout

    wanted = {
        'std/sync.Chan.send': 'sync',
        'std/sync.Chan<uint>.send': 'sync',
        'std/sync.Pool.submit': 'mem sync',
        'std/mem.Uninit.take': 'mem',
        'std/vec.zeros': 'alloc',
    }
    singles = {}
    for symbol, effects in wanted.items():
        out = run(qq, 'doc', symbol)
        assert [line for line in out.splitlines() if line.startswith('Effects: ')] == [f'Effects: {effects}'], out
        singles[symbol] = out
    for symbols in (tuple(wanted), tuple(reversed(wanted))):
        assert run(qq, 'doc', *symbols) == ''.join(f'{symbol}\n{singles[symbol]}' for symbol in symbols), symbols

    send = 'import std/sync\nforward(ch *sync.Chan<uint>) bool{effects}: ch.send(42)\n'
    with_drop = ('import std/sync\nimport std/str\n'
                 'forward(ch *sync.Chan<str.Buf>, val str.Buf) bool{effects}: ch.send(val)\n')
    take = 'import std/mem\nread(slot *mem.Uninit<uint>) uint{effects}: slot.take()\n'
    src = root / 'main.qq'
    for body, allowed, rejected in [(send, 'sync', ''), (with_drop, 'alloc sync', 'sync'), (take, 'mem', '')]:
        for effects, ok in [(allowed, True), (rejected, False)]:
            src.write_text(body.format(effects=f' uses {effects}' if effects else ''), encoding='utf-8')
            for exe in (qqc, qq):
                result = json.loads(run(exe, 'check', '--json', src, status=0 if ok else 1))
                assert result['ok'] == ok, result
                if not ok:
                    assert [row['code'] for row in result['errors']] == ['E105'], result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'qqc', 'std'):
        parser.add_argument(f'--{flag}', type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-doc-effects-') as temp:
        check(args.qq, args.qqc, args.std, Path(temp))
    print('Exact documentation effect checks passed')
