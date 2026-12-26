#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that exact cards report errors from the selected declaration."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def doc(qq, sdk, cwd, *symbols):
    proc = subprocess.run(
        [qq, 'doc', *symbols], cwd=cwd, env=dict(os.environ, QQ_STD=str(sdk)),
        capture_output=True, text=True, timeout=20,
    )
    assert proc.returncode == 0 and not proc.stderr, (symbols, proc)
    return proc.stdout


def triggers(card):
    return [line.removeprefix('Error triggers: ') for line in card.splitlines()
            if line.startswith('Error triggers: ')]


def check(qq, std, root):
    sdk = root / 'std'
    sdk.mkdir()
    sources = {
        'faults': 'type PublicErr = missing | skipped | range\ntype Skipped = skipped\n',
        'generic': '''import std/faults as errors
explicit<T>(value T) uint!errors.PublicErr-errors.Skipped: fail missing
!read_from<T>(reader *T) uint: reader.read()?
!plain() uint: fail missing
struct Probe<T>: data T
!Probe.read() uint: fail lost
''',
        'first': '''import std/generic
struct Reader: data uint
Reader.read() uint!left: fail left
call(reader *Reader) uint!left: generic.read_from(reader)?
call_explicit() uint!missing|range: generic.explicit<uint>(1)?
call_probe(reader *generic.Probe<uint>) uint!lost: reader.read()?
''',
        'second': '''import std/generic
struct Reader: data uint
Reader.read() uint!right: fail right
call(reader *Reader) uint!right: generic.read_from(reader)?
''',
    }
    for name, src in sources.items():
        (sdk / f'{name}.qq').write_text(src, encoding='utf-8')

    expected = {
        'std/generic.explicit': ['missing, range'],
        'std/generic.read_from': [],
        'std/generic.Probe.read': [],
        'std/generic.plain': ['missing'],
        'std/first.call': ['left'],
        'std/second.call': ['right'],
    }
    singles = {symbol: doc(qq, sdk, root, symbol) for symbol in expected}
    for symbol, card in singles.items():
        assert triggers(card) == expected[symbol], (symbol, card)
    for symbols in (tuple(expected), tuple(reversed(expected))):
        batch = doc(qq, sdk, root, *symbols)
        assert batch == ''.join(f'{symbol}\n{singles[symbol]}' for symbol in symbols), batch

    assert triggers(doc(qq, std, root, 'std/gzip.verify')) == ['badgzip, bomb, crc, read']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'std'):
        parser.add_argument(f'--{flag}', type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-doc-errors-') as temp:
        check(args.qq, args.std, Path(temp))
    print('Exact documentation error trigger checks passed')
