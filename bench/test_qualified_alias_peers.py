#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Load a peer used only in an error alias and refresh the cached edge on edit."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from query_session import same, session

ROOT = Path(__file__).resolve().parents[1]
ADD = (
    'type Chosen = edge.PeerErr\nf() int!Chosen: fail dropped\n',
    'f() int!edge.PeerErr: fail dropped\n',
)
SUBTRACT = (
    'type Chosen = kept | dropped - edge.PeerErr\nf() int!Chosen: fail kept\n',
    'f() int!kept | dropped - edge.PeerErr: fail kept\n',
)


def check(exe: Path, root: Path, *files: str):
    result = subprocess.run(
        [exe, 'check', '--json', '--no-cache', *files], cwd=root,
        env=dict(os.environ, QQ_STD=str(ROOT / 'std')), capture_output=True, text=True, timeout=15,
    )
    assert not result.stderr, result
    row = json.loads(result.stdout)
    assert row['ok'] == (result.returncode == 0), result
    return row


def run(qq: Path, qqc: Path, root: Path):
    entry = root / 'main.qq'
    (root / 'edge.qq').write_text('type PeerErr = dropped\n')
    (root / 'next.qq').write_text('type PeerErr = kept\n')
    for exe in (qqc, qq):
        for source in ADD + SUBTRACT:
            entry.write_text(source)
            row = check(exe, root, entry.name)
            assert row['ok'], (exe, source, row)
        for source in SUBTRACT:
            entry.write_text(source.replace('fail kept', 'fail dropped'))
            row = check(exe, root, entry.name)
            assert not row['ok'] and [e['code'] for e in row['errors']] == ['E104'], (exe, source, row)
        entry.write_text('import edge as other\nf() int!other.PeerErr: fail dropped\n')
        assert check(exe, root, entry.name)['ok']

    source = SUBTRACT[1]
    entry.write_text(source)
    with session(qq, root, entry.name) as query:
        assert same(query, 'c')['ok']
        entry.write_text(source.replace('edge.PeerErr', 'next.PeerErr'))
        row = same(query, 'c')
        assert not row['ok'] and [e['code'] for e in row['errors']] == ['E104'], row
        entry.write_text(source)
        assert same(query, 'c')['ok']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    parser.add_argument('--qqc', type=Path, default=ROOT / 'target/release/qqc')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-alias-peers-') as directory:
        run(args.qq.resolve(), args.qqc.resolve(), Path(directory))
    print('Qualified error alias peer discovery and warm query parity passed')
