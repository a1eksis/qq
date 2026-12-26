#!/usr/bin/env python3
"""Check SDK catalogue and search when the configured path has a symlinked parent."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(compiler, root):
    def run(directory, *args):
        return subprocess.run(
            [compiler, *args], cwd=root, env=dict(os.environ, QQ_STD=str(directory), QQ_NO_CACHE='1'),
            capture_output=True, text=True, timeout=30,
        )

    setup = (
        (('std', '--json'), lambda data: [row['name'] for row in data] == ['catalog_sample']),
        (('find', '--json', 'catalog_needle'), lambda data: [row['name'] for row in data] == ['catalog_needle']),
        (('check', '--json', 'std/catalog_sample'), lambda data: data['ok']),
    )
    for args, verify in setup:
        clean = run('install/sdk', *args)
        assert clean.returncode == 0 and not clean.stderr and verify(json.loads(clean.stdout)), clean
        for sdk in ('linked/sdk', root / 'linked' / 'sdk', 'direct'):
            linked = run(sdk, *args)
            assert (linked.returncode, linked.stdout, linked.stderr) == (0, clean.stdout, ''), linked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'qqc'):
        parser.add_argument(f'--{flag}', type=lambda arg: Path(arg).resolve(), required=True)
    args = parser.parse_args()
    if os.name == 'nt':
        print('SDK catalogue symlink check skipped on Windows')
        return
    with tempfile.TemporaryDirectory(prefix='qq-sdk-catalog-') as temp:
        root = Path(temp).resolve()
        sdk = root / 'install' / 'sdk'
        sdk.mkdir(parents=True)
        (sdk / 'catalog_sample.qq').write_text('catalog_needle() uint: 6\n', encoding='utf-8')
        (sdk / 'linked_sample.qq').symlink_to('catalog_sample.qq')
        (root / 'linked').symlink_to('install', target_is_directory=True)
        (root / 'direct').symlink_to('install/sdk', target_is_directory=True)
        for compiler in (args.qq, args.qqc):
            check(compiler, root)
            print(f'{compiler.name} SDK catalogue paths passed')


if __name__ == '__main__':
    main()
