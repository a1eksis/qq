#!/usr/bin/env python3
"""Check standalone directory discovery through both test entrypoints."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from seed_fixture import seed_copy


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


def check(compiler, root, sdk, *, forwarded=None):
    put(root / 'x.qq', 'test "explicit": assert(7==7)\n')
    put(root / 'specs' / 'zeta.qq', 'test "leaf": assert(3==3)\n')
    put(root / 'specs' / 'nested' / 'alpha.qq', 'test "nested": assert(2==2)\n')
    put(root / 'specs' / 'nested.qq', 'test "sibling": assert(4==4)\n')
    put(root / 'specs' / 'ignored.txt', 'unparsed content\n')
    put(root / 'other' / 'hidden.qq', 'test "outside directory": assert(false)\n')

    def run(*args, target='interp', driver=compiler):
        argv = [driver, 'test', '--json', '--no-cache', '-t', target, *args]
        return subprocess.run(
            argv, cwd=root, env=dict(os.environ, QQ_STD=str(sdk)),
            capture_output=True, text=True, timeout=45,
        )

    def cases(proc, *, passed, failed=0):
        assert proc.returncode == int(failed > 0), proc
        report = json.loads(proc.stdout)
        assert (report['total'], report['passed'], report['failed']) == (passed + failed, passed, failed), proc
        return [(Path(case['file']).name, case['name'], case['ok']) for case in report.get('cases', [])]

    expected = [('nested.qq', 'sibling', True), ('alpha.qq', 'nested', True), ('zeta.qq', 'leaf', True)]
    assert cases(run('specs'), passed=3) == expected
    assert cases(run('specs', target='native'), passed=3) == expected
    assert cases(run('x.qq', 'specs', 'specs/nested', 'specs/zeta.qq'), passed=4) == [
        ('x.qq', 'explicit', True), *expected,
    ]
    assert cases(run('specs', '-k', 'nested'), passed=1) == expected[1:2]

    put(root / 'specs' / 'beta.qq', 'test "reported failure": assert(false)\n')
    assert cases(run('specs', '--fail-only'), passed=3, failed=1) == [
        ('beta.qq', 'reported failure', False),
    ]
    (root / 'specs' / 'beta.qq').unlink()

    # An empty requested directory stays distinct from implicit project discovery.
    (root / 'empty.qq').mkdir()
    assert cases(run('empty.qq'), passed=0) == []
    manifest = run()
    assert manifest.returncode == 2, manifest

    delegated = forwarded or compiler
    affected = run('--affected', 'nested', 'specs', driver=delegated)
    assert affected.returncode == 2 and 'specify one root file' in affected.stderr, affected
    workspace = run('--workspace', 'specs', driver=delegated)
    assert workspace.returncode == 2 and 'do not pass explicit files' in workspace.stderr, workspace

    if os.name != 'nt':
        (root / 'specs' / 'linked-child').symlink_to(root / 'other', target_is_directory=True)
        (root / 'specs' / 'linked.qq').symlink_to(root / 'other' / 'hidden.qq')
        (root / 'linked').symlink_to(root / 'specs', target_is_directory=True)
        assert cases(run('specs'), passed=3) == expected
        for path in ('linked', 'linked/', 'linked/nested'):
            result = run(path)
            assert result.returncode != 0 and 'alpha.qq' not in result.stdout, result

    # Explicit arguments keep their existing semantics when a directory is also present.
    assert cases(run(*(['x.qq'] * 4095), 'specs/nested', 'specs'), passed=4) == [
        ('x.qq', 'explicit', True), expected[1], expected[0], expected[2],
    ]

    many = root / 'many'
    many.mkdir()
    for i in range(4096):
        (many / f't{i}.qq').touch()
    limit = run('many', 'specs/nested')
    assert limit.returncode == 2 and not limit.stdout and '4096' in limit.stderr, limit

    # A file beneath the last allowed directory is visible before deeper directories fail.
    boundary = (root / 'deep').joinpath(*(['d'] * 64))
    put(boundary / 'last.qq', 'test "depth boundary": assert(1==1)\n')
    assert cases(run('deep'), passed=1) == [('last.qq', 'depth boundary', True)]
    (boundary / 'd').mkdir()
    limit = run('x.qq', 'deep')
    assert limit.returncode == 2 and not limit.stdout and '64 levels' in limit.stderr, limit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'qqc', 'std'):
        parser.add_argument(f'--{flag}', type=lambda arg: Path(arg).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-test-paths-') as directory:
        root = Path(directory).resolve()
        forwarded = seed_copy(root / 'forwarding', args.qqc, forward_to=args.qq)
        check(args.qq, root / 'selfhost', args.std)
        print('selfhost test directory discovery passed')
        check(args.qqc, root / 'stage0', args.std, forwarded=forwarded)
        print('stage0 test directory discovery passed')


if __name__ == '__main__':
    main()
