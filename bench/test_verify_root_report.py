#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check root verifier output separately from checking and certification."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(qq, sdk, scratch):
    settings = dict(os.environ, QQ_STD=str(sdk), QQ_NO_CACHE='1')

    def make(name, source, **siblings):
        project = scratch / name
        (project / 'src').mkdir(parents=True)
        (project / 'qq.toml').write_text(f'name="{name}"\nentry="src/main.qq"\n', encoding='utf-8')
        for module, body in dict(main=source, **siblings).items():
            (project / 'src' / f'{module}.qq').write_text(body, encoding='utf-8')
        return project

    def run(project, *opts, code, command='verify'):
        result = subprocess.run(
            [qq, command, '--no-tests', *opts], cwd=project, env=settings,
            capture_output=True, text=True, timeout=25,
        )
        assert result.returncode == code and not result.stderr, result
        return result.stdout

    def subset(project, visible, *opts, code, command='verify'):
        args = (*opts, '--json')
        args_kw = dict(code=code, command=command)
        everything = json.loads(run(project, *args, **args_kw))
        scoped = json.loads(run(project, '--root-only', *args, **args_kw))
        rows = everything.pop('obligations', [])
        selected = [r for r in rows if r['file'] is None or r['file'] in visible]
        omitted = Counter(r['status'] for r in rows if r not in selected)
        assert scoped.pop('obligations', []) == selected, scoped
        assert scoped.pop('omitted') == {
            s: omitted[s] for s in ('proved', 'disproved', 'unknown', 'assumed')
        }, scoped
        assert scoped == everything, (scoped, everything)
        return selected, omitted

    clean = make('verify-clean', 'import std/http\nmain() uint ens ret == 1: 1\n')
    rows, omitted = subset(clean, {'src/main.qq'}, '--brief', code=0)
    assert not rows and omitted['unknown'] > 10, (rows, omitted)
    rows, _ = subset(clean, {'src/main.qq'}, code=0)
    assert any(r['fn'] == 'main' and r['status'] == 'proved' for r in rows), rows
    rows, omitted = subset(clean, {'src/main.qq', 'std/http.qq'}, './src/main.qq', 'std/http',
                           code=0, command='v')
    assert rows and {r['file'] for r in rows} == {'std/http.qq'} and omitted['unknown'] > 0, rows

    dependency = make(
        'verify-dependency',
        'import sibling\nscore() uint ens ret > 0: 1\nmain() uint: score() + sibling.score()\n',
        sibling='score() uint ens ret > 0: 0\n',
    )
    rows, omitted = subset(dependency, {'src/main.qq'}, '--brief', code=1)
    assert not rows and omitted == {'disproved': 1}, (rows, omitted)
    rows, omitted = subset(dependency, {'src/main.qq'}, code=1)
    assert [(r['fn'], r['status']) for r in rows] == [('score', 'proved')], rows
    assert omitted == {'disproved': 1}, omitted
    rows, omitted = subset(dependency, {'src/main.qq', 'src/sibling.qq'}, '--brief',
                           './src/main.qq', 'src/./sibling.qq', code=1)
    assert len(rows) == 1 and rows[0]['file'] == 'src/sibling.qq' and not omitted, rows
    brief = run(dependency, '--brief', code=1).splitlines()
    scoped = run(dependency, '--brief', '--root-only', code=1).splitlines()
    assert scoped == ['root report omitted 0 proved, 1 disproved, 0 unknown, 0 assumed obligations',
                      brief[-1]], scoped

    unscoped_smt = dependency / 'unscoped'
    scoped_smt = dependency / 'scoped'
    for folder, flags in [(unscoped_smt, ()), (scoped_smt, ('--root-only',))]:
        folder.mkdir()
        run(dependency, '--smt-dir', str(folder), *flags, code=1)
    left = {p.name: p.read_bytes() for p in unscoped_smt.glob('*.smt2')}
    right = {p.name: p.read_bytes() for p in scoped_smt.glob('*.smt2')}
    assert len(left) >= 2 and left == right, (left.keys(), right.keys())

    caller = make(
        'verify-caller', 'import rules\nmain() uint: rules.positive(0)\n',
        rules='positive(n uint) uint req n > 0: n\nextern sample(n uint) uint req n > 0 ens ret >= n\n',
    )
    for opts in [(), ('--brief', './src/main.qq', 'src/./main.qq')]:
        rows, omitted = subset(caller, {'src/main.qq'}, *opts, code=1)
        assert [(r['file'], r['line'], r['kind'], r['status']) for r in rows] == [
            ('src/main.qq', 2, 'req', 'disproved')
        ], rows
        assert omitted == ({} if opts else {'assumed': 3}), omitted


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'std'):
        parser.add_argument(f'--{flag}', type=lambda p: Path(p).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-verify-roots-') as tmp:
        check(args.qq, args.std, Path(tmp))
    print('Root verification reports preserve global results, certificates and SMT goals')
