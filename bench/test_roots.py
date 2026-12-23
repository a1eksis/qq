#!/usr/bin/env python3
"""Check test selection, duplicate labels, file attribution and filtered dispatch."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(exe, cwd, cmd, args, expected, *, rust=False, details=None):
    command = [str(exe), cmd, '--json', *args]
    result = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=45)
    data = [json.loads(line) for line in result.stdout.splitlines()]
    if not data:
        raise AssertionError((command, result.returncode, result.stderr))
    summary = data[-1]
    cases = data[:-1] if rust else summary.get('cases', [])
    bad = sum(not row[2] for row in expected)
    visible = [row for row in expected if not row[2] or cmd == 'test']
    actual = [(row['file'], row['test' if rust else 'name'], row['ok']) for row in cases]
    counts = tuple(summary[key] for key in ('total', 'passed', 'failed'))
    mismatch = actual != visible or counts != (len(expected), len(expected)-bad, bad)
    if mismatch or result.returncode != int(bool(bad)):
        raise AssertionError((command, visible, result.returncode, result.stdout, result.stderr))
    if details and not all(details in row['detail'] for row in cases):
        raise AssertionError((command, details, cases))


def check_entry(exe, cwd):
    program = cwd/'entry.qq'
    out = cwd/'out.c'
    for text, error in [('main(n uint): n', 'E111'), ('struct Pair: x,y uint\nmain(): Pair{1,2}', 'E116')]:
        program.write_text(text + '\ntest "separate": assert(true)\n')
        subprocess.run([exe, 'test', '-t', 'interp', program.name], cwd=cwd, check=True, capture_output=True, timeout=5)
        for args in (['run', '-t', 'interp'], ['build', '-t', 'c11', '-o', out]):
            p = subprocess.run([exe, *args, program.name], cwd=cwd, text=True, capture_output=True, timeout=5)
            assert p.returncode == 1 and error in p.stderr and not out.exists(), p
    program.write_text('struct Pair: x,y uint\nmain(): _=Pair{1,2}\n')
    subprocess.run([exe, 'run', '-t', 'interp', program.name], cwd=cwd, check=True, capture_output=True, timeout=5)


def run(qq, qqc, cwd, wasm):
    for exe in (qq, qqc):
        check_entry(exe, cwd)
    (cwd/'other').mkdir()
    (cwd/'dep.qq').write_text('value() uint: 7\ntest "same": assert(false)\ntest "imported only": assert(false)\n')
    (cwd/'root.qq').write_text('import dep\ntest "same": assert(dep.value()==7)\ntest "same": assert(true)\n')
    (cwd/'other/root.qq').write_text('test "same": assert(true)\n')
    (cwd/'baddep.qq').write_text('test "type error": missing_name()\n')
    (cwd/'bad.qq').write_text('import baddep\ntest "selected": assert(true)\n')
    (cwd/'empty.qq').write_text('import dep\nf() uint: dep.value()\n')
    (cwd/'dispatch.qq').write_text('import dep\ntest "skip me": assert(false)\ntest "selected": assert(dep.value()==7)\n')
    (cwd/'filtered.qq').write_text('extern unused_unresolved() uint\ntest "excluded": assert(unused_unresolved()==1)\ntest "selected": assert(true)\n')
    (cwd/'native.qq').write_text('''import std/sync
_worker(x uint): _=x
test "worker":
 use t=sync.spawn(_worker,0)?
 _=t.join()
test "selected": assert(true)
''')
    paths = ['root.qq', 'other/root.qq', './root.qq', 'root.qq', str(cwd/'root.qq')]
    selected = [('root.qq', 'same', True)]*2 + [('other/root.qq', 'same', True)]
    imported = [('dep.qq', name, False) for name in ('same', 'imported only')]
    dispatch = [('dispatch.qq', 'selected', True)]
    for exe, rust, flags in ((qqc, True, []), (qq, False, ['-t', 'interp'])):
        error = '<compile>' if rust else '<check>'
        for key in ('selected', 'no match'):
            check(exe, cwd, 'test', [*flags, '-k', key, 'bad.qq'], [('bad.qq', error, False)], rust=rust)
        check(exe, cwd, 'test', [*flags, *paths], selected, rust=rust)
        check(exe, cwd, 'test', [*flags, 'empty.qq'], [], rust=rust)
        check(exe, cwd, 'test', [*flags, '-k', 'imported', 'root.qq'], [], rust=rust)
        check(exe, cwd, 'test', [*flags, *paths, 'dep.qq'], selected + imported, rust=rust)
        for flag in ('-k', '--filter'):
            check(exe, cwd, 'test', [*flags, flag, 'lect', 'dispatch.qq'], dispatch, rust=rust)
            p = subprocess.run([exe, 'test', flag], cwd=cwd, capture_output=True, text=True, timeout=5)
            assert p.returncode == 2 and not p.stdout and f'missing value for {flag}' in p.stderr, p
    for target in ['aarch64', 'native'] + (['wasm', 'web'] if wasm else []):
        check(qq, cwd, 'test', ['-t', target, '-k', 'selected', 'dispatch.qq'], dispatch)
        check(qq, cwd, 'test', ['-t', target, '--diff', '-k', 'selected', 'filtered.qq'], [('filtered.qq', 'selected', True)])
    check(qqc, cwd, 'test', ['--diff', '-k', 'selected', 'dispatch.qq'], dispatch, rust=True, details='2/2 match')
    check(qqc, cwd, 'test', ['--diff', '-k', 'selected', 'filtered.qq'], [('filtered.qq', 'selected', True)], rust=True, details='2/2 match')
    check(qqc, cwd, 'test', ['-k', 'selected', 'native.qq'], [('native.qq', 'selected', True)], rust=True, details='steps')
    for target, detail in (('native', 'ok (c11)'), ('interp', 'steps')):
        check(qqc, cwd, 'test', ['-t', target, '-k', 'selected', 'dispatch.qq'], dispatch, rust=True, details=detail)
        check(qqc, cwd, 'test', ['--target', target, '--diff', '-k', 'selected', 'filtered.qq'], [('filtered.qq', 'selected', True)], rust=True, details='2/2 match')
    # One worker must not change how the other test is selected or executed.
    def mixed(*args):
        p = subprocess.run([qqc, 'test', '--json', *args, 'native.qq'], cwd=cwd, check=True, capture_output=True, text=True, timeout=45)
        return list(map(json.loads, p.stdout.splitlines()))
    worker, basic, summary = mixed('-t', 'interp')
    assert worker.get('skipped') and worker['test'] == 'worker' and 'steps' in basic['detail'], (worker, basic)
    assert summary == dict(summary=True, total=2, passed=1, failed=0, skipped=1), summary
    assert mixed('-t', 'interp', '--fail-only') == [summary]
    worker, basic, summary = mixed('--diff')
    assert worker['detail'] == '1/1 match' and basic['detail'] == '2/2 match', (worker, basic)
    assert summary == dict(summary=True, total=2, passed=2, failed=0), summary
    for flags, why in ((['-t'], 'missing value'), (['--target', 'missing'], 'unknown target')):
        p = subprocess.run([qqc, 'test', *flags], cwd=cwd, capture_output=True, text=True, timeout=5)
        assert p.returncode == 2 and not p.stdout and why in p.stderr, p
    for cmd in ('t', 'd'):
        check(qq, cwd, cmd, ['-k', 'selected', 'dispatch.qq'], dispatch)
        check(qq, cwd, cmd, ['-k', 'same', 'root.qq', 'dep.qq'], selected[:2] + imported[:1])

    (cwd/'qq.toml').write_text('name = "testroots"\nversion = "0.1.0"\nentry = "root.qq"\n')
    for exe, rust, flags in ((qqc, True, []), (qq, False, ['-t', 'interp'])):
        entry = str((cwd/'root.qq').resolve()) if rust else 'root.qq'
        check(exe, cwd, 'test', flags, [(entry, 'same', True)]*2, rust=rust)

    # Failing tests report assert location and error tag names in interp (human + --json) and native.
    (cwd/'diag_fail.qq').write_text(
        'import std/str\n'
        'test "assert fail":\n'
        ' x = 2 + 2\n'
        ' assert(x == 5)\n'
        'test "try error fail":\n'
        ' _ = str.parse_u64("nope")?\n'
        'test "try none fail":\n'
        ' a = str.index_of_byte("abc", 122)?\n'
        ' assert(a == 0)\n'
    )
    p = subprocess.run([qq, 'test', '-t', 'interp', 'diag_fail.qq'], cwd=cwd, capture_output=True, text=True, timeout=15)
    assert p.returncode == 1, p
    for want in ('[assert failed at diag_fail.qq:4]', '[err=badint at diag_fail.qq:6]', '[err=none at diag_fail.qq:8]'):
        assert want in p.stdout, (want, p.stdout)
    pj = subprocess.run([qq, 'test', '-t', 'interp', '--json', 'diag_fail.qq'], cwd=cwd, capture_output=True, text=True, timeout=15)
    assert pj.returncode == 1, pj
    cases = json.loads(pj.stdout)['cases']
    assert [c['detail'] for c in cases] == [
        'assert failed at diag_fail.qq:4',
        'err=badint at diag_fail.qq:6',
        'err=none at diag_fail.qq:8',
    ], cases
    pn = subprocess.run([qq, 'test', '-t', 'native', 'diag_fail.qq'], cwd=cwd, capture_output=True, text=True, timeout=30)
    assert pn.returncode == 1, pn
    assert 'qq error: badint' in pn.stderr and 'qq error: none' in pn.stderr, pn.stderr


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--qq', type=Path, default=Path('bin/qq'))
    args.add_argument('--stage0', type=Path, default=Path('target/release/qqc'))
    args.add_argument('--wasm', action='store_true', help='include the wasm32 and web runners under Node.js')
    opts = args.parse_args()
    os.environ['QQ_STD'] = str(Path(os.getenv('QQ_STD','std')).resolve())
    with tempfile.TemporaryDirectory(prefix='qq_test_roots_') as td:
        run(opts.qq.resolve(), opts.stage0.resolve(), Path(td), opts.wasm)
    print('Test selection checks passed')
