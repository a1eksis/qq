#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check compact documentation routing for SDK symbols and literal sources."""

import argparse
from contextlib import chdir
from pathlib import Path
import tempfile

from seed_fixture import seed_copy
from test_introspection import run


def check(qq, qqc, sdk, root):
    seed = seed_copy(root, qqc, forward_to=qq)
    local = root / 'local'
    local.mkdir()
    (local / 'route.qq').write_text('literal() uint: 2\nanother() uint: 7\n')
    (local / 'route.literal').write_text('literal_marker() uint: 3\n')
    (local / 'route.dotted.qq').write_text('dotted_marker() uint: 4\n')
    queries = ('std/regex.Regex.find_from', 'std/fs.write_atomic', 'std/regex.Regex.find_all')
    help_page = run(qq, sdk, 'help', 'doc')
    assert help_page.returncode == 0 and 'qq doc [--compact] std/<mod>.<symbol>' in help_page.stdout, help_page
    missing = 'std/regex.Regex.command_does_not_exist'
    for compiler in (qq, seed):
        for symbols in ((queries[0],), queries):
            plain = run(compiler, sdk, 'doc', *symbols)
            for pos in range(len(symbols) + 1):
                compact = run(compiler, sdk, 'doc', *symbols[:pos], '--compact', *symbols[pos:])
                assert plain.returncode == compact.returncode == 0, (compiler, plain, compact)
                assert plain.stdout == compact.stdout and not compact.stderr and 'Signature:' in compact.stdout, compact
        plain = run(compiler, sdk, 'doc', queries[0], missing)
        compact = run(compiler, sdk, 'doc', queries[0], missing, '--compact')
        assert plain.returncode == compact.returncode == 2 and not compact.stdout, compact
        assert plain.stderr == compact.stderr and missing in compact.stderr, compact
        for args in (('std/regex', queries[0]), (queries[0], 'std/regex')):
            mixed = run(compiler, sdk, 'doc', '--compact', *args)
            assert mixed.returncode == 2 and not mixed.stdout and 'use separate commands' in mixed.stderr, mixed
        for args in (('--all', queries[0]), (queries[0], '--all')):
            invalid = run(compiler, sdk, 'doc', '--compact', *args)
            assert invalid.returncode == 2 and not invalid.stdout and 'expands module cards' in invalid.stderr, invalid
        full = run(compiler, sdk, 'doc', '--compact', '--all', 'std/regex')
        assert full.returncode == 0 and full.stdout.startswith('std/regex\n') and 'Regex.find_from(' in full.stdout, full
        moved = run(compiler, sdk, 'doc', 'std/regex', '--all', '--compact')
        assert (moved.returncode, moved.stdout, moved.stderr) == (0, full.stdout, ''), moved
        for name, marker in (('route.literal', 'literal_marker'), ('route.dotted.qq', 'dotted_marker')):
            literal = run(compiler, local, 'doc', 'std/' + name, '--compact')
            assert literal.returncode == 0 and not literal.stderr and marker in literal.stdout, literal
        exact = run(compiler, local, 'doc', 'std/route.literal')
        assert exact.returncode == 0 and 'Signature: literal() uint' in exact.stdout, exact
        full_literal = run(compiler, local, 'doc', '--compact', '--all', 'std/route.literal')
        assert full_literal.returncode == 0 and 'literal_marker' in full_literal.stdout, full_literal
        mixed = run(compiler, local, 'doc', '--compact', 'std/route.literal', 'std/route.another')
        assert mixed.returncode == 2 and not mixed.stdout and 'use separate commands' in mixed.stderr, mixed
        with chdir(local):
            output = run(compiler, local, 'doc', 'route.qq', '-o', '--compact')
            assert output.returncode == 0 and 'literal()' in (local / '--compact').read_text(), output
            (local / '--compact').unlink()
            conflict = run(compiler, local, 'doc', 'route.qq', '-o', '--compact', '--compact')
            assert conflict.returncode == 2 and not (local / '--compact').exists(), conflict


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'qqc', 'std'):
        parser.add_argument(f'--{flag}', type=lambda value: Path(value).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-doc-compact-') as tmp:
        check(args.qq, args.qqc, args.std, Path(tmp))
    print('Compact documentation routing checks passed')
