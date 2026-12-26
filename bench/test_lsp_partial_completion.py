#!/usr/bin/env python3
"""Check import precedence when a call is still being typed."""
import argparse
from pathlib import Path
import tempfile

if __package__:
    from .test_lsp_incremental import ROOT, server, units
else:
    from test_lsp_incremental import ROOT, server, units


LEAF = '''/// Count the input.
count(input uint) uint: input+1
count_unlisted() uint: 3
pkg count_package() uint: 4
_count() uint: 5
'''
OTHER = '''/// Count a different input.
count(extra uint) uint: extra
'''


def check(qq, root):
    for name, text in {
        'leaf': LEAF,
        'other': OTHER,
        'fallback': 'count(wild uint) uint: wild\n',
        'left': 'pub import leaf: count\n',
        'right': 'pub import "./leaf.qq": count\n',
        'facade': 'pub import left: count\npub import right: count\n',
    }.items():
        (root / f'{name}.qq').write_text(text)
    main = root / 'main.qq'
    uri = main.as_uri()
    direct = {'count': 'Count the input.', 'count_unlisted': None, 'count_package': None}
    exported = {'count': 'Count the input.'}
    cases = (
        ('import leaf.*', 'coun', direct),
        ('import leaf.*', 'coun(', direct),
        ('import facade.*', 'coun(', exported),
        ('import facade: count', 'coun(', exported),
        ('import facade as api', 'api.coun(', exported),
        ('import left.*\nimport right.*', 'coun(', exported),
        ('import facade.*\nimport other.*', 'coun(', {}),
        ('import facade: count\nimport other: count', 'coun(', {}),
        ('import fallback.*\nimport facade: count\nimport other: count', 'coun(', {}),
        ('import other: count\nimport facade: count\nimport fallback.*', 'coun(', {}),
        ('import other.*\nimport facade: count', 'coun(', exported),
        ('import facade.*\nimport other: count', 'coun(', {'count': 'Count a different input.'}),
        ('import facade.*\n/// Count the local input.\ncount() uint: 0', 'coun(', {'count': 'Count the local input.'}),
        ('import leaf.*', '_coun(', {}),
    )
    with server(qq, root, rootUri=root.as_uri()) as client:
        for i, (imports, tail, wanted) in enumerate(cases, 1):
            row = f'main() uint: {tail}'
            src = f'{imports}\n{row}\n'
            main.write_text(src)
            ds = client.edit('Open' if i == 1 else 'Change', src, i, uri)
            code = 'E010' if tail.endswith('(') else 'E108'
            assert any(diag['code'] == code for diag in ds), (imports, tail, ds)
            items = client.at('completion', len(imports.splitlines()), units(row.rstrip('(')), uri)
            actual = {item['label']: item.get('documentation') for item in items}
            assert actual == wanted and len(items) == len(wanted), (imports, tail, actual, wanted, items)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-lsp-partial-') as directory:
        check(args.qq.resolve(), Path(directory))
    print('Completion retains parsed import precedence through unfinished calls')


if __name__ == '__main__':
    main()
