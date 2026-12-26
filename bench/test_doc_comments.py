#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that documentation ranges skip multiline literal bodies."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from lsp_harness import ROOT
from seed_fixture import seed_copy
from test_introspection import run
from test_lsp_incremental import change, replace, server


TOP = '''hold() str: r"Before
/// literal_note"
next(n uint) uint: n
/// This is a genuine note.
kept() uint: 5
tail() str: r"Before
/// literal_tail"
/// This note follows the string.
after() uint: 3
'''
FIELDS = '''struct Buffer {
 /// Keep the note inside braces.
 first uint
 data uint[r"Before
/// field_literal".len]
 next uint
}
'''
IMPORT = '''import r"missing
/// import_literal"
first() uint: 2
'''
FORMATTED = '''hold() str.Buf uses alloc: f"{r"Before
/// interpolation_literal"}"
next() uint: 2
'''
RECOVERED = '''previous() uint: 4
@unrecognized r"Before
/// recovery_literal"
next() uint: 5
'''


def check_docs(qq, root, std, as_seed):
    sdk = root / 'std'
    for name, source in (('top', TOP), ('fields', FIELDS), ('imports', IMPORT), ('formatted', FORMATTED)):
        (sdk / (name + '.qq')).write_bytes(source.replace('\n', '\r\n').encode())

    def result(sdk_dir, *cmd):
        completed = run(qq, sdk_dir, *cmd)
        assert completed.returncode == 0 and not completed.stderr, (as_seed, cmd, completed)
        return completed.stdout

    for flags in ((), ('--html',)):
        text = result(sdk, 'doc', *flags, '--no-deps', str(sdk / 'top.qq'))
        assert 'literal_note' not in text and 'This is a genuine note.' in text, text
        assert 'literal_tail' not in text and 'This note follows the string.' in text, text
    cards = result(sdk, 'doc', '--compact', 'std/top.next', 'std/top.after')
    assert 'literal_note' not in cards and 'literal_tail' not in cards, cards
    assert 'This note follows the string.' in cards, cards
    assert 'interpolation_literal' not in result(std, 'doc', '--no-deps', str(sdk / 'formatted.qq'))
    assert 'field_literal' not in result(sdk, 'doc', 'std/fields.Buffer.next')
    assert 'Keep the note inside braces.' in result(sdk, 'doc', 'std/fields.Buffer.first')
    hit = result(sdk, 'find', 'import_literal', '--json')
    assert 'imports' not in hit, hit
    assert 'import_literal' not in result(sdk, 'std', '--json', 'std/imports')


def check_editor(qq, root):
    capability = {'capabilities': {'textDocument': {'documentSymbol': {'hierarchicalDocumentSymbolSupport': True}}}}
    uri = (root / 'edited name-é.qq').as_uri()
    call = 'read() uint: next(1)'
    start = call.index('next')
    marker = '/// literal_note'
    raw, plain = 'r"Before', '"Before"'
    text = TOP.replace('/// literal_note"\nnext(n uint) uint: n\n',
                       f'{marker}"\nnext(n uint) uint: n\n{call}\n')

    def outline(c, path):
        rows = c.call('textDocument/documentSymbol', {'textDocument': {'uri': path}})
        selected, = (row for row in rows if row['name'] == 'next')
        return selected

    def check_revision(c, genuine):
        item = outline(c, uri)
        assert item['selectionRange']['start']['line'] == 2, item
        assert item['range']['start']['line'] == (1 if genuine else 2), item
        tip = c.hover(3, start, uri)
        assert tip and ('literal_note' in tip) == genuine, tip
        items = c.at('completion', 3, start + 2, uri)
        selection, = (item for item in items if item['label'] == 'next')
        signature, = c.at('signatureHelp', 3, start + len('next('), uri)['signatures']
        for result in (selection, signature):
            assert result.get('documentation') == ('literal_note' if genuine else None), result

    with server(qq, root, **capability) as c:
        assert not c.edit('Open', text, 1, uri)
        check_revision(c, False)
        offset = len('hold() str: ')
        for v, literal, tail in ((2, plain, ' '), (3, raw, '"')):
            assert not change(c, uri, v, replace(0, offset, offset + len(raw), literal),
                              replace(1, len(marker), len(marker) + 1, tail))
            check_revision(c, v == 2)
        recovered = (root / 'recover.qq').as_uri()
        assert c.edit('Open', RECOVERED, 1, recovered)
        item = outline(c, recovered)
        assert item['range']['start']['line'] == item['selectionRange']['start']['line'] == 3, item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    parser.add_argument('--qqc', type=Path, default=ROOT / 'target/release/qqc')
    parser.add_argument('--std', type=Path, default=ROOT / 'std')
    args = parser.parse_args()
    qq, qqc, std = args.qq.resolve(), args.qqc.resolve(), args.std.resolve()
    with TemporaryDirectory() as storage:
        root = Path(storage)
        (root / 'std').mkdir()
        seed = seed_copy(root, qqc, forward_to=qq)
        for compiler in (qq, seed):
            check_docs(compiler, root, std, compiler == seed)
            check_editor(compiler, root)
    print('Documentation comment range checks passed')


if __name__ == '__main__':
    main()
