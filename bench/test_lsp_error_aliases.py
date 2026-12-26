#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise error alias navigation and rename through the editor protocol."""

import argparse
from pathlib import Path
import tempfile

from lsp_session import RENAME_CAPABILITIES, ROOT, _apply_rename_plan, span, units
from test_lsp_incremental import server


ALIAS = 'PeerErr'
IMPLICIT = '''type Chosen = edge.PeerErr
type Filtered = kept | dropped - edge.PeerErr
one() uint!Chosen: fail dropped
two() uint!other.PeerErr: fail blocked
three(label str="é🙂") uint!edge . PeerErr: fail dropped
four() uint!kept | dropped - edge.PeerErr: fail kept
type PeerErr = local_tag
local() uint!PeerErr: fail local_tag
type TypedFilter = PeerErr(uint) | kept | local_tag - PeerErr
typed() uint!TypedFilter: fail PeerErr(7)
plain() str: "é🙂 edge . PeerErr"
'''
EXPLICIT = '''import edge as imported
import other.*
one() uint!imported . PeerErr: fail dropped
two() uint!PeerErr: fail blocked
'''
SELECTED = '''import edge: PeerErr
import other.*
type Chosen = PeerErr
read() uint!PeerErr: fail dropped
'''
CLOSED = 'closed_call() uint!edge.PeerErr: fail dropped\nbare() uint!PeerErr: fail PeerErr\n'


def text_range(text, row, word=ALIAS, last=False):
    line = text.splitlines()[row]
    start = line.rindex(word) if last else line.index(word)
    col = units(line[:start])
    return span(row, col, col + units(word))


def loc(path, row, word=ALIAS, last=False):
    text = path.read_text(encoding='utf-8')
    return {'uri': path.as_uri(), 'range': text_range(text, row, word, last)}


def ask(c, method, source, offset=0):
    pos = source['range']['start']
    return c.at(method, pos['line'], pos['character'] + offset, source['uri'])


def alias_at(c, source, target, doc):
    r = source['range']
    last = r['end']['character'] - r['start']['character'] - 1
    for offset in (0, last):
        actual = ask(c, 'definition', source, offset)
        assert actual == target, (source, target, actual)
    hover = ask(c, 'hover', source)
    assert hover is not None and doc in hover['contents']['value'], (source, hover)


def reference_set(c, source, expected):
    params = {
        'textDocument': {'uri': source['uri']},
        'position': source['range']['start'],
        'context': {'includeDeclaration': True},
    }
    actual = c.call('textDocument/references', params)
    assert actual is not None and len(actual) == len(expected), (source, actual)
    assert all(item in actual for item in expected), (expected, actual)


def rename(c, source, name, sources, versions):
    reply = c.request_raw('textDocument/rename', {
        'textDocument': {'uri': source['uri']},
        'position': source['range']['start'],
        'newName': name,
    })
    return _apply_rename_plan(reply, sources, versions)


def check_renames(c, main, edge, closed, local, qualified):
    paths = (main, edge, closed)
    sources = {p.as_uri(): p.read_text(encoding='utf-8') for p in paths}
    main_uri, edge_uri, closed_uri = (p.as_uri() for p in paths)
    assert not c.edit('Open', sources[edge_uri], 2, edge_uri)
    versions = {main_uri: 1, edge_uri: 2, closed_uri: None}
    after = rename(c, local, 'LocalErr', sources, versions)
    expected = (IMPLICIT.replace('type PeerErr = local_tag', 'type LocalErr = local_tag')
                .replace('local() uint!PeerErr', 'local() uint!LocalErr')
                .replace('local_tag - PeerErr', 'local_tag - LocalErr'))
    assert after == {**sources, main_uri: expected}, after
    prepared = ask(c, 'prepareRename', qualified)
    assert prepared == {'range': qualified['range'], 'placeholder': ALIAS}, prepared
    after = rename(c, qualified, 'RemoteErr', sources, versions)
    expected = IMPLICIT.replace('edge.PeerErr', 'edge.RemoteErr').replace('uint!edge . PeerErr', 'uint!edge . RemoteErr')
    assert after == {main_uri: expected, edge_uri: sources[edge_uri].replace(ALIAS, 'RemoteErr'),
                     closed_uri: CLOSED.replace('edge.PeerErr', 'edge.RemoteErr')}, after


def check_virtual(qq, root):
    root.mkdir()
    uri = 'untitled:alias-navigation.qq'
    header = 'type Local = gone\n'
    payload = header + 'f() uint!Local(uint): fail Local(7)\n'
    # Keep the edited token at the same offset in an equal-length snapshot.
    bare = header + 'f() uint!Local: fail gone'.ljust(len(payload) - len(header) - 1) + '\n'
    source = {'uri': uri, 'range': text_range(bare, 1, 'Local')}
    target = {'uri': uri, 'range': text_range(bare, 0, 'Local')}
    with server(qq, root) as c:
        assert not c.edit('Open', bare, 1, uri)
        assert ask(c, 'definition', source) == target
        assert not c.edit('Change', payload, 2, uri)
        assert ask(c, 'definition', source) is None
        assert not c.edit('Change', bare, 3, uri)
        assert ask(c, 'definition', source) == target


def check(qq, root, text, case):
    root.mkdir()
    main, edge, other, closed = [root / f'{name}.qq' for name in ('main', 'edge', 'other', 'closed')]
    main.write_text(text, encoding='utf-8')
    edge.write_text('/// Dropped input.\ntype PeerErr = dropped\n', encoding='utf-8')
    other.write_text('/// Blocked input.\ntype PeerErr = blocked\n', encoding='utf-8')
    if case == 'implicit':
        closed.write_text(CLOSED, encoding='utf-8')
    edge_def, other_def = loc(edge, 1), loc(other, 1)
    folders = [{'uri': root.as_uri(), 'name': case}]
    with server(qq, root, workspaceFolders=folders, capabilities=RENAME_CAPABILITIES) as c:
        assert not c.edit('Open', text, 1, main.as_uri())
        if case == 'implicit':
            uses = [loc(main, row) for row in (0, 1, 4, 5)]
            for source in uses:
                alias_at(c, source, edge_def, 'Dropped input.')
            alias_at(c, loc(main, 3), other_def, 'Blocked input.')
            local, cut, tag = loc(main, 7), loc(main, 8, last=True), loc(main, 8)
            local_def = loc(main, 6)
            alias_at(c, local, local_def, 'type PeerErr')
            alias_at(c, cut, local_def, 'type PeerErr')
            for token in (tag, loc(main, 10)):
                for method in ('definition', 'hover', 'references'):
                    assert ask(c, method, token) is None, (method, token)
            reference_set(c, local, [local_def, local, cut])
            reference_set(c, uses[2], [edge_def, *uses, loc(closed, 0)])
            hits = ask(c, 'documentHighlight', uses[2])
            assert [item['range'] for item in hits] == [item['range'] for item in uses], hits
            check_renames(c, main, edge, closed, local, uses[2])
        elif case == 'explicit':
            alias_at(c, loc(main, 2), edge_def, 'Dropped input.')
            alias_at(c, loc(main, 3), other_def, 'Blocked input.')
        else:
            alias_at(c, loc(main, 2), edge_def, 'Dropped input.')
            alias_at(c, loc(main, 3), edge_def, 'Dropped input.')
            reference_set(c, loc(main, 3), [edge_def, *(loc(main, row) for row in (0, 2, 3))])


def run(qq):
    with tempfile.TemporaryDirectory(prefix='qq-lsp-error-aliases-') as directory:
        root = Path(directory).resolve()
        cases = [('implicit', IMPLICIT), ('explicit', EXPLICIT), ('selected', SELECTED)]
        for case, text in cases:
            check(qq, root / case, text, case)
        check_virtual(qq, root / 'virtual')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    args = parser.parse_args()
    run(args.qq.resolve())
    print('Error alias navigation and rename controls passed')
