#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check exact documentation for interface methods and enum variants."""

import argparse
from pathlib import Path
import tempfile

from seed_fixture import seed_copy
from test_introspection import run


SOURCE = '''/// A consumer for accepted tickets.
iface Sink:
 /// Return true only after the ticket is durably written.
 ///
 /// False leaves the ticket with the caller.
 write(ticket uint) bool uses io
 _reset() uint

/// Status of a ticket submission.
enum Outcome<T>:
 /// The caller may retry after this many milliseconds.
 Busy(retry_after_ms: uint, last: T)
 /// A carryover accepted by the remote service.
 _Accepted
 Ok

Outcome<T>.ready() bool: true

/// Transfer status.
enum Transfer: Busy

pkg enum Restricted: Visible
iface _PrivateSink: write() uint
enum _PrivateOutcome: Ok

struct Ticket:
 /// Milliseconds since the first submission.
 age uint
'''


def check(qq, qqc, root):
    seed = seed_copy(root, qqc, forward_to=qq)
    sdk = root / 'std'
    sdk.mkdir()
    (sdk / 'ticket.qq').write_text(SOURCE, encoding='utf-8')
    prefix = 'std/ticket.'
    cards = {
        'Sink.write': (
            'Signature: Sink.write(ticket uint) bool uses io\n'
            'Effects: io\n'
            'Documentation: Return true only after the ticket is durably written.\n'
            '\nFalse leaves the ticket with the caller.\n\n'
        ),
        'Outcome.Busy': (
            'Signature: Outcome<T>.Busy(retry_after_ms uint, last T)\n'
            'Documentation: The caller may retry after this many milliseconds.\n\n'
        ),
        'Outcome._Accepted': (
            'Signature: Outcome<T>._Accepted\n'
            'Documentation: A carryover accepted by the remote service.\n\n'
        ),
        'Outcome.Ok': 'Signature: Outcome<T>.Ok\n\n',
        'Transfer.Busy': 'Signature: Transfer.Busy\n\n',
        'Outcome.ready': 'Signature: Outcome<T>.ready() bool\n\n',
        'Ticket.age': (
            'Signature: Ticket.age uint\n'
            'Documentation: Milliseconds since the first submission.\n\n'
        ),
    }
    cards['Outcome<uint>.Busy'] = cards['Outcome.Busy']
    batch = ('Outcome<uint>.Busy', 'Sink.write', 'Outcome.ready', 'Ticket.age', 'Transfer.Busy')
    for compiler in (qq, seed):
        for symbol, card in cards.items():
            result = run(compiler, sdk, 'doc', prefix + symbol)
            assert result.returncode == 0 and not result.stderr, (compiler, symbol, result)
            assert result.stdout == card, (compiler, card, result)
        queries = [prefix + symbol for symbol in batch]
        expected = ''.join(prefix + symbol + '\n' + cards[symbol] for symbol in batch)
        for flags in ((), ('--compact',)):
            result = run(compiler, sdk, 'doc', *flags, *queries)
            assert result.returncode == 0 and not result.stderr, (compiler, result)
            assert result.stdout == expected, (compiler, result)
            for missing in ('Sink._reset', 'Sink.unknown', '_PrivateSink.write',
                            '_PrivateOutcome.Ok', 'Restricted.Visible', 'Outcome.Missing'):
                query = prefix + missing
                result = run(compiler, sdk, 'doc', *flags, *queries, query)
                assert result.returncode == 2 and not result.stdout, (compiler, result)
                assert result.stderr == f'qq doc: public symbol not found: {query}\n', result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'qqc'):
        parser.add_argument(f'--{flag}', type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-doc-members-') as temp:
        check(args.qq, args.qqc, Path(temp))
    print('Exact member documentation checks passed')
