#!/usr/bin/env python3
"""Check the diagnostic and executable repairs for a nonoptional catch."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COLD = """import std/fs
import std/io

main() uint uses io alloc:
    if d = fs.list_dir("/tmp") !_: none:
        io.println(f"{d.len()}")
    0
"""
ITEM = "struct Item: n uint\nget() Item!bad: fail bad\n"
BIND = "main() uint:\n if item = get() !_: FALLBACK:\n  return item.n\n 0\n"
CONDITION = "condition binding requires an optional or non-floating scalar"
REPAIR = """import std/fs

listing(path str) ?fs.DirList uses io alloc:
 fs.list_dir(path) catch return none

direct(path str) uint uses io alloc:
 d = fs.list_dir(path) catch return 7
 d.len()

main() uint uses io alloc:
 if d = listing("present"):
  if d.len() != 0: return 1
 else: return 2
 if listing("missing") != none: return 3
 if direct("missing") != 7 || direct("present") != 0: return 4
 0
"""


def check(tool, work):
    source = work / 'main.qq'
    settings = {'QQ_STD': str(ROOT / 'std'), 'QQ_NO_CACHE': '1'}

    def run(text, *args):
        source.write_text(text, encoding='utf-8')
        return subprocess.run([tool, *args, source.name], cwd=work, env=settings,
                              capture_output=True, text=True, timeout=30)

    def errors(text):
        report = run(text, 'check', '--json')
        assert report.returncode == 1 and not report.stderr, report
        result = json.loads(report.stdout)
        assert result['ok'] is False, result
        for row in result['errors']:
            row.pop('level', None)
        return result['errors']

    def diagnose(text, ty, line, col, origin_line, origin_col):
        msg = f"catch arm must yield '{ty}' or exit (use 'return none' in a function returning an optional)"
        reason = 'success type comes from this call'
        origin = dict(file=source.name, line=origin_line, col=origin_col, reason=reason, chain=[])
        rows = errors(text)
        assert rows == [dict(code='E116', file=source.name, line=line, col=col, msg=msg, origin=origin)], rows
        plain = run(text, 'check')
        assert plain.returncode == 1, plain
        out = plain.stderr + plain.stdout
        assert f'{source.name}:{line}:{col}: error[E116]: {msg}' in out, out
        assert f'{source.name}:{origin_line}:{origin_col}: note: {reason}' in out, out
        compact = run(text, 'check', '--compact')
        assert compact.returncode == 1, compact
        assert (compact.stdout + compact.stderr).strip() == (
            f'{source.name}:{line}:{col} E116 {msg} (origin at {origin_line}:{origin_col})'
        ), compact

    diagnose(COLD, 'DirList', 5, 36, 5, 12)
    diagnose(ITEM + 'main() uint:\n item = get() !_: none\n item.n\n', 'Item', 4, 19, 4, 9)
    for fallback in ('Item{9}', '{ return 0; none }'):
        rows = errors(ITEM + BIND.replace('FALLBACK', fallback))
        assert [(r['code'], r['msg']) for r in rows] == [('E116', CONDITION)], rows
    rows = errors(ITEM + BIND.replace('FALLBACK', 'missing'))
    assert [r['code'] for r in rows] == ['E108', 'E116'] and rows[-1]['msg'] == CONDITION, rows
    rows = errors('poke(n uint) !bad: fail bad\nmain() uint:\n if x=poke("oops") !_: none:\n  return 1\n 0\n')
    assert [(r['code'], r['line'], r['col'], r['msg']) for r in rows] == [
        ('E116', 3, 12, "type mismatch: expected 'uint', got 'str'"), ('E116', 3, 7, CONDITION),
    ], rows
    for text in (
        'get() ?uint!bad: fail bad\nmain() uint: (get() catch none) ?? 0\n',
        ITEM + 'main() uint:\n _ = get() !_: none\n 0\n',
    ):
        report = run(text, 'check', '--json')
        assert report.returncode == 0 and json.loads(report.stdout) == {'ok': True}, report
    (work / 'present').mkdir(exist_ok=True)
    report = run(REPAIR, 'run', '-t', 'interp')
    assert report.returncode == 0, report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    parser.add_argument('--qqc', type=Path)
    options = parser.parse_args()
    tools = [str(p.resolve()) for p in (options.qq, options.qqc) if p]
    with tempfile.TemporaryDirectory(prefix='qq-catch-optional-') as td:
        for tool in tools:
            check(tool, Path(td))
    print(f'Catch optional diagnostics and repairs passed on {len(tools)} compiler(s)')
