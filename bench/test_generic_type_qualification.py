#!/usr/bin/env python3
"""Check qualification hints and recovery for imported generic types."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SDK = '''import std/owned_map
import std/str
struct Rec: key str.Buf
add(m *OwnedStrMap<uint>, r const *Rec) uses alloc:
 m.set(r.key, 1)
main() uint: 0
'''
MODULES = {
    'left.qq': 'struct Boxed<T>: value T\n',
    'right.qq': 'struct Boxed<T>: data T\n',
    'pair.qq': 'struct Boxed<T,U>: a T, b U\n',
    'if.qq': 'struct IfOnly<T>: v T\n',
    'hy-phen.qq': 'struct Hyphen<T>: v T\n',
    'variants.qq': 'enum Variant<T>: one(v T)\n',
    'private.qq': 'struct _Private<T>: v T\n',
}


def check(work, compilers):
    for rel, source in MODULES.items():
        (work / rel).write_text(source, encoding='utf-8')
    path = work / 'main.qq'
    configs = {'QQ_STD': str(ROOT / 'std'), 'QQ_NO_CACHE': '1'}

    def run(tool, *flags):
        return subprocess.run([tool, 'check', *flags, path.name], cwd=work, env=configs,
                              capture_output=True, text=True, timeout=20)

    def expect(src, codes=(), primary=None, messages=None):
        path.write_text(src, encoding='utf-8')
        twin = None
        for tool in compilers:
            got = run(tool, '--json')
            assert got.returncode == bool(codes) and not got.stderr, (tool, src, got)
            report = json.loads(got.stdout)
            assert report['ok'] == (not codes), (tool, src, report)
            rows = report.get('errors', [])
            for row in rows:
                row.pop('level', None)
            assert tuple(r['code'] for r in rows) == codes, (tool, src, rows, codes)
            if messages is not None:
                assert tuple(r['msg'] for r in rows) == messages, (tool, src, rows)
            if primary:
                line, col, message = primary
                assert rows[0] == dict(code=codes[0], file=path.name, line=line, col=col, msg=message), (tool, rows)
                plain = run(tool)
                assert plain.returncode == 1 and f'{path.name}:{line}:{col}: error[{codes[0]}]: {message}' in plain.stderr, plain
            if twin is not None:
                assert twin == rows, (tool, src, twin, rows)
            twin = rows

    def hint(name, module):
        return f"unknown generic type '{name}', qualify as '{module}.{name}'"

    def sdk(src, module='owned_map', extra=(), fixed=()):
        line = next(i for i, s in enumerate(src.splitlines(), 1) if s.startswith('add('))
        expect(src, ('E102', *extra), (line, 5, hint('OwnedStrMap', module)))
        expect(src.replace('*OwnedStrMap<', f'*{module}.OwnedStrMap<'), fixed)

    sdk(SDK)
    sdk(SDK.replace('import std/owned_map', 'import std/owned_map as dict'), 'dict')
    sdk(SDK.replace('import std/owned_map', 'import std/owned_map as z\nimport std/owned_map as a'), 'a')
    sdk(SDK.replace('r.key, 1', 'missing, 1'), extra=('E108',), fixed=('E108',))
    sdk(SDK.replace('r.key, 1', 'r.key, "bad"'), extra=('E116',), fixed=('E116',))
    nested = SDK.replace('r.key, 1', 'r.key, consume(r.key)') + 'consume(key str.Buf) uint uses alloc: key.len\n'
    sdk(nested, extra=('E123',), fixed=('E123',))
    expect('import variants\nf(x *Variant<uint>) uint: 0\n', ('E102',), (2, 3, hint('Variant', 'variants')))
    expect('import variants\nf(x *variants.Variant<uint>) uint: 0\n')
    expect('import left\nf(x *Boxed<Missing>) uint: 0\n', ('E102', 'E102'),
           messages=("unknown type 'Missing'", hint('Boxed', 'left')))
    expect('import left\nmain() uint:\n x Boxed<uint> = {value: 1}\n 0\n', ('E102',), (3, 2, hint('Boxed', 'left')))
    forward = 'import left\nmain() uint: probe()\nprobe():\n x Boxed<uint> = {value: 1}\n x.value\n'
    expect(forward, ('E116', 'E102'), messages=(
        "function 'main' must return a value on all paths (add a final value or return one explicitly)",
        hint('Boxed', 'left'),
    ))
    expect(forward.replace('Boxed<', 'left.Boxed<'))
    for head in ('import left: Boxed', 'import left.*', 'import right\nstruct Boxed<T>: own T'):
        expect(head + '\nf(x *Boxed<uint>) uint: 0\n')
    for head, ty, name in (
        ('import left\nimport right', 'Boxed<uint>', 'Boxed'),
        ('import left as same\nimport right as same', 'Boxed<uint>', 'Boxed'),
        ('import right as same\nimport left as same', 'Boxed<uint>', 'Boxed'),
        ('import left as alt\nimport left as same\nimport right as same', 'Boxed<uint>', 'Boxed'),
        ('import left as same\nimport pair as same', 'Boxed<uint>', 'Boxed'),
        ('import left', 'Boxed<uint,bool>', 'Boxed'),
        ('import right', 'right.Other<uint>', 'Other'),
        ('import private', '_Private<uint>', '_Private'),
        ('import "if.qq"', 'IfOnly<uint>', 'IfOnly'),
        ('import "hy-phen.qq"', 'Hyphen<uint>', 'Hyphen'),
    ):
        expect(head + f'\nf(x *{ty}) uint: 0\n', ('E102',),
               (head.count('\n') + 2, 3, f"unknown generic type '{name}'"))
    shadow = 'import left as alt\nimport left as same\nimport pair as same\nf(x *Boxed<uint>) uint: x.value\n'
    expect(shadow, ('E102',), (4, 3, hint('Boxed', 'alt')))
    expect(shadow.replace('*Boxed', '*alt.Boxed'))
    expect('import left: Boxed\nimport right: Boxed\nf(x *Boxed<uint>) uint: 0\n', ('E118',),
           (3, 3, "ambiguous symbol 'Boxed', qualify as 'left.Boxed' or 'right.Boxed'"))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    cli.add_argument('--qqc', type=Path)
    args = cli.parse_args()
    tools = [str(p.resolve()) for p in (args.qq, args.qqc) if p]
    with tempfile.TemporaryDirectory(prefix='qq-generic-qual-') as td:
        check(Path(td), tools)
    print(f'Generic type qualification checks passed on {len(tools)} compiler(s)')
