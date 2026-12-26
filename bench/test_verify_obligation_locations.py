#!/usr/bin/env python3
"""Keep source locations when modules report matching verification obligations."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(qq, project):
    (project / 'src').mkdir()
    (project / 'qq.toml').write_text('name="verify-locations"\nentry="src/main.qq"\n')
    (project / 'src/main.qq').write_text(
        'import left\nimport right\nimport foreign\n'
        'main() uint: left.score() + right.score() + left.steady()\n')
    score = 'score() uint ens ret > 0: 0\n'
    (project / 'src/left.qq').write_text(score + 'steady() uint ens ret == 1: 1\n')
    (project / 'src/right.qq').write_text(score)
    (project / 'src/foreign.qq').write_text('\nextern sample(n uint) uint req n > 0 ens ret >= n\n')
    std = Path(os.environ.get('QQ_STD') or ROOT / 'std').resolve()
    settings = dict(os.environ, QQ_STD=str(std), QQ_NO_CACHE='1')

    def run(*args, code):
        result = subprocess.run([qq, *args], cwd=project, env=settings, text=True,
                                capture_output=True, timeout=20)
        assert result.returncode == code and not result.stderr, result
        return result.stdout

    def normalize(row):
        path = row.get('file')
        file = (project / path).resolve().relative_to(project).as_posix() if path else None
        return {**row, 'file': file}

    def encoded(row):
        return json.dumps(row, sort_keys=True)

    assert json.loads(run('check', '--json', code=0)) == {'ok': True}
    full = json.loads(run('verify', '--json', code=1))
    brief = json.loads(run('verify', '--brief', '--json', code=1))
    cert = full['cert']
    assert re.fullmatch(r'[0-9a-f]{64}', cert), cert
    summary = dict(proved=1, disproved=2, unknown=0, assumed=2, elidable=1, cert=cert)
    failures = [dict(fn='score', file=f'src/{name}.qq', line=1, kind='ens',
                     status='disproved', detail='condition proved false') for name in ('left', 'right')]
    assumed = [dict(fn='sample', file='src/foreign.qq', line=2, kind='ffi_axiom',
                    status='assumed', detail=f'extern {kind}') for kind in ('req', 'ens')]
    proved = dict(fn='steady', file='src/left.qq', line=2, kind='ens', status='proved')
    for report, expected in ((full, [*failures, *assumed, proved]), (brief, failures)):
        rows = report['obligations']
        assert {k: v for k, v in report.items() if k != 'obligations'} == summary, report
        assert Counter(encoded(normalize(row)) for row in rows) == Counter(map(encoded, expected)), rows

    paths = {normalize(row)['file']: row['file'] for row in full['obligations']}
    text = run('verify', code=1).splitlines()
    brief_text = run('verify', '--brief', code=1).splitlines()
    assert text[-1] == f'verify: 1 proved, 2 disproved, 0 unknown, 2 assumed (1 elidable) cert={cert[:12]}', text
    assert brief_text[-1] == f'ok=1 fail=2 unk=0 asm=2 elidable=1 cert={cert[:12]}', brief_text
    assert Counter(text[:-1]) == Counter(
        f"[{row['status']}] {paths[row['file']]}:{row['line']} {row['fn']} {row['kind']}"
        + (f": {row['detail']}" if 'detail' in row else '') for row in [*failures, *assumed, proved]), text
    assert Counter(brief_text[:-1]) == Counter(
        f"! score ens@{paths[row['file']]}:1 condition proved false" for row in failures), brief_text


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-verify-locations-') as work:
        check(args.qq.resolve(), Path(work).resolve())
    print('Verification obligations preserve their source paths')
