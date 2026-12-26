#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check concise spelling recovery for exact SDK cards and guide selections."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(qq, std, root):
    def miss(*args, sdk=std, hint=None, code=2):
        proc = subprocess.run(
            [qq, *args], cwd=root, env=dict(os.environ, QQ_STD=str(sdk)),
            capture_output=True, text=True, timeout=20,
        )
        assert proc.returncode == code and not proc.stdout, (args, proc)
        lines = [line for line in proc.stderr.splitlines() if 'Did you mean ' in line]
        assert lines == ([] if hint is None else [hint]) or (
            args[0] == 'guide' and hint is not None and len(lines) == 1 and hint in lines[0]
        ), (args, proc.stderr)
        return proc.stderr

    miss('doc', 'std/fs.wrtie_atomic', hint='Did you mean std/fs.write_atomic?')
    miss('doc', 'std/sync.Chan.sned', hint='Did you mean std/sync.Chan.send?')
    miss('doc', 'std/sync.Cahn.send', hint='Did you mean std/sync.Chan.send?')
    miss('doc', '--compact', 'std/regex.Match.strat', hint='Did you mean std/regex.Match.start?')
    miss('doc', 'std/fs.write_atomic', 'std/sync.Chan.sned', hint='Did you mean std/sync.Chan.send?')
    miss('doc', 'std/jsno.parse', hint='Did you mean std/json?', code=1)
    assert 'qq doc --compact <mod>' in miss('guide', 'std', 'jsno', hint='Did you mean std/json?')
    for arg, module in [('toml', 'toml'), ('std/tls_net.qq', 'tls_net')]:
        note = miss('guide', 'std', arg)
        assert note == f"qq guide std: no selection for '{arg}'. Use qq doc --compact std/{module}.\n", note
    miss('doc', 'std/fs.' + 'q' * 100)

    sdk = root / 'std'
    sdk.mkdir()
    (sdk / 'spelling.qq').write_text('''read_file() uint: 1
read_fill() uint: 2
pkg label_secret() uint: 3
_label_private() uint: 4
struct Device:
 level uint
 read_fill uint
 pkg serial uint
 _secret uint
Device.read_file() uint: 5
Device._hidden() uint: 6
enum State: Ready, Busy
iface Reader:
 write(n uint) bool
 _reset() uint
pkg struct PackageOwner: token uint
struct _PrivateOwner: token uint
''', encoding='utf-8')
    miss('doc', 'std/spelling.read_fily', sdk=sdk)
    miss('doc', 'std/spelling.label_secert', sdk=sdk)
    miss('doc', 'std/spelling.label_priavte', sdk=sdk)
    miss('doc', 'std/spelling.Device.hidden', sdk=sdk)
    for wrong, right in (
        ('Device.levle', 'Device.level'),
        ('Deviec.level', 'Device.level'),
        ('State.Raedy', 'State.Ready'),
        ('Reader.wirte', 'Reader.write'),
        ('Raeder.write', 'Reader.write'),
    ):
        miss('doc', 'std/spelling.' + wrong, sdk=sdk, hint=f'Did you mean std/spelling.{right}?')
    for wrong in ('Device.read_fily', 'Device.serail', 'Device._sceret', 'Reader._rset',
                  'PackageOnwer.token', '_PrivateOnwer.token', 'Wrong.level'):
        miss('doc', 'std/spelling.' + wrong, sdk=sdk)


def sdk_guide_roundtrip(qq, root):
    project = root / 'project'
    sdk = root / 'sdk'
    sdk.mkdir()
    alias = 'std/sdk_roundtrip'
    local = project / alias
    local.mkdir(parents=True)
    sdk_source = sdk / 'sdk_roundtrip.qq'
    sdk_source.write_text('sdk_choice() uint: 1\n', encoding='utf-8')

    def run(*args):
        return subprocess.run(
            [qq, *args], cwd=project, env=dict(os.environ, QQ_STD=str(sdk)),
            capture_output=True, text=True, timeout=20,
        )

    hint = run('guide', 'std', 'sdk_roundtrip')
    assert hint.returncode == 2 and not hint.stdout, hint
    prefix = "qq guide std: no selection for 'sdk_roundtrip'. Use qq "
    assert hint.stderr == f'{prefix}doc --compact {alias}.\n', hint
    card = hint.stderr.removeprefix(prefix).removesuffix('.\n').split()
    sdk_doc = run(*card)
    assert sdk_doc.returncode == 0 and not sdk_doc.stderr and 'sdk_choice() uint' in sdk_doc.stdout, sdk_doc
    for opts in ((alias,), ('--html', alias), (alias + '.sdk_choice',), ('--compact', alias + '.sdk_choice')):
        page = run('doc', *opts)
        assert page.returncode == 0 and not page.stderr and 'sdk_choice' in page.stdout, page

    checked = run('check', '--no-cache', '--json', alias)
    assert checked.returncode == 1 and not checked.stderr, checked
    assert [e['code'] for e in json.loads(checked.stdout)['errors']] == ['E001'], checked
    local.rmdir()
    checked = run('check', '--no-cache', '--json', alias)
    assert checked.returncode == 0 and not checked.stderr and json.loads(checked.stdout)['ok'], checked
    local.mkdir()
    local.with_suffix('.qq').mkdir()
    explicit_dir = run('doc', '--compact', alias + '.qq')
    assert explicit_dir.returncode == 1 and not explicit_dir.stdout and 'error[E001]' in explicit_dir.stderr, explicit_dir
    local.with_suffix('.qq').rmdir()

    tail = 'Use qq doc --compact <mod> for an SDK module summary.\n'
    path_like = 'std/../sdk_roundtrip'
    bad_selector = run('guide', 'std', path_like)
    assert bad_selector.returncode == 2 and not bad_selector.stdout and bad_selector.stderr.endswith(tail), bad_selector
    (project / 'sdk_roundtrip').mkdir()
    (sdk.parent / 'sdk_roundtrip.qq').write_text('outside_choice() uint: 3\n', encoding='utf-8')
    bad_doc = run('doc', '--compact', path_like)
    assert bad_doc.returncode == 1 and not bad_doc.stdout and 'error[E001]' in bad_doc.stderr, bad_doc

    sdk_source.rename(sdk / 'saved_source.qq')
    missing = run(*card)
    assert missing.returncode == 1 and not missing.stdout, missing
    assert f'error[E001]: qqc: module is not a regular file: {alias}' in missing.stderr, missing
    sdk_source.mkdir()
    directory = run(*card)
    assert (directory.returncode, directory.stdout, directory.stderr) == (1, '', missing.stderr), directory
    sdk_source.rmdir()
    (sdk / 'saved_source.qq').rename(sdk_source)

    local.rmdir()
    local.write_text('local_choice() uint: 2\n', encoding='utf-8')
    explicit = run(*card)
    assert explicit.returncode == 0 and not explicit.stderr and 'local_choice() uint' in explicit.stdout, explicit
    assert 'sdk_choice' not in explicit.stdout, explicit
    if os.name != 'nt':
        local.rename(local.with_suffix('.qq'))
        local.symlink_to(local.with_suffix('.qq').name)
        linked = run(*card)
        assert linked.returncode == 1 and not linked.stdout and 'symlinked module rejected' in linked.stderr, linked


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'std'):
        parser.add_argument(f'--{flag}', type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-doc-spelling-') as temp:
        check(args.qq, args.std, Path(temp))
        sdk_guide_roundtrip(args.qq, Path(temp))
    print('SDK spelling recovery checks passed')
