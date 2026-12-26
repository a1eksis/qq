#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check concise spelling recovery for exact SDK cards and guide selections."""

import argparse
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
struct Device: n uint
Device._hidden() uint: 5
''', encoding='utf-8')
    miss('doc', 'std/spelling.read_fily', sdk=sdk)
    miss('doc', 'std/spelling.label_secert', sdk=sdk)
    miss('doc', 'std/spelling.label_priavte', sdk=sdk)
    miss('doc', 'std/spelling.Device.hidden', sdk=sdk)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('qq', 'std'):
        parser.add_argument(f'--{flag}', type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq-doc-spelling-') as temp:
        check(args.qq, args.std, Path(temp))
    print('SDK spelling recovery checks passed')
