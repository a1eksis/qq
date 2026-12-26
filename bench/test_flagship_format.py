#!/usr/bin/env python3
"""Check the tracked sources of production apps with build drivers."""
import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
APPS = Path('bench/apps')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin/qq')
    args = parser.parse_args()
    tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', APPS], cwd=ROOT, timeout=10)
    paths = [Path(os.fsdecode(path)) for path in tracked.split(b'\0') if path]
    apps = sorted(path.parent for path in paths
                  if path.name == 'build.py' and path.parent.parent == APPS)
    if not apps:
        raise SystemExit('No tracked app build drivers found')
    sources = []
    for app in apps:
        files = sorted(path for path in paths if path.suffix == '.qq' and path.is_relative_to(app))
        if not files:
            raise SystemExit(f'No tracked qq sources found in {app}')
        sources.extend(files)
    result = subprocess.run([args.qq.resolve(), 'fmt', '--check', *sources], cwd=ROOT, timeout=30)
    if result.returncode == 0:
        print(f'Checked formatting of {len(sources)} app sources')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
