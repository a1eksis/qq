#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify Win64 directory operations on CP932 filenames containing backslash bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''import std/fs
import std/io
import std/os
import std/str

probe(path, label, self_name str) int uses io alloc:
 entries = fs.list_dir(path) !io:
  io.println(f"{label} listing error")
  return 1
 seen = 0
 for i..entries.len():
  name = entries.name(i)
  kind = entries.kind(i)
  if name == "leaf.txt" && kind == fs.PK_FILE: seen |= 1
  elif name == "nested" && kind == fs.PK_DIR: seen |= 2
  elif name == self_name && kind == fs.PK_DIR: seen |= 4
  elif name == f"{self_name}.decoy" && kind == fs.PK_FILE: seen |= 8
 if entries.len() == 2 && seen == 3:
  io.println(f"{label} children leaf.txt:file nested:dir")
  return 0
 if entries.len() == 2 && seen == 12:
  io.println(f"{label} siblings self:dir decoy:file")
  return 1
 io.println(f"{label} unexpected entries={entries.len()} seen={seen}")
 1

suite(root, label str) int uses io alloc:
 trail_backslash = "\x83\x5c"
 trail_lead_value = "\x83\x83"
 first = f"{root}\\{trail_backslash}"
 second = f"{root}\\{trail_lead_value}"
 bare = probe(first, f"{label}-bare", trail_backslash)
 separated = probe(f"{first}\\", f"{label}-real-separator", trail_backslash)
 after_pair = probe(f"{second}\\", f"{label}-separator-after-pair", trail_lead_value)
 bare + separated + after_pair

mkdir_cases(root str, extended bool) int uses io alloc:
 for suffix in ["terminal\\\x83\x5c", "trailing\\\x95\x5c\\", "parent\\\x83\x5c\\child", "interior\\\x83\x5cword\\child", "pair\\\x83\x83\\child"]:
  dst = f"{root}\\{suffix}"
  fs.mkdir_all(dst.as_str()) !io: return 1
 parent = f"{root}\\parent\\\x83\x5c"
 if !extended:
  leaf = f"{parent.as_str()}\\direct"
  fs.make_dir(leaf.as_str()) !io: return 2
 entries = fs.walk_dir(parent.as_str()) !io: return 3
 sep = if extended: "\\" else: "/"
 if entries.len() != (if extended: 1 else: 2) || entries.name(0) != f"{parent.as_str()}{sep}child": return 4
 if !extended && entries.name(1) != f"{parent.as_str()}{sep}direct": return 4
 remove = f"{root}\\removed\\\x83\x5c"
 fs.remove_all(remove.as_str()) !io: return 5
 return 0

main() int uses io alloc:
 plain = suite("tree", "ordinary")
 cwd = os.cwd() !io: return 3
 extended = str.buf_from("\\\\?\\")
 for byte in cwd.as_str(): extended.push_byte(if byte == '/': '\\' else: byte)
 base = extended.len
 extended.push("\\tree")
 long = suite(extended.as_str(), "extended")
 if plain + long != 0: return 2
 extended.truncate(base)
 extended.push("\\mkdir-extended")
 plain_mkdir = mkdir_cases("mkdir-ordinary", false)
 extended_mkdir = mkdir_cases(extended.as_str(), true)
 if plain_mkdir + extended_mkdir != 0:
  io.println(f"directory operations ordinary={plain_mkdir} extended={extended_mkdir}")
  return 4
 0
'''


def windows_runner(root, wine):
    if os.name == 'nt':
        import ctypes
        api = ctypes.windll.kernel32
        code_page = api.GetACP() if api.AreFileApisANSI() else api.GetOEMCP()
        if code_page != 932:
            raise RuntimeError('This fixture requires Windows file code page 932')
        return [], None, None
    wine = wine or shutil.which('wine64') or '/usr/lib/wine/wine64'
    wine = Path(wine).resolve(strict=True)
    locales = root / 'locales'
    locales.mkdir()
    subprocess.run(['localedef', '--no-archive', '-i', 'ja_JP', '-f', 'UTF-8',
                    locales / 'ja_JP.UTF-8'], check=True, timeout=30)
    home = root / 'home'
    home.mkdir()
    settings = dict(os.environ, LANG='ja_JP.UTF-8', LC_ALL='ja_JP.UTF-8', LOCPATH=str(locales),
                    HOME=str(home), XDG_CONFIG_HOME=str(home / 'config'), XDG_DATA_HOME=str(home / 'data'),
                    XDG_CACHE_HOME=str(home / 'cache'), WINEPREFIX=str(root / 'wine'), WINEARCH='win64',
                    WINEDEBUG='-all', WINEDLLOVERRIDES='winemenubuilder.exe,mscoree,mshtml=')
    for key in ('DISPLAY', 'WAYLAND_DISPLAY'):
        settings.pop(key, None)
    subprocess.run([wine, 'cmd', '/c', 'exit'], cwd=root, env=settings,
                   capture_output=True, check=True, timeout=80)
    server = shutil.which('wineserver') or wine.with_name('wineserver64')
    return [wine], settings, server


def check(qq, sdk, root, wine):
    src = root / 'wildcard.qq'
    src.write_text(SOURCE, encoding='ascii')
    expected = [f'{scope}-{case} children leaf.txt:file nested:dir'.encode()
                for scope in ('ordinary', 'extended')
                for case in ('bare', 'real-separator', 'separator-after-pair')]
    runner, settings, server = windows_runner(root, wine)
    build_env = dict(os.environ, QQ_STD=str(sdk), QQ_NO_CACHE='1')
    cases = [('dev', ()), ('release', ('--release', '-O3'))]
    expected_dirs = {'terminal/ソ', 'trailing/表', 'parent/ソ/child', 'parent/ソ/direct',
                     'interior/ソword/child', 'pair/ャ/child', 'removed'}
    expected_dirs |= {parent.as_posix() for name in expected_dirs for parent in Path(name).parents if parent != Path('.')}
    failures = []
    try:
        for profile, flags in cases:
            case_dir = (root / 'wine' / 'drive_c' if runner else root) / f'run-{profile}'
            for raw in (b'\x83\x5c', b'\x83\x83'):
                name = raw.decode('cp932')
                directory = case_dir / 'tree' / name
                (directory / 'nested').mkdir(parents=True)
                (directory / 'leaf.txt').write_bytes(b'child')
                (directory.parent / f'{name}.decoy').write_bytes(b'sibling')
            for name in ('mkdir-ordinary', 'mkdir-extended'):
                (case_dir / name / 'interior').mkdir(parents=True)
                (case_dir / name / 'removed' / 'ソ' / 'child').mkdir(parents=True)
            exe, receipt = (root / f'{profile}{suffix}' for suffix in ('.exe', '.json'))
            subprocess.run([qq, 'build', '-t', 'x86_64-windows', *flags, '--verify-output',
                            '--receipt', receipt, '-o', exe, src], env=build_env, check=True, timeout=35)
            proof = json.loads(receipt.read_bytes())
            assert proof['target'] == 'x86_64-windows' and proof['backend_verified']
            assert hashlib.sha256(exe.read_bytes()).hexdigest() == proof['artifact_sha256']
            run = subprocess.run([*runner, exe], cwd=case_dir, env=settings,
                                 capture_output=True, timeout=40)
            if run.returncode or run.stderr or run.stdout.splitlines() != expected:
                failures.append(f'{profile} exit {run.returncode}\n{run.stdout!r}\n{run.stderr!r}')
            for name in ('mkdir-ordinary', 'mkdir-extended'):
                base = case_dir / name
                actual = {path.relative_to(base).as_posix() for path in base.rglob('*') if path.is_dir()}
                want = expected_dirs if name == 'mkdir-ordinary' else expected_dirs - {'parent/ソ/direct'}
                if actual != want:
                    failures.append(f'{profile} {name} missing {sorted(want - actual)} '
                                    f'extra {sorted(actual - want)}')
    finally:
        if server and Path(server).is_file():
            subprocess.run([server, '-k'], env=settings, capture_output=True, timeout=15)
    if failures:
        raise AssertionError('\n'.join(failures))
    print('PASS 12 CP932 listings and four exact directory trees on verified Win64')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qq', type=Path, default=ROOT / 'bin' / ('qq.exe' if os.name == 'nt' else 'qq'))
    parser.add_argument('--std', type=Path, default=ROOT / 'std')
    parser.add_argument('--wine', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='qq_cp932_list_') as tmp:
        check(args.qq.resolve(), args.std.resolve(), Path(tmp).resolve(), args.wine)
