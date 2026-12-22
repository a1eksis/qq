#!/usr/bin/env python3
"""Check successful help on stdout and usage errors on stderr."""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, env, *, seed=False):
    def run(*args, status=0):
        result = subprocess.run([str(qq), *args], env=env, capture_output=True, timeout=15)
        assert result.returncode == status, (args, result)
        if status == 0:
            assert result.stdout and not result.stderr, (args, result)
        else:
            assert result.stderr and not result.stdout, (args, result)
        return result

    top = run().stdout
    assert top.startswith(b"qq ")
    for args in [("-h",), ("--help",), ("help",)]:
        assert run(*args).stdout == top
    unknown = run("__unknown_command__", status=2)
    assert b"unknown" in unknown.stderr and top in unknown.stderr
    if seed:
        return
    commands = "build run test t d check c sigs s explain sym find std impact refs context x map m verify v ownership cost safety audit doc fmt init serve lsp update get add rm sync tidy list pkg-verify cache info".split()
    for cmd in commands:
        explicit = run("help", cmd).stdout
        for flag in ("-h", "--help"):
            assert run(cmd, flag).stdout == explicit, (cmd, flag)
    run("help", "help")
    run("help", "version")
    for args in [("help", "__unknown_command__"), ("__unknown_command__", "--help"),
                 ("check", "--unknown-flag"), ("sigs", "--unknown-flag"), ("build", "--target")]:
        run(*args, status=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        env = dict(os.environ, HOME=temporary, USERPROFILE=temporary, QQ_CACHE=str(Path(temporary) / "cache"), QQ_STD=str(ROOT / "std"))
        check(args.qq.resolve(), env)
        if args.stage0:
            check(args.stage0.resolve(), env, seed=True)
    print("help uses stdout on success and stderr for usage errors")
