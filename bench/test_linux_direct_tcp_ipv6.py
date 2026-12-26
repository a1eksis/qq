#!/usr/bin/env python3
"""Exercise raw outbound TCP on the three Linux direct targets."""

import argparse
from pathlib import Path
import platform
import select
import shutil
import socket
import sys
import tempfile

from test_tcp_connect import MODES, ROOT, bind_loopback, exchange, ipv6_available, run

TARGETS = {
    "x86_64-linux": ("x86_64", "qemu-x86_64"),
    "aarch64-linux": ("aarch64", "qemu-aarch64"),
    "riscv64-linux": ("riscv64", "qemu-riscv64"),
}

CLIENT = """import std/str
dial(h str,p uint,mode str) int uses net:
{dial}
main() int uses io mem net:
 p=str.parse_u64(arg(2)) !badint: return 41
 fd=dial(arg(1),p,arg(3))
 if fd<0: return 42
 b byte[1]=['Q']
 if write_fd(fd,&b[0],1)!=1: return 43
 if read_fd(fd,&b[0],1)!=1: return 44
 port=tcp_local_port(fd)
 _=close_fd(fd)
 if b[0]!='R'||port<=0: return 45
 print_u(port as uint)
 0
"""

PLAIN = """ if mode=="first": return tcp_connect(h,p,true)
 return tcp_connect(h,p)"""
TIMED = """ ms=if mode=="negative": -1 elif mode=="overflow": 0x80000000 else: 1000
 return tcp_connect(h,p,mode=="timed-first",ms)"""
MIXED = """ if mode=="first": return tcp_connect(h,p,true)
 if mode=="blocking": return tcp_connect(h,p)
""" + TIMED


def build(qq, target, flags, path, dial):
    source = path.with_suffix(".qq")
    source.write_text(CLIENT.format(dial=dial), encoding="utf-8")
    run([qq, "build", "-t", target, *flags, "--verify-output", "-o", path, source])


def check(target, prefix, qq, flags, directory, have_ipv6):
    families = [(socket.AF_INET, "127.0.0.1")]
    if have_ipv6:
        families.append((socket.AF_INET6, "::1"))
    variants = (
        ("plain", PLAIN, ("blocking", "first")),
        ("timed", TIMED, ("timed", "timed-first")),
        ("mixed", MIXED, MODES),
    )
    for form, dial, modes in variants:
        path = directory / f"{target}-{form}"
        build(qq, target, flags, path, dial)
        command = [*prefix, path]
        for family, host in families:
            for mode in modes:
                with bind_loopback(family, listen=True) as listener:
                    exchange(command, listener, host, mode)
            with bind_loopback(family) as refused:
                result = run([*command, host, str(refused.getsockname()[1]), modes[-1]], check=False)
                assert (result.returncode, result.stdout, result.stderr) == (42, b"", b""), result
        if form != "mixed":
            continue
        alternatives = [(socket.AF_INET, "LoCaLhOsT")]
        if have_ipv6:
            alternatives.extend((
                (socket.AF_INET6, "0000:0000:0000:0000:0000:0000:0000:0001"),
                (socket.AF_INET, "::ffff:127.0.0.1"),
                (socket.AF_INET, "0:0::FFFF:127.0.0.1"),
            ))
        for family, host in alternatives:
            with bind_loopback(family, listen=True) as listener:
                exchange(command, listener, host, "timed")
        invalid = ("", "127.0.00.1", "999.0.0.1", ":::", "::1:", "::1%lo",
                   "0:0:0:0:0:0:0::1", "::ffff:127.00.0.1")
        for family, host in families:
            with bind_loopback(family, listen=True) as listener:
                port = str(listener.getsockname()[1])
                rejected = [(s, "timed") for s in invalid] + [(host, "negative"), (host, "overflow")]
                for address, mode in rejected:
                    result = run([*command, address, port, mode], check=False)
                    assert (result.returncode, result.stdout, result.stderr) == (42, b"", b""), result
                    assert not select.select([listener], [], [], 0)[0], (target, address, mode)
    print(f"PASS {target} raw TCP loopback, refusal and literal controls", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--target", action="append", choices=TARGETS)
    parser.add_argument("--require-ipv6", action="store_true")
    parser.add_argument("--profile", choices=("dev", "release", "debug"), default="release")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("this test requires Linux")
    have_ipv6 = ipv6_available()
    if args.require_ipv6 and not have_ipv6:
        parser.error("IPv6 loopback is required")
    flags = {"dev": [], "release": ["--release"], "debug": ["--release", "-g"]}[args.profile]
    with tempfile.TemporaryDirectory(prefix="qq_direct_tcp_ipv6_") as temporary:
        for target in dict.fromkeys(args.target or TARGETS):
            architecture, emulator = TARGETS[target]
            prefix = []
            if architecture != platform.machine().lower():
                executable = shutil.which(emulator)
                if executable is None:
                    if args.target:
                        parser.error(f"{target} requires {emulator}")
                    print(f"SKIP {target} because {emulator} is unavailable")
                    continue
                prefix = [executable]
            check(target, prefix, args.qq.resolve(), flags, Path(temporary), have_ipv6)


if __name__ == "__main__":
    main()
