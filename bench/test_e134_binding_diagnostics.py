#!/usr/bin/env python3
"""Check E134 on the expression that constructs a shared value."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
ZONE = """import std/owned_map
import std/par
struct Zone: idx owned_map.OwnedStrMap<uint>
"""
MAIN = "main() int uses alloc sync:\n"
SHARED = "par.shared(Zone{idx=owned_map.new<uint>()})"
SYNC_ERROR = "'OwnedStrMap<uint>' does not support shared reads (requires Sync)"
LOCK_HINT = " (use par.shared_lock and read via .with)"
CASES = {
    "bindings": (MAIN + f" a={SHARED}\n use b={SHARED}\n _=a.as_ref().idx.len()+b.as_ref().idx.len()\n 0\n",
                 [(5, 4), (6, 8)], SYNC_ERROR + LOCK_HINT),
    "typed_optional": (MAIN + f" s ?par.Shared<Zone> = {SHARED}\n _=s\n 0\n", [(5, 24)], SYNC_ERROR + LOCK_HINT),
    "record": ("struct Box: s par.Shared<Zone>\n"
               "read(s par.Shared<Zone>) uint uses alloc sync:\n"
               " use b=Box{s=s}\n b.s.as_ref().idx.len()\n",
               [(5, 1), (6, 8)], SYNC_ERROR),
    "non_send": ("struct Borrowed: p *uint\n" + MAIN + " n=1\n s=par.shared(Borrowed{p=&n})\n _=s\n 0\n",
                 [(7, 4)], "'Shared<Borrowed>' requires a Send element type"),
    "stateful_drop": ("mut count uint=0\nstruct Stateful: n uint\nStateful.close() uses state: count+=n\n"
                      "main() int uses alloc state sync:\n s=par.shared(Stateful{n=1})\n _=s\n 0\n",
                      [(8, 4)], "'Stateful' does not support shared reads (requires Sync)"),
}
LOCKED = """main() int uses alloc sync panic:
 s=par.shared_lock(Zone{idx=owned_map.new<uint>()})
 assert(s.with<uint>(|z| z.idx.len())==0)
 0
"""


def run(stage0: Path, selfhost: Path) -> None:
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-e134-") as tmp:
        for name, (src, sites, message) in CASES.items():
            file = Path(tmp) / (name + ".qq")
            file.write_text(ZONE + src, encoding="utf-8")
            for cli in (stage0, selfhost):
                cp = subprocess.run([cli, "check", "--json", "--no-cache", file.name], cwd=tmp, env=env,
                                    capture_output=True, text=True, timeout=15)
                report = json.loads(cp.stdout)
                rows = [(e["code"], e["file"], e["line"], e["col"], e["msg"]) for e in report["errors"]]
                expected = [("E134", file.name, line, col, message) for line, col in sites]
                assert cp.returncode == 1 and report["ok"] is False and rows == expected, (cli, report, expected)
                plain = subprocess.run([str(cli), "check", file.name], cwd=tmp, env=env,
                                       capture_output=True, text=True, timeout=15)
                headlines = [line for line in plain.stderr.splitlines() if ": error[" in line]
                expected_plain = [f"{file.name}:{line}:{col}: error[E134]: {message}" for line, col in sites]
                assert plain.returncode == 1 and headlines == expected_plain, (cli, plain.stderr, expected_plain)
        file = Path(tmp) / "locked.qq"
        file.write_text(ZONE + LOCKED, encoding="utf-8")
        for cli, flags in ((stage0, []), (selfhost, ["--strict-borrows"])):
            cp = subprocess.run([cli, "run", "-t", "interp", *flags, file.name], cwd=tmp, env=env,
                                capture_output=True, text=True, timeout=15)
            assert cp.returncode == 0, (cli, cp.stdout, cp.stderr)
    print(f"PASS {len(CASES)} E134 diagnostic cases and the locked repair in both compilers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    run(args.stage0.resolve(), args.selfhost.resolve())
