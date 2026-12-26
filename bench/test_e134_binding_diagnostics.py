#!/usr/bin/env python3
"""Check E134 call sites, shared-read reasons and repairs."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
ZONE = """import std/cell
import std/owned_map
import std/par
struct Zone: idx owned_map.OwnedStrMap<uint>
"""
MAIN = "main() int uses alloc sync:\n"
SHARED = "par.shared(Zone{idx=owned_map.new<uint>()})"
LOCK_HINT = " (use par.shared_lock and read via .with)"


def sync_error(ty, field="", close=False):
    path = f" in field '{field}'" if field else ""
    reason = " defines close() and" if close else ""
    return f"'{ty}'{path}{reason} does not support shared reads (requires Sync)"


MAP_ERROR = sync_error("OwnedStrMap<uint>", "idx")
CELL_ERROR = sync_error("Cell<uint>")
INNER_ERROR = sync_error("Cell<uint>", "inner")
BOX = "struct Box: inner par.Shared<cell.Cell<uint>>\n"
SHARE_BOX = " use b=par.shared(Box{inner=s})\n _=b.strong_count()\n"
CASES = {
    "bindings": (MAIN + f" a={SHARED}\n use b={SHARED}\n _=a.as_ref().idx.len()+b.as_ref().idx.len()\n 0\n",
                 [(6, 4, MAP_ERROR + LOCK_HINT), (7, 8, MAP_ERROR + LOCK_HINT)]),
    "typed_optional": (MAIN + f" s ?par.Shared<Zone> = {SHARED}\n _=s\n 0\n", [(6, 24, MAP_ERROR + LOCK_HINT)]),
    "record": ("struct Box: s par.Shared<Zone>\n"
               "read(s par.Shared<Zone>) uint uses alloc sync:\n"
               " use b=Box{s=s}\n b.s.as_ref().idx.len()\n",
               [(6, 1, MAP_ERROR), (7, 8, sync_error("OwnedStrMap<uint>", "s.idx"))]),
    "non_send": ("struct Borrowed: p *uint\n" + MAIN + " n=1\n s=par.shared(Borrowed{p=&n})\n _=s\n 0\n",
                 [(8, 4, "'Shared<Borrowed>' requires a Send element type")]),
    "stateful_drop": ("mut count uint=0\nstruct Stateful: n uint\nStateful.close() uses state: count+=n\n"
                      "main() int uses alloc state sync:\n s=par.shared(Stateful{n=1})\n _=s\n 0\n",
                      [(9, 4, sync_error("Stateful", close=True))]),
    "declared_close": ("struct Job: n uint\nJob.close(): _=self.n\nstruct Box: task Job\n" + MAIN
                       + " a=par.shared(Job{n=1})\n b=par.shared(Box{task=Job{n=1}})\n _=a\n _=b\n 0\n",
                       [(9, 4, sync_error("Job", close=True) + LOCK_HINT),
                        (10, 4, sync_error("Job", "task", close=True) + LOCK_HINT)]),
    "optional_field": ("struct Box<T>: options ?T\n" + MAIN
                       + " s=par.shared(Box<Zone>{options=Zone{idx=owned_map.new<uint>()}})\n _=s\n 0\n",
                       [(7, 4, sync_error("OwnedStrMap<uint>", "options.idx") + LOCK_HINT)]),
    "vector_field": ("struct Box: rows Vec<Zone>\n" + MAIN
                     + " s=par.shared(Box{rows=vec.new<Zone>()})\n _=s\n 0\n",
                     [(7, 4, sync_error("OwnedStrMap<uint>", "rows.idx") + LOCK_HINT)]),
    "tuple_field": (MAIN + " s=par.shared((1, Zone{idx=owned_map.new<uint>()}))\n _=s\n 0\n",
                    [(6, 4, sync_error("OwnedStrMap<uint>") + LOCK_HINT)]),
    "cell_field": ("struct Options: counter cell.Cell<uint>\nstruct Box: options Options\n" + MAIN
                   + " s=par.shared(Box{options=Options{counter=cell.new<uint>(0)}})\n _=s\n 0\n",
                   [(8, 4, sync_error("Cell<uint>", "options.counter") + LOCK_HINT)]),
    "mixed_lock": ("struct Box:\n locked par.SharedLock<Zone>\n active Zone\n" + MAIN
                   + " s=par.shared(Box{locked=par.shared_lock(Zone{idx=owned_map.new<uint>()}) active=Zone{idx=owned_map.new<uint>()}})\n _=s\n 0\n",
                   [(9, 4, sync_error("OwnedStrMap<uint>", "active.idx") + LOCK_HINT)]),
    "nested_share_cleanup": (BOX + "read(s par.Shared<cell.Cell<uint>>) uses alloc sync:\n" + SHARE_BOX,
                             [(6, 1, CELL_ERROR), (7, 8, INNER_ERROR), (7, 19, INNER_ERROR), (7, 2, INNER_ERROR)]),
    "sdk_only_cleanup": (BOX + "read(s par.Shared<cell.Cell<uint>>) uses alloc sync mem:\n" + SHARE_BOX,
                         [(7, 2, INNER_ERROR)]),
    "vector_operations": (BOX + "read(s par.Shared<cell.Cell<uint>>) uses alloc sync:\n"
                          " use b=vec.new<Box>()\n b.push(Box{inner=s})\n",
                          [(6, 1, CELL_ERROR), (7, 8, INNER_ERROR), (8, 9, INNER_ERROR),
                           (7, 2, INNER_ERROR), (8, 2, INNER_ERROR)]),
    "explicit_cleanup": (BOX + "read(s par.Shared<cell.Cell<uint>>) uses alloc sync mem:\n"
                         " b=par.shared(Box{inner=s})\n b.close()\n",
                         [(8, 2, INNER_ERROR)]),
    "independent_cleanup": (BOX + BOX.replace("Box", "Other")
                            + "source(s par.Shared<cell.Cell<uint>>) uses alloc sync:\n" + SHARE_BOX
                            + "cleanup(s par.Shared<cell.Cell<uint>>) uses alloc sync mem:\n"
                            + SHARE_BOX.replace("Box", "Other"),
                            [(7, 1, CELL_ERROR), (8, 8, INNER_ERROR), (8, 19, INNER_ERROR),
                             (8, 2, INNER_ERROR), (11, 2, INNER_ERROR)]),
}
LOCKED = {
    "locked_repair": """main() int uses alloc sync panic:
 s=par.shared_lock(Zone{idx=owned_map.new<uint>()})
 assert(s.with<uint>(|z| z.idx.len())==0)
 0
""",
    "nested_lock": """struct Box: wrapped par.SharedLock<Zone>
main() int uses alloc sync panic:
 s=par.shared(Box{wrapped=par.shared_lock(Zone{idx=owned_map.new<uint>()})})
 copy=s.as_ref().wrapped.clone()
 assert(copy.with<uint>(|z| z.idx.len())==0)
 0
""",
}


def run(stage0: Path, selfhost: Path) -> None:
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-e134-") as tmp:
        def check(cli, file, *flags):
            return subprocess.run([cli, "check", "--no-cache", *flags, file.name], cwd=tmp, env=env,
                                  capture_output=True, text=True, timeout=15)

        for name, (src, sites) in CASES.items():
            file = Path(tmp) / (name + ".qq")
            file.write_text(ZONE + src, encoding="utf-8")
            for cli in (stage0, selfhost):
                cp = check(cli, file, "--json")
                report = json.loads(cp.stdout)
                rows = [(e["code"], e["file"], e["line"], e["col"], e["msg"]) for e in report["errors"]]
                expected = [("E134", file.name, line, col, message) for line, col, message in sites]
                assert cp.returncode == 1 and report["ok"] is False and rows == expected, (cli, report, expected)
                plain = check(cli, file)
                headlines = [line for line in plain.stderr.splitlines() if ": error[" in line]
                expected_plain = [f"{file.name}:{line}:{col}: error[E134]: {message}" for line, col, message in sites]
                assert plain.returncode == 1 and headlines == expected_plain, (cli, plain.stderr, expected_plain)
                compact = check(cli, file, "--compact")
                if cli == selfhost and len(sites) > 1:
                    expected_compact = [file.name] + [f" {line}:{col} E134 {message}" for line, col, message in sites]
                else:
                    expected_compact = [f"{file.name}:{line}:{col} E134 {message}" for line, col, message in sites]
                assert compact.returncode == 1 and compact.stdout.splitlines() == expected_compact, (
                    cli, compact.stdout, expected_compact)
        # A plain local's implicit cleanup can lack a common instantiation site.
        file = Path(tmp) / "implicit_cleanup.qq"
        file.write_text(ZONE + BOX + "read(s par.Shared<cell.Cell<uint>>) uses alloc sync mem:\n"
                        + SHARE_BOX.replace(" use ", " "), encoding="utf-8")
        for cli in (stage0, selfhost):
            cp = check(cli, file, "--json")
            report = json.loads(cp.stdout)
            rows = [(e["code"], e["file"], e["msg"]) for e in report["errors"]]
            assert cp.returncode == 1 and rows == [("E134", "std/mem.qq", INNER_ERROR)] * 3, (cli, report)

        for name, src in LOCKED.items():
            file = Path(tmp) / (name + ".qq")
            file.write_text(ZONE + src, encoding="utf-8")
            for cli, flags in ((stage0, []), (selfhost, ["--strict-borrows"])):
                cp = subprocess.run([cli, "run", "-t", "interp", *flags, file.name], cwd=tmp, env=env,
                                    capture_output=True, text=True, timeout=15)
                assert cp.returncode == 0, (cli, cp.stdout, cp.stderr)
    print(f"PASS {len(CASES) + 1} E134 diagnostic cases and {len(LOCKED)} locked controls in both compilers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    run(args.stage0.resolve(), args.selfhost.resolve())
