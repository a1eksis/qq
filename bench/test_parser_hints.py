#!/usr/bin/env python3
"""Exercise tuple-condition and qualified error-alias diagnostics in both compilers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

TUPLE = """_pair() (int,int):
 (1,2)
main() int:
 if a, b = _pair():
  return a + b
 0
"""

ERR_MOD = """type FeedErr = bad_feed
type FeedTyped = payload(uint)
type _Hidden = hidden_err
helper() int!FeedErr:
 fail bad_feed
"""

ALIASES = """import err_mod as feed
type Via = feed.FeedErr
type Combined = Via | local_err
from_upstream() int!feed.FeedErr:
 feed.helper()?
from_chain() int!Combined:
 feed.helper()?
local_only() int!Combined - feed.FeedErr:
 fail local_err
excluded() int!Combined - feed.FeedErr:
 feed.helper()?
"""


def run(exe: Path, source: Path) -> tuple[int, dict]:
    result = subprocess.run(
        [str(exe), "check", "--json", str(source)],
        cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    assert result.stdout, (exe, result.stderr)
    return result.returncode, json.loads(result.stdout)


def diagnostic_signature(row: dict) -> list[tuple]:
    return [(e["code"], e["line"], e["col"], e["msg"]) for e in row.get("errors", [])]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-parser-hints-") as raw:
        root = Path(raw)
        tuple_src = root / "tuple.qq"
        tuple_src.write_text(TUPLE, encoding="utf-8")
        (root / "err_mod.qq").write_text(ERR_MOD, encoding="utf-8")
        alias_src = root / "main.qq"
        alias_src.write_text(ALIASES, encoding="utf-8")
        compilers = (args.qqc.resolve(), args.qq.resolve())
        for exe in compilers:
            rc, row = run(exe, tuple_src)
            errors = row.get("errors", [])
            assert rc != 0 and not row.get("ok", True), (exe, row)
            assert [e.get("code") for e in errors].count("E010") == 1, (exe, row)
            assert all(e.get("code") != "E012" for e in errors), (exe, row)
            assert "Use `if pair = value: a, b = pair`" in errors[0].get("msg", ""), (exe, row)
            alias_src.write_text(ALIASES, encoding="utf-8")
            rc, row = run(exe, alias_src)
            assert rc != 0 and diagnostic_signature(row)[0][0] == "E104", (exe, row)
        bad_aliases = (
            ("type Via = feed.NoSuch\n", "E108"),
            ("type Via = feed.NoSuch | feed.NoSuch\n", "E108"),
            ("bad() int!feed.NoSuch - feed.NoSuch:\n 0\n", "E108"),
            ("type Via = feed._Hidden\n", "E113"),
            ("bad() int!feed.NoSuch:\n 0\n", "E108"),
            ("bad() int!feed._Hidden:\n 0\n", "E113"),
            ("bad() int!other.FeedErr:\n 0\n", "E108"),
            ("bad() int!feed.FeedErr(uint):\n 0\n", "E010"),
            ("bad() int!local_err - feed.FeedErr(uint):\n fail local_err\n", "E010"),
            ("bad() int!local_err - feed.NoSuch:\n fail local_err\n", "E108"),
        )
        for body, code in bad_aliases:
            paired = []
            alias_src.write_text("import err_mod as feed\n" + body, encoding="utf-8")
            for exe in compilers:
                rc, row = run(exe, alias_src)
                diag = diagnostic_signature(row)
                assert rc != 0 and len(diag) == 1 and diag[0][0] == code, (exe, body, row)
                paired.append(diag)
            assert paired[0] == paired[1], (body, paired)
        generic_bodies = (
            "bad<T>(x T) int!feed.NoSuch|feed.NoSuch: 0\nmain():\n _=bad(1)\n _=bad(true)\n",
            "struct Box: value int\nBox.bad<T>(x T) int!feed.NoSuch: 0\nmain():\n b=Box{value=0}\n _=b.bad(1)\n _=b.bad(true)\n",
        )
        for body in generic_bodies:
            alias_src.write_text("import err_mod as feed\n" + body, encoding="utf-8")
            paired = []
            for exe in compilers:
                rc, row = run(exe, alias_src)
                diag = diagnostic_signature(row)
                assert rc != 0 and len(diag) == 1 and diag[0][0] == "E108", (exe, body, row)
                paired.append(diag)
            assert paired[0] == paired[1], (body, paired)
        alias_src.write_text("import err_mod as feed\ntype A = feed.NoA | B\ntype B = feed.NoB | A\n", encoding="utf-8")
        expected_codes = ["E108", "E117", "E108", "E117"]
        paired = []
        for exe in compilers:
            rc, row = run(exe, alias_src)
            diag = diagnostic_signature(row)
            assert rc != 0 and [e[0] for e in diag] == expected_codes, (exe, row)
            assert "NoA" in diag[0][3] and "NoB" in diag[2][3], (exe, row)
            assert diag[0][1] < diag[2][1], (exe, row)
            paired.append(diag)
        assert paired[0] == paired[1], paired
        alias_src.write_text("bad() int!ghost.Missing:\n 0\n", encoding="utf-8")
        paired = []
        for exe in compilers:
            rc, row = run(exe, alias_src)
            diag = diagnostic_signature(row)
            assert rc != 0 and diag and diag[0][0] == "E108", (exe, row)
            paired.append(diag)
        assert paired[0] == paired[1], paired
        alias_src.write_text("import err_mod as feed\ntyped() uint!feed.FeedTyped:\n fail payload(7)\n", encoding="utf-8")
        for exe in compilers:
            rc, row = run(exe, alias_src)
            assert rc == 0 and row.get("ok", False), (exe, row)
        (root / "left.qq").write_text("type Shared = left_err\n", encoding="utf-8")
        (root / "right.qq").write_text("type Shared = right_err\n", encoding="utf-8")
        alias_src.write_text("import left.*\nimport right.*\ntype Via = Shared\nbad() int!Shared:\n 0\n", encoding="utf-8")
        paired = []
        for exe in compilers:
            rc, row = run(exe, alias_src)
            diag = diagnostic_signature(row)
            assert rc != 0 and diag and diag[0][0] == "E118", (exe, row)
            paired.append(diag)
        assert paired[0] == paired[1], paired
    print("PASS tuple-condition and qualified error-alias diagnostics")


if __name__ == "__main__":
    main()
