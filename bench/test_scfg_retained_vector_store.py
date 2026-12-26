#!/usr/bin/env python3
"""Check retained vector contents without treating them as destination aliases."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_cutover import ROOT, check_report, function_coverage


SOURCE = """import std/str
import std/vec

retain(first,second str,out *vec.Vec<str>) uses alloc:
 out.push(first)
 out.push(second)

maybe(p const *str.Buf,t bool) ?str:
 if t: return p.as_str()
 none

check(t bool) byte uses alloc:
 a=str.buf_from("first")
 b=str.buf_from("second")
 out=vec.new<str>()
 value=maybe(&a,t) ?? "other"
 retain(value,b.as_str(),&out)
 {owner}.push("x")
 {read}
"""
CASES = (
    ("unrelated", "b", "a.as_str()[0]", ()),
    ("retained_second", "b", "out[1][0]", ("E130",)),
    ("retained_conditional", "a", "out[0][0]", ("E130",)),
)


def check(binary, path, expected):
    run = subprocess.run(
        [str(binary), "check", "--no-cache", "--json", "--safety-cfg-cutover", str(path)],
        cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
        capture_output=True, text=True, timeout=30,
    )
    data = json.loads(run.stdout)
    rows = check_report(data, run.returncode, require_solver_work=True)
    marker = data["safety_cfg_cutover"]
    assert marker["frontend_ok"] and function_coverage(marker, path, ROOT)[path][2] == 3, marker
    last = len(SOURCE.splitlines())
    found = [(Path(row["file"]).resolve(), row["code"], row["line"], row["col"]) for row in rows]
    assert found == [(path, code, last, 2) for code in expected], (binary, path, found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    pair = args.stage0.resolve(), args.selfhost.resolve()
    if pair[0].samefile(pair[1]):
        parser.error("Stage 0 and Selfhost need distinct binaries")
    with tempfile.TemporaryDirectory(prefix="scfg_retained_vector_") as tmp:
        for name, owner, read, expected in CASES:
            path = (Path(tmp) / f"{name}.qq").resolve()
            path.write_text(SOURCE.format(owner=owner, read=read), encoding="utf-8")
            for binary in pair:
                check(binary, path, expected)
    print(f"PASS {len(CASES)} paired retained-vector store cases")


if __name__ == "__main__":
    main()
