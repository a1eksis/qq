#!/usr/bin/env python3
"""Check exit operand effects and guard continuation provenance."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


MUTATION = """import std/str
grow(b *str.Buf) uint uses alloc:
 b.push("more")
 1
stop(b *str.Buf,ok bool) uint!bad(uint) uses alloc:
 {exit}
read(ok bool) uint uses alloc:
 a=str.buf_from("a")
 b=str.buf_from("b")
 v={owner}.as_str()
 x=stop(&b,ok) !bad(value): value
 v.len+x
"""

BINDING = """import std/str
choose(a,b const *str.Buf,ok bool) {result}:
 p=a
 ok else {exit}
 p.as_str()
read(ok bool) uint uses alloc:
 a=str.buf_from("a")
 b=str.buf_from("b")
 v=choose(&a,&b,ok){catch}
 b.push("more")
 v.len
"""


def cases():
    for exit in ("fail bad(grow(b))", "ok else fail bad(grow(b))\n 0"):
        for owner in ("a", "b"):
            code = MUTATION.format(exit=exit, owner=owner)
            rejects = owner == "b"
            yield code, rejects, rejects
    code = BINDING.format(result="str", exit='return (if true { p=b; "" } else { "" })', catch="")
    yield code, True, False
    code = BINDING.format(result="str!bad(uint)", exit="fail bad(if true { p=b; 1 } else { 2 })", catch=' !bad: ""')
    yield code, False, False


def invoke(binary, source, mode):
    command = [str(binary), "check", "--no-cache", "--json"]
    if mode:
        command.append("--safety-cfg-cutover")
    command.append(str(source))
    done = subprocess.run(command, text=True, capture_output=True, timeout=30)
    report = json.loads(done.stdout)
    errors = [(row["code"], row["line"], row["col"]) for row in report.get("errors", [])]
    return done.returncode, report, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and Selfhost need distinct binaries")
    with tempfile.TemporaryDirectory(prefix="scfg_failure_payload_") as directory:
        folder = Path(directory)
        os.environ["QQ_STD"] = str(Path(__file__).resolve().parents[1] / "std")
        fixtures = list(cases())
        for index, (program, ordinary, cutover) in enumerate(fixtures):
            source = folder / f"case_{index}.qq"
            source.write_text(program, encoding="utf-8")
            for mode in ("ordinary", "cutover"):
                expected = cutover if mode == "cutover" else ordinary
                line = len(program.splitlines())
                reports = []
                for binary in binaries:
                    status, data, errors = invoke(binary, source, mode == "cutover")
                    assert status == int(expected), (binary, mode, data)
                    assert errors == ([("E130", line, 2)] if expected else []), (binary, mode, data)
                    if mode == "cutover":
                        gate = data["safety_cfg_cutover"]
                        assert gate["frontend_ok"] and gate["complete"] and gate["legacy_safety_runs"] == 0, gate
                        assert gate["fns_checked"] == gate["fns_eligible"] > 0, gate
                    reports.append((data["ok"], errors))
                assert reports[0] == reports[1], (mode, reports)
    print(f"PASS {len(fixtures)} exit operand cases in both compilers and both modes")


if __name__ == "__main__":
    main()
