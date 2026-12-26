#!/usr/bin/env python3
"""Check which storage backs a substring in both Safety CFG solvers."""
import argparse
from pathlib import Path
import tempfile

from cases import Case
from safety_cfg_cutover import GateError, ROOT, invoke


def cases():
    for name, params, uses, expr in (
        ("literal", "n uint", "", '"abc"'),
        ("argument", "n uint", " uses io", "arg(i)"),
        ("parameter_element", "n uint, args const []str", "", "args[i]"),
    ):
        yield name, [], f"""tail({params}) str{uses}:
 out=""
 for i..n:
  s={expr}
  out=s[1..]
 out
"""
    yield "projected_result", [], """struct Config: value str
config() Config uses io:
 s=arg(0)
 Config{value=s[1..]}
"""
    yield "rebound_descriptor", [], """tail(flag bool) str:
 s="abc"
 out=s[1..]
 if flag: s="def"
 out
"""
    yield "local_escape", [("E122", 1, 1)], """tail() str:
 data=[65 as byte,66 as byte,67 as byte]
 s=data[..] as str
 s[1..]
"""
    for write, expected in (("data[2]=68", [("E130", 7, 2)]), ("other[1]=90", [])):
        yield write, expected, f"""read() byte:
 data=[65 as byte,66 as byte,67 as byte]
 other=[88 as byte,89 as byte]
 s=data[..] as str
 tail=s[1..]
 {write}
 tail[1]
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    pair = [path.resolve() for path in (args.stage0, args.selfhost)]
    if pair[0].samefile(pair[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    total = failures = 0
    with tempfile.TemporaryDirectory(prefix="scfg_string_slices_") as folder:
        for name, expected, code in cases():
            total += 1
            case = Case(name, "temporal", "check", "pass", code)
            (Path(folder) / case.src_rel).write_text(code, encoding="utf-8")
            ok = True
            for binary in pair:
                try:
                    rows, marker, status = invoke(binary, case, case.src_rel, folder, ROOT, (), 60,
                                                  require_solver_work=True)
                    actual = sorted((r["code"], r["line"], r["col"]) for r in rows
                                    if r["level"] == "error" and r["file"] == case.src_rel)
                    if (not marker["frontend_ok"] or status != int(bool(expected))
                            or actual != expected or len(rows) != len(expected)):
                        raise GateError(f"expected {expected}, got {rows}")
                except GateError as error:
                    print("FAIL", name, binary, error)
                    ok = False
            failures += not ok
    print(f"String slices passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
