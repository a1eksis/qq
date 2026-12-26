#!/usr/bin/env python3
"""Check which written operand carries a reference into a global."""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MESSAGE = "call may store a reference to local data in a global (copy the referenced data or borrow global data)"
NOTE = "reference to local data comes from here"
RECORD = "struct Record: n uint, view ?*uint\nRecord.bind(): view=&n\n"
LOCAL = "f() uses state:\n r=Record{n=1 view=none}\n r.bind()\n"
SINGLE = RECORD + "mut saved ?*uint\nretain(r Record, pad uint=0) uses state { saved=r.view; _=pad }\n" + LOCAL
DOUBLE = (RECORD + "mut saved ?*uint\nmut other ?*uint\n"
          "retain(a,b Record) uses state { saved=a.view; other=b.view }\nf() uses state:\n"
          " a=Record{n=1 view=none}\n a.bind()\n b=Record{n=2 view=none}\n b.bind()\n")
MEMBER = (RECORD + "struct Box: r Record\nmut saved ?*uint\n"
          "retain(r Record) uses state { saved=r.view }\nf() uses state:\n"
          " b=Box{r=Record{n=1 view=none}}\n b.r.bind()\n retain(b.r)\n")
COPY = (RECORD + "mut saved uint=0\nretain(r Record) uses state:\n"
        " if v=r.view: saved=*v\n" + LOCAL)


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    primary: tuple[int, int] | None = None
    origin: tuple[int, int] | None = None


def many_parameters(count):
    pads = ",".join(f"p{i}" for i in range(count - 1))
    values = ",".join("0" for _ in range(count - 1))
    return (RECORD + f"mut saved ?*uint\nretain(r Record,{pads} uint) uses state {{ saved=r.view }}\n"
            + LOCAL + f" retain(r,{values})\n")


CASES = (
    Case("named_argument", SINGLE + " retain(pad=0, r=r)\n", (8, 2), (8, 18)),
    Case("positional_default", SINGLE + " retain(\n  r)\n", (8, 2), (9, 3)),
    Case("member_operand", MEMBER, (9, 2), (9, 9)),
    Case("last_known_slot", many_parameters(63), (8, 2), (8, 9)),
    Case("overflow_slot", many_parameters(64), (8, 2)),
    Case("two_possible_sources", DOUBLE + " retain(a,b)\n", (11, 2)),
    Case("copy_referenced_value", COPY + " retain(r)\n"),
)


def check(driver, directory, case):
    filename = "main.qq"
    (directory / filename).write_text(case.source, encoding="utf-8")

    def run(*flags):
        return subprocess.run([driver, "check", "--no-cache", *flags, filename], cwd=directory, text=True,
                              env={"QQ_STD": str(ROOT / "std")}, capture_output=True, timeout=30)

    result = run("--json")
    report = json.loads(result.stdout)
    want_error = case.primary is not None
    errors = report.get("errors", [])
    assert result.returncode == len(errors) == int(want_error), (driver.name, case.name, report, result.stderr)
    assert report["ok"] == (not want_error), (driver.name, case.name, report)
    if not want_error:
        return
    row, = errors
    row.pop("level", None)
    expected = {"code": "E122", "file": filename, "line": case.primary[0], "col": case.primary[1], "msg": MESSAGE}
    if case.origin:
        expected["origin"] = {"file": filename, "line": case.origin[0], "col": case.origin[1],
                              "reason": NOTE, "chain": []}
    assert row == expected, (driver.name, case.name, row, expected)
    plain = run()
    text = plain.stdout + plain.stderr
    assert plain.returncode == 1 and f"{filename}:{case.primary[0]}:{case.primary[1]}:" in text, text
    if case.origin:
        assert f"{filename}:{case.origin[0]}:{case.origin[1]}: note: {NOTE}" in text, text
    else:
        assert NOTE not in text, text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-e122-aggregate-", dir=Path.cwd()) as temp:
        folder = Path(temp)
        for driver in (args.qqc.resolve(), args.qq.resolve()):
            for case in CASES:
                check(driver, folder, case)
    print(f"PASS {len(CASES)} E122 aggregate location and repair cases in both compilers")


if __name__ == "__main__":
    main()
