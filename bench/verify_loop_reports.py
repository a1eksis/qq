#!/usr/bin/env python3
"""Check that loop verification reports agree about retained checks."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import tempfile

from torture_output import run_cmd

ROOT = Path(__file__).resolve().parents[1]

LOOP_SOURCES = {
    "nested_unproved_inv_div_zero": """main() uint uses io:
 n = args_len() + 1
 i=1
 k=0
 sum=0
 while k < n inv i > 0:
  j=n - 1
  while j < n inv j > 0:
   if j + 1 == n: i=0
   sum += 10 / i
   j += 1
  k += 1
 sum
""",
    "range_continue_unproved_inv_oob": """main() uint uses io:
 arr uint[4] = [10, 20, 30, 40]
 s = arr[..]
 sum = 0
 n = args_len() + 8
 for i..n inv i < s.len:
  if i < s.len: continue
  sum += s[i]
 sum
""",
    "range_break_unproved_inv": """main() int uses io:
 arr uint[4] = [10, 20, 30, 40]
 s = arr[..]
 sum = 0
 n = args_len() + 8
 for i..n inv i < s.len:
  if i == 2: break
  sum += s[i]
 sum as int
""",
    "range_call_mutates_inv_divisor": """zero(p *uint) bool:
 *p = 0
 true
main() uint uses io:
 d = 1
 sum = 0
 n = args_len() + 2
 for i..n inv d > 0:
  if i == 0: continue
  _ = zero(&d)
  sum += 10 / d
 sum
""",
    "iteration_element_bounds": """main() uint:
 src byte[3] = [1, 0, 255]
 full uint[256]
 short uint[255]
 for value in src:
  full[value]++
  short[value]++
 full[255]
""",
}

EXPECTED = {
    "nested_unproved_inv_div_zero": ((10, "div", "unknown"), (8, "inv", "unknown"), (6, "inv", "unknown")),
    "range_continue_unproved_inv_oob": ((8, "bounds", "unknown"), (6, "inv", "unknown")),
    "range_break_unproved_inv": ((8, "bounds", "unknown"), (6, "inv", "unknown")),
    "range_call_mutates_inv_divisor": ((11, "div", "unknown"), (8, "inv", "unknown")),
    "iteration_element_bounds": ((6, "bounds", "proved"), (7, "bounds", "unknown"), (8, "bounds", "proved")),
}


def check_loop_reports(qq: str, directory: Path) -> None:
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")

    def run(path, *args):
        rc, out, err, expired = run_cmd([qq, *args, str(path)], 20, directory, settings)
        if rc or err or expired:
            raise ValueError(f"{path.name} {args} exit {rc}, timed out={expired}\n{out}{err}")
        return out

    for name, source in LOOP_SOURCES.items():
        path = directory / f"adv_{name}.qq"
        path.write_text(source, encoding="utf-8")
        expected = Counter(EXPECTED[name])
        counts = Counter(status for _, _, status in EXPECTED[name])
        counts["elidable"] = counts["proved"]
        report = json.loads(run(path, "verify", "--json", "--no-tests"))
        rows = report["obligations"]
        seen = Counter((o["line"], o["kind"], o["status"]) for o in rows)
        keys = ("proved", "disproved", "unknown", "assumed", "elidable")
        if seen != expected or any(o["fn"] != "main" for o in rows) or any(report[k] != counts[k] for k in keys):
            raise ValueError(f"{name} unexpected verification obligations {report}")
        text_rows = Counter(
            f"[{o['status']}] {o['file']}:{o['line']} {o['fn']} {o['kind']}"
            + (f": {o['detail']}" if "detail" in o else "") for o in rows
        )
        summary = (f"verify: {counts['proved']} proved, {counts['disproved']} disproved, "
                   f"{counts['unknown']} unknown, {counts['assumed']} assumed "
                   f"({counts['elidable']} elidable) cert={report['cert'][:12]}")
        text = run(path, "verify", "--no-tests").splitlines()
        if Counter(text[:-1]) != text_rows or text[-1:] != [summary]:
            raise ValueError(f"{name} text and JSON verification reports disagree {text}")
        safety = json.loads(run(path, "safety", "--json"))
        if (safety["ok"] is not True or safety["unresolved_obligations"] != counts["unknown"]
                or any(safety[k] != counts[k] for k in ("proved", "disproved", "assumed"))):
            raise ValueError(f"{name} safety and verification reports disagree {safety}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_verify_loops_") as td:
        check_loop_reports(str(args.qq.resolve()), Path(td))
    print(f"PASS {len(LOOP_SOURCES)} loop verification reports")


if __name__ == "__main__":
    main()
