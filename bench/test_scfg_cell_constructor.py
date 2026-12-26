#!/usr/bin/env python3
"""Keep a Cell constructor finding until the same instance is reported at a call."""
import argparse
from pathlib import Path
import tempfile

from cases import Case
from safety_cfg_cutover import GateError, ROOT, invoke, signature


def cases():
    yield "function_value", """target() fn(const *uint) cell.Cell<const *uint>: cell.new<const *uint>
main() int: 0
""", [], True
    yield "two_calls", """main() int:
 _ = cell.new<str>("first")
 _ = cell.new<str>("second")
 0
""", [(3, 6), (4, 6)], False
    yield "same_line_calls", """main() int:
 _ = cell.new<str>("first"); _ = cell.new<str>("second")
 0
""", [(3, 6), (3, 34)], False
    yield "local_binding", """main() int:
 c = cell.new<str>("first")
 _ = c
 0
""", [(3, 2), (3, 6)], False
    yield "global_binding", """mut Item=cell.new<str>("first")
main() int: 0
""", [(2, 1), (2, 10)], False
    yield "mixed_instances", """target() fn(const *uint) cell.Cell<const *uint>: cell.new<const *uint>
main() int:
 _ = cell.new<str>("checked call")
 0
""", [(4, 6)], True
    yield "trusted_call", """main() int uses mem:
 n uint=0
 trust { _ = cell.new<const *uint>(&n) }
 0
""", [], True
    yield "different_callee", """forward(v const *uint) cell.Cell<const *uint> uses mem: trust { cell.new<const *uint>(v) }
main() int uses mem:
 n uint=0
 _ = forward(&n)
 0
""", [(2, 1), (5, 6)], True
    yield "valid_element", """main() int:
 c = cell.new<uint>(42)
 (c.get() as int) - 42
""", [], False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    pair = args.stage0.resolve(), args.selfhost.resolve()
    if pair[0].samefile(pair[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")

    total = failures = 0
    with tempfile.TemporaryDirectory(prefix="scfg_cell_constructor_") as folder:
        source = Path(folder) / "main.qq"
        fallback = None
        for name, body, expected, keep_fallback in cases():
            total += 1
            text = "import std/cell\n" + body
            source.write_text(text, encoding="utf-8")
            case = Case(name, "cell", "check", "err:E134" if expected or keep_fallback else "pass", text)
            try:
                reports = [invoke(binary, case, case.src_rel, folder, ROOT, (), 60, require_solver_work=True)
                           for binary in pair]
                if signature(reports[0][0], folder) != signature(reports[1][0], folder):
                    raise GateError("compiler diagnostics differ")
                rows, marker, _ = reports[0]
                if not marker["frontend_ok"] or any(r["level"] != "error" or r["code"] != "E134" for r in rows):
                    raise GateError(f"unexpected diagnostics {rows}")
                local = sorted((r["line"], r["col"]) for r in rows if Path(r["file"]).name == source.name)
                outside = [r for r in rows if Path(r["file"]).name != source.name]
                if name == "function_value":
                    if not outside or any(r["file"] != "std/cell.qq" for r in outside):
                        raise GateError(f"missing constructor fallback {outside}")
                    fallback = signature(outside, folder)
                imported = signature(outside, folder)
                if local != expected or (imported != fallback if keep_fallback else bool(imported)):
                    raise GateError(f"expected local {expected} and fallback {keep_fallback}, got {local} and {outside}")
                print("PASS", name, local, [(r["line"], r["col"]) for r in outside])
            except GateError as error:
                print("FAIL", name, error)
                failures += 1
    print(f"Cell constructor findings passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
