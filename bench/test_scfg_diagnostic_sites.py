#!/usr/bin/env python3
"""Keep independent stale-view reports at the reads that triggered them."""

import argparse
from pathlib import Path
import tempfile

from test_scfg_cutover_gate import ROOT, cases as gate_cases, check


def cases():
    yield "pointer_reads", """struct Raw: n uint
Raw.close(): n=0
Raw.ptr() *uint: &n
main() uint:
 r=Raw{n=3}
 p=r.ptr()
 r.close()
 (*p)+(*p)
""", [(8, 4), (8, 9)]
    yield "guard_payload", """struct Raw: n uint
Raw.close(): n=0
Raw.ptr() ?*uint: &n
Raw.view() *uint: &n
main() uint:
 r=Raw{n=3}
 v=r.ptr()
 other=r.view()
 r.close()
 if payload=v: return *payload+*other
 0
""", [(10, 13), (10, 33)]
    for name, expected, source in gate_cases():
        if name in ("closure_pointer_close", "interface_pointer_close", "returned_pointer_assign", "sibling_closures"):
            yield name, source, [(line, col) for code, line, col in expected if code == "E130"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    passed = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_diagnostic_sites_", dir=ROOT / "target") as folder:
        for name, source, expected in cases():
            total += 1
            path = Path(folder) / f"{name}.qq"
            path.write_text(source)
            results = [check(binary, path) for binary in binaries]
            sites = [sorted((line, col) for code, line, col in local.elements() if code == "E130")
                     for local, _, _ in results]
            if results[0] != results[1] or any(actual != expected for actual in sites):
                print(f"FAIL {name} {sites}, expected {expected}")
            else:
                passed += 1
    print(f"Diagnostic sites passed {passed}/{total} paired cases")
    return int(passed != total)


if __name__ == "__main__":
    raise SystemExit(main())
