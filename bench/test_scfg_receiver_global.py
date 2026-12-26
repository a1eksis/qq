#!/usr/bin/env python3
"""A method may retain the selected receiver even when it takes no arguments."""
import argparse
from pathlib import Path
import tempfile

from cases import Case
from safety_cfg_cutover import invoke
from safety_cfg_parity import ROOT, compare, run

SAVE = """mut saved ?*uint=none
struct R: x uint
R.save() uses state: saved=&x
mut stable=R{2}
"""
OUTER = "struct Outer: r R\n"
LINK = "struct Link: r *R\n"
FACTORY = "f() uses state:\n "
CASES = (
    ("temporary", FACTORY + "R{2}.save()", "R{2}"),
    ("parameter", "f(r R) uses state: r.save()", "r.save"),
    ("pointer_parameter", "f(r *R) uses state: r.save()", ""),
    ("projected_alias", OUTER + FACTORY + "o=Outer{R{1}}; p=&o; p.r.save()", "p.r.save"),
    ("projected_argument", OUTER + "f(o Outer) uses state:\n p=&o; p.r.save()", "p.r.save"),
    ("stable_projection", OUTER + "mut s=Outer{R{0}}\n" + FACTORY + "p=&s; (*p).r.save()", ""),
    ("indirect_field", LINK + FACTORY + "r=R{2}; l=Link{&r}; p=&l; p.r.save()", "p.r.save"),
    ("pointer_field", LINK + "f(l Link) uses state: l.r.save()", ""),
    ("returned_pointer", "id(r *R) *R: r\nf(r R) uses state: id(&r).save()", "id(&r)"),
    ("global_alias", FACTORY + "p=&stable; p.save()", ""),
    ("move_capture", "f() uses alloc state:\n r=R{1}; h=move || { r.save() }; h()", "h()"),
    ("move_global", "f() uses alloc state:\n h=move || { stable.save() }; h()", ""),
)


def check_case(binaries, folder, name, body, site):
    source = SAVE + body + "\n"
    (folder / "main.qq").write_text(source)
    expected = [("E122", len(source.splitlines()), source.splitlines()[-1].index(site) + 1)] if site else []
    case = Case(name, "temporal", "check", "err:E122" if site else "pass", source)
    pair = []
    for binary in binaries:
        report, _ = run(binary, "main.qq", not site, cwd=folder)
        found = [(d["code"], d["primary"]["line"], d["primary"]["col"]) for d in report["findings"]]
        assert found == expected, (name, binary, found, expected)
        rows, marker, rc = invoke(binary, case, "main.qq", folder, ROOT, (), 120, require_solver_work=True)
        actual = [(d["code"], d["line"], d["col"]) for d in rows]
        assert rc == int(bool(site)) and marker["frontend_ok"] and actual == expected, (name, actual, marker)
        pair.append(report)
    compare(*pair)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    binaries = (args.stage0.resolve(), args.selfhost.resolve())
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="receiver_global_", dir=ROOT / "target") as folder:
        for case in CASES:
            check_case(binaries, Path(folder), *case)
    print(f"Receiver storage checked for {len(CASES)} paired cases")


if __name__ == "__main__":
    main()
