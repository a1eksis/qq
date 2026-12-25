#!/usr/bin/env python3
"""Check the empty and occupied paths of optional assignment in both SCFG modes."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import ROOT, compare
from test_scfg_cutover_gate import GateError, check


def cases():
    prefix = """struct Item: n uint
Item.close(): _=n
struct Box: item ?Item
f(x,y Item, b Box, c bool):
 p ?Item=none
"""
    for name, store, use, site in (
        ("move", "p ??= x", "_=x.n", 4),
        ("field_move", "b.item ??= y", "_=y.n", 4),
        ("branch_x", "p ??= if c: x else: y", "_=x.n", 4),
        ("branch_y", "p ??= if c: x else: y", "_=y.n", 4),
        ("fresh", "p ??= Item{1}", "_=x.n", 0),
        ("last_use", "p ??= x", "_=y.n", 0),
        ("replaced", "p ??= x", "x=Item{2}\n _=x.n", 0),
    ):
        yield name, prefix + f" {store}\n {use}\n", [("E123", 7, site)] if site else []

    # Reading the slot sees either backing. Plain assignment replaces the old one.
    prefix = """f(c bool) uint:
 a=1; b=2; other=3
 p ?*uint=none
 q=&p
 if c: *q=&a
"""
    for op in ("??=", "="):
        for name in ("a", "b", "other"):
            body = f" *q {op} &b\n {name}=4\n if *q as v: return *v\n 0\n"
            stale = name == "b" or name == "a" and op == "??="
            label = "conditional" if op == "??=" else "overwrite"
            yield f"{label}_{name}", prefix + body, [("E130", 8, 5)] if stale else []

    prefix = """mut backing uint[2]=[1,2]
mut peer uint[2]=[3,4]
get(p *?[]uint) ?[]uint: *p
f() uses state:
 v ?[]uint=none
 p=&v
 *p ??= backing[..]
"""
    for name in ("backing", "peer"):
        for when, read in (("saved", "s=get(p)\n {name}[0]=8\n if s as x: _=x.len"),
                           ("passed", "{name}[0]=8\n if get(p) as x: _=x.len")):
            source = prefix + " " + read.format(name=name) + "\n"
            site = (10, 5) if when == "saved" else (9, 5)
            yield f"{when}_{name}", source, [("E130", *site)] if name == "backing" else []

    for name, source, site in (
        ("local", """f() ?const []uint:
 a uint[2]=[1,2]
 out ?const []uint=none
 out ??= a$
 out
""", (1, 1)),
        ("out", """f(out *?const []uint):
 a uint[2]=[1,2]
 *out ??= a$
""", (3, 2)),
        ("by_value", """struct Row: a uint[2]
f(out *?const []uint,r Row):
 *out ??= r.a$
""", (3, 2)),
        ("input", """struct Row: a uint[2]
f(out *?const []uint,r *Row):
 *out ??= r.a$
""", None),
        ("old_slot", """f(x const []uint):
 a uint[2]=[1,2]
 v const []uint=x
 p=&v
 *p=a$
""", None),
    ):
        for form, suffix in (("coerce", ""), ("slice", "[..]")):
            code = source.replace("$", suffix)
            yield f"{form}_{name}", code, [("E122", *site)] if site else []

    yield "moved_destination", """struct Item: n uint
Item.close(): _=n
take(x ?Item): _=&x
f(p ?Item):
 take(p)
 p ??= Item{1}
""", [("E123", 6, 2)]
    yield "stale_slot", """f():
 a=1; b=2
 p ?*uint=none
 q=&p
 *q=&a
 a=3
 *q ??= &b
""", [("E130", 7, 2)]


def shadow(binary, path):
    result = subprocess.run([binary, "check", "--json", "--safety-cfg-shadow", path],
                            cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                            text=True, capture_output=True, timeout=60)
    data = json.loads(result.stdout)
    if result.returncode != int(not data["ok"]):
        raise GateError("inconsistent ordinary check status")
    report = data["safety_cfg_shadow"]
    if report["fns_solved"] == 0 or report["fns_widened"] or report["globals_widened"]:
        raise GateError("incomplete shadow analysis")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("need distinct Stage 0 and Selfhost binaries")
    (ROOT / "target").mkdir(exist_ok=True)
    total = passed = 0
    with tempfile.TemporaryDirectory(prefix="scfg_assign_", dir=ROOT / "target") as folder:
        for name, source, expected in cases():
            path = Path(folder) / (name + ".qq")
            path.write_text(source)
            total += 1
            try:
                first, second = (check(binary, path) for binary in binaries)
                reports = [shadow(binary, path) for binary in binaries]
                compare(*reports)
                sites = Counter((d["code"], d["primary"]["line"], d["primary"]["col"])
                                for d in reports[0]["findings"])
                if first != second or first[1] or first[0] != Counter(expected) or sites != first[0]:
                    print("FAIL", name, expected, first[:2], second[:2], sites)
                    continue
                passed += 1
            except (AssertionError, GateError, KeyError, OSError, ValueError, subprocess.TimeoutExpired) as error:
                print("FAIL", name, str(error)[:360])
    print(f"Coalescing assignment passed {passed}/{total} paired cases")
    return int(total != passed)


if __name__ == "__main__":
    raise SystemExit(main())
