#!/usr/bin/env python3
"""Keep braced match recovery local to the malformed arm in both compilers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PAD = '''enum V: Int(int), Other
report(s str) {}
width(v V) uint:
 w=match v {
  .Int(n):
   if n < 0 || n > 1024:
    report("bad width")
    return 0
   n as uint
  _:
   report("expected integer")
   return 0
 }
 w
'''
NESTED = PAD.replace("1024:", "1024 {").replace("   n as", "   }\n   n as")
BRACED = NESTED.replace(".Int(n):", ".Int(n) {").replace("  _:", "  }\n  _ {").replace("\n }\n", "\n  }\n }\n")
WILD = '''f(v V):
 match v {
  _:
  .Other: return
 }
enum V: Other
report(a,b uint) {}
'''


def statement(source):
    return source.replace(" w=match", " match").replace("   n as", "   return n as").removesuffix(" w\n")


def cases():
    for name, form in (("value", str), ("statement", statement)):
        yield name, form(PAD), [("E016", 5, 10), ("E016", 10, 4)]
        yield name + "_nested", form(NESTED), [("E016", 5, 10), ("E016", 11, 4)]
        yield name + "_braced", form(BRACED), []
        yield name + "_indented", form(PAD.replace("match v {", "match v:").replace("\n }\n", "\n")), []
    # A mismatched return should underline its value, including in a guard.
    yield "return_value", "main() uint: match 1 { 0: { return true }, _: 5 }\n", [("E116", 1, 36)]
    yield "guard_value", "f(v bool) uint:\n v else return true\n 1\n", [("E116", 2, 16)]
    yield "tuple_value", "f() (uint,uint): return (  true,2)\n", [("E116", 1, 28)]
    yield "inferred_return", 'f(x bool):\n if x: return true\n return "bad"\n', [("E116", 3, 9)]
    prefix = "f(x,y bool):\n if x: return true\n "
    for name, tail in (("if", 'if y { "yes" } else { "no" }'),
                       ("match", 'match y { true: "yes", false: "no" }'),
                       ("trust", 'trust { "yes" }')):
        yield "inferred_tail_" + name, prefix + tail + "\n", [("E116", 3, 2)]
    yield "coherent_tail", prefix + "if y { true } else { false }\n", []
    # A sibling missing its delimiter may have the same spelling as the previous binding.
    yield "sibling", '''enum V: Int(int), Other
f(v V) int:
 w=match v {
  .Int(n):
   if n<0: return 0
  n
  .Other: 1
 }
 w
''', [("E016", 4, 10), ("E010", 6, 4)]
    yield "empty", WILD, [("E016", 3, 4)]
    yield "literal", WILD.replace("  .Other: return", "   0"), [("E016", 4, 4), ("E010", 4, 5)]
    yield "nonempty", WILD.replace("  .Other: return", "   report((1+2),3)"), [("E016", 3, 4)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    with tempfile.TemporaryDirectory(prefix="qq-match-") as td:
        for name, text, expected in cases():
            source = Path(td) / f"{name}.qq"
            source.write_text(text, encoding="utf-8")
            edits = []
            if name == "empty":
                colon = text.index("_:") + 1
                edits = [([colon, colon + 1], ": {}")]
            for exe in (args.qqc.resolve(), args.qq.resolve()):
                result = subprocess.run([exe, "check", "--json", "--fix", "--dry-run", source.name],
                                        cwd=td, env=env, capture_output=True, text=True, timeout=20)
                assert result.returncode == int(bool(expected)), result
                report = json.loads(result.stdout)
                rows = report.get("errors", [])
                sites = [(d["code"], d["line"], d["col"]) for d in rows]
                fixes = [(e["p"], e["s"]) for e in report.get("edits", [])]
                assert (sites, fixes) == (expected, edits), (exe, name, sites, fixes)
                if name.startswith("inferred_tail_"):
                    row, = rows
                    assert row["msg"] == "incompatible return types 'bool' and 'str'", (exe, name, row)
    print("PASS braced match diagnostics, sibling recovery and wildcard fixes in both compilers")


if __name__ == "__main__":
    main()
