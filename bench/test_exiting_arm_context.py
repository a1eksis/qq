#!/usr/bin/env python3
"""Check enum shorthand after leading exits in conditional expressions."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TAGS = "enum Tag: One, Two\n"
CASES = """import tags
import order
enum Choice: First, Second, Third(uint), Fourth

via_if(first, second, plain bool, opt ?uint) uint:
 value = (if first { return 9 }
  elif second { return 10 }
  elif plain { .Two }
  elif v = opt { y = 1; .Two }
  else { tags.Tag.One })
 match value { .One: 1, .Two: 2 }

via_match(choice Choice) uint:
 value = match choice {
  Choice.First: { return 11 },
  Choice.Second: .Two,
  Choice.Third(v): .Two,
  _: tags.Tag.One
 }
 match value { .One: 1, .Two: 2 }

via_loop(stop bool) tags.Tag:
 for i..1:
  value = if stop { break } elif i == 0 { .Two } else { tags.Tag.One }
  return value
 tags.Tag.One

main() uses panic:
 assert(via_if(true, false, false, none) == 9)
 assert(via_if(false, true, false, none) == 10)
 assert(via_if(false, false, true, none) == 2)
 assert(via_if(false, false, false, 7) == 2)
 assert(via_if(false, false, false, none) == 1)
 assert(via_match(Choice.First) == 11)
 assert(via_match(Choice.Second) == 2)
 assert(via_match(Choice.Third(7)) == 2)
 assert(via_match(Choice.Fourth) == 1)
 assert(via_loop(true) == tags.Tag.One)
 assert(via_loop(false) == tags.Tag.Two)
 assert(order.pick(false, true) == 16)
"""
ORDER = """enum Local<T>: One, Two, Other(T)
pick(first, second bool) uint:
 value = (if first { return sizeof(Local<uint>.Two) }
  elif second { .Two }
  else { binding ?*Local<bool> = none; wrapped = .One; wrapped })
 sizeof(value)
"""
CONTROL = """struct Box<T>: val T
box<T>(v T) Box<T>: Box<T>{v}
accept(v Box<uint>) uint: v.val

if_number(first, second bool) uint:
 small byte = 7
 value = if first { return 9 } elif second { 8 } else { small }
 wrapped = box(value)
 accept(wrapped)

match_number(n uint) uint:
 small byte = 7
 value = match n { 1: { return 9 }, 2: 8, _: small }
 wrapped = box(value)
 accept(wrapped)

enum Local: One, Two
local_variant(first, second bool) Local:
 value = if first { return Local.One } elif second { .Two } else { Local.One }
 value

iface Tagged: tag() uint
struct One: n uint
struct Two: n uint
One.tag() uint: n
Two.tag() uint: n
all_exit(first bool, v Tagged, x *One, y *Two) Tagged:
 value Tagged = if first { return v; x } else { return v; y }
 value
"""
NO_HINT = """import tags
pick(first, second bool) tags.Tag:
 value = if first { return tags.Tag.One } elif second { .Two } else { return tags.Tag.One; tags.Tag.One }
 value
"""
DEAD_TAIL = """import tags
pick(first bool) tags.Tag:
 value = if first { return tags.Tag.One; .Two } else { tags.Tag.One }
 value
"""


def run(exe, source, *args):
    return subprocess.run(
        [exe, *args, source.name],
        cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True,
        text=True,
        timeout=40,
    )


def check(exe, source):
    result = run(exe, source, "check", "--json", "--no-cache")
    assert result.stdout, (exe, source, result)
    return result.returncode, json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="qq-exiting-arm-context-") as td:
        root = Path(td)
        for name, text in (
            ("tags", TAGS), ("cases", CASES), ("order", ORDER), ("control", CONTROL),
            ("no_hint", NO_HINT), ("dead_tail", DEAD_TAIL),
        ):
            (root / f"{name}.qq").write_text(text, encoding="utf-8")
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for name in ("cases", "control"):
                source = root / f"{name}.qq"
                rc, report = check(exe, source)
                assert rc == 0 and report.get("ok") is True, (exe, source, rc, report)

            source = root / "cases.qq"
            for target in ("interp", "native"):
                result = run(exe, source, "run", "-t", target)
                assert result.returncode == 0, (exe, source, target, result)

            for name in ("no_hint", "dead_tail"):
                source = root / f"{name}.qq"
                rc, report = check(exe, source)
                errors = report.get("errors", [])
                assert rc == 1 and report.get("ok") is False, (exe, source, rc, report)
                assert [(e["code"], e["line"]) for e in errors] == [("E107", 3)], (exe, source, report)

    print("PASS enum context after leading exits in both compilers")


if __name__ == "__main__":
    main()
