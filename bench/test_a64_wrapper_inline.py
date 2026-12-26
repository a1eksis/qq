#!/usr/bin/env python3
"""Check AArch64 optional forwards, argument evaluation and register-pair results."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
SOURCE = """mut trace uint = 0
mut closes uint = 0
struct Label: text str
Label.close() uses state: closes++
Label.view() str: text
first(s str) ?byte:
 if s.len == 0: return none
 s[0]
peek(s str) ?byte: first(s)
check_cleanup(sum int) uses state:
 assert((peek(Label{"abc"}.view()) ?? 0) == 'a' && closes == 1)
 assert(peek(Label{""}.view()) == none && closes == 2)
 assert(sum == -1062)
mark(n uint) uint uses state:
 trace = trace * 10 + n
 n
maybe(a uint, b byte, c i32) ?i32:
 if (a & 1) == 0: return none
 c - (a as i32) * 10 - (b as i32)
forward(a uint, b byte, c i32) ?i32: maybe(c=c, a=a, b=b)
relay(a uint, b byte, c i32) ?i32: forward(b=b, c=c, a=a)
fallback() i32 uses state:
 _ = mark(4)
 -8
choose(a, b uint) ?uint:
 if a == 0: return none
 a * 10 + b
swap(x, y uint) ?uint: choose(b=x, a=y)
stateful(n uint) ?uint uses state:
 _ = mark(n)
 if n == 0: return none
 n
observe(n uint) ?uint uses state: stateful(n)
struct Cursor: left uint
Cursor.read(a byte, b i32) int: (left as int) * 10 + (a as int) - (b as int)
Cursor.take(a byte, b i32) ?int:
 if left == 0: return none
 left--
 read(b=b, a=a)
Cursor.take_effectful(a byte, b i32) ?int uses state:
 if left == 0: return none
 left--
 read(b=b, a=mark(a as uint) as byte)
Cursor.read_checked(a byte, b i32) int req a > 0: (left as int) + (a as int) - (b as int)
Cursor.take_checked(a byte, b i32) ?int:
 if left == 0: return none
 left--
 read_checked(b=b, a=a)
Cursor.read_recursive(n uint) uint: if n == 0: left else: read_recursive(n - 1)
Cursor.take_recursive(n uint) ?uint:
 if left == 0: return none
 left--
 read_recursive(n)
mark_receiver(cursor *Cursor) *Cursor uses state:
 _ = mark(8)
 cursor
main() int uses io state:
 if args_len() > 1:
  cursor = Cursor{1}
  _ = cursor.take_checked(a=0, b=2)
  return 42
 sum int = 0
 for i..12:
  if v = relay(c=-100, b=17, a=i): sum += v as int
 check_cleanup(sum)
 x = forward(b=mark(2) as byte, a=mark(1), c=-(mark(3) as i32))
 assert((x ?? fallback()) == -15 && trace == 213)
 y = forward(c=-(mark(3) as i32), a=mark(2), b=mark(1) as byte)
 assert((y ?? fallback()) == -8 && trace == 2133214)
 assert((swap(y=5, x=3) ?? 0) == 53 && swap(9, 0) == none)
 assert((observe(7) ?? 0) == 7 && observe(0) == none && trace == 213321470)
 trace = 0
 cursor = Cursor{2}
 x2 = mark_receiver(&cursor).take(b=-(mark(2) as i32), a=mark(7) as byte)
 assert((x2 ?? 0) == 19 && cursor.left == 1 && trace == 827)
 if last = cursor.take(a=mark(6) as byte, b=mark(3) as i32): assert(last == 3)
 else: return 1
 assert(cursor.take(b=mark(5) as i32, a=mark(9) as byte) == none && trace == 8276359)
 other = Cursor{1}
 assert((other.take_effectful(a=4, b=2) ?? 0) == 2 && other.left == 0 && trace == 82763594)
 assert(other.take_effectful(a=1, b=2) == none && trace == 82763594)
 checked = Cursor{2}
 assert((checked.take_checked(b=-5, a=3) ?? 0) == 9 && checked.left == 1)
 assert((checked.take_recursive(4) ?? 1) == 0 && checked.left == 0)
 assert(checked.take_recursive(5) == none)
 0
"""


RECEIVER = """\
import std/io

mut trace uint = 0
struct Meter: mark uint

Meter.read(delta, factor uint) uint: mark * factor + delta
Meter.take(delta, factor uint) ?uint:
 if mark == 0: return none
 mark--
 read(factor=factor, delta=delta)

observe(k uint) uint uses state:
 trace += k
 if k > 1: trace *= 3
 trace

rebind(old, next *Meter, change bool) uint uses state mem:
 meter = old
 _ = observe(meter.mark)
 v = trust { meter.take(factor=10, delta=if change { meter = next; 3 } else: 9) }
 assert(meter.mark == if change: 8 else: 6)
 v ?? 42

main() int uses alloc io state mem:
 old = Meter{7}
 next = Meter{8}
 a = rebind(&old, &next, true)
 control = Meter{7}
 b = rebind(&control, &next, false)
 io.println(f"{a},{b},{old.mark},{next.mark},{control.mark}")
 0
"""


def calls_in(exe: Path, symbol: str) -> set[str]:
    tool = shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    flag = "--disassemble-symbols" if Path(tool).name.startswith("llvm-objdump") else "--disassemble"
    assembly = subprocess.check_output([tool, "-d", f"{flag}={symbol}", exe], text=True)
    assert f"<{symbol}>:" in assembly, f"missing {symbol} disassembly"
    return set(re.findall(r"\bbl?\s+[^\n]*?<([^>+]+)(?:\+[^>]*)?>", assembly))


def check_rebinding(qq: Path, root: Path, runner: tuple[str, ...]) -> None:
    src, exe = root / "receiver.qq", root / "receiver"
    src.write_text(RECEIVER)
    subprocess.run([qq, "build", "--release", "--verify-output", "-g", "-t", TARGET, "-o", exe, src],
                   check=True)
    result = subprocess.run([*runner, exe], capture_output=True, timeout=10)
    assert result.returncode == 0 and result.stdout == b"63,69,6,8,6\n" and not result.stderr, result
    assert "Meter.take" not in calls_in(exe, "rebind"), "optional call remains in rebind"


def check(qq: Path, root: Path) -> None:
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise RuntimeError("requires AArch64 Linux or qemu-aarch64")
    src, exe = root / "forward.qq", root / "forward"
    src.write_text(SOURCE)
    subprocess.run([qq, "build", "--release", "--verify-output", "-g", "-t", TARGET, "-o", exe, src],
                   check=True)
    subprocess.run([*runner, exe], check=True, timeout=10)
    trap = subprocess.run([*runner, exe, "reject"], capture_output=True, timeout=10)
    assert trap.returncode == 1 and b"0x02 (req)" in trap.stderr, trap
    calls = calls_in(exe, "main")
    inline = {"maybe", "forward", "relay", "choose", "swap", "Cursor.take", "Cursor.read"}
    fallback = {"Cursor.take_effectful", "Cursor.take_checked", "Cursor.take_recursive"}
    assert not (calls & inline), f"optional calls remain in main: {sorted(calls & inline)}"
    assert not (fallback - calls), f"missing optional fallback calls: {sorted(fallback - calls)}"
    check_rebinding(qq, root, runner)
    print("PASS AArch64 verified optional forwards, named arguments and side effects")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_a64_forward_") as temp:
        check(args.qq.resolve(), Path(temp))
