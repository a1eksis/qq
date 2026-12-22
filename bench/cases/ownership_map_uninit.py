"""Independent lifecycle oracle for generic maps and ``mem.Uninit`` slots.

Map storage uses SwissTable probing, so bulk destruction order is unspecified.
The oracle compares the closed-owner bitset and count instead of imposing an
iteration order. ``Uninit.write`` deliberately does not close an old value.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile

_COMMON = """import std/map
import std/mem
mut closed=0
mut count=0
struct Probe: id uint
Probe.close() uses state { closed|=1<<id; count++ }
emit() uses state io { print_u(closed); print_u(count); closed=0; count=0 }
"""

_MAP = """map_replace() uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1}); m.set(2,Probe{2})
 m.set(1,Probe{3})
 m.remove(2)
map_clear() uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1}); m.set(2,Probe{2}); m.set(3,Probe{3})
 m.clear()
map_into() uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1}); m.set(2,Probe{2}); m.set(3,Probe{3})
 it=m.into_iter()
 if p=it.next():
  k,v=p
  v.close()
 it.close()
map_fail(ok bool)!stop uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1})
 ok else stop
 m.set(2,Probe{2})
"""

_UNINIT = """slots(ok bool) uses alloc mem state:
 arr mem.Uninit<Probe>[3]
 arr[0].write(Probe{1})
 if ok: arr[1].write(Probe{2})
 x=trust { arr[0].take() }
 x.close()
 if ok: trust { arr[1].drop_in_place() }
unwind(ok bool)!stop uses alloc mem state:
 u=mem.uninit<Probe>()
 u.write(Probe{3})
 ok else stop
 x=trust { u.take() }
 x.close()
"""


def _mask(ids):
    """Return the order-independent expected close set and number of closes."""
    return sum(1 << item for item in ids), len(ids)


def _rows():
    return [
        ("map_replace", _mask((1, 2, 3))),
        ("map_clear", _mask((1, 2, 3))),
        ("map_into", _mask((1, 2, 3))),
        ("map_fail(false)", _mask((1,))),
        ("map_fail(true)", _mask((1, 2))),
        ("slots(false)", _mask((1,))),
        ("slots(true)", _mask((1, 2))),
        ("unwind(false)", _mask(())),
        ("unwind(true)", _mask((3,))),
    ]


def program():
    """Generate traces whose expected masks are derived without compiling."""
    calls = [
        " map_replace()\n emit()",
        " map_clear()\n emit()",
        " map_into()\n emit()",
        " map_fail(false) !stop: closed += 0\n emit()",
        " map_fail(true) !stop: closed += 0\n emit()",
        " slots(false)\n emit()",
        " slots(true)\n emit()",
        " unwind(false) !stop: closed += 0\n emit()",
        " unwind(true) !stop: closed += 0\n emit()",
    ]
    source = _COMMON + _MAP + _UNINIT + "main() uses alloc mem state io:\n" + "\n".join(calls) + "\n"
    return source, _rows()


_SCHEDULE = """import std/par
struct Arg: out par.OneShot<uint>
worker(a Arg) uses alloc sync panic: assert(a.out.send(9))
main() uses alloc sync io panic:
 os=par.oneshot<uint>()
 f=par.go_void(worker,Arg{out=os.clone()}) !_: trap()
 assert((os.recv()??0)==9)
 _=f.join()
 print_u(9)
"""


def strict_schedule(qq: Path) -> str:
    """Run a tiny OneShot transfer through DPOR and Tree-Borrows checks."""
    with tempfile.TemporaryDirectory(prefix="qq_ownership_schedule_") as tmp:
        src = Path(tmp) / "schedule.qq"
        src.write_text(_SCHEDULE, encoding="utf-8")
        env = os.environ.copy()
        env["QQ_STD"] = "std"
        proc = subprocess.run(
            [str(qq), "run", "-t", "interp", "--strict-borrows", "--interleave=4", str(src)],
            cwd=qq.parent.parent,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
    if proc.returncode != 0:
        return f"rc={proc.returncode}: {(proc.stdout + proc.stderr).strip()[:400]}"
    if proc.stdout.splitlines() != ["9"]:
        return f"expected ['9'], got {proc.stdout.splitlines()}"
    return ""
