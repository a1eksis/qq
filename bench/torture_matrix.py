#!/usr/bin/env python3
"""Feature-Composition `qq check` PASS -> All Backends Fuzzer (`bench/torture_matrix.py`).

Generates deterministic, seed-driven `.qq` programs systematically combining pairs,
triples, and quadruples of major `qq` language features across 8 categories (66
distinct templates) and enforces the Golden Compilation Invariant:

  If `qq check` returns 0 (accepted), EVERY target backend MUST compile cleanly
  without error or panic, C11 MUST pass strict `clang -fsanitize=address,undefined
  -fno-sanitize-recover=all`, and runtime stdout MUST match bit-for-bit across:
    - aarch64        (./bin/qq build -t aarch64)
    - c11-sh         (./bin/qq build -t c11 + clang ASan+UBSan)
    - c11-s0         (./target/release/qqc build -t c11 + clang ASan+UBSan)
    - interp-sh      (./bin/qq run -t interp)
    - interp-s0      (./target/release/qqc run -t interp)
    - wasm32         (./bin/qq run -t wasm32 via Node)
    - x86_64-linux   (./bin/qq build -t x86_64-linux + Blink)
    - aarch64-linux  (./bin/qq build -t aarch64-linux + optional Unicorn)
    - riscv64-linux  (./bin/qq build -t riscv64-linux + optional Unicorn)
    - x86_64-windows (./bin/qq build -t x86_64-windows + optional Unicorn)
    + `-t dylib --emit-header` + C11/C++11 consumer checks for keyword-collision cases

Usage:
  QQ_STD=std python3 bench/torture_matrix.py --seeds 120
  QQ_STD=std python3 bench/torture_matrix.py --category c_keywords --seeds 20 -v
"""
from __future__ import annotations

import argparse
import concurrent.futures
import difflib
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = Path(__file__).resolve().parent
STD_DIR = ROOT / "std"
EMU_DIR = ROOT / ".local" / "emu"
BLINK_BIN = EMU_DIR / "bin" / "blink"
VENV_PY = EMU_DIR / "venv" / "bin" / "python"

# Transparently re-exec into `.local/emu/venv` for Unicorn when run as a script
# (unless --unicorn none was explicitly passed).
try:
    import unicorn  # type: ignore  # noqa: F401
    HAS_UNICORN = True
except ImportError:
    _skip_venv = False
    for _i, _a in enumerate(sys.argv[1:]):
        if _a == "--unicorn=none":
            _skip_venv = True
        elif _a == "--unicorn" and _i + 1 < len(sys.argv[1:]) and sys.argv[1:][_i + 1] == "none":
            _skip_venv = True
    if (
        __name__ == "__main__"
        and not _skip_venv
        and VENV_PY.exists()
        and Path(sys.prefix).resolve() != (EMU_DIR / "venv").resolve()
    ):
        os.execv(str(VENV_PY), [str(VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])
    HAS_UNICORN = False

sys.path.insert(0, str(BENCH_DIR))
emu_smoke = None  # type: ignore
if HAS_UNICORN:
    try:
        import emu_smoke  # type: ignore
    except Exception:
        emu_smoke = None  # type: ignore

CLANG_BIN = shutil.which("clang") or "/usr/bin/clang"
CLANGXX_BIN = shutil.which("clang++") or "/usr/bin/clang++"

CLANG_SAN_FLAGS = [
    "-std=c11",
    "-O1",
    "-g",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
]

ASAN_OPTIONS = (
    "detect_stack_use_after_return=1:"
    "strict_string_checks=1:"
    "check_initialization_order=1:"
    "strict_init_order=1:"
    "abort_on_error=1"
)
UBSAN_OPTIONS = "print_stacktrace=1:halt_on_error=1"

CATEGORIES = (
    "c_keywords",
    "generics_zst",
    "iface_closures",
    "autodrop_cf",
    "reflection",
    "slices_syntax",
    "large_abi",
    "mega_combo",
)


@dataclass
class MatrixCase:
    seed: int
    category: str
    template: str
    code: str
    check_dylib: bool = False
    dylib_c_body: str = ""
    dylib_cpp_body: str = ""
    run_unicorn: bool = True


@dataclass
class BackendOutcome:
    backend: str
    status: str  # PASS | EMIT_ERR | CLANG_ERR | ASAN_ERR | UBSAN_ERR | CRASH | TIMEOUT | STDOUT_DIFF | SKIP
    rc: int = 0
    stdout: str = ""
    stderr: str = ""
    detail: str = ""
    elapsed_s: float = 0.0
    c_src: str = ""


@dataclass
class SeedReport:
    case: MatrixCase
    sh_check_rc: int
    s0_check_rc: int
    sh_check_err: str = ""
    s0_check_err: str = ""
    outcomes: List[BackendOutcome] = field(default_factory=list)
    failures: List[str] = field(default_factory=list)
    consensus_ref: str = ""
    consensus_out: str = ""


def _pick(variants: Sequence[str], slot: int, salt: int) -> str:
    n = len(variants)
    epoch = slot // n
    order = list(variants)
    random.Random((salt * 0x9E3779B1) ^ (epoch * 0x85EBCA6B) ^ 0xC2B2AE35).shuffle(order)
    return order[slot % n]


# =============================================================================
# Category 1: C11 / C++11 Keyword & POSIX/libc Symbol Collision Stress (10)
# =============================================================================

C11_KEYWORDS = [
    "register", "restrict", "static", "volatile", "auto", "signed", "unsigned",
    "short", "long", "double", "float", "char", "inline", "typedef", "union",
    "sizeof", "goto", "switch", "case", "default", "do",
]
CPP11_KEYWORDS = ["class", "template", "namespace", "virtual", "nullptr"]
POSIX_LIBC_SYMS = [
    "printf", "abort", "malloc", "read", "write", "index", "y0", "j1",
    "errno", "signal", "div", "time", "pipe", "link", "stat", "open", "send", "recv",
]
POSIX_MATH_SYMS = ["sin", "cos", "sqrt", "abs", "exit", "free", "close"]


def _gen_c_keywords(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "kw_locals_params_c11",
        "kw_cpp11_identifiers",
        "kw_posix_libc_fns",
        "kw_struct_fields_methods",
        "kw_enum_variants_match",
        "kw_generics_iface_methods",
        "kw_globals_shadow_posix",
        "kw_close_non_dtor_slots",
        "kw_dylib_c11_header",
        "kw_dylib_cpp11_posix_header",
    ]
    tpl = _pick(tpls, slot, 101)
    k1 = rng.randint(2, 19)
    k2 = rng.randint(3, 29)
    k3 = rng.randint(5, 37)

    if tpl == "kw_locals_params_c11":
        code = f"""
register(restrict uint, static uint, volatile uint) uint:
 auto = restrict * {k1} + static
 signed = auto + volatile * {k2}
 unsigned = signed ^ (restrict + {k3})
 short = unsigned + 1
 long = short * 2
 double = long - static
 float = double + volatile
 char = float + auto
 inline = char ^ signed
 typedef = inline + unsigned
 union = typedef + short
 sizeof = union - long
 goto = sizeof + double
 switch = goto + float
 case = switch + char
 default = case ^ inline
 do = default + typedef
 do

main() uses io:
 r = register({k1}, {k2}, {k3})
 print_u(r)
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_cpp11_identifiers":
        code = f"""
struct Class:
 template uint
 namespace int
 virtual bool
 nullptr uint

Class.inline(template uint, namespace int) uint:
 auto = self.template + template
 nullptr = if self.virtual: auto + (namespace as uint) else: auto
 nullptr + self.nullptr

namespace(class *Class, template uint) uint:
 virtual = class.inline(template, {k2})
 nullptr = virtual ^ {k3}
 nullptr

main() uses io:
 c = Class{{template={k1} namespace={k2} virtual=true nullptr={k3}}}
 print_u(namespace(&c, {k1 + 4}))
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_posix_libc_fns":
        code = f"""
printf(read uint, write uint) uint: read * {k1} + write
malloc(index uint, y0 uint) uint: index * 3 + y0 * 5
errno(j1 uint, signal uint) uint: (j1 + signal) ^ {k2}
div(time uint, pipe uint) uint: time * 7 + pipe
link(stat uint, open uint) uint: stat + open * {k3}
send(recv uint, abort uint) uint: recv * 11 + abort

main() uses io:
 a = printf({k1}, {k2})
 b = malloc(a, {k3})
 c = errno(b, {k1 + 1})
 d = div(c, {k2 + 2})
 e = link(d, {k3 + 3})
 f = send(e, a)
 print_u(f)
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_struct_fields_methods":
        code = f"""
struct FILE:
 register uint
 restrict int
 volatile byte
 sizeof uint
 typedef uint
 switch uint
 default uint

FILE.goto(case uint, do uint) uint:
 auto = self.register + case * {k1}
 signed = auto + (self.volatile as uint) + do
 unsigned = signed + self.sizeof + self.typedef + self.switch + self.default
 unsigned

struct EOF:
 open uint
 read uint
 write uint
 pipe uint
 link uint

EOF.recv(send uint) uint:
 self.open + self.read * 2 + self.write * 3 + self.pipe * 5 + self.link * 7 + send

main() uses io:
 u = FILE{{register={k1} restrict=-{k2} volatile={k3 & 255} sizeof=11 typedef=13 switch=17 default=19}}
 s = EOF{{open={k2} read={k3} write={k1} pipe=4 link=9}}
 print_u(u.goto({k2}, {k3}))
 print_u(s.recv(u.sizeof))
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_enum_variants_match":
        code = f"""
enum Switch:
 case(uint)
 default(int, uint)
 goto
 register(uint)
 volatile
 nullptr

eval_sw(x Switch) int:
 match x:
  case(a): (a as int) * {k1}
  default(a, b): a + (b as int) * {k2}
  .goto: {k3}
  register(v): (v as int) - {k1}
  .volatile: -7
  .nullptr: 99

main() uses io:
 acc int = 0
 acc += eval_sw(Switch.case({k1 + 3}))
 acc += eval_sw(Switch.default(-{k2}, {k3}))
 acc += eval_sw(Switch.goto)
 acc += eval_sw(Switch.register({k2 + 8}))
 acc += eval_sw(Switch.volatile)
 acc += eval_sw(Switch.nullptr)
 print_i(acc)
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_generics_iface_methods":
        code = f"""
iface Virtual:
 inline(register uint) uint
 typedef() uint

struct Template<T>:
 restrict T
 sizeof uint

Template<T>.inline(register uint) uint:
 (self.restrict as uint) * {k1} + register + self.sizeof

Template<T>.typedef() uint:
 self.sizeof + {k2}

dispatch<T>(obj Virtual, auto T) uint:
 obj.inline(auto as uint) + obj.typedef()

main() uses io:
 a = Template<uint>{{restrict={k1} sizeof={k2}}}
 b = Template<byte>{{restrict={(k3 % 200) + 1} sizeof={k3}}}
 print_u(dispatch<uint>(&a, {k3}))
 print_u(dispatch<byte>(&b, {(k1 % 200) + 2}))
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_globals_shadow_posix":
        code = f"""
read() uint!bad: {k1}
mut errno uint = read()?
mut time uint = {k2}
mut index uint = {k3}
mut signal uint = 17
mut y0 uint = 23
mut j1 uint = 29

bump(stat uint, open uint) uint uses state:
 errno += stat
 time += open
 index ^= errno + time
 signal += y0 + j1
 y0 += 1
 j1 += 2
 errno + time + index + signal + y0 + j1

main() uses io state:
 a = bump({k2}, {k3})
 b = bump({k3}, {k1})
 print_u(a)
 print_u(b)
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_close_non_dtor_slots":
        # Tests `close`, `exit`, `free`, `abs`, `sin`, `cos`, `sqrt` as locals/fields/variants/params
        code = f"""
struct Metric:
 close uint
 free uint
 sin uint
 cos uint
 sqrt uint
 abs uint
 exit uint

compute(close uint, free uint, abs uint) uint:
 sin = close * {k1} + free
 cos = sin + abs * {k2}
 sqrt = cos ^ {k3}
 exit = sqrt + close + free
 exit

main() uses io:
 m = Metric{{close={k1} free={k2} sin=3 cos=5 sqrt=7 abs=11 exit=13}}
 v = compute(m.close, m.free, m.abs)
 print_u(v + m.sin + m.cos + m.sqrt + m.exit)
"""
        return MatrixCase(seed, "c_keywords", tpl, code)

    if tpl == "kw_dylib_c11_header":
        code = f"""
pub struct RegData:
 a uint
 b int
 c uint
 d uint

pub mix_kw(auto uint, register int, class uint, nullptr uint) uint:
 auto * {k1} + (register as uint) + class + nullptr

pub sum_reg(x *RegData, restrict uint, volatile uint) uint:
 x.a + (x.b as uint) + x.c + x.d + restrict + volatile

main() uses io:
 r = RegData{{a={k1} b={k2} c={k3} d=9}}
 print_u(mix_kw({k1}, {k2}, {k3}, 5))
 print_u(sum_reg(&r, 7, 11))
"""
        return MatrixCase(
            seed,
            "c_keywords",
            tpl,
            code,
            check_dylib=True,
            dylib_c_body="RegData r = {1, 2, 3, 4}; return (mix_kw(1, 2, 3, 4) == 0 && sum_reg(&r, 5, 6) == 0) ? 1 : 0;",
            dylib_cpp_body="RegData r = {1, 2, 3, 4}; return (mix_kw(1, 2, 3, 4) == 0 && sum_reg(&r, 5, 6) == 0) ? 1 : 0;",
        )

    # kw_dylib_cpp11_posix_header — intentionally probes POSIX/libc & C11 macro/symbol collisions in `-t dylib --emit-header`
    code = f"""
pub struct Class:
 template uint
 namespace uint
 virtual uint
 nullptr uint

pub printf(read uint, write uint, index uint) uint:
 read * {k1} + write * {k2} + index

pub errno(stat *Class, signal uint) uint:
 stat.template + stat.namespace + stat.virtual + stat.nullptr + signal

pub safe_mix(auto uint, _Atomic uint, concept uint, errno uint) uint:
 auto * {k1} + _Atomic + concept + errno

main() uses io:
 c = Class{{template={k1} namespace={k2} virtual={k3} nullptr=11}}
 print_u(printf({k1}, {k2}, {k3}))
 print_u(errno(&c, 5))
 print_u(safe_mix({k1}, {k2}, {k3}, 7))
"""
    return MatrixCase(
        seed,
        "c_keywords",
        tpl,
        code,
        check_dylib=True,
        dylib_c_body="return (safe_mix(1, 2, 3, 4) == 0) ? 1 : 0;",
        dylib_cpp_body="return (safe_mix(1, 2, 3, 4) == 0) ? 1 : 0;",
    )


# =============================================================================
# Category 2: Nested Generics x Tagged Enums x Optionals x Tuples x ZST (9)
# =============================================================================

def _gen_generics_zst(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "gen_pair_res_box_opt",
        "gen_methods_nested_pair",
        "gen_zst_in_generics",
        "gen_zst_array_pass_ret",
        "gen_zst_tuples_nested",
        "gen_opt_of_enum_and_enum_of_opt",
        "gen_diamond_instantiations",
        "gen_fixed_array_struct",
        "gen_multi_payload_enum_or_match",
    ]
    tpl = _pick(tpls, slot, 202)
    a = rng.randint(1, 50)
    b = rng.randint(2, 40)
    c = rng.randint(3, 30)

    if tpl == "gen_pair_res_box_opt":
        code = f"""
struct Box<T>:
 val T

struct Pair<A, B>:
 first A
 second B

enum Res<T, E>:
 Ok(T)
 Err(E)

make_complex(ok bool, x int) Pair<Res<Box<int>, str>, ?Pair<byte, f64>>:
 lhs = if ok: Res<Box<int>, str>.Ok(Box<int>{{val=x}}) else: Res<Box<int>, str>.Err("nope")
 rhs ?Pair<byte, f64> = if ok: Pair<byte, f64>{{first={(a & 127) + 1} second={b}.5}} else: none
 Pair<Res<Box<int>, str>, ?Pair<byte, f64>>{{first=lhs second=rhs}}

score(p Pair<Res<Box<int>, str>, ?Pair<byte, f64>>) int:
 s1 = match p.first:
  Ok(bx): bx.val * 3
  Err(msg): -(msg.len as int)
 s2 = if q = p.second: (q.first as int) + (q.second as int) else: -11
 s1 + s2

main() uses io:
 p1 = make_complex(true, {a})
 p2 = make_complex(false, {b})
 print_i(score(p1))
 print_i(score(p2))
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_methods_nested_pair":
        code = f"""
struct Pair<A, B>:
 a A
 b B

Pair<A, B>.swap() Pair<B, A>:
 Pair<B, A>{{a=self.b b=self.a}}

struct Wrap<T>:
 inner T
 tag uint

Wrap<T>.unwrap() T: self.inner
Wrap<T>.with_tag(t uint) Wrap<T>: Wrap<T>{{inner=self.inner tag=t}}

main() uses io:
 p = Pair<int, Pair<byte, uint>>{{a=-{a} b=Pair<byte, uint>{{a={b & 255} b={c}}}}}
 w = Wrap<Pair<int, Pair<byte, uint>>>{{inner=p tag=7}}.with_tag(19)
 q = w.unwrap().swap()
 r = q.a.swap()
 print_u(w.tag)
 print_u(r.a)
 print_u(r.b as uint)
 print_i(q.b)
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_zst_in_generics":
        code = f"""
struct Empty

struct Pair<A, B>:
 a A
 b B

struct Wrap<T>:
 v T

enum Res<T, E>:
 Ok(T)
 Err(E)

id<T>(x T) T: x

check_res(r Res<Empty, int>) int:
 match r:
  Ok(_): {a}
  Err(e): e

main() uses io:
 p = Pair<Empty, uint>{{a=Empty{{}} b={b}}}
 w = id<Wrap<Empty>>(Wrap<Empty>{{v=Empty{{}}}})
 _ = w
 r1 = Res<Empty, int>.Ok(Empty{{}})
 r2 = Res<Empty, int>.Err(-{c})
 oe ?Empty = Empty{{}}
 oen ?Empty = none
 k1 = if _ = oe: 10 else: 20
 k2 = if _ = oen: 30 else: 40
 print_u(Empty.size)
 print_u(Pair<Empty, uint>.size)
 print_u(p.b + k1 + k2)
 print_i(check_res(r1) + check_res(r2))
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_zst_array_pass_ret":
        code = f"""
import std/vec

struct Empty

make_zst_arr() Empty[4]:
 [Empty{{}}, Empty{{}}, Empty{{}}, Empty{{}}]

touch_arr(arr Empty[4], seed uint) uint:
 acc = seed
 for i..4:
  e = arr[i]
  _ = e
  acc = acc * 3 + i + 1
 acc

main() uses io alloc:
 a = make_zst_arr()
 r = touch_arr(a, {a})
 use v = vec.new<Empty>()
 for _..{(b % 10) + 3}:
  v.push(Empty{{}})
 print_u(r)
 print_u(v.len)
 print_u(Empty.size)
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_zst_tuples_nested":
        code = f"""
struct Empty

mk_tup(n uint, s str) (Empty, uint, str):
 (Empty{{}}, n * {a} + {b}, s)

mk_nested(ok bool) ((Empty, byte), (uint, ?Empty)):
 oe ?Empty = if ok: Empty{{}} else: none
 ((Empty{{}}, {(c & 127) + 1}), ({a + b}, oe))

main() uses io:
 e, n, s = mk_tup({c}, "zst_ok")
 _ = e
 left, right = mk_nested(true)
 _, bv = left
 uv, oe = right
 got = if _ = oe: 1 else: 0
 _, right2 = mk_nested(false)
 _, oe2 = right2
 got2 = if _ = oe2: 1 else: 0
 print_u(n + s.len + (bv as uint) + uv + got * 10 + got2)
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_opt_of_enum_and_enum_of_opt":
        code = f"""
struct Empty
struct Pair<A, B>:
 a A
 b B

enum Res<T, E>:
 Ok(T)
 Err(E)

eval_opt_res(x ?Res<Pair<int, byte>, str>) int:
 r = x else return -99
 match r:
  Ok(p): p.a * 10 + (p.b as int)
  Err(s): -(s.len as int)

eval_res_opt(x Res<?Pair<int, Empty>, ?uint>) int:
 match x:
  Ok(op): if p = op: p.a + 7 else: -3
  Err(ou): if u = ou: -(u as int) else: -5

main() uses io:
 a1 ?Res<Pair<int, byte>, str> = Res<Pair<int, byte>, str>.Ok(Pair<int, byte>{{a={a} b={b & 127}}})
 a2 ?Res<Pair<int, byte>, str> = Res<Pair<int, byte>, str>.Err("fail_msg")
 a3 ?Res<Pair<int, byte>, str> = none
 b1 = Res<?Pair<int, Empty>, ?uint>.Ok(Pair<int, Empty>{{a={c} b=Empty{{}}}})
 b2 = Res<?Pair<int, Empty>, ?uint>.Ok(none)
 b3 = Res<?Pair<int, Empty>, ?uint>.Err({a})
 b4 = Res<?Pair<int, Empty>, ?uint>.Err(none)
 print_i(eval_opt_res(a1) + eval_opt_res(a2) + eval_opt_res(a3))
 print_i(eval_res_opt(b1) + eval_res_opt(b2) + eval_res_opt(b3) + eval_res_opt(b4))
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_diamond_instantiations":
        code = f"""
struct Pair<A, B>:
 a A
 b B

sum_p(p Pair<Pair<int, byte>, Pair<f64, bool>>) int:
 x = p.a.a + (p.a.b as int)
 y = (p.b.a as int) + (if p.b.b: 100 else: -100)
 x + y

flip<A, B, C, D>(p Pair<Pair<A, B>, Pair<C, D>>) Pair<Pair<D, C>, Pair<B, A>>:
 Pair<Pair<D, C>, Pair<B, A>>{{
  a=Pair<D, C>{{a=p.b.b b=p.b.a}}
  b=Pair<B, A>{{a=p.a.b b=p.a.a}}
 }}

main() uses io:
 p = Pair<Pair<int, byte>, Pair<f64, bool>>{{
  a=Pair<int, byte>{{a=-{a} b={(b & 127) + 1}}}
  b=Pair<f64, bool>{{a={c}.25 b=true}}
 }}
 q = flip<int, byte, f64, bool>(p)
 print_i(sum_p(p))
 print_i(q.b.b + (q.b.a as int) + (q.a.b as int) + (if q.a.a: 1 else: 0))
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    if tpl == "gen_fixed_array_struct":
        code = f"""
struct Empty
struct Pair<A, B>:
 a A
 b B

struct Arr<T>:
 items T[4]

Arr<T>.at(i uint) T: self.items[i]

main() uses io:
 ae = Arr<Empty>{{items=[Empty{{}}, Empty{{}}, Empty{{}}, Empty{{}}]}}
 _ = ae.at(2)
 ab = Arr<byte>{{items=[{a & 127}, {b & 127}, {c & 127}, {(a + b) & 127}]}}
 ap = Arr<Pair<uint, f64>>{{items=[
  Pair<uint, f64>{{a=1 b=1.5}},
  Pair<uint, f64>{{a=2 b=2.5}},
  Pair<uint, f64>{{a=3 b=3.5}},
  Pair<uint, f64>{{a=4 b=4.5}},
 ]}}
 ao = Arr<?int>{{items=[{a}, none, -{b}, {c}]}}
 sum int = 0
 for i..4:
  sum += (ab.at(i) as int) + (ap.at(i).a as int) + (ap.at(i).b as int) + (ao.at(i) ?? -5)
 print_i(sum)
"""
        return MatrixCase(seed, "generics_zst", tpl, code)

    # gen_multi_payload_enum_or_match
    code = f"""
struct Empty

enum Node<T>:
 Leaf
 Single(T)
 Pair(T, uint)
 Quad(T, T, byte, Empty)

score<T>(n Node<T>) uint:
 match n:
  .Leaf: 1
  Single(x): (x as uint) * 2
  Pair(x, w): (x as uint) + w * 3
  Quad(x, y, b, _): (x as uint) + (y as uint) + (b as uint) * 5

ret_triple<T, U>(x T, y ?U) (T, ?U, Empty):
 (x, y, Empty{{}})

main() uses io:
 s1 = score<uint>(Node<uint>.Leaf) + score<uint>(Node<uint>.Single({a}))
 s2 = score<uint>(Node<uint>.Pair({b}, {c})) + score<uint>(Node<uint>.Quad({a}, {b}, {c & 127}, Empty{{}}))
 t0, t1, _ = ret_triple<uint, int>({a + b}, -{c})
 print_u(s1 + s2 + t0)
 print_i(t1 ?? 0)
"""
    return MatrixCase(seed, "generics_zst", tpl, code)


# =============================================================================
# Category 3: Generics x Structural `iface` x Closures (`Fn`) x `fn` ptrs (9)
# =============================================================================

def _gen_iface_closures(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "iface_gen_struct_multi_ret",
        "iface_in_generic_fn_with_closure",
        "iface_method_taking_closure",
        "iface_multi_concrete_plus_fnptr",
        "gen_struct_holding_fnptr_iface",
        "nested_closures_const_slice_iface",
        "closure_returning_sret_opt_err_tup",
        "gen_fold_combinator_iface_fnptr",
        "closure_capturing_gen_struct_early_ret",
    ]
    tpl = _pick(tpls, slot, 303)
    a = rng.randint(2, 30)
    b = rng.randint(3, 25)
    c = rng.randint(5, 20)

    if tpl == "iface_gen_struct_multi_ret":
        code = f"""
struct Big24:
 x uint
 y uint
 z uint

iface Worker:
 calc(v int) int
 label() str
 maybe(v int) ?int
 make_big(k uint) Big24
 pair(k uint) (int, uint)

struct GenW<T>:
 seed T
 tag str

GenW<T>.calc(v int) int: (self.seed as int) + v * {a}
GenW<T>.label() str: self.tag
GenW<T>.maybe(v int) ?int: if v > 0: v + (self.seed as int) else: none
GenW<T>.checked(v int) int!bad:
 if v < 0: fail bad
 v * 2 + (self.seed as int)
GenW<T>.make_big(k uint) Big24:
 s = self.seed as uint
 Big24{{x=s + k y=s * 2 + k z=s * 3 + k}}
GenW<T>.pair(k uint) (int, uint):
 (-(self.seed as int), (self.seed as uint) + k)

run_w(w Worker) int:
 acc = w.calc({b}) + (w.label().len as int)
 acc += w.maybe({c}) ?? -7
 acc += w.maybe(-1) ?? -3
 bg = w.make_big({c})
 p0, p1 = w.pair({b})
 acc + (bg.x as int) + (bg.y as int) + (bg.z as int) + p0 + (p1 as int)

main() uses io:
 w1 = GenW<uint>{{seed={a} tag="alpha"}}
 w2 = GenW<byte>{{seed={(b & 127) + 1} tag="beta_long"}}
 c1 = w1.checked({a}) !bad: -50
 c2 = w2.checked(-2) !bad: -5
 print_i(run_w(&w1) + c1)
 print_i(run_w(&w2) + c2)
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "iface_in_generic_fn_with_closure":
        code = f"""
iface Scorer:
 score(x uint) uint

struct Mult<T>:
 factor T

Mult<T>.score(x uint) uint: x * (self.factor as uint)

combine<T>(xs const []T, sc Scorer, f Fn(uint, uint) uint) uint:
 acc uint = 0
 for i, x in xs:
  acc = f(acc, sc.score((x as uint) + i))
 acc

main() uses io:
 m = Mult<uint>{{factor={a}}}
 arr uint[5] = [{a}, {b}, {c}, {a + b}, {b + c}]
 bias = {c}
 res = combine<uint>(arr[..], &m, |acc, v| acc + v + bias)
 print_u(res)
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "iface_method_taking_closure":
        code = f"""
struct Res24:
 a uint
 b uint
 c uint

iface Mapper:
 apply_opt(x int, f fn(int) int) ?int
 apply_big(x uint, f fn(uint) uint) Res24

struct BoxM<T>:
 base T

BoxM<T>.apply_opt(x int, f fn(int) int) ?int:
 v = f(x + (self.base as int))
 if v >= 0: v else: none

BoxM<T>.apply_big(x uint, f fn(uint) uint) Res24:
 r = f(x + (self.base as uint))
 Res24{{a=r b=r * 2 c=r * 3}}

mul_add(z int) int: z * 2 + {a}
add_k(u uint) uint: u + {a}

with_closure(f Fn(uint) Res24, x uint) Res24: f(x)

run(m Mapper, k int) int:
 o1 = m.apply_opt({a}, mul_add) ?? -9
 o2 = m.apply_opt(-100, mul_add) ?? -4
 bg = m.apply_big({b}, add_k)
 bg2 = with_closure(|u| m.apply_big(u + (k as uint), add_k), {c})
 o1 + o2 + (bg.a as int) + (bg.b as int) + (bg.c as int) + (bg2.a as int) + (bg2.c as int)

main() uses io:
 bm = BoxM<uint>{{base={c}}}
 print_i(run(&bm, {a}))
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "iface_multi_concrete_plus_fnptr":
        code = f"""
iface Op:
 eval(x uint) uint

struct AddOp:
 k uint
 fn_post fn(uint) uint

AddOp.eval(x uint) uint:
 self.fn_post(x + self.k)

struct MulOp:
 k uint
 fn_post fn(uint) uint

MulOp.eval(x uint) uint:
 self.fn_post(x * self.k)

post1(v uint) uint: v ^ 0x55
post2(v uint) uint: v + 13

drive(a Op, b Op, xs const []uint) uint:
 acc uint = 0
 for i, x in xs:
  acc += if (i & 1) == 0: a.eval(x) else: b.eval(x)
 acc

main() uses io:
 o1 = AddOp{{k={a} fn_post=post1}}
 o2 = MulOp{{k={b} fn_post=post2}}
 data uint[6] = [1, 2, 3, {a}, {b}, {c}]
 print_u(drive(&o1, &o2, data[..]))
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "gen_struct_holding_fnptr_iface":
        code = f"""
iface Runner:
 step(x uint) uint

struct Pipe<T>:
 cur T
 f fn(T) T

Pipe<T>.step(x uint) uint:
 nxt = self.f(self.cur)
 (nxt as uint) + x

inc_u(x uint) uint: x * 3 + {a}
inc_b(x byte) byte: ((x as uint) + {b}) as byte

run_all(r1 Runner, r2 Runner) uint:
 r1.step({c}) + r2.step({a})

main() uses io:
 p1 = Pipe<uint>{{cur={b} f=inc_u}}
 p2 = Pipe<byte>{{cur={(c & 63) + 1} f=inc_b}}
 print_u(run_all(&p1, &p2))
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "nested_closures_const_slice_iface":
        code = f"""
iface Tag:
 weight() uint

struct Item:
 w uint

Item.weight() uint: self.w

with_outer(f Fn(uint) uint) uint: f({a})
with_inner(f Fn(uint) uint) uint: f({b})

run(xs const []uint, tag str, t Tag) uint:
 acc uint = 0
 r = with_outer(|x| {{
  for i, v in xs:
   acc += v * (i + 1)
  with_inner(|y| acc + x * y + tag.len + t.weight())
 }})
 r + acc

main() uses io:
 it = Item{{w={c}}}
 arr uint[4] = [{a}, {b}, {c}, 9]
 print_u(run(arr[..], "nested", &it))
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "closure_returning_sret_opt_err_tup":
        code = f"""
struct Big32:
 a uint
 b uint
 c uint
 d uint

call_big(f Fn(uint) Big32) Big32: f({a})
call_opt(f Fn(int) ?int, x int) ?int: f(x)
call_tup(f Fn(uint) (uint, int), x uint) (uint, int): f(x)

wrap_err(x int, f Fn(int) ?int) int!bad:
 v = f(x) else fail bad
 v

main() uses io:
 k = {b}
 bg = call_big(|n| Big32{{a=n b=n + k c=n * k d=n + k * 2}})
 o1 = call_opt(|x| if x > 0: x + (k as int) else: none, {c}) ?? -1
 o2 = call_opt(|x| if x > 0: x + (k as int) else: none, -2) ?? -7
 e1 = wrap_err({a}, |x| if x >= 0: x + (k as int) else: none) !bad: -99
 e2 = wrap_err(-1, |x| if x >= 0: x + (k as int) else: none) !bad: -11
 t0, t1 = call_tup(|n| (n + k, -(n as int)), {c})
 print_u(bg.a + bg.b + bg.c + bg.d + t0)
 print_i(o1 + o2 + e1 + e2 + t1)
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    if tpl == "gen_fold_combinator_iface_fnptr":
        code = f"""
iface Adjust:
 adj(v uint) uint

struct Bias:
 d uint
Bias.adj(v uint) uint: v + self.d

map_fold<T, R>(xs const []T, init R, f Fn(R, T) R) R:
 acc = init
 for x in xs:
  acc = f(acc, x)
 acc

mix(x uint) uint: (x * 7) ^ 19

main() uses io:
 bs = Bias{{d={a}}}
 adj Adjust = &bs
 fp = mix
 arr uint[5] = [{a}, {b}, {c}, 11, 13]
 r = map_fold<uint, uint>(arr[..], {b}, |acc, x| acc + adj.adj(fp(x)))
 print_u(r)
"""
        return MatrixCase(seed, "iface_closures", tpl, code)

    # closure_capturing_gen_struct_early_ret
    code = f"""
struct Counter<T>:
 val T
 hits uint

Counter<T>.bump_checked(delta T, limit uint) uint!over:
 f = |d T| {{
  self.val = self.val + d
  self.hits += 1
  self.val as uint
 }}
 v = f(delta)
 if v > limit: fail over
 v

main() uses io:
 ct = Counter<uint>{{val={a} hits=0}}
 r1 = ct.bump_checked({b}, 1000) !over: 999
 r2 = ct.bump_checked({c}, {a + b}) !over: 888
 print_u(r1)
 print_u(r2)
 print_u(ct.hits)
"""
    return MatrixCase(seed, "iface_closures", tpl, code)


# =============================================================================
# Category 4: M3b Auto-Drop x !err x ?T x match/if/for/defer/early-ret (9)
# =============================================================================

OWNER_PRELUDE = """import std/str
import std/vec

mut g_drops uint = 0
mut g_trace uint = 0

struct Owner:
 id uint
 buf str.Buf
 subs vec.Vec<str.Buf>

Owner.close() uses state:
 g_drops += 1
 g_trace = g_trace * 31 + self.id

mk_owner(id uint) Owner uses alloc:
 b = f"id={id}"
 subs = vec.new<str.Buf>()
 subs.push(f"sub={id}")
 Owner{id=id buf=b subs=subs}
"""


def _gen_autodrop_cf(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "drop_enum_match_val_wild_or",
        "drop_opt_if_while_else_q",
        "drop_fallible_multi_arg_fstr",
        "drop_field_replace_and_vec_for",
        "drop_defer_interleave_early_ret",
        "drop_if_expr_owner_return",
        "drop_nested_pair_enum_partial",
        "drop_loop_break_continue_err",
        "drop_chained_fstr_view_fallible",
    ]
    tpl = _pick(tpls, slot, 404)
    a = rng.randint(1, 9)
    b = rng.randint(2, 9)
    c = rng.randint(3, 9)

    if tpl == "drop_enum_match_val_wild_or":
        code = OWNER_PRELUDE + f"""
enum Payload:
 Empty
 One(Owner)
 Two(Owner, Owner)
 Tag(uint)

consume(p Payload) uint uses alloc state:
 match p:
  One(o): o.id + o.buf.len + o.subs.len
  Two(x, y): x.id + y.id + x.buf.len + y.buf.len
  .Empty | Tag(_): 5

discard_wild(p Payload) uint uses state:
 match p:
  .Empty: 1
  _: 2

main() uses io alloc state:
 s1 = consume(Payload.One(mk_owner({a})))
 s2 = consume(Payload.Two(mk_owner({b}), mk_owner({c})))
 s3 = consume(Payload.Tag(7))
 s4 = discard_wild(Payload.One(mk_owner({a + 1})))
 s5 = discard_wild(Payload.Empty)
 print_u(s1 + s2 + s3 + s4 + s5)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_opt_if_while_else_q":
        code = OWNER_PRELUDE + f"""
maybe_owner(flag bool, id uint) ?Owner uses alloc:
 if flag: mk_owner(id) else: none

unwrap_else(flag bool, id uint) uint uses alloc state:
 o = maybe_owner(flag, id) else return 99
 o.id + o.buf.len

unwrap_q(flag bool, id uint) ?uint uses alloc state:
 o = maybe_owner(flag, id)?
 o.id * 10 + o.subs.len

main() uses io alloc state:
 acc uint = 0
 if o = maybe_owner(true, {a}):
  acc += o.id + o.buf.len
 if o = maybe_owner(false, {b}):
  acc += o.id
 n uint = 0
 while maybe_owner(n < 3, n + 1) as o:
  acc += o.id
  n += 1
 acc += unwrap_else(true, {c})
 acc += unwrap_else(false, {c})
 acc += unwrap_q(true, {a + 2}) ?? 0
 acc += unwrap_q(false, {b + 2}) ?? 7
 print_u(acc)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_fallible_multi_arg_fstr":
        code = OWNER_PRELUDE + f"""
may_fail(flag bool, v uint) uint!boom:
 if flag: fail boom
 v

take_all(o1 Owner, s1 str.Buf, o2 Owner, s2 str.Buf, n uint) uint uses alloc state:
 o1.id + o2.id + s1.len + s2.len + n

drive(fail_first bool, fail_second bool) uint!boom uses alloc state:
 take_all(
  mk_owner({a}),
  f"a={{may_fail(fail_first, {b})?}}",
  mk_owner({c}),
  f"b={{may_fail(fail_second, {a + b})?}}",
  11
 )

main() uses io alloc state:
 r1 = drive(false, false) !boom: 100
 r2 = drive(true, false) !boom: 200
 r3 = drive(false, true) !boom: 300
 print_u(r1 + r2 + r3)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_field_replace_and_vec_for":
        code = OWNER_PRELUDE + f"""
struct Holder:
 first Owner
 second Owner

next_owner(ok bool, id uint) Owner!bad uses alloc:
 if !ok: fail bad
 mk_owner(id)

run_replace(ok bool, id uint) uint!bad uses alloc state:
 h = Holder{{first=mk_owner(1) second=mk_owner(2)}}
 h.second = next_owner(ok, id)?
 h.first = mk_owner(5)
 h.first.id + h.second.id

main() uses io alloc state:
 acc uint = 0
 acc += run_replace(true, 3) !bad: 50
 acc += run_replace(false, 4) !bad: 60
 if true:
  use v = vec.new<Owner>()
  v.push(mk_owner({a}))
  v.push(mk_owner({b}))
  v.push(mk_owner({c}))
  for i..v.len:
   x = &v[i]
   acc += x.id + x.buf.len
 print_u(acc)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_defer_interleave_early_ret":
        code = OWNER_PRELUDE + f"""
mut g_defers uint = 0

work(mode uint) uint!bad uses alloc state:
 o1 = mk_owner(1)
 defer: g_defers = g_defers * 10 + 1
 o2 = mk_owner(2)
 defer: g_defers = g_defers * 10 + 2
 if mode == 1:
  return o1.id + o2.id
 if mode == 2:
  fail bad
 o3 = mk_owner(3)
 defer: g_defers = g_defers * 10 + 3
 o1.id + o2.id + o3.id

main() uses io alloc state:
 r0 = work(0) !bad: 77
 r1 = work(1) !bad: 88
 r2 = work(2) !bad: 99
 print_u(r0 + r1 + r2)
 print_u(g_drops)
 print_u(g_trace)
 print_u(g_defers)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_if_expr_owner_return":
        code = OWNER_PRELUDE + f"""
pick_owner(flag bool) Owner uses alloc:
 if flag: mk_owner({a}) else: mk_owner({b})

main() uses io alloc state:
 acc uint = 0
 if true:
  x = pick_owner(true)
  y = pick_owner(false)
  acc = x.id + y.id + x.buf.len + y.buf.len
 print_u(acc)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_nested_pair_enum_partial":
        code = OWNER_PRELUDE + f"""
struct Pair<A, B>:
 left A
 right B

enum Boxed:
 One(Owner)
 Two(Pair<Owner, Owner>)
 Empty

run_boxed(b Boxed) uint uses alloc state:
 match b:
  One(o): o.id
  Two(p): p.left.id * 10 + p.right.id
  .Empty: 0

main() uses io alloc state:
 s1 = run_boxed(Boxed.One(mk_owner({a})))
 s2 = run_boxed(Boxed.Two(Pair<Owner, Owner>{{left=mk_owner({b}) right=mk_owner({c})}}))
 s3 = run_boxed(Boxed.Empty)
 print_u(s1 + s2 + s3)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    if tpl == "drop_loop_break_continue_err":
        code = OWNER_PRELUDE + f"""
loop_work(fail_at uint) uint!bad uses alloc state:
 acc uint = 0
 for i..6:
  o = mk_owner(i + 1)
  if i == fail_at: fail bad
  if (i & 1) == 1: continue
  acc += o.id + o.buf.len
  if i == 4: break
 acc

main() uses io alloc state:
 r1 = loop_work(99) !bad: 500
 r2 = loop_work(3) !bad: 600
 print_u(r1 + r2)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "autodrop_cf", tpl, code)

    # drop_chained_fstr_view_fallible
    code = OWNER_PRELUDE + f"""
Owner.check(a str, b str, fail_now bool) uint!bad:
 if fail_now: fail bad
 self.id + a.len + b.len + self.buf.len

drive(fail_now bool) uint!bad uses alloc state:
 o = mk_owner({a})
 o.check(f"x={{o.id + {b}}}", f"y={{o.buf}}:{c}", fail_now)?

main() uses io alloc state:
 r1 = drive(false) !bad: 100
 r2 = drive(true) !bad: 200
 print_u(r1 + r2)
 print_u(g_drops)
 print_u(g_trace)
"""
    return MatrixCase(seed, "autodrop_cf", tpl, code)


# =============================================================================
# Category 5: Compile-Time Reflection x Generics x Packed x Nested Structs (8)
# =============================================================================

def _gen_reflection(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "refl_plain_nested_walker",
        "refl_packed_struct_mixed",
        "refl_generic_wrap_pair",
        "refl_slice_str_opt_array",
        "refl_has_close_and_size",
        "refl_generic_hasher_fstr",
        "refl_kind_enum_tuple_scalar",
        "refl_zero_and_eq_generic",
    ]
    tpl = _pick(tpls, slot, 505)
    a = rng.randint(1, 50)
    b = rng.randint(2, 40)
    c = rng.randint(3, 30)

    if tpl == "refl_plain_nested_walker":
        code = f"""
struct Leaf:
 x int
 y byte
 ok bool

struct Outer:
 tag str
 leaf Leaf
 count uint

walk<T>(v *T) uint:
 if T.kind == "struct":
  acc uint = T.field_count * 10 + T.size
  for i, f in T.fields:
   acc = acc * 7 + f.name.len + f.offset + i + walk<f.type>(f.ptr(v))
  acc
 elif T.kind == "str":
  (*v).len
 elif T.kind == "bool":
  if *v: 1 else: 0
 elif T.is_int:
  if T.is_signed: ((*v as int) + 100) as uint else: *v as uint
 else:
  3

main() uses io:
 o = Outer{{tag="hello" leaf=Leaf{{x=-{a} y={b & 127} ok=true}} count={c}}}
 print_u(walk<Outer>(&o))
 print_u(Outer.field_count)
 print_u(Outer.size)
"""
        return MatrixCase(seed, "reflection", tpl, code)

    if tpl == "refl_packed_struct_mixed":
        code = f"""
packed struct PackedMix:
 b byte
 h half
 w word
 u uint
 s16 i16
 s32 i32
 s64 int
 f32v f32
 f64v f64

meta_hash<T>() uint:
 acc uint = T.size * 13 + T.field_count
 for i, f in T.fields:
  acc = acc * 31 + f.name.len + f.offset * 3 + i + f.type.size
 acc

main() uses io:
 p = PackedMix{{b={a & 127} h={b * 10} w={c * 100} u={a * 1000} s16=-{b} s32=-{c} s64=-{a} f32v=1.5 f64v=2.25}}
 print_u(meta_hash<PackedMix>())
 print_u((p.b as uint) + (p.h as uint) + (p.w as uint) + p.u)
 print_i((p.s16 as int) + (p.s32 as int) + p.s64 + (p.f32v as int) + (p.f64v as int))
"""
        return MatrixCase(seed, "reflection", tpl, code)

    if tpl == "refl_generic_wrap_pair":
        code = f"""
struct Wrap<T>:
 val T
 mark uint

struct Pair<A, B>:
 a A
 b B

describe<T>() uint:
 acc uint = T.name.len + T.size * 5 + T.field_count
 for i, f in T.fields:
  acc += f.offset + f.name.len + f.type.size + i
 acc

main() uses io:
 r1 = describe<Wrap<int>>()
 r2 = describe<Wrap<Pair<byte, f64>>>()
 r3 = describe<Pair<Wrap<uint>, Wrap<bool>>>()
 print_u(r1)
 print_u(r2)
 print_u(r3)
"""
        return MatrixCase(seed, "reflection", tpl, code)

    if tpl == "refl_slice_str_opt_array":
        code = f"""
struct Rich:
 cs const []uint
 label str
 opt ?int
 arr byte[4]

inspect<T>(v *T) uint:
 acc uint = T.size + T.field_count * 100
 for i, f in T.fields:
  acc += f.offset + f.name.len + f.type.size + i
  if f.type.kind == "str":
   acc += (*f.ptr(v)).len * 10
 acc

main() uses io:
 data uint[3] = [{a}, {b}, {c}]
 r = Rich{{cs=data[..] label="rich_ok" opt={a} arr=[1, 2, 3, 4]}}
 print_u(inspect<Rich>(&r))
 print_u(r.cs.len + (r.arr[2] as uint))
 print_i(r.opt ?? -1)
"""
        return MatrixCase(seed, "reflection", tpl, code)

    if tpl == "refl_has_close_and_size":
        code = f"""
import std/str

struct Pod:
 a uint
 b byte

struct CustomOwn:
 id uint
CustomOwn.close(): _ = self.id

struct HasBuf:
 name str.Buf
 n uint

info<T>() uint:
 (if T.has_close: 1000 else: 0) + T.size * 10 + T.field_count

main() uses io alloc:
 print_u(info<Pod>())
 print_u(info<CustomOwn>())
 print_u(info<HasBuf>())
 print_u(info<str.Buf>())
"""
        return MatrixCase(seed, "reflection", tpl, code)

    if tpl == "refl_generic_hasher_fstr":
        code = f"""
import std/str

struct Pt:
 x int
 y int
 name str

struct Rect:
 origin Pt
 w uint
 h uint

dump<T>(v *T, out *str.Buf) uses alloc:
 if T.kind == "struct":
  out.push("{{")
  out.push(f"{{T.name}}:")
  for i, f in T.fields:
   if i > 0: out.push(",")
   out.push(f"{{f.name}}=")
   dump<f.type>(f.ptr(v), out)
  out.push("}}")
 elif T.kind == "str":
  out.push(*v)
 elif T.is_int:
  if T.is_signed: out.push(f"{{*v as int}}")
  else: out.push(f"{{*v as uint}}")
 else:
  out.push("?")

main() uses io alloc:
 r = Rect{{origin=Pt{{x=-{a} y={b} name="p0"}} w={c} h={a + b}}}
 use b = str.buf_new()
 dump<Rect>(&r, &b)
 puts(b.as_str())
"""
        return MatrixCase(seed, "reflection", tpl, code)

    if tpl == "refl_kind_enum_tuple_scalar":
        code = f"""
enum Color:
 Red
 Green
 Blue

kind_id<T>() uint:
 match T.kind:
  "int": 1
  "float": 2
  "bool": 3
  "str": 4
  "struct": 5
  "tuple": 6
  "array": 7
  "enum": 8
  _: 99

main() uses io:
 acc = kind_id<int>() + kind_id<f64>() * 10 + kind_id<bool>() * 100 + kind_id<str>() * 1000
 acc2 = kind_id<(int, byte)>() + kind_id<byte[4]>() * 10 + kind_id<Color>() * 100 + Color.variant_count * 1000
 print_u(acc)
 print_u(acc2)
"""
        return MatrixCase(seed, "reflection", tpl, code)

    # refl_zero_and_eq_generic
    code = f"""
struct Pair2:
 a int
 b uint

struct Box2:
 p Pair2
 flag bool

eq_r<T>(x *T, y *T) bool:
 if T.kind == "struct":
  for f in T.fields:
   if !eq_r<f.type>(f.ptr(x), f.ptr(y)): return false
  true
 else:
  *x == *y

zero_r<T>(x *T):
 for f in T.fields:
  if f.type.is_int: *f.ptr(x) = 0
  elif f.type.kind == "struct": zero_r<f.type>(f.ptr(x))

main() uses io:
 x = Box2{{p=Pair2{{a=-{a} b={b}}} flag=true}}
 y = Box2{{p=Pair2{{a=-{a} b={b}}} flag=true}}
 z = Box2{{p=Pair2{{a=-{a} b={c + 50}}} flag=true}}
 e1 = if eq_r<Box2>(&x, &y): 1 else: 0
 e2 = if eq_r<Box2>(&x, &z): 1 else: 0
 zero_r<Box2>(&x)
 print_u(e1 * 10 + e2)
 print_i(x.p.a + (x.p.b as int) + (if x.flag: 1 else: 0))
"""
    return MatrixCase(seed, "reflection", tpl, code)


# =============================================================================
# Category 6: const []T x str x Disjoint Splits x Defaults x Named Args x Multiline (8)
# =============================================================================

def _gen_slices_syntax(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "syntax_named_reordered_eval_order",
        "syntax_const_slice_fstr_inclusive",
        "syntax_disjoint_split_mutate_resplit",
        "syntax_multiline_rhs_named_defaults",
        "syntax_packed_arr_const_slice_def",
        "syntax_generic_method_named_defaults",
        "syntax_arr_for_filter_slice",
        "syntax_fstr_eq_ne_disjoint_combo",
    ]
    tpl = _pick(tpls, slot, 606)
    a = rng.randint(2, 20)
    b = rng.randint(3, 20)
    c = rng.randint(4, 20)

    if tpl == "syntax_named_reordered_eval_order":
        code = f"""
const DEF_C uint = {c}

step(log *uint, d uint) uint:
 *log = *log * 10 + d
 *log

calc(a uint, b uint = {b}, c uint = DEF_C) uint:
 a * 100 + b * 10 + c

main() uses io:
 log uint = 0
 r1 = calc(c=step(&log, 3) a=step(&log, 1))
 r2 = calc(b=step(&log, 2) a=step(&log, 4) c=step(&log, 5))
 r3 = calc({a})
 print_u(r1)
 print_u(r2)
 print_u(r3)
 print_u(log)
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    if tpl == "syntax_const_slice_fstr_inclusive":
        code = f"""
sum_const(cs const []uint) uint:
 acc uint = 0
 for i, x in cs:
  acc += x * (i + 1)
 acc

tag_score(tag str, n uint) uint: tag.len * 10 + n

main() uses io alloc:
 arr uint[6] = [{a}, {b}, {c}, {a + 1}, {b + 2}, {c + 3}]
 mid = arr[1..5]
 r1 = sum_const(mid) + tag_score(f"len={{mid.len}}", mid.len)
 s = "abcdefghij"
 sub = s[2..7]
 r2 = sum_const(arr[..3]) + tag_score(f"sub={{sub}}", sub.len)
 inc_sum uint = 0
 for k in 1..=5: inc_sum += k * {a}
 print_u(r1)
 print_u(r2 + inc_sum)
 puts(sub)
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    if tpl == "syntax_disjoint_split_mutate_resplit":
        code = f"""
sum_c(cs const []uint) uint:
 acc uint = 0
 for i, x in cs: acc += x * (i + 1)
 acc

main() uses io:
 arr uint[8] = [1, 2, 3, 4, 5, 6, 7, 8]
 m uint = 3
 lo = arr[..m]
 hi = arr[m..]
 for i..lo.len: lo[i] += {a}
 for i..hi.len: hi[i] *= {b}
 s_lo = sum_c(lo)
 k uint = 2
 h0 = hi[..k]
 h1 = hi[k..]
 h0[0] += {c}
 h1[0] += {a + b}
 print_u(s_lo)
 print_u(sum_c(h0))
 print_u(sum_c(h1))
 print_u(sum_c(arr[..]))
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    if tpl == "syntax_multiline_rhs_named_defaults":
        code = f"""
pick(x uint, lo uint = {a}, hi uint = {b + 20}) uint:
 res =
  if x < lo: lo * 2
  elif x < hi: x + lo
  else: hi * 3
 res

main() uses io:
 v1 = (
  pick(x={a - 1}) +
  pick(hi=50 x={a + 5}) +
  pick(lo=1 x=100 hi=40)
 )
 v2 =
  match v1 & 3:
   0: pick(x={a})
   1: pick(x={b}, lo=1)
   _: pick(hi=60 x={c})
 print_u(v1 + v2)
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    if tpl == "syntax_packed_arr_const_slice_def":
        code = f"""
packed struct Rec:
 tag byte
 val word
 wide uint

score_recs(rs const []Rec, mult uint = {a}) uint:
 acc uint = 0
 for i, r in rs:
  acc += ((r.tag as uint) + (r.val as uint) + r.wide) * mult + i
 acc

main() uses io:
 arr Rec[3] = [
  Rec{{tag=1 val={a} wide={b * 10}}},
  Rec{{tag=2 val={b} wide={c * 10}}},
  Rec{{tag=3 val={c} wide={a * 10}}},
 ]
 print_u(score_recs(arr[..]))
 print_u(score_recs(arr[1..3], mult={b}))
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    if tpl == "syntax_generic_method_named_defaults":
        code = f"""
struct SliceBox<T>:
 name str
 data const []T

SliceBox<T>.weighted(scale uint = {a}, bias uint = {b}) uint:
 acc = self.name.len + bias
 for i, x in self.data:
  acc += (x as uint) * scale + i
 acc

main() uses io:
 uarr uint[4] = [{a}, {b}, {c}, 9]
 barr byte[4] = [1, 2, 3, 4]
 su = SliceBox<uint>{{name="u4" data=uarr[..]}}
 sb = SliceBox<byte>{{name="b4" data=barr[..]}}
 print_u(su.weighted())
 print_u(su.weighted(bias=100 scale=2))
 print_u(sb.weighted(scale={c}))
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    if tpl == "syntax_arr_for_filter_slice":
        code = f"""
struct PairU:
 x uint
 y uint

main() uses io:
 arr PairU[5] = [
  PairU{{x=1 y={a}}},
  PairU{{x=2 y={b}}},
  PairU{{x=3 y={c}}},
  PairU{{x=4 y={a + b}}},
  PairU{{x=5 y={b + c}}},
 ]
 acc uint = 0
 for i, p in arr if (p.x & 1) == 1:
  acc += (i + 1) * p.y
 s = "hello_world_qq"
 sc uint = 0
 for i, ch in s if ch >= 'a' && ch <= 'z':
  sc += (ch as uint) + i
 print_u(acc)
 print_u(sc)
"""
        return MatrixCase(seed, "slices_syntax", tpl, code)

    # syntax_fstr_eq_ne_disjoint_combo
    code = f"""
main() uses io alloc:
 arr uint[6] = [{a}, {b}, {c}, {a + 1}, {b + 2}, {c + 3}]
 arr[1] += 10
 arr[3] += 20
 m uint = 3
 left = arr[..m]
 right = arr[m..]
 eq1 = if f"{{left[0]}}-{{right[0]}}" == f"{{{a}}}-{{{a + 21}}}": 1 else: 0
 ne1 = if f"{{left[1]}}" != "0": 1 else: 0
 s = "0123456789"
 sub = s[2..6]
 eq2 = if f"[{{sub}}]" == "[2345]": 1 else: 0
 print_u(eq1 * 100 + ne1 * 10 + eq2)
 print_u(left[1] + right[0])
"""
    return MatrixCase(seed, "slices_syntax", tpl, code)


# =============================================================================
# Category 7: Large ABI Aggregates (24B..128B sret) x Methods x iface x Rec (8)
# =============================================================================

def _gen_large_abi(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "abi_sret_direct_method_iface_fn_closure",
        "abi_sret_recursion_24_40_64",
        "abi_sret_match_if_opt_err",
        "abi_nested_fixed_arrays_sret",
        "abi_tagged_enum_large_payloads",
        "abi_large_method_mut_self_closure",
        "abi_many_mixed_args_stack_spill",
        "abi_generic_sret_id_choose_packed",
    ]
    tpl = _pick(tpls, slot, 707)
    a = rng.randint(1, 25)
    b = rng.randint(2, 25)
    c = rng.randint(3, 25)

    if tpl == "abi_sret_direct_method_iface_fn_closure":
        code = f"""
struct S24: a, b, c uint
struct S40: v uint[5]
struct S64: v uint[8]
struct S128: v uint[16]

mk24(k uint) S24: S24{{a=k + 1 b=k * 2 + 3 c=k * 3 + 5}}
mk40(k uint) S40:
 s S40
 for i..5: s.v[i] = k * 7 + i * 11 + 1
 s
mk64(k uint) S64:
 s S64
 for i..8: s.v[i] = k * 13 + i * 17 + 2
 s
mk128(k uint) S128:
 s S128
 for i..16: s.v[i] = k * 19 + i * 23 + 3
 s

sum24(s S24) uint: s.a + s.b * 3 + s.c * 5
sum40(s S40) uint:
 acc uint = 0
 for i..5: acc += s.v[i] * (i + 1)
 acc
sum64(s S64) uint:
 acc uint = 0
 for i..8: acc += s.v[i] * (i + 1)
 acc
sum128(s S128) uint:
 acc uint = 0
 for i..16: acc += s.v[i] * (i + 1)
 acc

iface BigMaker:
 make64(k uint) S64
 fold128(s S128) uint

struct Maker:
 off uint
Maker.make64(k uint) S64: mk64(k + self.off)
Maker.fold128(s S128) uint: sum128(s) + self.off

call_cl(f Fn(S40) S64, x S40) S64: f(x)

main() uses io:
 m = Maker{{off={a}}}
 im BigMaker = &m
 fp24 = mk24
 fp128 = mk128
 s24 = fp24({b})
 s40 = mk40({c})
 s64_a = im.make64({b})
 s64_b = call_cl(|x| mk64(sum40(x) & 63), s40)
 s128 = fp128({a + c})
 print_u(sum24(s24))
 print_u(sum64(s64_a) + sum64(s64_b))
 print_u(im.fold128(s128))
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    if tpl == "abi_sret_recursion_24_40_64":
        code = f"""
struct S24: a, b, c uint
struct S64: v uint[8]

rec24(n uint, acc S24) S24:
 if n == 0: return acc
 nxt = S24{{a=acc.a + n b=acc.b ^ (n * 7) c=acc.c + acc.a}}
 rec24(n - 1, nxt)

rec64(n uint, acc S64) S64:
 if n == 0: return acc
 nxt = acc
 for i..8: nxt.v[i] = acc.v[i] + n * (i + 1)
 rec64(n - 1, nxt)

main() uses io:
 r24 = rec24(6, S24{{a={a} b={b} c={c}}})
 z64 S64
 for i..8: z64.v[i] = i + {a}
 r64 = rec64(5, z64)
 acc uint = r24.a + r24.b + r24.c
 for i..8: acc += r64.v[i] * (i + 1)
 print_u(acc)
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    if tpl == "abi_sret_match_if_opt_err":
        code = f"""
struct Big64: v uint[8]

mk(k uint) Big64:
 s Big64
 for i..8: s.v[i] = k * 11 + i * 3 + 1
 s

maybe_big(ok bool, k uint) ?Big64:
 if ok: mk(k) else: none

fallible_big(ok bool, k uint) Big64!nope:
 if !ok: fail nope
 mk(k)

sum64(s Big64) uint:
 acc uint = 0
 for i..8: acc += s.v[i] * (i + 1)
 acc

main() uses io:
 b1 = if true: mk({a}) else: mk({b})
 b2 = match {c & 3}:
  0: mk(10)
  1: mk(20)
  2: mk(30)
  _: mk(40)
 o1 = if x = maybe_big(true, {b}): sum64(x) else: 999
 o2 = if x = maybe_big(false, {b}): sum64(x) else: 777
 e1 = sum64(fallible_big(true, {c}) !nope: mk(0))
 e2 = sum64(fallible_big(false, {c}) !nope: mk(1))
 print_u(sum64(b1) + sum64(b2) + o1 + o2 + e1 + e2)
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    if tpl == "abi_nested_fixed_arrays_sret":
        code = f"""
struct S24: a, b, c uint
struct S40: v uint[5]
struct Nested:
 a S24
 b S40
 tail byte[17]

mk_nested(k uint) Nested:
 n Nested
 n.a = S24{{a=k b=k + 2 c=k + 4}}
 for i..5: n.b.v[i] = k * 5 + i
 for i..17: n.tail[i] = ((k + i * 3) & 255) as byte
 n

transform(n Nested, d uint) Nested:
 out = n
 out.a.b += d
 out.b.v[2] += d * 3
 out.tail[16] = ((out.tail[16] as uint + d) & 255) as byte
 out

main() uses io:
 n = transform(mk_nested({a}), {b})
 acc uint = n.a.a + n.a.b + n.a.c
 for i..5: acc += n.b.v[i]
 for i..17: acc += (n.tail[i] as uint) * (i + 1)
 print_u(acc)
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    if tpl == "abi_tagged_enum_large_payloads":
        code = f"""
struct S40: v uint[5]
struct S128: v uint[16]

enum BigE:
 Small(byte)
 Mid(S40)
 Huge(S128)

mk_mid(k uint) BigE:
 s S40
 for i..5: s.v[i] = k + i * 7
 BigE.Mid(s)

mk_huge(k uint) BigE:
 s S128
 for i..16: s.v[i] = k * 3 + i * 11
 BigE.Huge(s)

iface EvalE:
 eval(e BigE) uint

struct Ev:
 bias uint
Ev.eval(e BigE) uint:
 v = match e:
  Small(b): b as uint
  Mid(s): s.v[0] + s.v[2] + s.v[4]
  Huge(s): s.v[0] + s.v[7] + s.v[15]
 v + self.bias

main() uses io:
 ev = Ev{{bias={a}}}
 ie EvalE = &ev
 r = ie.eval(BigE.Small({b & 127})) + ie.eval(mk_mid({c})) + ie.eval(mk_huge({a + b}))
 print_u(r)
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    if tpl == "abi_large_method_mut_self_closure":
        code = f"""
struct State64:
 v uint[8]

State64.bump_and_copy(delta uint, f Fn(State64) uint) (State64, uint):
 for i..8: self.v[i] += delta + i
 snap = *self
 (snap, f(snap))

main() uses io:
 st State64
 for i..8: st.v[i] = {a} + i * 2
 k = {b}
 cp, score = st.bump_and_copy({c}, |s| s.v[0] + s.v[3] * k + s.v[7])
 acc uint = score
 for i..8: acc += cp.v[i] + st.v[i]
 print_u(acc)
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    if tpl == "abi_many_mixed_args_stack_spill":
        code = f"""
struct S24: a, b, c uint
struct S40: v uint[5]

mix_many(
 a0 uint, a1 int, f0 f64, a2 uint, f1 f32,
 s1 S24, a3 uint, f2 f64, xs const []uint, s2 S40, a4 uint, a5 int
) S24:
 acc uint = a0 + a2 + a3 + a4 + (a1 + a5) as uint
 acc += (f0 as uint) + (f1 as uint) + (f2 as uint)
 for x in xs: acc += x
 for i..5: acc += s2.v[i]
 S24{{a=s1.a + acc b=s1.b + a0 + a4 c=s1.c + xs.len}}

main() uses io:
 s1 = S24{{a={a} b={b} c={c}}}
 s2 S40
 for i..5: s2.v[i] = {a} + i * 3
 arr uint[3] = [10, 20, 30]
 r = mix_many(1, -2, 3.5, 4, 5.25, s1, 6, 7.5, arr[..], s2, 8, 9)
 print_u(r.a)
 print_u(r.b)
 print_u(r.c)
"""
        return MatrixCase(seed, "large_abi", tpl, code)

    # abi_generic_sret_id_choose_packed
    code = f"""
struct S17: b byte[17]
struct S40: v uint[5]
struct S128: v uint[16]
packed struct OddP:
 a byte
 b half
 c word
 d uint
 e f64

id<T>(x T) T: x
choose<T>(flag bool, a T, b T) T: if flag: a else: b

main() uses io:
 s17 S17
 for i..17: s17.b[i] = (({a} + i * 5) & 255) as byte
 r17 = id<S17>(s17)
 s40a S40
 s40b S40
 for i..5:
  s40a.v[i] = {b} + i
  s40b.v[i] = {c} + i * 2
 r40 = choose<S40>(true, s40a, s40b)
 s128 S128
 for i..16: s128.v[i] = {a} * 3 + i
 r128 = id<S128>(s128)
 op = id<OddP>(OddP{{a={a & 127} b={b * 3} c={c * 7} d=1000 e=4.5}})
 acc uint = (r17.b[0] as uint) + (r17.b[16] as uint) + r40.v[4] + r128.v[15]
 acc += (op.a as uint) + (op.b as uint) + (op.c as uint) + op.d + (op.e as uint)
 print_u(acc)
"""
    return MatrixCase(seed, "large_abi", tpl, code)


# =============================================================================
# Category 8: Quadruple / Quintuple Mega-Compositions (5)
# =============================================================================

def _gen_mega_combo(rng: random.Random, seed: int, slot: int) -> MatrixCase:
    tpls = [
        "mega_kw_gen_iface_sret_closure",
        "mega_autodrop_refl_named_defaults",
        "mega_zst_enum_opt_err_sret_split",
        "mega_packed_refl_closure_iface_err",
        "mega_all_features_kitchen_sink",
    ]
    tpl = _pick(tpls, slot, 808)
    a = rng.randint(2, 20)
    b = rng.randint(3, 20)
    c = rng.randint(4, 20)

    if tpl == "mega_kw_gen_iface_sret_closure":
        code = f"""
struct Big40:
 register uint[5]

iface Virtual:
 inline(xs const []uint, f fn(uint) uint) Big40

struct Template<T>:
 restrict T
 sizeof uint

Template<T>.inline(xs const []uint, f fn(uint) uint) Big40:
 out Big40
 for i..5:
  v = if i < xs.len: xs[i] else: self.sizeof
  out.register[i] = f(v + (self.restrict as uint) + i)
 out

step_u(u uint) uint: u * 3 + {c}

apply_cl(f Fn(uint) uint, x uint) uint: f(x)

run_mega<T>(w Virtual, xs const []uint, bias T) uint:
 bg = w.inline(xs, step_u)
 acc uint = 0
 for i..5: acc += apply_cl(|u| u * (i + 1) + (bias as uint), bg.register[i])
 acc

main() uses io:
 t = Template<uint>{{restrict={a} sizeof={b}}}
 arr uint[4] = [{a}, {b}, {c}, 11]
 print_u(run_mega<byte>(&t, arr[..], {c & 127}))
"""
        return MatrixCase(seed, "mega_combo", tpl, code)

    if tpl == "mega_autodrop_refl_named_defaults":
        code = OWNER_PRELUDE + f"""
struct MetaRec:
 a uint
 b int
 tag str

refl_score<T>(v *T, mult uint = {a}, bias uint = {b}) uint:
 acc = T.size * mult + bias
 for i, f in T.fields:
  acc += f.name.len + f.offset + i
  if f.type.kind == "str": acc += (*f.ptr(v)).len * 5
 acc

run_step(ok bool, id uint, rec *MetaRec) uint!bad uses alloc state:
 o = mk_owner(id)
 if !ok: fail bad
 o.id + o.buf.len + refl_score<MetaRec>(rec, bias={c} mult=2)

main() uses io alloc state:
 r = MetaRec{{a={a} b=-{b} tag="mega"}}
 v1 = run_step(true, 1, &r) !bad: 100
 v2 = run_step(false, 2, &r) !bad: 200
 print_u(v1 + v2)
 print_u(g_drops)
 print_u(g_trace)
"""
        return MatrixCase(seed, "mega_combo", tpl, code)

    if tpl == "mega_zst_enum_opt_err_sret_split":
        code = f"""
struct Empty
struct S32: v uint[4]

enum Res<T, E>:
 Ok(T)
 Err(E)

compute(xs const []uint, ok bool) Res<(S32, Empty), uint>!bad:
 if !ok: fail bad
 s S32
 for i..4:
  s.v[i] = if i < xs.len: xs[i] * {a} + i else: {b}
 Res<(S32, Empty), uint>.Ok((s, Empty{{}}))

main() uses io:
 arr uint[6] = [1, 2, 3, 4, 5, 6]
 arr[0] += {a}
 arr[4] += {b}
 m uint = 3
 lo = arr[..m]
 hi = arr[m..]
 r1 = compute(lo, true) !bad: Res<(S32, Empty), uint>.Err(99)
 r2 = compute(hi, false) !bad: Res<(S32, Empty), uint>.Err({c})
 s1 = match r1:
  Ok(p): p.0.v[0] + p.0.v[1] + p.0.v[2] + p.0.v[3]
  Err(e): e
 s2 = match r2:
  Ok(p): p.0.v[0]
  Err(e): e
 print_u(s1 + s2)
"""
        return MatrixCase(seed, "mega_combo", tpl, code)

    if tpl == "mega_packed_refl_closure_iface_err":
        code = f"""
packed struct Pkt:
 kind byte
 len half
 seq word
 sum uint

iface Inspector:
 check(p Pkt, f fn(uint) uint) ?uint

struct Verifier<T>:
 limit T

Verifier<T>.check(p Pkt, f fn(uint) uint) ?uint:
 v = f((p.kind as uint) + (p.len as uint) + (p.seq as uint) + p.sum)
 if v > (self.limit as uint): none else: v

meta_pkt<T>() uint:
 acc = T.size
 for f in T.fields: acc += f.offset + f.name.len
 acc

bump_pkt(x uint) uint: x + 17

check_err(ins Inspector, p Pkt, extra Fn(uint) uint) uint!bad:
 v = ins.check(p, bump_pkt) else fail bad
 extra(v)

main() uses io:
 vf = Verifier<uint>{{limit=10000}}
 ins Inspector = &vf
 p = Pkt{{kind=3 len={a * 4} seq={b * 10} sum={c * 20}}}
 m = meta_pkt<Pkt>()
 r1 = check_err(ins, p, |x| x + m) !bad: 777
 vf2 = Verifier<byte>{{limit=5}}
 ins2 Inspector = &vf2
 r2 = check_err(ins2, p, |x| x + m) !bad: 888
 print_u(r1 + r2)
"""
        return MatrixCase(seed, "mega_combo", tpl, code)

    # mega_all_features_kitchen_sink
    code = OWNER_PRELUDE + f"""
struct Empty
struct S24: a, b, c uint
struct Pair<A, B>:
 left A
 right B

iface Engine:
 run(xs const []uint, bonus uint) ?S24

struct Impl<T>:
 register T
 volatile uint

Impl<T>.run(xs const []uint, bonus uint) ?S24:
 if xs.len == 0: return none
 acc uint = self.volatile
 for i, x in xs: acc += x + i + bonus + (self.register as uint)
 S24{{a=acc b=acc * 2 c=acc + xs.len}}

eval_one(eng Engine, xs const []uint, bonus uint) S24!bad:
 eng.run(xs, bonus) else fail bad

apply_u(f Fn(uint) uint, v uint) uint: f(v)

eval_all(eng Engine, xs const []uint, bonus uint = {c}) uint uses alloc state:
 o = mk_owner(1)
 defer: g_trace += 1
 s = eval_one(eng, xs, apply_u(|v| v + bonus + o.buf.len, 1)) !bad: S24{{a=7 b=8 c=9}}
 p = Pair<S24, Empty>{{left=s right=Empty{{}}}}
 p.left.a + p.left.b + p.left.c + Pair<S24, Empty>.size

main() uses io alloc state:
 arr uint[4] = [{a}, {b}, {c}, 5]
 arr[0] += 1
 arr[2] += 2
 lo = arr[..2]
 hi = arr[2..]
 im = Impl<uint>{{register={a} volatile={b}}}
 r1 = eval_all(&im, lo)
 r2 = eval_all(&im, hi, bonus=13)
 r3 = eval_all(&im, arr[..0])
 print_u(r1 + r2 + r3)
 print_u(g_drops)
 print_u(g_trace)
"""
    return MatrixCase(seed, "mega_combo", tpl, code)


GEN_MAP: Dict[str, Callable[[random.Random, int, int], MatrixCase]] = {
    "c_keywords": _gen_c_keywords,
    "generics_zst": _gen_generics_zst,
    "iface_closures": _gen_iface_closures,
    "autodrop_cf": _gen_autodrop_cf,
    "reflection": _gen_reflection,
    "slices_syntax": _gen_slices_syntax,
    "large_abi": _gen_large_abi,
    "mega_combo": _gen_mega_combo,
}


def generate_matrix_cases(seeds: int, start_seed: int, category: str) -> List[MatrixCase]:
    cats = list(CATEGORIES) if category == "all" else [category]
    out: List[MatrixCase] = []
    for i in range(seeds):
        seed = start_seed + i
        idx = max(0, seed - 1) if category == "all" else i
        cat = cats[idx % len(cats)]
        slot = idx // len(cats)
        rng = random.Random((seed * 0x9E3779B1) ^ (slot * 0xBF58476D))
        out.append(GEN_MAP[cat](rng, seed, slot))
    return out


# =============================================================================
# Execution & Differential Verification Engine
# =============================================================================

def _base_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["QQ_STD"] = str(STD_DIR)
    env["ASAN_OPTIONS"] = ASAN_OPTIONS
    env["UBSAN_OPTIONS"] = UBSAN_OPTIONS
    return env


def _run_cmd(cmd: Sequence[str], timeout_s: float, cwd: str, env: Dict[str, str]) -> Tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        list(cmd),
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, out, err, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=2.0)
        except Exception:
            out, err = "", ""
        return -9, out, err, True


def _first_err(err: str, out: str) -> str:
    for blob in (err, out):
        for ln in blob.splitlines():
            s = ln.strip()
            if s and not s.startswith("==="):
                return s[:220]
    return ""


def _classify_san(out: str, err: str) -> Optional[str]:
    blob = f"{err}\n{out}"
    if "AddressSanitizer" in blob or "LeakSanitizer" in blob:
        return "ASAN_ERR"
    if "UndefinedBehaviorSanitizer" in blob or ": runtime error:" in blob:
        return "UBSAN_ERR"
    return None


def _run_c11_sanitized(
    backend_name: str,
    compiler: Path,
    src: Path,
    out_dir: Path,
    timeout_s: float,
    env: Dict[str, str],
) -> BackendOutcome:
    t0 = time.monotonic()
    c_path = out_dir / f"{backend_name}.c"
    bin_path = out_dir / f"{backend_name}.bin"

    rc, out, err, to = _run_cmd(
        [str(compiler), "build", "-t", "c11", "-o", str(c_path), str(src)],
        timeout_s=timeout_s,
        cwd=str(ROOT),
        env=env,
    )
    if to or rc != 0 or not c_path.is_file():
        return BackendOutcome(
            backend=backend_name,
            status="TIMEOUT" if to else "EMIT_ERR",
            rc=rc,
            stdout=out,
            stderr=err,
            detail=f"emit rc={rc}: {_first_err(err, out)}",
            elapsed_s=time.monotonic() - t0,
        )

    c_text = c_path.read_text(encoding="utf-8", errors="replace")
    clang_cmd = [CLANG_BIN, *CLANG_SAN_FLAGS, str(c_path), "-lm", "-lpthread", "-o", str(bin_path)]
    rc, cout, cerr, to = _run_cmd(clang_cmd, timeout_s=max(25.0, timeout_s), cwd=str(ROOT), env=env)
    if to or rc != 0:
        return BackendOutcome(
            backend=backend_name,
            status="TIMEOUT" if to else "CLANG_ERR",
            rc=rc,
            stdout=cout,
            stderr=cerr,
            detail=f"clang rc={rc}: {_first_err(cerr, cout)}",
            elapsed_s=time.monotonic() - t0,
            c_src=c_text,
        )

    rc, rout, rerr, to = _run_cmd([str(bin_path)], timeout_s=timeout_s, cwd=str(ROOT), env=env)
    elapsed = time.monotonic() - t0
    if to:
        return BackendOutcome(backend_name, "TIMEOUT", rc, rout, rerr, "run timeout", elapsed, c_text)
    san = _classify_san(rout, rerr)
    if san is not None:
        return BackendOutcome(backend_name, san, rc, rout, rerr, f"rc={rc}: {_first_err(rerr, rout)}", elapsed, c_text)
    if rc != 0:
        return BackendOutcome(backend_name, "CRASH", rc, rout, rerr, f"rc={rc}: {_first_err(rerr, rout)}", elapsed, c_text)
    return BackendOutcome(backend_name, "PASS", rc, rout, rerr, "", elapsed, c_text)


def _run_dylib_header_check(
    backend_name: str,
    compiler: Path,
    src: Path,
    out_dir: Path,
    c_body: str,
    cpp_body: str,
    timeout_s: float,
    env: Dict[str, str],
) -> BackendOutcome:
    t0 = time.monotonic()
    sub = out_dir / backend_name
    sub.mkdir(parents=True, exist_ok=True)
    dylib_p = sub / "libm.dylib"
    hdr_p = sub / "libm.h"
    rc, out, err, to = _run_cmd(
        [str(compiler), "build", "-t", "dylib", "--emit-header", "-o", str(dylib_p), str(src)],
        timeout_s=max(25.0, timeout_s),
        cwd=str(ROOT),
        env=env,
    )
    if to or rc != 0 or not dylib_p.is_file() or not hdr_p.is_file():
        return BackendOutcome(
            backend_name,
            "TIMEOUT" if to else "EMIT_ERR",
            rc,
            out,
            err,
            f"dylib build rc={rc}: {_first_err(err, out)}",
            time.monotonic() - t0,
        )

    hdr_text = hdr_p.read_text(encoding="utf-8", errors="replace")

    # 1. C11 consumer `#include`ing standard C11/POSIX headers + "libm.h" and linking against dylib
    c_src = sub / "consumer.c"
    c_bin = sub / "consumer_c"
    c_src.write_text(
        '#include <stdio.h>\n#include <stdlib.h>\n#include <errno.h>\n#include <math.h>\n'
        '#include "libm.h"\n'
        f'int main(void) {{ {c_body or "return 0;"} }}\n',
        encoding="utf-8",
    )
    rc, cout, cerr, to = _run_cmd(
        [CLANG_BIN, "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{sub}", str(c_src), str(dylib_p), f"-Wl,-rpath,{sub}", "-o", str(c_bin)],
        timeout_s=timeout_s,
        cwd=str(ROOT),
        env=env,
    )
    if to or rc != 0:
        return BackendOutcome(
            backend_name,
            "CLANG_ERR",
            rc,
            cout,
            cerr,
            f"C11 header consumer failed: {_first_err(cerr, cout)}",
            time.monotonic() - t0,
            hdr_text,
        )
    rc, rout, rerr, to = _run_cmd([str(c_bin)], timeout_s=timeout_s, cwd=str(ROOT), env=env)
    if to or rc != 0:
        return BackendOutcome(backend_name, "CRASH", rc, rout, rerr, f"C11 consumer run rc={rc}", time.monotonic() - t0, hdr_text)

    # 2. C++11 consumer `#include`ing standard C++11 headers + "libm.h" and linking against dylib
    cpp_src = sub / "consumer.cpp"
    cpp_bin = sub / "consumer_cpp"
    cpp_src.write_text(
        '#include <cstdio>\n#include <cstdlib>\n#include <cerrno>\n#include <cmath>\n'
        '#include "libm.h"\n'
        f'int main() {{ {cpp_body or "return 0;"} }}\n',
        encoding="utf-8",
    )
    rc, cout, cerr, to = _run_cmd(
        [CLANGXX_BIN, "-std=c++11", "-Wall", "-Wextra", "-Werror", f"-I{sub}", str(cpp_src), str(dylib_p), f"-Wl,-rpath,{sub}", "-o", str(cpp_bin)],
        timeout_s=timeout_s,
        cwd=str(ROOT),
        env=env,
    )
    if to or rc != 0:
        return BackendOutcome(
            backend_name,
            "CLANG_ERR",
            rc,
            cout,
            cerr,
            f"C++11 header consumer failed: {_first_err(cerr, cout)}",
            time.monotonic() - t0,
            hdr_text,
        )
    rc, rout, rerr, to = _run_cmd([str(cpp_bin)], timeout_s=timeout_s, cwd=str(ROOT), env=env)
    if to or rc != 0:
        return BackendOutcome(backend_name, "CRASH", rc, rout, rerr, f"C++11 consumer run rc={rc}", time.monotonic() - t0, hdr_text)

    return BackendOutcome(backend_name, "PASS", 0, "", "", "", time.monotonic() - t0, hdr_text)


def _run_unicorn_target(target: str, artifact: Path) -> BackendOutcome:
    t0 = time.monotonic()
    if not HAS_UNICORN or emu_smoke is None:
        return BackendOutcome(target, "SKIP", 0, "", "", "unicorn unavailable", 0.0)
    try:
        if target == "aarch64-linux":
            rc, out_b, err_b = emu_smoke.run_elf_arm64(artifact)
        elif target == "riscv64-linux":
            rc, out_b, err_b = emu_smoke.run_elf_rv64(artifact)
        elif target == "x86_64-windows":
            rc, out_b, err_b = emu_smoke.run_pe64(artifact)
        else:
            return BackendOutcome(target, "CRASH", -1, "", "", f"unknown unicorn target {target}", 0.0)
        out = out_b.decode("utf-8", errors="replace")
        err = err_b.decode("utf-8", errors="replace")
        elapsed = time.monotonic() - t0
        if rc != 0:
            return BackendOutcome(target, "CRASH", rc, out, err, f"unicorn rc={rc}: {_first_err(err, out)}", elapsed)
        return BackendOutcome(target, "PASS", rc, out, err, "", elapsed)
    except Exception as exc:
        return BackendOutcome(target, "CRASH", -1, "", "", f"unicorn error: {exc}", time.monotonic() - t0)


def evaluate_matrix_case(
    case: MatrixCase,
    qq: Path,
    qqc: Path,
    workdir: Path,
    unicorn_mode: str,
    timeout_s: float,
) -> SeedReport:
    cdir = workdir / f"s{case.seed:04d}_{case.category}_{case.template}"
    cdir.mkdir(parents=True, exist_ok=True)
    src = cdir / "main.qq"
    src.write_text(case.code, encoding="utf-8")
    env = _base_env()

    # Step 1: Verify `qq check` (Selfhost) and `qqc check` (Stage 0)
    sh_rc, sh_out, sh_err, sh_to = _run_cmd([str(qq), "check", str(src)], timeout_s, str(ROOT), env)
    s0_rc, s0_out, s0_err, s0_to = _run_cmd([str(qqc), "check", str(src)], timeout_s, str(ROOT), env)
    if sh_to:
        sh_rc = -9
    if s0_to:
        s0_rc = -9

    report = SeedReport(
        case=case,
        sh_check_rc=sh_rc,
        s0_check_rc=s0_rc,
        sh_check_err=(sh_err or sh_out).strip(),
        s0_check_err=(s0_err or s0_out).strip(),
    )

    if sh_rc != s0_rc:
        report.failures.append(
            f"CHECK_PARITY_DIFF: selfhost rc={sh_rc} ({_first_err(sh_err, sh_out)}) vs stage0 rc={s0_rc} ({_first_err(s0_err, s0_out)})"
        )
    if sh_rc != 0 and s0_rc != 0:
        report.failures.append(f"CHECK_REJECTED: selfhost={_first_err(sh_err, sh_out)} | stage0={_first_err(s0_err, s0_out)}")
        return report

    # Step 2: Golden Compilation Invariant across ALL backends
    outcomes: List[BackendOutcome] = []

    # 2a. Selfhost C11 + ASan + UBSan
    if sh_rc == 0:
        outcomes.append(_run_c11_sanitized("c11-sh", qq, src, cdir, timeout_s, env))

    # 2b. Stage 0 C11 + ASan + UBSan
    if s0_rc == 0:
        outcomes.append(_run_c11_sanitized("c11-s0", qqc, src, cdir, timeout_s, env))

    # 2c. Selfhost AArch64 direct Mach-O backend
    if sh_rc == 0:
        t0 = time.monotonic()
        a64_bin = cdir / "app.a64"
        rc, out, err, to = _run_cmd([str(qq), "build", "-t", "aarch64", "-o", str(a64_bin), str(src)], timeout_s, str(ROOT), env)
        if to or rc != 0:
            outcomes.append(BackendOutcome("aarch64", "TIMEOUT" if to else "EMIT_ERR", rc, out, err, f"build rc={rc}: {_first_err(err, out)}", time.monotonic() - t0))
        else:
            rc, rout, rerr, to = _run_cmd([str(a64_bin)], timeout_s, str(ROOT), env)
            st = "TIMEOUT" if to else ("PASS" if rc == 0 else "CRASH")
            outcomes.append(BackendOutcome("aarch64", st, rc, rout, rerr, "" if st == "PASS" else f"rc={rc}: {_first_err(rerr, rout)}", time.monotonic() - t0))

    # 2d. Selfhost & Stage 0 interpreters
    if sh_rc == 0:
        t0 = time.monotonic()
        rc, out, err, to = _run_cmd([str(qq), "run", "-t", "interp", str(src)], timeout_s, str(ROOT), env)
        st = "TIMEOUT" if to else ("PASS" if rc == 0 else "CRASH")
        outcomes.append(BackendOutcome("interp-sh", st, rc, out, err, "" if st == "PASS" else f"rc={rc}: {_first_err(err, out)}", time.monotonic() - t0))

    if s0_rc == 0:
        t0 = time.monotonic()
        rc, out, err, to = _run_cmd([str(qqc), "run", "-t", "interp", str(src)], timeout_s, str(ROOT), env)
        st = "TIMEOUT" if to else ("PASS" if rc == 0 else "CRASH")
        outcomes.append(BackendOutcome("interp-s0", st, rc, out, err, "" if st == "PASS" else f"rc={rc}: {_first_err(err, out)}", time.monotonic() - t0))

    # 2e. WASM32 via Node
    if sh_rc == 0:
        t0 = time.monotonic()
        rc, out, err, to = _run_cmd([str(qq), "run", "-t", "wasm32", str(src)], timeout_s, str(ROOT), env)
        st = "TIMEOUT" if to else ("PASS" if rc == 0 else "CRASH")
        outcomes.append(BackendOutcome("wasm32", st, rc, out, err, "" if st == "PASS" else f"rc={rc}: {_first_err(err, out)}", time.monotonic() - t0))

    # 2f. x86_64-linux compiled & run under Blink
    if sh_rc == 0:
        t0 = time.monotonic()
        x64_bin = cdir / "app.x64"
        rc, out, err, to = _run_cmd([str(qq), "build", "-t", "x86_64-linux", "-o", str(x64_bin), str(src)], timeout_s, str(ROOT), env)
        if to or rc != 0:
            outcomes.append(BackendOutcome("x86_64-linux", "TIMEOUT" if to else "EMIT_ERR", rc, out, err, f"build rc={rc}: {_first_err(err, out)}", time.monotonic() - t0))
        elif BLINK_BIN.is_file():
            rc, rout, rerr, to = _run_cmd([str(BLINK_BIN), str(x64_bin)], timeout_s, str(ROOT), env)
            st = "TIMEOUT" if to else ("PASS" if rc == 0 else "CRASH")
            outcomes.append(BackendOutcome("x86_64-linux", st, rc, rout, rerr, "" if st == "PASS" else f"blink rc={rc}: {_first_err(rerr, rout)}", time.monotonic() - t0))
        else:
            outcomes.append(BackendOutcome("x86_64-linux", "PASS", 0, "", "", "compiled (blink missing)", time.monotonic() - t0))

    # 2g. Cross-arch targets: aarch64-linux, riscv64-linux, x86_64-windows (always compile; Unicorn run per mode)
    do_unicorn = (
        HAS_UNICORN
        and emu_smoke is not None
        and (
            unicorn_mode == "all"
            or (unicorn_mode == "sampled" and (case.category in ("large_abi", "mega_combo") or (case.seed % 4 == 0)))
        )
    )
    if sh_rc == 0:
        for tgt, ext in (("aarch64-linux", ".a64elf"), ("riscv64-linux", ".rv64elf"), ("x86_64-windows", ".exe")):
            t0 = time.monotonic()
            art = cdir / f"app{ext}"
            rc, out, err, to = _run_cmd([str(qq), "build", "-t", tgt, "-o", str(art), str(src)], timeout_s, str(ROOT), env)
            if to or rc != 0:
                outcomes.append(BackendOutcome(tgt, "TIMEOUT" if to else "EMIT_ERR", rc, out, err, f"build rc={rc}: {_first_err(err, out)}", time.monotonic() - t0))
                continue
            if do_unicorn:
                ures = _run_unicorn_target(tgt, art)
                ures.elapsed_s += time.monotonic() - t0
                outcomes.append(ures)
            else:
                outcomes.append(BackendOutcome(tgt, "PASS", 0, "", "", "compiled-only", time.monotonic() - t0))

    # 2h. Dylib + `--emit-header` + C11/C++11 consumer checks (for keyword-collision / FFI export cases)
    if case.check_dylib:
        if sh_rc == 0:
            outcomes.append(
                _run_dylib_header_check("dylib-sh", qq, src, cdir, case.dylib_c_body, case.dylib_cpp_body, timeout_s, env)
            )
        if s0_rc == 0:
            outcomes.append(
                _run_dylib_header_check("dylib-s0", qqc, src, cdir, case.dylib_c_body, case.dylib_cpp_body, timeout_s, env)
            )

    # Step 3: Bit-for-bit stdout consensus across all executed (non-compile-only, non-dylib) PASS backends
    exec_outcomes = [
        o for o in outcomes
        if o.status == "PASS"
        and o.detail != "compiled-only"
        and not o.detail.startswith("compiled (")
        and not o.backend.startswith("dylib-")
    ]
    if exec_outcomes:
        buckets: Dict[str, List[str]] = {}
        for o in exec_outcomes:
            buckets.setdefault(o.stdout, []).append(o.backend)
        pref = ("c11-s0", "c11-sh", "interp-s0", "interp-sh", "aarch64", "x86_64-linux", "wasm32")
        best_out = max(
            buckets.keys(),
            key=lambda k: (len(buckets[k]), max((len(pref) - pref.index(b) if b in pref else 0) for b in buckets[k])),
        )
        ref_be = buckets[best_out][0]
        report.consensus_ref = ref_be
        report.consensus_out = best_out

        for o in exec_outcomes:
            if o.stdout != best_out:
                o.status = "STDOUT_DIFF"
                diff = "\n".join(
                    difflib.unified_diff(
                        best_out.splitlines(),
                        o.stdout.splitlines(),
                        fromfile=ref_be,
                        tofile=o.backend,
                        lineterm="",
                    )
                )
                o.detail = f"stdout mismatch vs {ref_be}:\n{diff}"

    for o in outcomes:
        if o.status not in ("PASS", "SKIP"):
            report.failures.append(f"{o.backend}: {o.status} — {o.detail}")

    report.outcomes = outcomes
    return report


def _save_failed_repro(keep_dir: Path, rep: SeedReport) -> str:
    safe = f"s{rep.case.seed:04d}_{rep.case.category}_{rep.case.template}"
    d = keep_dir / safe
    d.mkdir(parents=True, exist_ok=True)
    (d / "main.qq").write_text(rep.case.code, encoding="utf-8")
    lines = [
        f"seed={rep.case.seed} category={rep.case.category} template={rep.case.template}",
        f"sh_check_rc={rep.sh_check_rc} s0_check_rc={rep.s0_check_rc}",
        f"consensus_ref={rep.consensus_ref} consensus_out={rep.consensus_out!r}",
        "",
        "FAILURES:",
        *rep.failures,
        "",
    ]
    for o in rep.outcomes:
        if o.status not in ("PASS", "SKIP"):
            lines.append(f"=== {o.backend} [{o.status}] rc={o.rc} ===")
            lines.append(o.detail)
            if o.stdout:
                lines.append("STDOUT:\n" + o.stdout)
            if o.stderr:
                lines.append("STDERR:\n" + o.stderr)
            if o.c_src:
                ext = ".h" if o.backend.startswith("dylib-") else ".c"
                (d / f"{o.backend}{ext}").write_text(o.c_src, encoding="utf-8")
    (d / "report.txt").write_text("\n".join(lines), encoding="utf-8")
    return str(d)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Feature-Composition Matrix Fuzzer for qq")
    ap.add_argument("--seeds", type=int, default=120, help="Total matrix seeds to generate and test (default: 120)")
    ap.add_argument("--start-seed", type=int, default=1, help="Initial RNG seed (default: 1)")
    ap.add_argument("--category", default="all", choices=("all", *CATEGORIES), help="Category filter (default: all)")
    ap.add_argument("--qq", default="./bin/qq", help="Path to selfhost qq binary (default: ./bin/qq)")
    ap.add_argument("--qqc", default="./target/release/qqc", help="Path to Stage 0 qqc binary (default: ./target/release/qqc)")
    ap.add_argument(
        "--unicorn",
        default="sampled",
        choices=("all", "sampled", "none"),
        help="Run aarch64-linux/riscv64-linux/x86_64-windows under Unicorn (default: sampled; always compiles all)",
    )
    ap.add_argument("-j", "--jobs", type=int, default=1, help="Parallel seed workers (default: 1; use >1 for non-Unicorn)")
    ap.add_argument("--timeout", type=float, default=25.0, help="Per-subprocess timeout in seconds (default: 25)")
    ap.add_argument("--keep-repros", default="", help="Optional directory to save failing .qq/.c/report repros")
    ap.add_argument("--json-out", default="", help="Optional JSON report path")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print every seed result")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    qq = (ROOT / args.qq).resolve() if not os.path.isabs(args.qq) else Path(args.qq).resolve()
    qqc = (ROOT / args.qqc).resolve() if not os.path.isabs(args.qqc) else Path(args.qqc).resolve()
    for lbl, p in (("qq", qq), ("qqc", qqc)):
        if not p.is_file():
            print(f"error: {lbl} binary not found: {p}", file=sys.stderr)
            return 2

    cases = generate_matrix_cases(args.seeds, args.start_seed, args.category)
    unique_tpls = sorted({f"{c.category}/{c.template}" for c in cases})
    keep_dir = Path(args.keep_repros).resolve() if args.keep_repros else None

    print(
        f"=== qq Feature-Composition Matrix Fuzzer ({len(cases)} seeds, {len(unique_tpls)} unique templates, "
        f"category={args.category}, unicorn={args.unicorn}, has_unicorn={HAS_UNICORN}) ===",
        flush=True,
    )
    print(f"Compilers : selfhost={qq}", flush=True)
    print(f"            stage0={qqc}", flush=True)

    t0 = time.monotonic()
    reports: List[SeedReport] = []
    with tempfile.TemporaryDirectory(prefix="qq_matrix_") as td:
        workdir = Path(td)
        if args.jobs <= 1 or (HAS_UNICORN and args.unicorn != "none"):
            # Unicorn is not thread-safe in-process, so keep sequential when Unicorn runs
            for c in cases:
                rep = evaluate_matrix_case(c, qq, qqc, workdir, args.unicorn, args.timeout)
                reports.append(rep)
                if args.verbose or rep.failures:
                    tag = "PASS" if not rep.failures else f"FAIL({len(rep.failures)})"
                    print(
                        f"  [{tag:<8}] s{c.seed:04d} {c.category:<15} {c.template:<40}"
                        + (f"  {rep.failures[0][:120]}" if rep.failures else ""),
                        flush=True,
                    )
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
                futs = {
                    pool.submit(evaluate_matrix_case, c, qq, qqc, workdir, args.unicorn, args.timeout): c
                    for c in cases
                }
                for fut in concurrent.futures.as_completed(futs):
                    rep = fut.result()
                    reports.append(rep)
                    c = rep.case
                    if args.verbose or rep.failures:
                        tag = "PASS" if not rep.failures else f"FAIL({len(rep.failures)})"
                        print(
                            f"  [{tag:<8}] s{c.seed:04d} {c.category:<15} {c.template:<40}"
                            + (f"  {rep.failures[0][:120]}" if rep.failures else ""),
                            flush=True,
                        )

    reports.sort(key=lambda r: r.case.seed)
    elapsed = time.monotonic() - t0

    # Aggregate per-backend stats
    backend_order = [
        "c11-sh",
        "c11-s0",
        "aarch64",
        "interp-sh",
        "interp-s0",
        "wasm32",
        "x86_64-linux",
        "aarch64-linux",
        "riscv64-linux",
        "x86_64-windows",
        "dylib-sh",
        "dylib-s0",
    ]
    print(f"\n=== Per-Backend Summary ({len(reports)} seeds in {elapsed:.2f}s) ===")
    print("| Backend | Total | Executed | PASS | EMIT_ERR | CLANG_ERR | ASAN | UBSAN | CRASH/TO | DIFF |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for be in backend_order:
        os_be = [o for r in reports for o in r.outcomes if o.backend == be]
        if not os_be:
            continue
        n_tot = len(os_be)
        n_exec = sum(1 for o in os_be if o.detail != "compiled-only" and not o.detail.startswith("compiled (") and o.status != "SKIP")
        n_pass = sum(1 for o in os_be if o.status == "PASS")
        n_emit = sum(1 for o in os_be if o.status == "EMIT_ERR")
        n_clang = sum(1 for o in os_be if o.status == "CLANG_ERR")
        n_asan = sum(1 for o in os_be if o.status == "ASAN_ERR")
        n_ubsan = sum(1 for o in os_be if o.status == "UBSAN_ERR")
        n_crash = sum(1 for o in os_be if o.status in ("CRASH", "TIMEOUT"))
        n_diff = sum(1 for o in os_be if o.status == "STDOUT_DIFF")
        print(
            f"| `{be}` | {n_tot} | {n_exec} | {n_pass} | {n_emit} | {n_clang} | {n_asan} | {n_ubsan} | {n_crash} | {n_diff} |"
        )

    print("\n=== Per-Category Summary ===")
    print("| Category | Seeds | Templates | Check-Accept (Both) | Seed PASS | Seed FAIL |")
    print("|---|---:|---:|---:|---:|---:|")
    for cat in CATEGORIES:
        rs = [r for r in reports if r.case.category == cat]
        if not rs:
            continue
        ntpl = len({r.case.template for r in rs})
        nboth = sum(1 for r in rs if r.sh_check_rc == 0 and r.s0_check_rc == 0)
        npass = sum(1 for r in rs if not r.failures)
        nfail = len(rs) - npass
        print(f"| `{cat}` | {len(rs)} | {ntpl} | {nboth} | {npass} | {nfail} |")

    failed_reports = [r for r in reports if r.failures]
    passed_seeds = len(reports) - len(failed_reports)
    print(f"\nTotal: {passed_seeds}/{len(reports)} seeds PASS across all backends, {len(failed_reports)} seeds with findings.")

    # Deduplicate findings by (category, template, failure signature) for crisp reporting
    saved_paths: Dict[int, str] = {}
    if failed_reports:
        print("\n=== Unique Failure Classes ===")
        seen: Dict[Tuple[str, str, str], SeedReport] = {}
        hit_counts: Dict[Tuple[str, str, str], int] = {}
        for r in failed_reports:
            for fl in r.failures:
                sig = fl.split("—", 1)[0].strip() if "—" in fl else fl[:80]
                key = (r.case.category, r.case.template, sig)
                hit_counts[key] = hit_counts.get(key, 0) + 1
                if key not in seen:
                    seen[key] = r
                    if keep_dir is not None and r.case.seed not in saved_paths:
                        saved_paths[r.case.seed] = _save_failed_repro(keep_dir, r)
        for idx, (key, rep) in enumerate(seen.items(), 1):
            cat, tpl, sig = key
            print(f"\n--- [{idx}/{len(seen)}] {cat}/{tpl} | {sig} (hits={hit_counts[key]}, sample seed={rep.case.seed}) ---")
            if rep.case.seed in saved_paths:
                print(f"Saved repro: {saved_paths[rep.case.seed]}")
            for fl in rep.failures:
                print(f"  * {fl}")
            for o in rep.outcomes:
                if o.status not in ("PASS", "SKIP"):
                    err_lines = (o.stderr or o.stdout or "").splitlines()
                    if err_lines:
                        print(f"  [{o.backend} stderr/stdout excerpt]:")
                        for ln in err_lines[:25]:
                            print(f"    {ln}")

    if args.json_out:
        payload = {
            "elapsed_s": round(elapsed, 3),
            "seeds": len(reports),
            "unique_templates": len(unique_tpls),
            "passed_seeds": passed_seeds,
            "failed_seeds": len(failed_reports),
            "failures": [
                {
                    "seed": r.case.seed,
                    "category": r.case.category,
                    "template": r.case.template,
                    "sh_check_rc": r.sh_check_rc,
                    "s0_check_rc": r.s0_check_rc,
                    "failures": r.failures,
                    "repro_dir": saved_paths.get(r.case.seed, ""),
                    "outcomes": [
                        {
                            "backend": o.backend,
                            "status": o.status,
                            "rc": o.rc,
                            "detail": o.detail,
                            "stderr": o.stderr[:2000],
                        }
                        for o in r.outcomes
                        if o.status not in ("PASS", "SKIP")
                    ],
                }
                for r in failed_reports
            ],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return 0 if not failed_reports else 1


if __name__ == "__main__":
    raise SystemExit(main())
