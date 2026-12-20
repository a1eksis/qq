#!/usr/bin/env python3
"""End-to-end integration test suite for native shared-library C-ABI exports (`-t dylib` / `-t so` + `--emit-header`).

Tests:
  1. Library WITHOUT main() covering all scalars, strict IEEE-754 (-ffp-contract=off),
     globals initialized via __qq_init(), std/crypto SHA-256, std/bytes CRC-32, std/str,
     std/math, std/html, str/bytes/[]int/[]Pt slices, POD structs by value and *Pt pointer,
     nested structs (topological order), packed structs, fixed-array fields, self-referential
     *Node lists, C-keyword param sanitization, and skipping unsupported/private/owning fns.
  2. Library WITH main() and inline test blocks (verifying main/tests are NOT exported).
  3. Direct stdlib build (`std/crypto.qq` -> libcrypto.dylib + libcrypto.h).
  4. Live Python `ctypes.CDLL` caller + real C11 (`clang -Wall -Wextra -Werror -Wstrict-prototypes`)
     and C++11 (`clang++ -Wall -Wextra -Werror`) consumers linked against the shared library.
  5. Both dev mode and `--release` mode.
  6. Symbol visibility (`nm -gU` on macOS: ONLY expected public symbols exported, internal hidden).
  7. Reproducibility across distinct directories (identical `.h` AND identical `.dylib`).
  8. Default output naming (`lib<stem>.dylib`, `lib<stem>.so`), `--emit-header`, `--emit-header=<p>`,
     `--header <p>`, and error handling (zero exportable fns, invalid target/flag combos).
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_QQ = os.path.join(ROOT, "bin", "qq")

LIBCALC_SRC = """\
import std/bytes
import std/crypto
import std/html
import std/math
import std/str

// Globals initialized via qq_init() (both call-initialized and constant-initialized).
mut MAGIC int = _init_magic()
mut _counter int = 100

_init_magic() int: 1337 * 3
_secret_helper(x int) int: x * 7

// Declare Rect BEFORE Pt to verify topological struct emission in the C header.
struct Rect:
 tl, br Pt

struct Pt:
 x, y int

packed struct PktHdr:
 ver byte
 flags byte
 seq word

struct Vec4:
 v f64[4]

struct Vec4i:
 v int[4]

struct NamedVal:
 name str
 val int

struct Node:
 val int
 next *Node

// Unsupported types (must be cleanly excluded without errors).
enum TaggedVal:
 Num(int)
 Txt(str)

iface Adder:
 add_v(x int) int

struct OwnedWrap:
 b str.Buf

OwnedWrap.close() uses alloc: b.close()

// Methods, generics, fallibles, owning, iface, Fn, tagged enum, ?T must be skipped.
Pt.mag2() int: x * x + y * y
id_gen<T>(x T) T: x
may_fail(x int) int!bad { if x < 0 { fail bad }; x }
mk_owned() OwnedWrap uses alloc: OwnedWrap{b=str.buf_new()}
mk_buf() str.Buf uses alloc: str.buf_new()
mk_tagged(x int) TaggedVal: TaggedVal.Num(x)
use_iface(a Adder) int: a.add_v(1)
apply_clos(f Fn(int) int, x int) int: f(x)
maybe_pos(x int) ?int: if x > 0: x else: none

// --- Exportable C-ABI functions ---

// All scalar types + 0-arg + void + C-keyword parameter names.
get_magic() int uses mem: MAGIC
next_id() int uses mem { _counter += 1; _counter }
noop(): _ = 0

add_i8(a, b i8) i8: a + b
add_i16(a, b i16) i16: a + b
add_i32(a, b i32) i32: a + b
add_i64(a, b int) int: a + b
add_u8(a, b byte) byte: a + b
add_u16(a, b half) half: a + b
add_u32(a, b word) word: a + b
add_u64(a, b uint) uint: a + b
add_f32(a, b f32) f32: a + b
add_f64(a, b f64) f64: a + b
is_even(x int) bool: (x & 1) == 0
kw_params(double int, short int) int: double * 10 + short

// Strict IEEE-754 non-FMA parity check (-ffp-contract=off).
no_fma_muladd(a, b, c f64) f64: a * b + c

// stdlib integrations.
sha256_of(s str, out *byte) uses mem:
 crypto.sha256(s.ptr, s.len, out)

crc32_of(data bytes) word:
 bytes.crc32(data)

trim_str(s str) str:
 str.trim(s)

count_sub(hay, needle str) uint:
 str.count(hay, needle)

math_sin_val(x f64) f64: math.sin(x)
math_sqrt_val(x f64) f64: math.sqrt(x)

html_trim_str(s str) str: html.trim(s)

html_first_tag_len(doc str) uint uses alloc:
 p = html.parse(doc)
 pos = 0
 if t = p.next(&pos): t.name.len else: 0

// Slices: bytes (in-place mutation), []int, []Pt.
xor_bytes(buf bytes, key byte):
 for i..buf.len: buf[i] ^= key

sum_i64(xs []int) int:
 acc int = 0
 for v in xs: acc += v
 acc

sum_ci64(xs const []int) int:
 acc int = 0
 for v in xs: acc += v
 acc

sum_pts(pts []Pt) Pt:
 sx int = 0; sy int = 0
 for p in pts { sx += p.x; sy += p.y }
 Pt{x=sx y=sy}

// POD structs: by-value, *Pt mutation, nested, packed, fixed array, str field, *Node list.
make_pt(x, y int) Pt: Pt{=x y}
dot_pt(a, b Pt) int: a.x * b.x + a.y * b.y
move_pt(p *Pt, dx, dy int) { p.x += dx; p.y += dy }

rect_area(r Rect) int:
 dx = r.br.x - r.tl.x
 dy = r.br.y - r.tl.y
 dx * dy

pkt_checksum(h PktHdr) uint:
 (h.ver as uint) * 1000 + (h.flags as uint) * 10 + (h.seq as uint)

vec4_sum(a Vec4) f64:
 a.v[0] + a.v[1] + a.v[2] + a.v[3]

vec4_sum_ptr(a const *Vec4) f64:
 a.v[0] + a.v[1] + a.v[2] + a.v[3]

vec4i_sum(a Vec4i) int:
 a.v[0] + a.v[1] + a.v[2] + a.v[3]

named_score(nv NamedVal) int:
 (nv.name.len as int) * 100 + nv.val

node_sum(head const *Node) int uses mem:
 acc int = 0
 cur = head
 while (cur as uint) != 0:
  acc += cur.val
  cur = cur.next
 acc
"""

EXPECTED_LIBCALC_EXPORTS = {
    "get_magic", "next_id", "noop",
    "add_i8", "add_i16", "add_i32", "add_i64",
    "add_u8", "add_u16", "add_u32", "add_u64",
    "add_f32", "add_f64", "is_even", "kw_params",
    "no_fma_muladd",
    "sha256_of", "crc32_of", "trim_str", "count_sub",
    "math_sin_val", "math_sqrt_val", "html_trim_str", "html_first_tag_len",
    "xor_bytes", "sum_i64", "sum_ci64", "sum_pts",
    "make_pt", "dot_pt", "move_pt", "rect_area",
    "pkt_checksum", "vec4_sum", "vec4_sum_ptr", "vec4i_sum", "named_score", "node_sum",
}

LIBWITHMAIN_SRC = """\
triple(x int) int: x * 3

main() int:
 triple(14)

test "triple works":
 assert(triple(7) == 21)
"""

NO_EXPORTS_SRC = """\
_private_only(x int) int: x + 1
main() int: _private_only(41)
"""

HYGIENE_SRC = """\
// Colliding structs & fields must be cleanly skipped from unprefixed C ABI export.
struct FILE:
 fd int

struct EOF:
 code int

struct BoxE:
 errno uint

struct _ReservedLead:
 v int

// Valid POD struct alongside colliding ones.
struct GoodPair:
 a, b int

// Colliding function names & functions referencing colliding structs must be skipped.
printf(x uint) uint: x + 1
malloc(n uint) uint: n * 2
errno(x uint) uint: x + 3
concept(x uint) uint: x + 4
_Atomic(x uint) uint: x + 5
take_file(f FILE) int: f.fd
take_eof(e EOF) int: e.code
take_boxe(b BoxE) uint: b.errno

// Valid exported functions whose parameter names collide with C11/C++20/POSIX identifiers.
mix_reserved(_Atomic int, concept int, requires int, alignas int, errno int, EOF int) int:
 _Atomic * 100000 + concept * 10000 + requires * 1000 + alignas * 100 + errno * 10 + EOF

mix_pair(p GoodPair, FILE int, stdout int, qqp_0 int) int:
 p.a * 100 + p.b * 10 + FILE + stdout + qqp_0
"""

ALL_COLLIDING_SRC = """\
struct FILE:
 fd int

printf(x uint) uint: x + 1
malloc(n uint) uint: n * 2
errno(x uint) uint: x + 3
take_file(f FILE) int: f.fd
"""

HYGIENE_C_CONSUMER_SRC = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include "libhygiene.h"

int main(void) {
    assert(mix_reserved(1, 2, 3, 4, 5, 6) == 123456);
    GoodPair gp = { 3, 4 };
    assert(mix_pair(gp, 5, 6, 7) == 358);
    printf("HYGIENE_C_OK\n");
    return 0;
}
"""

HYGIENE_CPP_CONSUMER_SRC = r"""
#include <cassert>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <cmath>
#include "libhygiene.h"

int main() {
    assert(mix_reserved(1, 2, 3, 4, 5, 6) == 123456);
    GoodPair gp = { 3, 4 };
    assert(mix_pair(gp, 5, 6, 7) == 358);
    std::printf("HYGIENE_CPP_OK\n");
    return 0;
}
"""

DYLIB_MATH_C_CONSUMER_SRC = r"""
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "libdylib_math.h"

int main(void) {
    Vec2 a = { 1.5, -2.0 };
    Vec2 b = { 4.5, 2.0 };
    Vec2 s = vec2_add(a, b);
    assert(fabs(s.x - 6.0) < 1e-12 && fabs(s.y) < 1e-12);
    assert(fabs(vec2_dist(a, b) - 5.0) < 1e-12);

    const Vec2 pts[3] = { { -1.0, 2.0 }, { 4.0, -3.0 }, { 2.0, 5.0 } };
    BBox box = bbox_from_points((qq_cslice_Vec2){ pts, 3 });
    assert(fabs(bbox_area(box) - 40.0) < 1e-12);

    double u[3] = { 3.0, 4.0, 0.0 };
    const double v[3] = { 2.0, -1.0, 5.0 };
    assert(fabs(dot_product((qq_cslice_f64){ u, 3 }, (qq_cslice_f64){ v, 3 }) - 2.0) < 1e-12);
    assert(fabs(l2_norm((qq_cslice_f64){ u, 3 }) - 5.0) < 1e-12);
    scale_all((qq_slice_f64){ u, 3 }, 2.0);
    axpy((qq_slice_f64){ u, 3 }, (qq_cslice_f64){ v, 3 }, -1.0);
    assert(fabs(u[0] - 4.0) < 1e-12 && fabs(u[1] - 9.0) < 1e-12 && fabs(u[2] + 5.0) < 1e-12);

    const char *fb = "foobar";
    assert(ascii_checksum((qq_str){ (const uint8_t *)fb, strlen(fb) }) == 0x85944171f73967e8ULL);
    printf("DYLIB_MATH_C_OK\n");
    return 0;
}
"""

C_CONSUMER_SRC = r"""
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "libcalc.h"

int main(void) {
    assert(sizeof(PktHdr) == 6);
    assert(get_magic() == 4011);
    int64_t id1 = next_id();
    int64_t id2 = next_id();
    assert(id1 == 101 && id2 == 102);
    noop();

    assert(add_i8(-5, 12) == 7);
    assert(add_i16(-1000, 2500) == 1500);
    assert(add_i32(-100000, 300000) == 200000);
    assert(add_i64(-10000000000LL, 25000000000LL) == 15000000000LL);
    assert(add_u8(200, 50) == 250);
    assert(add_u16(40000, 20000) == 60000);
    assert(add_u32(3000000000U, 1000000000U) == 4000000000U);
    assert(add_u64(1000000000000ULL, 23456789ULL) == 1000023456789ULL);
    assert(fabsf(add_f32(1.5f, 2.25f) - 3.75f) < 1e-6f);
    assert(fabs(add_f64(1.5, 2.75) - 4.25) < 1e-12);
    assert(is_even(42) == true && is_even(43) == false);
    assert(kw_params(4, 2) == 42);

    /* Strict IEEE-754 non-FMA parity: (1+2^-27)*(1-2^-27) rounds to 1.0, then + (-1.0) == 0.0. */
    double a = 1.0 + ldexp(1.0, -27);
    double b = 1.0 - ldexp(1.0, -27);
    assert(no_fma_muladd(a, b, -1.0) == 0.0);

    /* SHA-256("abc") == ba7816bf8f01cfea... */
    uint8_t digest[32];
    const char *abc = "abc";
    qq_str sabc = { (const uint8_t *)abc, 3 };
    sha256_of(sabc, digest);
    assert(digest[0] == 0xba && digest[1] == 0x78 && digest[2] == 0x16 && digest[3] == 0xbf);
    assert(digest[31] == 0xad);

    /* CRC-32("123456789") == 0xcbf43926 */
    uint8_t digits[9] = { '1','2','3','4','5','6','7','8','9' };
    qq_bytes db = { digits, 9 };
    assert(crc32_of(db) == 0xcbf43926U);

    /* str trim & count */
    const char *padded = "  hello qq \t\n";
    qq_str tr = trim_str((qq_str){ (const uint8_t *)padded, strlen(padded) });
    assert(tr.len == 8 && memcmp(tr.ptr, "hello qq", 8) == 0);
    const char *hay = "banana";
    const char *ndl = "an";
    assert(count_sub((qq_str){ (const uint8_t *)hay, 6 }, (qq_str){ (const uint8_t *)ndl, 2 }) == 2);

    /* std/math & std/html */
    assert(fabs(math_sin_val(0.5) - sin(0.5)) < 1e-12);
    assert(fabs(math_sqrt_val(2.0) - sqrt(2.0)) < 1e-12);
    const char *hdoc = "  <article>hi</article> ";
    qq_str htr = html_trim_str((qq_str){ (const uint8_t *)hdoc, strlen(hdoc) });
    assert(htr.len == 21);
    assert(html_first_tag_len((qq_str){ (const uint8_t *)hdoc, strlen(hdoc) }) == 7);

    /* Slices */
    uint8_t xbuf[4] = { 0x11, 0x22, 0x33, 0x44 };
    xor_bytes((qq_slice_u8){ xbuf, 4 }, 0xff);
    assert(xbuf[0] == 0xee && xbuf[1] == 0xdd && xbuf[2] == 0xcc && xbuf[3] == 0xbb);

    int64_t nums[5] = { 10, -2, 30, -4, 8 };
    assert(sum_i64((qq_slice_i64){ nums, 5 }) == 42);
    const int64_t cnums[4] = { 5, 10, 15, 12 };
    assert(sum_ci64((qq_cslice_i64){ cnums, 4 }) == 42);

    Pt pts[3] = { {1, 2}, {3, 4}, {5, 6} };
    Pt sp = sum_pts((qq_slice_Pt){ pts, 3 });
    assert(sp.x == 9 && sp.y == 12);

    /* Structs: by value, *Pt mutation, nested, packed, fixed array, str field, linked list */
    Pt p = make_pt(10, 20);
    assert(p.x == 10 && p.y == 20);
    assert(dot_pt(p, make_pt(3, 4)) == 110);
    move_pt(&p, -3, 5);
    assert(p.x == 7 && p.y == 25);

    Rect r = { {2, 3}, {10, 9} };
    assert(rect_area(r) == 48);

    PktHdr h = { 2, 5, 1234 };
    assert(pkt_checksum(h) == 3284);

    Vec4 v4 = { { 1.5, 2.5, 3.0, 4.0 } };
    assert(fabs(vec4_sum(v4) - 11.0) < 1e-12);
    assert(fabs(vec4_sum_ptr(&v4) - 11.0) < 1e-12);
    Vec4i v4i = { { 10, -2, 30, 4 } };
    assert(vec4i_sum(v4i) == 42);

    const char *nm = "alpha";
    NamedVal nv = { { (const uint8_t *)nm, 5 }, 17 };
    assert(named_score(nv) == 517);

    Node n3 = { 30, NULL };
    Node n2 = { 10, &n3 };
    Node n1 = { 2, &n2 };
    assert(node_sum(&n1) == 42);

    printf("C_CONSUMER_OK\n");
    return 0;
}
"""

CPP_CONSUMER_SRC = r"""
#include <cassert>
#include <cstdio>
#include "libcalc.h"

int main() {
    assert(get_magic() == 4011);
    Pt p = make_pt(3, 4);
    move_pt(&p, 1, -2);
    assert(p.x == 4 && p.y == 2);
    std::printf("CPP_CONSUMER_OK\n");
    return 0;
}
"""


def run(cmd: list[str], cwd: str | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ if env is None else env)
    e["QQ_STD"] = STD_DIR
    return subprocess.run(cmd, cwd=cwd, env=e, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)


def check_ok(r: subprocess.CompletedProcess[str], label: str) -> None:
    if r.returncode != 0:
        raise AssertionError(f"{label} failed (rc={r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")


# --- Python ctypes ABI struct mirrors ---

class QqStr(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(ctypes.c_uint8)), ("len", ctypes.c_uint64)]


class QqSliceU8(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(ctypes.c_uint8)), ("len", ctypes.c_uint64)]


class QqSliceI64(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(ctypes.c_int64)), ("len", ctypes.c_uint64)]


class Pt(ctypes.Structure):
    _fields_ = [("x", ctypes.c_int64), ("y", ctypes.c_int64)]


class QqSlicePt(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(Pt)), ("len", ctypes.c_uint64)]


class Rect(ctypes.Structure):
    _fields_ = [("tl", Pt), ("br", Pt)]


class PktHdr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("ver", ctypes.c_uint8), ("flags", ctypes.c_uint8), ("seq", ctypes.c_uint32)]


class Vec4(ctypes.Structure):
    _fields_ = [("v", ctypes.c_double * 4)]


class Vec4i(ctypes.Structure):
    _fields_ = [("v", ctypes.c_int64 * 4)]


class NamedVal(ctypes.Structure):
    _fields_ = [("name", QqStr), ("val", ctypes.c_int64)]


class Node(ctypes.Structure):
    pass


Node._fields_ = [("val", ctypes.c_int64), ("next", ctypes.POINTER(Node))]


def make_qq_str(s: bytes) -> tuple[QqStr, ctypes.Array]:
    buf = (ctypes.c_uint8 * len(s))(*s)
    return QqStr(buf, len(s)), buf


def verify_ctypes(lib_path: str) -> None:
    lib = ctypes.CDLL(lib_path)

    lib.get_magic.argtypes = []
    lib.get_magic.restype = ctypes.c_int64
    assert lib.get_magic() == 4011

    lib.next_id.argtypes = []
    lib.next_id.restype = ctypes.c_int64
    assert lib.next_id() == 101
    assert lib.next_id() == 102

    lib.noop.argtypes = []
    lib.noop.restype = None
    lib.noop()

    lib.add_i8.argtypes = [ctypes.c_int8, ctypes.c_int8]
    lib.add_i8.restype = ctypes.c_int8
    assert lib.add_i8(-12, 30) == 18

    lib.add_i16.argtypes = [ctypes.c_int16, ctypes.c_int16]
    lib.add_i16.restype = ctypes.c_int16
    assert lib.add_i16(-1000, 3500) == 2500

    lib.add_i32.argtypes = [ctypes.c_int32, ctypes.c_int32]
    lib.add_i32.restype = ctypes.c_int32
    assert lib.add_i32(-50000, 120000) == 70000

    lib.add_i64.argtypes = [ctypes.c_int64, ctypes.c_int64]
    lib.add_i64.restype = ctypes.c_int64
    assert lib.add_i64(-10**12, 3 * 10**12) == 2 * 10**12

    lib.add_u8.argtypes = [ctypes.c_uint8, ctypes.c_uint8]
    lib.add_u8.restype = ctypes.c_uint8
    assert lib.add_u8(200, 55) == 255

    lib.add_u16.argtypes = [ctypes.c_uint16, ctypes.c_uint16]
    lib.add_u16.restype = ctypes.c_uint16
    assert lib.add_u16(50000, 15535) == 65535

    lib.add_u32.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    lib.add_u32.restype = ctypes.c_uint32
    assert lib.add_u32(3000000000, 1000000000) == 4000000000

    lib.add_u64.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    lib.add_u64.restype = ctypes.c_uint64
    assert lib.add_u64(10**15, 42) == 10**15 + 42

    lib.add_f32.argtypes = [ctypes.c_float, ctypes.c_float]
    lib.add_f32.restype = ctypes.c_float
    assert abs(lib.add_f32(1.25, 2.5) - 3.75) < 1e-6

    lib.add_f64.argtypes = [ctypes.c_double, ctypes.c_double]
    lib.add_f64.restype = ctypes.c_double
    assert abs(lib.add_f64(1.125, 2.375) - 3.5) < 1e-12

    lib.is_even.argtypes = [ctypes.c_int64]
    lib.is_even.restype = ctypes.c_bool
    assert lib.is_even(100) is True
    assert lib.is_even(101) is False

    lib.kw_params.argtypes = [ctypes.c_int64, ctypes.c_int64]
    lib.kw_params.restype = ctypes.c_int64
    assert lib.kw_params(7, 5) == 75

    # Strict IEEE-754 non-FMA parity check (-ffp-contract=off).
    lib.no_fma_muladd.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
    lib.no_fma_muladd.restype = ctypes.c_double
    a = 1.0 + math.ldexp(1.0, -27)
    b = 1.0 - math.ldexp(1.0, -27)
    assert lib.no_fma_muladd(a, b, -1.0) == 0.0

    # std/crypto SHA-256
    lib.sha256_of.argtypes = [QqStr, ctypes.POINTER(ctypes.c_uint8)]
    lib.sha256_of.restype = None
    for payload in (b"", b"abc", b"hello from python ctypes into native qq!"):
        qs, _keep = make_qq_str(payload)
        out = (ctypes.c_uint8 * 32)()
        lib.sha256_of(qs, out)
        assert bytes(out) == hashlib.sha256(payload).digest()

    # std/bytes CRC-32
    lib.crc32_of.argtypes = [QqSliceU8]
    lib.crc32_of.restype = ctypes.c_uint32
    msg = b"123456789"
    mbuf = (ctypes.c_uint8 * len(msg))(*msg)
    assert lib.crc32_of(QqSliceU8(mbuf, len(msg))) == (zlib.crc32(msg) & 0xFFFFFFFF)

    # std/str trim + count
    lib.trim_str.argtypes = [QqStr]
    lib.trim_str.restype = QqStr
    qs, _keep = make_qq_str(b"  \t hello qq \n ")
    res = lib.trim_str(qs)
    assert bytes(ctypes.string_at(res.ptr, res.len)) == b"hello qq"

    lib.count_sub.argtypes = [QqStr, QqStr]
    lib.count_sub.restype = ctypes.c_uint64
    qh, _kh = make_qq_str(b"abracadabra")
    qn, _kn = make_qq_str(b"abra")
    assert lib.count_sub(qh, qn) == 2

    # std/math + std/html
    lib.math_sin_val.argtypes = [ctypes.c_double]
    lib.math_sin_val.restype = ctypes.c_double
    assert abs(lib.math_sin_val(1.0) - math.sin(1.0)) < 1e-12

    lib.math_sqrt_val.argtypes = [ctypes.c_double]
    lib.math_sqrt_val.restype = ctypes.c_double
    assert abs(lib.math_sqrt_val(9.0) - 3.0) < 1e-12

    lib.html_trim_str.argtypes = [QqStr]
    lib.html_trim_str.restype = QqStr
    qhtml, _khtml = make_qq_str(b"  <section>ok</section>  ")
    htr = lib.html_trim_str(qhtml)
    assert bytes(ctypes.string_at(htr.ptr, htr.len)) == b"<section>ok</section>"

    lib.html_first_tag_len.argtypes = [QqStr]
    lib.html_first_tag_len.restype = ctypes.c_uint64
    assert lib.html_first_tag_len(qhtml) == 7

    # Slices: bytes mutation, []int, []Pt
    lib.xor_bytes.argtypes = [QqSliceU8, ctypes.c_uint8]
    lib.xor_bytes.restype = None
    xbuf = (ctypes.c_uint8 * 4)(0x10, 0x20, 0x30, 0x40)
    lib.xor_bytes(QqSliceU8(xbuf, 4), 0xAA)
    assert list(xbuf) == [0xBA, 0x8A, 0x9A, 0xEA]

    lib.sum_i64.argtypes = [QqSliceI64]
    lib.sum_i64.restype = ctypes.c_int64
    arr = (ctypes.c_int64 * 4)(10, -3, 20, 15)
    assert lib.sum_i64(QqSliceI64(arr, 4)) == 42

    lib.sum_ci64.argtypes = [QqSliceI64]
    lib.sum_ci64.restype = ctypes.c_int64
    assert lib.sum_ci64(QqSliceI64(arr, 4)) == 42

    lib.sum_pts.argtypes = [QqSlicePt]
    lib.sum_pts.restype = Pt
    parr = (Pt * 3)(Pt(1, 10), Pt(2, 20), Pt(3, 30))
    ps = lib.sum_pts(QqSlicePt(parr, 3))
    assert (ps.x, ps.y) == (6, 60)

    # Structs: by value, *Pt mutation, Rect, PktHdr, Vec4, NamedVal, Node list
    lib.make_pt.argtypes = [ctypes.c_int64, ctypes.c_int64]
    lib.make_pt.restype = Pt
    p = lib.make_pt(5, -7)
    assert (p.x, p.y) == (5, -7)

    lib.dot_pt.argtypes = [Pt, Pt]
    lib.dot_pt.restype = ctypes.c_int64
    assert lib.dot_pt(Pt(3, 4), Pt(5, 6)) == 39

    lib.move_pt.argtypes = [ctypes.POINTER(Pt), ctypes.c_int64, ctypes.c_int64]
    lib.move_pt.restype = None
    lib.move_pt(ctypes.byref(p), 10, 12)
    assert (p.x, p.y) == (15, 5)

    lib.rect_area.argtypes = [Rect]
    lib.rect_area.restype = ctypes.c_int64
    assert lib.rect_area(Rect(Pt(1, 2), Pt(6, 10))) == 40

    assert ctypes.sizeof(PktHdr) == 6
    lib.pkt_checksum.argtypes = [PktHdr]
    lib.pkt_checksum.restype = ctypes.c_uint64
    assert lib.pkt_checksum(PktHdr(3, 4, 500)) == 3540

    lib.vec4_sum_ptr.argtypes = [ctypes.POINTER(Vec4)]
    lib.vec4_sum_ptr.restype = ctypes.c_double
    v4 = Vec4((1.0, 2.0, 3.5, 4.5))
    assert abs(lib.vec4_sum_ptr(ctypes.byref(v4)) - 11.0) < 1e-12

    lib.vec4i_sum.argtypes = [Vec4i]
    lib.vec4i_sum.restype = ctypes.c_int64
    assert lib.vec4i_sum(Vec4i((10, -2, 30, 4))) == 42

    lib.named_score.argtypes = [NamedVal]
    lib.named_score.restype = ctypes.c_int64
    qnv, _knv = make_qq_str(b"beta")
    assert lib.named_score(NamedVal(qnv, 23)) == 423

    lib.node_sum.argtypes = [ctypes.POINTER(Node)]
    lib.node_sum.restype = ctypes.c_int64
    n3 = Node(30, None)
    n2 = Node(10, ctypes.pointer(n3))
    n1 = Node(2, ctypes.pointer(n2))
    assert lib.node_sum(ctypes.byref(n1)) == 42


def exported_symbols(lib_path: str) -> set[str]:
    if platform.system() == "Darwin":
        r = run(["nm", "-gU", lib_path])
        check_ok(r, "nm -gU")
        syms: set[str] = set()
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "T":
                nm = parts[2]
                syms.add(nm[1:] if nm.startswith("_") else nm)
        return syms
    r = run(["nm", "-D", "--defined-only", lib_path])
    check_ok(r, "nm -D")
    syms = set()
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "T":
            syms.add(parts[2])
    return syms


def verify_header_text(hdr: str) -> None:
    assert "#pragma once" in hdr
    assert "#include <stdint.h>" in hdr
    assert "#include <stdbool.h>" in hdr
    assert 'extern "C"' in hdr
    assert "} qq_str;" in hdr
    assert "} qq_slice_u8;" in hdr
    assert "typedef qq_slice_u8 qq_bytes;" in hdr
    assert "} qq_slice_i64;" in hdr
    assert "} qq_cslice_i64;" in hdr
    assert "} qq_slice_Pt;" in hdr
    # Topological order: struct Pt must be defined BEFORE struct Rect.
    assert hdr.index("struct Pt {") < hdr.index("struct Rect {")
    # Packed struct macro present.
    assert "QQ_ABI_PACKED" in hdr
    # Excluded functions / types must NOT appear.
    for forbidden in (
        "_secret_helper", "mag2", "id_gen", "may_fail", "mk_owned", "mk_buf",
        "mk_tagged", "use_iface", "apply_clos", "maybe_pos", "qqf_", "qqs_", "main(",
    ):
        assert forbidden not in hdr, f"unexpected symbol in header: {forbidden}"
    # Every expected export prototype must appear.
    for fn in EXPECTED_LIBCALC_EXPORTS:
        assert f"{fn}(" in hdr, f"missing prototype in header: {fn}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=DEFAULT_QQ, help="Path to qq binary")
    args = ap.parse_args()
    qq = os.path.abspath(args.qq)
    if not (os.path.isfile(qq) and os.access(qq, os.X_OK)):
        print(f"error: qq binary not found: {qq}", file=sys.stderr)
        return 2

    tmp = tempfile.mkdtemp(prefix="qq_dylib_test_")
    try:
        src_a = os.path.join(tmp, "proj_a")
        src_b = os.path.join(tmp, "proj_b")
        os.makedirs(src_a)
        os.makedirs(src_b)
        for d in (src_a, src_b):
            open(os.path.join(d, "calc.qq"), "w", encoding="utf-8").write(LIBCALC_SRC)
            open(os.path.join(d, "withmain.qq"), "w", encoding="utf-8").write(LIBWITHMAIN_SRC)
            open(os.path.join(d, "noexp.qq"), "w", encoding="utf-8").write(NO_EXPORTS_SRC)

        # 1. Dev and --release builds of libcalc.dylib + --emit-header
        for mode_lbl, extra in (("dev", []), ("release", ["--release"])):
            out_dir = os.path.join(tmp, f"out_{mode_lbl}")
            os.makedirs(out_dir)
            dylib = os.path.join(out_dir, "libcalc.dylib")
            hdr_p = os.path.join(out_dir, "libcalc.h")
            r = run([qq, "build", "-t", "dylib", *extra, "--emit-header", "-o", dylib, "calc.qq"], cwd=src_a)
            check_ok(r, f"build libcalc ({mode_lbl})")
            assert os.path.isfile(dylib), f"missing {dylib}"
            assert os.path.isfile(hdr_p), f"missing {hdr_p}"

            hdr_txt = open(hdr_p, "r", encoding="utf-8").read()
            verify_header_text(hdr_txt)

            # Symbol visibility check
            syms = exported_symbols(dylib)
            assert syms == EXPECTED_LIBCALC_EXPORTS, f"symbol mismatch ({mode_lbl}): diff={syms ^ EXPECTED_LIBCALC_EXPORTS}"
            for s in syms:
                assert not s.startswith("qqf_") and not s.startswith("qqg_") and s != "main"

            # Python ctypes live verification
            verify_ctypes(dylib)

            # C11 consumer compiled with -Wall -Wextra -Werror -Wstrict-prototypes
            c_src = os.path.join(out_dir, "consumer.c")
            c_bin = os.path.join(out_dir, "consumer_c")
            open(c_src, "w", encoding="utf-8").write(C_CONSUMER_SRC)
            rc = run([
                "clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes",
                f"-I{out_dir}", c_src, dylib, f"-Wl,-rpath,{out_dir}", "-lm", "-o", c_bin,
            ])
            check_ok(rc, f"clang C11 consumer ({mode_lbl})")
            rr = run([c_bin])
            check_ok(rr, f"run C11 consumer ({mode_lbl})")
            assert "C_CONSUMER_OK" in rr.stdout

            # C++11 consumer check
            cpp_src = os.path.join(out_dir, "consumer.cpp")
            cpp_bin = os.path.join(out_dir, "consumer_cpp")
            open(cpp_src, "w", encoding="utf-8").write(CPP_CONSUMER_SRC)
            rcpp = run([
                "clang++", "-std=c++11", "-Wall", "-Wextra", "-Werror",
                f"-I{out_dir}", cpp_src, dylib, f"-Wl,-rpath,{out_dir}", "-o", cpp_bin,
            ])
            check_ok(rcpp, f"clang++ C++11 consumer ({mode_lbl})")
            rr2 = run([cpp_bin])
            check_ok(rr2, f"run C++11 consumer ({mode_lbl})")
            assert "CPP_CONSUMER_OK" in rr2.stdout
            print(f"  PASS  libcalc ({mode_lbl}): {len(syms)} exports, ctypes + C11 + C++11 + nm -gU")

        # 2. Reproducibility across distinct directories (both .h and .dylib!)
        r_a = os.path.join(tmp, "repro_a")
        r_b = os.path.join(tmp, "repro_b")
        os.makedirs(r_a)
        os.makedirs(r_b)
        da, ha = os.path.join(r_a, "libcalc.dylib"), os.path.join(r_a, "libcalc.h")
        db, hb = os.path.join(r_b, "libcalc.dylib"), os.path.join(r_b, "libcalc.h")
        check_ok(run([qq, "build", "-t", "dylib", "--release", "--emit-header", "-o", da, "calc.qq"], cwd=src_a), "repro A")
        check_ok(run([qq, "build", "-t", "dylib", "--release", "--emit-header", "-o", db, "calc.qq"], cwd=src_b), "repro B")
        assert open(ha, "rb").read() == open(hb, "rb").read(), "header not reproducible"
        if platform.system() == "Darwin":
            assert open(da, "rb").read() == open(db, "rb").read(), "dylib not bit-for-bit reproducible"
            r_id = run(["otool", "-D", da])
            check_ok(r_id, "otool -D")
            assert "@rpath/libcalc.dylib" in r_id.stdout
            r_str = run(["strings", da])
            check_ok(r_str, "strings")
            leaks = [ln for ln in r_str.stdout.splitlines() if "/Users/" in ln or "/tmp/" in ln or "/var/folders/" in ln]
            assert not leaks, f"path leak in dylib: {leaks[:3]}"
        print("  PASS  reproducibility: bit-exact .h + .dylib, @rpath install_name, 0 path leaks")

        # 3. Default output naming (-t dylib -> lib<stem>.dylib, -t so -> lib<stem>.so) + --emit-header=<p> + --header <p>
        def_dir = os.path.join(tmp, "def_out")
        os.makedirs(def_dir)
        shutil.copyfile(os.path.join(src_a, "calc.qq"), os.path.join(def_dir, "calc.qq"))
        check_ok(run([qq, "build", "-t", "dylib", "--emit-header", "calc.qq"], cwd=def_dir), "default dylib out")
        assert os.path.isfile(os.path.join(def_dir, "libcalc.dylib"))
        assert os.path.isfile(os.path.join(def_dir, "libcalc.h"))
        custom_h1 = os.path.join(def_dir, "custom_eq.h")
        custom_h2 = os.path.join(def_dir, "custom_sp.h")
        check_ok(run([qq, "build", "-t", "so", f"--emit-header={custom_h1}", "calc.qq"], cwd=def_dir), "default so out")
        so_path = os.path.join(def_dir, "libcalc.so")
        assert os.path.isfile(so_path) and os.path.isfile(custom_h1)
        verify_ctypes(so_path)
        assert open(custom_h1, "rb").read() == open(os.path.join(def_dir, "libcalc.h"), "rb").read()
        check_ok(run([qq, "build", "-t", "so", "--header", custom_h2, "-o", os.path.join(def_dir, "alt.so"), "calc.qq"], cwd=def_dir), "--header <path>")
        assert open(custom_h2, "rb").read() == open(custom_h1, "rb").read()
        print("  PASS  -t so + default output names + --emit-header=<path> + --header <path>")

        # 4. Library WITH main() and inline test blocks
        wm_dir = os.path.join(tmp, "withmain")
        os.makedirs(wm_dir)
        wm_lib = os.path.join(wm_dir, "libwm.dylib")
        wm_hdr = os.path.join(wm_dir, "libwm.h")
        check_ok(run([qq, "test", "withmain.qq"], cwd=src_a), "qq test withmain.qq")
        check_ok(run([qq, "build", "-t", "dylib", "--emit-header", "-o", wm_lib, "withmain.qq"], cwd=src_a), "build withmain dylib")
        wm_syms = exported_symbols(wm_lib)
        assert wm_syms == {"triple"}, f"expected only triple, got {wm_syms}"
        lib_wm = ctypes.CDLL(wm_lib)
        lib_wm.triple.argtypes = [ctypes.c_int64]
        lib_wm.triple.restype = ctypes.c_int64
        assert lib_wm.triple(14) == 42
        assert "extern int64_t triple(int64_t x);" in open(wm_hdr, "r", encoding="utf-8").read()
        print("  PASS  withmain.qq (main + inline tests stripped, only `triple` exported)")

        # 5. Direct stdlib build (`std/crypto.qq`)
        std_dir = os.path.join(tmp, "std_crypto")
        os.makedirs(std_dir)
        cr_lib = os.path.join(std_dir, "libcrypto.dylib")
        cr_hdr = os.path.join(std_dir, "libcrypto.h")
        check_ok(run([qq, "build", "-t", "dylib", "--release", "--emit-header", "-o", cr_lib, os.path.join(STD_DIR, "crypto.qq")]), "build std/crypto.qq dylib")
        cr_syms = exported_symbols(cr_lib)
        assert "sha256" in cr_syms and "sha256_init" in cr_syms
        cr_c = os.path.join(std_dir, "check_hdr.c")
        open(cr_c, "w", encoding="utf-8").write('#include "libcrypto.h"\nint main(void) { Sha256 s = sha256_init(); (void)s; return 0; }\n')
        check_ok(run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{std_dir}", cr_c, cr_lib, f"-Wl,-rpath,{std_dir}", "-o", os.path.join(std_dir, "check_hdr")]), "compile std/crypto header consumer")
        lib_cr = ctypes.CDLL(cr_lib)
        lib_cr.sha256.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint8)]
        lib_cr.sha256.restype = None
        out32 = (ctypes.c_uint8 * 32)()
        lib_cr.sha256(b"qq std/crypto dylib", 19, out32)
        assert bytes(out32) == hashlib.sha256(b"qq std/crypto dylib").digest()
        print(f"  PASS  direct std/crypto.qq -> libcrypto.dylib ({len(cr_syms)} exports, ctypes SHA-256 + C11 header)")

        # 6. Error checks
        r_noexp = run([qq, "build", "-t", "dylib", "noexp.qq"], cwd=src_a)
        assert r_noexp.returncode != 0 and "no C-ABI exportable" in r_noexp.stderr, f"expected export error, got rc={r_noexp.returncode} err={r_noexp.stderr}"

        r_badhdr = run([qq, "build", "-t", "native", "--emit-header", "withmain.qq"], cwd=src_a)
        assert r_badhdr.returncode != 0 and "--emit-header requires" in r_badhdr.stderr

        r_badrun = run([qq, "run", "-t", "dylib", "withmain.qq"], cwd=src_a)
        assert r_badrun.returncode != 0 and "unsupported target" in r_badrun.stderr
        print("  PASS  error checks (zero exports, --emit-header with native, run -t dylib)")

        # 7. C11/C++11/C++20/POSIX identifier collision hygiene regressions
        hyg_dir = os.path.join(tmp, "hygiene")
        os.makedirs(hyg_dir)
        open(os.path.join(hyg_dir, "hygiene.qq"), "w", encoding="utf-8").write(HYGIENE_SRC)
        open(os.path.join(hyg_dir, "all_colliding.qq"), "w", encoding="utf-8").write(ALL_COLLIDING_SRC)
        hyg_lib = os.path.join(hyg_dir, "libhygiene.dylib")
        hyg_hdr = os.path.join(hyg_dir, "libhygiene.h")
        check_ok(run([qq, "build", "-t", "dylib", "--emit-header", "-o", hyg_lib, "hygiene.qq"], cwd=hyg_dir), "build hygiene dylib")
        hyg_syms = exported_symbols(hyg_lib)
        assert hyg_syms == {"mix_reserved", "mix_pair"}, f"unexpected hygiene exports: {hyg_syms}"
        hyg_hdr_txt = open(hyg_hdr, "r", encoding="utf-8").read()
        for forbidden in (
            "struct FILE", "struct EOF", "struct BoxE", "struct _ReservedLead",
            "printf(", "malloc(", "errno(", "concept(", "_Atomic(", "take_file(", "take_eof(", "take_boxe(",
        ):
            assert forbidden not in hyg_hdr_txt, f"colliding symbol leaked into hygiene header: {forbidden}"
        hyg_c = os.path.join(hyg_dir, "hyg_c.c")
        hyg_c_bin = os.path.join(hyg_dir, "hyg_c")
        open(hyg_c, "w", encoding="utf-8").write(HYGIENE_C_CONSUMER_SRC)
        check_ok(
            run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{hyg_dir}", hyg_c, hyg_lib, f"-Wl,-rpath,{hyg_dir}", "-lm", "-o", hyg_c_bin]),
            "compile hygiene C11 consumer",
        )
        r_hc = run([hyg_c_bin])
        check_ok(r_hc, "run hygiene C11 consumer")
        assert "HYGIENE_C_OK" in r_hc.stdout
        hyg_cpp = os.path.join(hyg_dir, "hyg_cpp.cpp")
        hyg_cpp_bin = os.path.join(hyg_dir, "hyg_cpp")
        open(hyg_cpp, "w", encoding="utf-8").write(HYGIENE_CPP_CONSUMER_SRC)
        check_ok(
            run(["clang++", "-std=c++11", "-Wall", "-Wextra", "-Werror", f"-I{hyg_dir}", hyg_cpp, hyg_lib, f"-Wl,-rpath,{hyg_dir}", "-o", hyg_cpp_bin]),
            "compile hygiene C++11 consumer",
        )
        r_hcpp = run([hyg_cpp_bin])
        check_ok(r_hcpp, "run hygiene C++11 consumer")
        assert "HYGIENE_CPP_OK" in r_hcpp.stdout
        r_allcol = run([qq, "build", "-t", "dylib", "all_colliding.qq"], cwd=hyg_dir)
        assert r_allcol.returncode != 0 and "no C-ABI exportable" in r_allcol.stderr, f"expected zero-export error for all_colliding, got rc={r_allcol.returncode} err={r_allcol.stderr}"
        print("  PASS  C11/C++11/C++20/POSIX hygiene regressions (reserved fns/structs skipped, params sanitized, C11+C++11 -Werror)")

        # 8. Showcase example `examples/dylib_math.qq`
        dm_src = os.path.join(ROOT, "examples", "dylib_math.qq")
        if os.path.isfile(dm_src):
            dm_dir = os.path.join(tmp, "dylib_math")
            os.makedirs(dm_dir)
            dm_lib = os.path.join(dm_dir, "libdylib_math.dylib")
            dm_hdr = os.path.join(dm_dir, "libdylib_math.h")
            check_ok(run([qq, "build", "-t", "dylib", "--release", "--emit-header", "-o", dm_lib, dm_src]), "build examples/dylib_math.qq")
            dm_syms = exported_symbols(dm_lib)
            want_dm = {"vec2_add", "vec2_dist", "bbox_area", "bbox_from_points", "dot_product", "l2_norm", "scale_all", "axpy", "ascii_checksum"}
            assert dm_syms == want_dm, f"dylib_math exports mismatch: {dm_syms ^ want_dm}"
            assert os.path.isfile(dm_hdr)
            dm_c = os.path.join(dm_dir, "dm_consumer.c")
            dm_bin = os.path.join(dm_dir, "dm_consumer")
            open(dm_c, "w", encoding="utf-8").write(DYLIB_MATH_C_CONSUMER_SRC)
            check_ok(
                run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{dm_dir}", dm_c, dm_lib, f"-Wl,-rpath,{dm_dir}", "-lm", "-o", dm_bin]),
                "compile examples/dylib_math.qq C11 consumer",
            )
            r_dm = run([dm_bin])
            check_ok(r_dm, "run examples/dylib_math.qq C11 consumer")
            assert "DYLIB_MATH_C_OK" in r_dm.stdout
            print(f"  PASS  examples/dylib_math.qq ({len(dm_syms)} exports, release dylib + C11 -Werror consumer)")

        print("ALL DYLIB/SO C-ABI TESTS PASSED!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
