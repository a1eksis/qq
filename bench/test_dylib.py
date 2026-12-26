#!/usr/bin/env python3
"""End-to-end integration test suite for native C-ABI library exports (`-t dylib`, `-t so`, `-t staticlib`, `-t dll` + `--emit-header` + `.def`).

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
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import math
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

_CTYPES_LOCK = threading.Lock()
WANT_DYLIB_MATH_EXPORTS = {
    "vec2_add", "vec2_dist", "bbox_area", "bbox_from_points",
    "dot_product", "l2_norm", "scale_all", "axpy", "ascii_checksum",
}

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
get_magic() int uses state: MAGIC
next_id() int uses state { _counter += 1; _counter }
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

pkt_checksum_ptr(h const *PktHdr) uint:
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
    "pkt_checksum", "pkt_checksum_ptr", "vec4_sum", "vec4_sum_ptr", "vec4i_sum", "named_score", "node_sum",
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
    const PktHdr h{2, 5, 1234};
    assert(pkt_checksum(h) == 3284 && pkt_checksum_ptr(&h) == 3284);
    std::printf("CPP_CONSUMER_OK\n");
    return 0;
}
"""

ALPHA_SRC = """\
import std/bytes
import std/crypto
import std/str

mut ALPHA_SEED int = _mk_alpha()
_mk_alpha() int: 700 + 77

packed struct AlphaPkt:
 tag byte
 val word

alpha_seed() int uses state: ALPHA_SEED
alpha_crc(b bytes) word: bytes.crc32(b)
alpha_sha256(s str, out *byte) uses mem: crypto.sha256(s.ptr, s.len, out)
alpha_sum(xs []int) int:
 acc int = 0
 for v in xs: acc += v
 acc
alpha_trim_len(s str) uint: str.trim(s).len
alpha_pkt(p AlphaPkt) uint: (p.tag as uint) * 1000 + (p.val as uint)
"""

BETA_SRC = """\
import std/bytes
import std/crypto
import std/str

mut BETA_SEED int = _mk_beta()
_mk_beta() int: 900 + 99

packed struct BetaPkt:
 kind byte
 seq word

beta_seed() int uses state: BETA_SEED
beta_crc(b bytes) word: bytes.crc32(b)
beta_sha256(s str, out *byte) uses mem: crypto.sha256(s.ptr, s.len, out)
beta_sum(xs []int) int:
 acc int = 0
 for v in xs: acc += v
 acc * 2
beta_trim_len(s str) uint: str.trim(s).len
beta_pkt(p BetaPkt) uint: (p.kind as uint) * 100 + (p.seq as uint)
"""

TWO_STATIC_C_CONSUMER_SRC = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "libalpha.h"
#include "libbeta.h"

int main(void) {
    assert(sizeof(AlphaPkt) == 5 && sizeof(BetaPkt) == 5);
    assert(alpha_seed() == 777);
    assert(beta_seed() == 999);

    uint8_t digits[9] = { '1','2','3','4','5','6','7','8','9' };
    qq_bytes db = { digits, 9 };
    assert(alpha_crc(db) == 0xcbf43926U);
    assert(beta_crc(db) == 0xcbf43926U);

    uint8_t da[32], db2[32];
    const char *abc = "abc";
    qq_str sabc = { (const uint8_t *)abc, 3 };
    alpha_sha256(sabc, da);
    beta_sha256(sabc, db2);
    assert(memcmp(da, db2, 32) == 0 && da[0] == 0xba && da[31] == 0xad);

    int64_t xs[3] = { 10, 20, 12 };
    assert(alpha_sum((qq_slice_i64){ xs, 3 }) == 42);
    assert(beta_sum((qq_slice_i64){ xs, 3 }) == 84);

    const char *ws = "  qq  ";
    qq_str sws = { (const uint8_t *)ws, 6 };
    assert(alpha_trim_len(sws) == 2 && beta_trim_len(sws) == 2);

    AlphaPkt ap = { 3, 45 };
    BetaPkt bp = { 4, 56 };
    assert(alpha_pkt(ap) == 3045 && beta_pkt(bp) == 456);
    printf("TWO_STATIC_C_OK\n");
    return 0;
}
"""

TWO_STATIC_CPP_CONSUMER_SRC = r"""
#include <cassert>
#include <cstdio>
#include "libalpha.h"
#include "libbeta.h"

int main() {
    assert(alpha_seed() == 777 && beta_seed() == 999);
    int64_t xs[2] = { 15, 6 };
    assert(alpha_sum(qq_slice_i64{ xs, 2 }) == 21);
    assert(beta_sum(qq_slice_i64{ xs, 2 }) == 42);
    std::printf("TWO_STATIC_CPP_OK\n");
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
    if sys.version_info >= (3, 14):
        _layout_ = "ms"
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
    ph = PktHdr(3, 4, 500)
    lib.pkt_checksum_ptr.argtypes = [ctypes.POINTER(PktHdr)]
    lib.pkt_checksum_ptr.restype = ctypes.c_uint64
    assert lib.pkt_checksum_ptr(ctypes.byref(ph)) == 3540
    # SysV AMD64 ABI §3.2.3 classifies packed structs with unaligned fields as MEMORY (stack),
    # which libffi/ctypes ignores under `_pack_ = 1` on Linux x86_64; C11/C++11 consumers still test by-value everywhere.
    if not (platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")):
        lib.pkt_checksum.argtypes = [PktHdr]
        lib.pkt_checksum.restype = ctypes.c_uint64
        assert lib.pkt_checksum(ph) == 3540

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
    if lib_path.endswith(".a"):
        r = run(["nm", "-g", "--defined-only", lib_path])
        check_ok(r, "nm -g")
    else:
        r = run(["nm", "-D", "--defined-only", lib_path])
        check_ok(r, "nm -D")
    syms = set()
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "T":
            syms.add(parts[2])
    return syms


def parse_def_exports(def_txt: str) -> tuple[str, list[str]]:
    lib_name = ""
    exports: list[str] = []
    in_exp = False
    for raw in def_txt.splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(";"):
            continue
        if ln.startswith("LIBRARY "):
            lib_name = ln[len("LIBRARY "):].strip()
        elif ln == "EXPORTS":
            in_exp = True
        elif in_exp:
            exports.append(ln)
    return lib_name, exports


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


def coff_exports(obj: str) -> set[str]:
    data = Path(obj).read_bytes()
    _machine, nsec = struct.unpack_from("<HH", data, 0)
    opt_sz = struct.unpack_from("<H", data, 16)[0]
    off = 20 + opt_sz
    drectve = bytearray()
    for _ in range(nsec):
        name = data[off:off + 8].rstrip(b"\x00")
        raw_sz, raw_ptr = struct.unpack_from("<II", data, off + 16)
        if name == b".drectve":
            drectve.extend(data[raw_ptr:raw_ptr + raw_sz])
            drectve.append(0x20)
        off += 40
    # LLVM 16-19 quotes COFF directives (/EXPORT:"sym"); LLVM 20+ omits quotes for C ids; GNU uses -export:.
    return {fn.decode("ascii") for fn in re.findall(rb'(?:/EXPORT:|-export:)"?([A-Za-z_][A-Za-z0-9_]*)"?', bytes(drectve))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=DEFAULT_QQ, help="Path to qq binary")
    ap.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Parallel worker count (default: min(cpu_count, 8))",
    )
    args = ap.parse_args()
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    qq = os.path.abspath(args.qq)
    if not (os.path.isfile(qq) and os.access(qq, os.X_OK)):
        print(f"error: qq binary not found: {qq}", file=sys.stderr)
        return 2

    build_help = run([qq, "help", "build"])
    check_ok(build_help, "qq help build")
    usage = build_help.stdout.splitlines()[0].translate(str.maketrans("[]|", "   ")).split()
    for item in ("dylib", "so", "dll", "staticlib", "--emit-header", "--emit-def"):
        assert item in usage, f"qq help build omitted {item}"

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
        dm_src = os.path.join(ROOT, "examples", "dylib_math.qq")

        def _sec_libcalc(mode_lbl: str, extra: list[str]) -> str:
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

            syms = exported_symbols(dylib)
            assert syms == EXPECTED_LIBCALC_EXPORTS, f"symbol mismatch ({mode_lbl}): diff={syms ^ EXPECTED_LIBCALC_EXPORTS}"
            for s in syms:
                assert not s.startswith("qqf_") and not s.startswith("qqg_") and s != "main"

            with _CTYPES_LOCK:
                verify_ctypes(dylib)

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
            return f"  PASS  libcalc ({mode_lbl}): {len(syms)} exports, ctypes + C11 + C++11 + nm -gU"

        def _sec_repro() -> str:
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
            return "  PASS  reproducibility: bit-exact .h + .dylib, @rpath install_name, 0 path leaks"

        def _sec_default_so() -> str:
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
            with _CTYPES_LOCK:
                verify_ctypes(so_path)
            assert open(custom_h1, "rb").read() == open(os.path.join(def_dir, "libcalc.h"), "rb").read()
            check_ok(run([qq, "build", "-t", "so", "--header", custom_h2, "-o", os.path.join(def_dir, "alt.so"), "calc.qq"], cwd=def_dir), "--header <path>")
            assert open(custom_h2, "rb").read() == open(custom_h1, "rb").read()
            return "  PASS  -t so + default output names + --emit-header=<path> + --header <path>"

        def _sec_withmain() -> str:
            wm_dir = os.path.join(tmp, "withmain")
            os.makedirs(wm_dir)
            wm_lib = os.path.join(wm_dir, "libwm.dylib")
            wm_hdr = os.path.join(wm_dir, "libwm.h")
            check_ok(run([qq, "test", "withmain.qq"], cwd=src_a), "qq test withmain.qq")
            check_ok(run([qq, "build", "-t", "dylib", "--emit-header", "-o", wm_lib, "withmain.qq"], cwd=src_a), "build withmain dylib")
            wm_syms = exported_symbols(wm_lib)
            assert wm_syms == {"triple"}, f"expected only triple, got {wm_syms}"
            with _CTYPES_LOCK:
                lib_wm = ctypes.CDLL(wm_lib)
                lib_wm.triple.argtypes = [ctypes.c_int64]
                lib_wm.triple.restype = ctypes.c_int64
                assert lib_wm.triple(14) == 42
            assert "extern int64_t triple(int64_t x);" in open(wm_hdr, "r", encoding="utf-8").read()
            return "  PASS  withmain.qq (main + inline tests stripped, only `triple` exported)"

        def _sec_std_crypto() -> str:
            std_dir = os.path.join(tmp, "std_crypto")
            os.makedirs(std_dir)
            cr_lib = os.path.join(std_dir, "libcrypto.dylib")
            check_ok(run([qq, "build", "-t", "dylib", "--release", "--emit-header", "-o", cr_lib, os.path.join(STD_DIR, "crypto.qq")]), "build std/crypto.qq dylib")
            cr_syms = exported_symbols(cr_lib)
            assert "sha256" in cr_syms and "sha256_init" in cr_syms
            cr_c = os.path.join(std_dir, "check_hdr.c")
            open(cr_c, "w", encoding="utf-8").write('#include "libcrypto.h"\nint main(void) { Sha256 s = sha256_init(); (void)s; return 0; }\n')
            check_ok(run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{std_dir}", cr_c, cr_lib, f"-Wl,-rpath,{std_dir}", "-o", os.path.join(std_dir, "check_hdr")]), "compile std/crypto header consumer")
            with _CTYPES_LOCK:
                lib_cr = ctypes.CDLL(cr_lib)
                lib_cr.sha256.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint8)]
                lib_cr.sha256.restype = None
                out32 = (ctypes.c_uint8 * 32)()
                lib_cr.sha256(b"qq std/crypto dylib", 19, out32)
                assert bytes(out32) == hashlib.sha256(b"qq std/crypto dylib").digest()
            return f"  PASS  direct std/crypto.qq -> libcrypto.dylib ({len(cr_syms)} exports, ctypes SHA-256 + C11 header)"

        def _sec_errors() -> str:
            for tgt in ("dylib", "staticlib", "dll"):
                r_noexp = run([qq, "build", "-t", tgt, "noexp.qq"], cwd=src_a)
                assert r_noexp.returncode != 0 and "no C-ABI exportable" in r_noexp.stderr, f"expected export error ({tgt}), got rc={r_noexp.returncode} err={r_noexp.stderr}"

            r_badhdr = run([qq, "build", "-t", "native", "--emit-header", "withmain.qq"], cwd=src_a)
            assert r_badhdr.returncode != 0 and "--emit-header requires" in r_badhdr.stderr

            for tgt in ("native", "dylib", "staticlib"):
                r_baddef = run([qq, "build", "-t", tgt, "--emit-def", "withmain.qq"], cwd=src_a)
                assert r_baddef.returncode != 0 and "--emit-def requires -t dll" in r_baddef.stderr

            for tgt in ("dylib", "so", "staticlib", "dll"):
                r_badrun = run([qq, "run", "-t", tgt, "withmain.qq"], cwd=src_a)
                assert r_badrun.returncode != 0 and "unsupported target" in r_badrun.stderr
            return "  PASS  error checks (zero exports, --emit-header/--emit-def guards, run -t dylib|so|staticlib|dll)"

        def _sec_hygiene() -> str:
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
            return "  PASS  C11/C++11/C++20/POSIX hygiene regressions (reserved fns/structs skipped, params sanitized, C11+C++11 -Werror)"

        def _sec_dylib_math() -> str | None:
            if not os.path.isfile(dm_src):
                return None
            dm_dir = os.path.join(tmp, "dylib_math")
            os.makedirs(dm_dir)
            dm_lib = os.path.join(dm_dir, "libdylib_math.dylib")
            dm_hdr = os.path.join(dm_dir, "libdylib_math.h")
            check_ok(run([qq, "build", "-t", "dylib", "--release", "--emit-header", "-o", dm_lib, dm_src]), "build examples/dylib_math.qq")
            dm_syms = exported_symbols(dm_lib)
            assert dm_syms == WANT_DYLIB_MATH_EXPORTS, f"dylib_math exports mismatch: {dm_syms ^ WANT_DYLIB_MATH_EXPORTS}"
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
            return f"  PASS  examples/dylib_math.qq ({len(dm_syms)} exports, release dylib + C11 -Werror consumer)"

        def _sec_staticlib() -> str:
            # Build static repro A first so the 1.1s timestamp separation overlaps with dev/release/dylib_math.
            sr_a = os.path.join(tmp, "st_repro_a")
            sr_b = os.path.join(tmp, "st_repro_b")
            os.makedirs(sr_a)
            os.makedirs(sr_b)
            sa, sha = os.path.join(sr_a, "libcalc.a"), os.path.join(sr_a, "libcalc.h")
            sb, shb = os.path.join(sr_b, "libcalc.a"), os.path.join(sr_b, "libcalc.h")
            check_ok(run([qq, "build", "-t", "staticlib", "--release", "--emit-header", "-o", sa, "calc.qq"], cwd=src_a), "static repro A")
            t_repro_a = time.monotonic()

            for mode_lbl, extra in (("dev", []), ("release", ["--release"])):
                st_dir = os.path.join(tmp, f"static_{mode_lbl}")
                os.makedirs(st_dir)
                st_lib = os.path.join(st_dir, "libcalc.a")
                st_hdr = os.path.join(st_dir, "libcalc.h")
                check_ok(run([qq, "build", "-t", "staticlib", *extra, "--emit-header", "-o", st_lib, "calc.qq"], cwd=src_a), f"build libcalc.a ({mode_lbl})")
                assert os.path.isfile(st_lib) and os.path.isfile(st_hdr)
                verify_header_text(open(st_hdr, "r", encoding="utf-8").read())
                st_syms = exported_symbols(st_lib)
                assert st_syms == EXPECTED_LIBCALC_EXPORTS, f"staticlib symbol mismatch ({mode_lbl}): diff={st_syms ^ EXPECTED_LIBCALC_EXPORTS}"
                st_c = os.path.join(st_dir, "consumer.c")
                st_c_bin = os.path.join(st_dir, "consumer_c")
                open(st_c, "w", encoding="utf-8").write(C_CONSUMER_SRC)
                check_ok(
                    run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{st_dir}", st_c, st_lib, "-lm", "-o", st_c_bin]),
                    f"link libcalc.a C11 ({mode_lbl})",
                )
                r_sc = run([st_c_bin])
                check_ok(r_sc, f"run libcalc.a C11 ({mode_lbl})")
                assert "C_CONSUMER_OK" in r_sc.stdout
                st_cpp = os.path.join(st_dir, "consumer.cpp")
                st_cpp_bin = os.path.join(st_dir, "consumer_cpp")
                open(st_cpp, "w", encoding="utf-8").write(CPP_CONSUMER_SRC)
                check_ok(
                    run(["clang++", "-std=c++11", "-Wall", "-Wextra", "-Werror", f"-I{st_dir}", st_cpp, st_lib, "-lm", "-o", st_cpp_bin]),
                    f"link libcalc.a C++11 ({mode_lbl})",
                )
                r_scpp = run([st_cpp_bin])
                check_ok(r_scpp, f"run libcalc.a C++11 ({mode_lbl})")
                assert "CPP_CONSUMER_OK" in r_scpp.stdout

            if os.name == "posix":
                win_nm_dir = os.path.join(tmp, "st_win_name")
                os.makedirs(win_nm_dir)
                for src, name in ((r"C:\src\st_name.qq", "st_name"), ("D:st_rel.qq", "st_rel")):
                    with open(os.path.join(win_nm_dir, src), "w", encoding="utf-8") as f:
                        f.write("square(x int) int: x*x\n")
                    for host, stem in (("Windows_NT", name), ("POSIX", src[:-3])):
                        cmd = [qq, "build", "-t", "staticlib", "--emit-header", src]
                        check_ok(run(cmd, cwd=win_nm_dir, env=dict(os.environ, OS=host)), f"default name ({host})")
                        assert all(os.path.isfile(os.path.join(win_nm_dir, f"lib{stem}.{ext}")) for ext in ("a", "h"))

            if os.path.isfile(dm_src):
                dm_st = os.path.join(tmp, "st_dylib_math")
                os.makedirs(dm_st)
                check_ok(run([qq, "build", "-t", "staticlib", "--release", "--emit-header", dm_src], cwd=dm_st), "default staticlib dylib_math")
                dm_a = os.path.join(dm_st, "libdylib_math.a")
                dm_ah = os.path.join(dm_st, "libdylib_math.h")
                assert os.path.isfile(dm_a) and os.path.isfile(dm_ah)
                assert exported_symbols(dm_a) == WANT_DYLIB_MATH_EXPORTS
                dm_sc = os.path.join(dm_st, "dm_st.c")
                dm_sbin = os.path.join(dm_st, "dm_st")
                open(dm_sc, "w", encoding="utf-8").write(DYLIB_MATH_C_CONSUMER_SRC)
                check_ok(
                    run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{dm_st}", dm_sc, dm_a, "-lm", "-o", dm_sbin]),
                    "link libdylib_math.a C11",
                )
                r_dms = run([dm_sbin])
                check_ok(r_dms, "run libdylib_math.a C11")
                assert "DYLIB_MATH_C_OK" in r_dms.stdout
                ds_lib = os.path.join(dm_st, "libwrapped.dylib" if platform.system() == "Darwin" else "libwrapped.so")
                link_flags = [f"-Wl,-force_load,{dm_a}"] if platform.system() == "Darwin" else ["-Wl,--whole-archive", dm_a, "-Wl,--no-whole-archive", "-lm"]
                check_ok(run(["clang", "-shared", *link_flags, "-o", ds_lib]), "link staticlib into downstream shared lib")
                with _CTYPES_LOCK:
                    wlib = ctypes.CDLL(ds_lib)
                    wlib.ascii_checksum.argtypes = [QqStr]
                    wlib.ascii_checksum.restype = ctypes.c_uint64
                    qfb, _kfb = make_qq_str(b"foobar")
                    assert wlib.ascii_checksum(qfb) == 0x85944171F73967E8

            rem = 1.1 - (time.monotonic() - t_repro_a)
            if rem > 0:
                time.sleep(rem)
            check_ok(run([qq, "build", "-t", "staticlib", "--release", "--emit-header", "-o", sb, "calc.qq"], cwd=src_b), "static repro B")
            assert open(sha, "rb").read() == open(shb, "rb").read(), "staticlib header not reproducible"
            assert open(sa, "rb").read() == open(sb, "rb").read(), "staticlib .a not bit-for-bit reproducible"
            r_sstr = run(["strings", sa])
            check_ok(r_sstr, "strings libcalc.a")
            st_leaks = [ln for ln in r_sstr.stdout.splitlines() if "/Users/" in ln or "/tmp/" in ln or "/var/folders/" in ln]
            assert not st_leaks, f"path leak in staticlib: {st_leaks[:3]}"
            return "  PASS  -t staticlib (dev & release libcalc + dylib_math, C11/C++11, bit-exact .a/.h, 0 path leaks, -fPIC)"

        def _sec_two_static() -> str:
            two_dir = os.path.join(tmp, "two_static")
            os.makedirs(two_dir)
            open(os.path.join(two_dir, "alpha.qq"), "w", encoding="utf-8").write(ALPHA_SRC)
            open(os.path.join(two_dir, "beta.qq"), "w", encoding="utf-8").write(BETA_SRC)
            check_ok(run([qq, "build", "-t", "staticlib", "--release", "--emit-header", "alpha.qq"], cwd=two_dir), "build libalpha.a")
            check_ok(run([qq, "build", "-t", "staticlib", "--release", "--emit-header", "beta.qq"], cwd=two_dir), "build libbeta.a")
            lib_a = os.path.join(two_dir, "libalpha.a")
            lib_b = os.path.join(two_dir, "libbeta.a")
            assert os.path.isfile(lib_a) and os.path.isfile(os.path.join(two_dir, "libalpha.h"))
            assert os.path.isfile(lib_b) and os.path.isfile(os.path.join(two_dir, "libbeta.h"))
            two_c = os.path.join(two_dir, "two.c")
            two_c_bin = os.path.join(two_dir, "two_c")
            open(two_c, "w", encoding="utf-8").write(TWO_STATIC_C_CONSUMER_SRC)
            check_ok(
                run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{two_dir}", two_c, lib_a, lib_b, "-lm", "-o", two_c_bin]),
                "link two staticlibs C11",
            )
            r_tc = run([two_c_bin])
            check_ok(r_tc, "run two staticlibs C11")
            assert "TWO_STATIC_C_OK" in r_tc.stdout
            two_cpp = os.path.join(two_dir, "two.cpp")
            two_cpp_bin = os.path.join(two_dir, "two_cpp")
            open(two_cpp, "w", encoding="utf-8").write(TWO_STATIC_CPP_CONSUMER_SRC)
            check_ok(
                run(["clang++", "-std=c++11", "-Wall", "-Wextra", "-Werror", f"-I{two_dir}", two_cpp, lib_a, lib_b, "-lm", "-o", two_cpp_bin]),
                "link two staticlibs C++11",
            )
            r_tcpp = run([two_cpp_bin])
            check_ok(r_tcpp, "run two staticlibs C++11")
            assert "TWO_STATIC_CPP_OK" in r_tcpp.stdout
            return "  PASS  two-staticlib link test (libalpha.a + libbeta.a in one C11 & C++11 exe, 0 duplicate symbols, both ctors)"

        def _sec_dll() -> str:
            dll_dir = os.path.join(tmp, "win_dll")
            dll_inc = os.path.join(dll_dir, "stub_inc")
            os.makedirs(dll_inc)
            open(os.path.join(dll_inc, "stdio.h"), "w", encoding="utf-8").write(
                "#pragma once\n#include <stddef.h>\ntypedef struct _iobuf FILE;\n"
                "extern FILE *stdout, *stderr;\nint fflush(FILE *);\nint fprintf(FILE *, const char *, ...);\n"
            )
            open(os.path.join(dll_inc, "string.h"), "w", encoding="utf-8").write(
                "#pragma once\n#include <stddef.h>\n"
                "void *memcpy(void *, const void *, size_t);\nvoid *memmove(void *, const void *, size_t);\n"
                "void *memset(void *, int, size_t);\nint memcmp(const void *, const void *, size_t);\nsize_t strlen(const char *);\n"
            )
            open(os.path.join(dll_inc, "stdlib.h"), "w", encoding="utf-8").write(
                "#pragma once\n#include <stddef.h>\n"
                "void *malloc(size_t);\nvoid *realloc(void *, size_t);\nvoid free(void *);\n"
                "_Noreturn void exit(int);\nint atoi(const char *);\n"
            )
            dll_c = os.path.join(dll_dir, "calc.c")
            dll_h = os.path.join(dll_dir, "calc.h")
            dll_def = os.path.join(dll_dir, "calc.def")
            check_ok(run([qq, "build", "-t", "dll", "--release", "--emit-header", "-o", dll_c, "calc.qq"], cwd=src_a), "build calc -t dll -o calc.c")
            assert os.path.isfile(dll_c) and os.path.isfile(dll_h) and os.path.isfile(dll_def)

            dll_dir2 = os.path.join(tmp, "win_dll_b")
            os.makedirs(dll_dir2)
            dll_c2 = os.path.join(dll_dir2, "calc.c")
            check_ok(run([qq, "build", "-t", "dll", "--release", "--emit-header", "-o", dll_c2, "calc.qq"], cwd=src_b), "build calc -t dll repro B")
            for ext in (".c", ".h", ".def"):
                ba = open(os.path.join(dll_dir, "calc" + ext), "rb").read()
                bb = open(os.path.join(dll_dir2, "calc" + ext), "rb").read()
                assert ba == bb, f"-t dll {ext} not reproducible"
                assert b"/Users/" not in ba and b"/tmp/" not in ba and b"/var/folders/" not in ba, f"path leak in -t dll {ext}"

            def_lib, def_syms = parse_def_exports(open(dll_def, "r", encoding="utf-8").read())
            assert def_lib == "calc.dll", f"unexpected LIBRARY in .def: {def_lib}"
            assert set(def_syms) == EXPECTED_LIBCALC_EXPORTS and len(def_syms) == len(EXPECTED_LIBCALC_EXPORTS)
            custom_def = os.path.join(dll_dir, "custom_exports.def")
            check_ok(run([qq, "build", "-t", "dll", f"--emit-def={custom_def}", "-o", os.path.join(dll_dir, "alt.c"), "calc.qq"], cwd=src_a), "--emit-def=<path>")
            assert os.path.isfile(custom_def)

            clash_dir = os.path.join(dll_dir, "clash_check")
            os.makedirs(clash_dir)
            shutil.copyfile(os.path.join(src_a, "calc.qq"), os.path.join(clash_dir, "calc.qq"))
            for flag in ("--emit-def=./clash.c", "--header=clash.c", "--emit-def=clash.h"):
                r = run([qq, "build", "-t", "dll", "--emit-header", flag, "-o", "clash.c", "calc.qq"], cwd=clash_dir)
                assert r.returncode != 0 and "conflicting library output" in r.stderr, (flag, r.stderr)
                assert not any(name.startswith("clash.") for name in os.listdir(clash_dir))

            dh_txt = open(dll_h, "r", encoding="utf-8").read()
            verify_header_text(dh_txt)
            assert "__declspec(dllimport)" in dh_txt and "QQ_API" in dh_txt and "#pragma pack(push, 1)" in dh_txt
            dc_txt = open(dll_c, "r", encoding="utf-8").read()
            for tok in ("__declspec(dllexport)", "DllMain", "reason == 1UL", "qq_init()", "_Static_assert"):
                assert tok in dc_txt, f"missing {tok} in -t dll C source"

            dll_use_c = os.path.join(dll_dir, "use_dll.c")
            dll_use_cpp = os.path.join(dll_dir, "use_dll.cpp")
            open(dll_use_c, "w", encoding="utf-8").write(
                '#include "calc.h"\n_Static_assert(sizeof(PktHdr) == 6, "packed");\n'
                'int64_t f(void) { Pt p = make_pt(1, 2); return dot_pt(p, p); }\n'
            )
            open(dll_use_cpp, "w", encoding="utf-8").write(
                '#include "calc.h"\nstatic_assert(sizeof(PktHdr) == 6, "packed");\n'
                'int64_t f() { Pt p = make_pt(1, 2); return dot_pt(p, p); }\n'
            )
            for wtgt in ("x86_64-pc-windows-msvc", "x86_64-w64-windows-gnu"):
                check_ok(run(["clang", f"--target={wtgt}", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{dll_dir}", "-fsyntax-only", dll_use_c]), f"dll header C11 ({wtgt})")
                check_ok(run(["clang++", f"--target={wtgt}", "-std=c++11", "-Wall", "-Wextra", "-Werror", f"-I{dll_dir}", "-fsyntax-only", dll_use_cpp]), f"dll header C++11 ({wtgt})")
            check_ok(run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", f"-I{dll_dir}", "-fsyntax-only", dll_use_c]), "dll header host C11")

            win_c_flags = [
                "-std=c11", "-O2", "-fno-strict-aliasing", "-ffp-contract=off",
                "-Wno-unused-label", "-Wno-unused-variable", "-Wno-unused-function",
                "-Wno-incompatible-pointer-types", "-Wno-incompatible-pointer-types-discards-qualifiers",
                "-Wno-pointer-sign", "-Wno-address-of-packed-member", "-Wno-parentheses-equality",
            ]
            inc_arg = [] if platform.system() == "Windows" else [f"-I{dll_inc}"]
            msvc_obj = os.path.join(dll_dir, "calc_msvc.obj")
            gnu_obj = os.path.join(dll_dir, "calc_gnu.obj")
            check_ok(run(["clang", "--target=x86_64-pc-windows-msvc", *win_c_flags, *inc_arg, "-c", dll_c, "-o", msvc_obj]), "compile calc.c to Windows MSVC COFF .obj")
            check_ok(run(["clang", "--target=x86_64-w64-windows-gnu", *win_c_flags, *inc_arg, "-c", dll_c, "-o", gnu_obj]), "compile calc.c to Windows GNU COFF .obj")
            check_ok(run(["clang", *win_c_flags, "-fsyntax-only", dll_c]), "syntax-check calc.c on host")
            msvc_exps = coff_exports(msvc_obj)
            assert msvc_exps == EXPECTED_LIBCALC_EXPORTS, f"MSVC COFF exports mismatch: diff={msvc_exps ^ EXPECTED_LIBCALC_EXPORTS}"
            gnu_exps = coff_exports(gnu_obj)
            assert gnu_exps == EXPECTED_LIBCALC_EXPORTS, f"GNU COFF exports mismatch: diff={gnu_exps ^ EXPECTED_LIBCALC_EXPORTS}"

            if os.path.isfile(dm_src):
                dm_dll_c = os.path.join(dll_dir, "dylib_math.c")
                check_ok(run([qq, "build", "-t", "dll", "--release", "--emit-header", "-o", dm_dll_c, dm_src]), "build dylib_math -t dll -o .c")
                dml, dms = parse_def_exports(open(os.path.join(dll_dir, "dylib_math.def"), "r", encoding="utf-8").read())
                assert dml == "dylib_math.dll" and set(dms) == WANT_DYLIB_MATH_EXPORTS
                dm_obj = os.path.join(dll_dir, "dylib_math.obj")
                check_ok(run(["clang", "--target=x86_64-pc-windows-msvc", *win_c_flags, *inc_arg, "-c", dm_dll_c, "-o", dm_obj]), "compile dylib_math.c to Windows MSVC COFF .obj")
                dm_exps = coff_exports(dm_obj)
                assert dm_exps == WANT_DYLIB_MATH_EXPORTS, f"dylib_math COFF exports mismatch: diff={dm_exps ^ WANT_DYLIB_MATH_EXPORTS}"

            if platform.system() == "Windows":
                win_live = os.path.join(tmp, "win_live")
                os.makedirs(win_live)
                shutil.copyfile(os.path.join(src_a, "calc.qq"), os.path.join(win_live, "calc.qq"))
                check_ok(run([qq, "build", "-t", "dll", "--release", "--emit-header", "calc.qq"], cwd=win_live), "live Windows calc.dll")
                assert (Path(win_live) / "calc.dll").stat().st_size > 0
                assert (Path(win_live) / "calc.lib").stat().st_size > 0
                assert os.path.isfile(os.path.join(win_live, "calc.def"))
                assert os.path.isfile(os.path.join(win_live, "calc.h"))
                with _CTYPES_LOCK:
                    verify_ctypes(os.path.join(win_live, "calc.dll"))
                return "  PASS  -t dll (live Windows calc.dll + ctypes + .def + .h + MSVC/GNU COFF)"
            rec = Path(tmp) / "host output"
            rec.mkdir()
            compiler = rec / "clang"
            compiler.write_text("""#!/bin/sh
while [ "$#" -gt 1 ] && [ "$1" != -o ]; do shift; done
[ "$1" = -o ] || exit 2
printf dll > "$2"
if [ "$LIB" != missing ]; then printf '%s' "$LIB" > "${2%.*}.lib"; fi
""")
            compiler.chmod(0o700)
            dll, lib = rec / "calc.dll", rec / "calc.lib"
            dll.write_bytes(b"old dll")
            lib.write_bytes(b"old lib")
            for data in ("missing", "", "complete"):
                env = dict(os.environ, OS="Windows_NT", PATH=str(rec), TMPDIR=str(rec), LIB=data)
                r = run([qq, "build", "-t", "dll", os.path.join(src_a, "calc.qq")], cwd=rec, env=env)
                ok = data == "complete"
                assert r.returncode == (0 if ok else 1), r
                assert (dll.read_bytes(), lib.read_bytes()) == ((b"dll", b"complete") if ok else (b"old dll", b"old lib"))
                assert not list(rec.glob("qq_link.*"))
            no_mingw = os.path.join(tmp, "dll_nomingw")
            os.makedirs(no_mingw)
            env = dict(os.environ, PATH=no_mingw, TMPDIR=no_mingw)
            r_nm = run([qq, "build", "-t", "dll", "--emit-header", os.path.join(src_a, "calc.qq")],
                       cwd=no_mingw, env=env)
            assert r_nm.returncode != 0 and "-o <name>.c" in r_nm.stderr, f"unexpected macOS/Linux -t dll error: rc={r_nm.returncode} err={r_nm.stderr}"
            assert os.listdir(no_mingw) == [], f"stray files left after failed -t dll: {os.listdir(no_mingw)}"
            if shutil.which("x86_64-w64-mingw32-gcc") is not None:
                cross = Path(tmp) / "cross dll"
                cross.mkdir()
                check_ok(run([qq, "build", "-t", "dll", "-o", str(cross / "bare"), "withmain.qq"], cwd=src_a),
                         "MinGW extensionless DLL")
                assert {p.name for p in cross.iterdir()} == {"bare", "bare.def"}
                assert parse_def_exports((cross / "bare.def").read_text()) == ("bare.dll", ["triple"])
                image = (cross / "bare").read_bytes()
                pe = struct.unpack_from("<I", image, 0x3C)[0]
                assert image[pe:pe + 4] == b"PE\0\0" and struct.unpack_from("<H", image, pe + 22)[0] & 0x2000
                assert b"bare.dll\0" in image
            return "  PASS  -t dll (.h/.def/C11 repro, MSVC+GNU COFF .obj + /EXPORT table, DllMain + packed _Static_assert)"

        sections = [
            (1.4, lambda: _sec_libcalc("dev", [])),
            (1.3, lambda: _sec_libcalc("release", ["--release"])),
            (0.7, _sec_repro),
            (0.8, _sec_default_so),
            (0.5, _sec_withmain),
            (0.4, _sec_std_crypto),
            (0.1, _sec_errors),
            (0.5, _sec_hygiene),
            (0.5, _sec_dylib_math),
            (3.2, _sec_staticlib),
            (0.7, _sec_two_static),
            (1.9, _sec_dll),
        ]
        if args.jobs <= 1:
            lines = [fn() for _, fn in sections]
        else:
            order = sorted(range(len(sections)), key=lambda i: -sections[i][0])
            with ThreadPoolExecutor(max_workers=min(args.jobs, len(sections))) as pool:
                futs = {idx: pool.submit(sections[idx][1]) for idx in order}
                lines = [futs[idx].result() for idx in range(len(sections))]
        for ln in lines:
            if ln:
                print(ln)

        print("ALL DYLIB/SO/STATICLIB/DLL C-ABI TESTS PASSED!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
