#!/usr/bin/env python3
"""Check C type identity for qualified record pointers in the extern ABI."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from seed_fixture import seed_copy


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = """\
struct Packet: value int, next const *Packet, visit fn(const *Packet) int
struct Context: packet const *const *Packet

extern qqffi_packet() Packet
extern qqffi_identity(p const *Packet) const *Packet
extern qqffi_probe(p Packet, c Context) int
extern qqffi_slot() const *const *Packet
extern qqffi_slot_identity(p const *const *Packet) const *const *Packet
extern qqffi_apply_slot(p const *const *Packet, cb fn(const *const *Packet) const *const *Packet) const *const *Packet
extern qqffi_slot_callback() fn(const *const *Packet) const *const *Packet
extern qqffi_writable_slot() **Packet
extern qqffi_writable_identity(p **Packet) **Packet
extern qqffi_inner_const(p *(const *Packet)) *(const *Packet)
extern qqffi_outer_const(p const **Packet) const **Packet

visit(p const *Packet) int: 2*p.value
visit_slot(p const *const *Packet) const *const *Packet: p

main() int uses mem:
 seed=qqffi_packet()
 p=Packet{value=7, next=seed.next, visit=visit}
 ref const *Packet=&p
 if qqffi_identity(ref)!=ref: return 2
 if qqffi_probe(p, Context{packet=&ref})!=36: return 1
 slot=qqffi_slot()
 if qqffi_slot_identity(slot)!=slot: return 3
 if qqffi_apply_slot(slot,visit_slot)!=slot: return 4
 callback=qqffi_slot_callback()
 if callback(slot)!=slot: return 5
 writable=qqffi_writable_slot()
 if qqffi_writable_identity(writable)!=writable: return 6
 if qqffi_inner_const(0 as *(const *Packet))==0 as *(const *Packet): return 7
 if qqffi_outer_const(writable)!=writable: return 8
 0
"""

CHECKED = """\
#include "program.c"
_Static_assert(_Generic(((struct Packet *)0)->next, const struct Packet *: 1, default: 0),
               "Packet.next pointee type");
_Static_assert(_Generic(((struct Packet *)0)->visit, int64_t (*)(const struct Packet *): 1, default: 0),
               "Packet.visit parameter type");
_Static_assert(_Generic(((struct Context *)0)->packet, const struct Packet *const *: 1, default: 0),
               "Context.packet pointee type and qualifiers");
"""

COMPANION = """\
#include <stdint.h>

struct Packet {
    int64_t value;
    const struct Packet *next;
    int64_t (*visit)(const struct Packet *);
};

struct Context { const struct Packet *const *packet; };
typedef const struct Packet *const *(*slot_fn)(const struct Packet *const *);

static int64_t read_packet(const struct Packet *p) { return p->value; }
static const struct Packet tail = {11, &tail, read_packet};
static const struct Packet *const tail_slot = &tail;
static const struct Packet *inner_const_slot = &tail;
static struct Packet head = {7, &tail, read_packet};
static struct Packet *head_slot = &head;

struct Packet qqffi_packet(void) { return tail; }
const struct Packet *qqffi_identity(const struct Packet *p) { return p; }
const struct Packet *const *qqffi_slot(void) { return &tail_slot; }
const struct Packet *const *qqffi_slot_identity(const struct Packet *const *p) {
    return *p == &tail ? p : 0;
}
const struct Packet *const *qqffi_apply_slot(const struct Packet *const *p, slot_fn cb) {
    return cb(p);
}
slot_fn qqffi_slot_callback(void) { return qqffi_slot_identity; }
struct Packet **qqffi_writable_slot(void) { return &head_slot; }
struct Packet **qqffi_writable_identity(struct Packet **p) { return *p == &head ? p : 0; }
const struct Packet **qqffi_inner_const(const struct Packet **p) { return p ? p : &inner_const_slot; }
struct Packet *const *qqffi_outer_const(struct Packet *const *p) { return *p == &head ? p : 0; }

int64_t qqffi_probe(struct Packet p, struct Context c) {
    const struct Packet *original = *c.packet;
    if (p.next != &tail || original->next != &tail || original->value != p.value)
        return 0;
    return p.visit(p.next) + p.visit(original);
}
"""

SYMBOL_TYPES = {
    "qqffi_identity": "const struct Packet *(*)(const struct Packet *)",
    "qqffi_slot": "const struct Packet *const *(*)(void)",
    "qqffi_slot_identity": "slot_fn",
    "qqffi_apply_slot": "const struct Packet *const *(*)(const struct Packet *const *, slot_fn)",
    "qqffi_slot_callback": "slot_fn (*)(void)",
    "qqffi_writable_slot": "struct Packet **(*)(void)",
    "qqffi_writable_identity": "struct Packet **(*)(struct Packet **)",
    "qqffi_inner_const": "const struct Packet **(*)(const struct Packet **)",
    "qqffi_outer_const": "struct Packet *const *(*)(struct Packet *const *)",
}


def check_source(generated):
    aliases = {
        symbol: alias for alias, symbol in re.findall(
            r'\b((?:qqx_|qq_ext)\d+)\([^\n;]*\)\s+QQ_SYM\("([^"]+)"\);',
            generated.read_text(encoding="utf-8"),
        )
    }
    return (
        CHECKED + "typedef const struct Packet *const *(*slot_fn)(const struct Packet *const *);\n"
        + "".join(
            f'_Static_assert(__builtin_types_compatible_p(__typeof__(&{aliases[symbol]}), '
            f'{typ}), "{symbol} exact C type");\n'
            for symbol, typ in SYMBOL_TYPES.items()
        )
    )


def run(label, command, settings=None):
    result = subprocess.run(command, env=settings, capture_output=True, text=True, timeout=30)
    if result.returncode:
        print(f"FAIL {label} (exit {result.returncode})", file=sys.stderr)
        print(result.stdout + result.stderr, end="", file=sys.stderr)
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--seed", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    compilers = [cc for cc in ("gcc", "clang") if shutil.which(cc)]
    if not compilers:
        parser.error("GCC or Clang is required")

    ok = True
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-ffi-record-pointers-") as temp:
        root = Path(temp)
        seed = seed_copy(root, args.seed.resolve())
        for stage, compiler in (("selfhost", args.qq.resolve()), ("stage0", seed)):
            directory = root / stage
            directory.mkdir()
            src, generated = directory / "program.qq", directory / "program.c"
            checked, companion = directory / "checked.c", directory / "companion.c"
            src.write_text(PROGRAM, encoding="utf-8")
            companion.write_text(COMPANION, encoding="utf-8")
            if not run(f"{stage} emits C11", [compiler, "build", "-t", "c11", "-o", generated, src], settings):
                ok = False
                continue
            checked.write_text(check_source(generated), encoding="utf-8")
            for cc in compilers:
                exe = directory / f"check-{cc}"
                flags = ["-std=c11", "-O2", "-fno-lto", "-fno-strict-aliasing",
                         "-pedantic-errors", "-Werror=incompatible-pointer-types"]
                label = f"{stage} {cc}"
                built = run(f"{label} compile and link", [cc, *flags, checked, companion, "-o", exe])
                if built and run(f"{label} runtime", [exe]):
                    print(f"PASS {label} extern record pointers")
                else:
                    ok = False
    return int(not ok)


if __name__ == "__main__":
    raise SystemExit(main())
