#!/usr/bin/env python3
"""Check the generated C11 for live-slot permutations and storage lifetimes with CBMC and Z3."""
import argparse
import json
from pathlib import Path
import re
import shutil
import tempfile

from seed_fixture import ROOT, seed_copy
from torture_output import run_cmd, std_path

# The array contents, length and indices are independent symbolic inputs.
# The unchanged tail matters when an operation receives a proper prefix.
SOURCE = """import _core_unsafe as slot
extern nondet_uint() uint uses mem
main() uses mem panic:
 n=nondet_uint()%8; a=nondet_uint()%8; b=nondet_uint()%8
 v byte[7]
 for i..7: v[i]=nondet_uint() as byte
 original=v
"""
CASES = {
    "swap": """ if a<n&&b<n:
  slot.swap_at(v[..n],a,b)
  for i..7: assert(v[i]==original[if i==a: b elif i==b: a else: i])
""",
    "reverse": """ slot.reverse(v[..n])
 for i..7: assert(v[i]==original[if i<n: n-1-i else: i])
""",
    "rotate": """ slot.rotate_right(v[..n])
 for i..7:
  src=if i>=n: i elif i==0: n-1 else: i-1
  assert(v[i]==original[src])
""",
}
# The prefix has moved out. Only the suffix still owns live objects.
# A base-eight trace distinguishes every order for at most seven owners.
RETIRE = """import _core_unsafe as slot
extern nondet_uint() uint uses mem
mut trace=0
struct Owner: id byte
Owner.close() uses state: trace=trace*8+(id as uint)
main() uses mem panic alloc state:
 n=nondet_uint()%8; start=nondet_uint()%8
 if start>n: return
 p=slot.storage<Owner>(n)
 expected=0
 for i in start..n:
  store(p+i*Owner.size,Owner{(i+1) as byte})
  expected=expected*8+i+1
 slot.retire(&p,start,n)
 assert(trace==expected)
"""
ARENA = """import std/mem
extern nondet_uint() uint uses mem
main() uses mem panic alloc:
 cap=nondet_uint()%32; used=nondet_uint()%32
 if used>cap: return
 a=mem.arena_new(cap)
 base=a.base as uint
 assert((base==0)==(cap==0))
 assert(a.push(used,1) as uint==base)
 size=nondet_uint()
 alignment=1<<(nondet_uint()%5)
 gap=(0-(base+used))&(alignment-1)
 got=a.push(size,alignment) as uint
 if cap>0&&gap<=cap-used&&size<=cap-used-gap:
  assert(got==base+used+gap&&a.used==used+gap+size)
 else: assert(got==0&&a.used==used)
 a.close()
"""
# The host builtins are opaque to some CBMC releases. Snapshot before
# storing to model rotation. Stage 0 also moves 24-byte arena descriptors.
COPY = """static void *slot_move(void *dst, const void *src, size_t n) {
 unsigned char b[24];
 __CPROVER_assert(n<=sizeof b, "bounded host copy");
 for (size_t i=0;i<n;i++) b[i]=((const unsigned char *)src)[i];
 for (size_t i=0;i<n;i++) ((unsigned char *)dst)[i]=b[i];
 return dst;
}
static void *slot_copy(void *dst, const void *src, size_t n) {
 uintptr_t a=(uintptr_t)dst, b=(uintptr_t)src;
 __CPROVER_assert((a<b ? b-a : a-b)>=n, "disjoint memcpy");
 return slot_move(dst,src,n);
}
#define memcpy slot_copy
#define memmove slot_move"""
TRAP = """static _Noreturn void qq_trap(uint32_t c) {
 __CPROVER_assert(0, "unexpected trap");
 __CPROVER_assume(0);
}"""


def model(text):
    text, copies = re.subn(r"^#define memcpy __builtin_memcpy\n#define memmove __builtin_memmove$",
                           COPY, text, flags=re.M)
    text, traps = re.subn(r"^QQ_COLD static _Noreturn void qq_trap\(uint32_t c\) ?\{.*\}$",
                          TRAP, text, flags=re.M)
    if (copies, traps) != (1, 1) or "qq_trap(1)" not in text or text.count('QQ_SYM("nondet_uint")') != 1:
        raise ValueError("unrecognized C11 runtime or missing assertion")
    return re.sub(r"signal\(SIGPIPE, ?SIG_IGN\);", "", text)


def check(folder, qq, name, source):
    def run(*cmd):
        rc, out, err, expired = run_cmd(list(map(str, cmd)), 90, folder)
        if rc or expired or err:
            raise ValueError(f"{name} exit={rc} timeout={expired}\n{out[-2000:]}{err}")
        return out

    (folder / "main.qq").write_text(source, encoding="utf-8")
    run(qq, "build", "-t", "c11", "--release", "-o", "driver.c", "main.qq")
    c = model((folder / "driver.c").read_text(encoding="utf-8"))
    (folder / "model.c").write_text(c, encoding="utf-8")
    # Only Arena copies a 24-byte descriptor. Keep smaller slot loops bounded
    # independently and require the unwinding assertion for every loop.
    unwind = "26" if name == "arena" else "18"
    data = json.loads(run("cbmc", "model.c", "--unwind", unwind, "--unwinding-assertions",
                          "--memory-leak-check", "--bounds-check", "--pointer-check", "--pointer-overflow-check",
                          "--div-by-zero-check", "--signed-overflow-check", "--z3", "--json-ui"))
    results = [p for row in data for p in row.get("result", [])]
    if ([row["cProverStatus"] for row in data if "cProverStatus" in row] != ["success"]
            or not any(p["description"] == "unexpected trap" for p in results)
            or any(p["status"] != "SUCCESS" for p in results)
            or any("no body for function" in row.get("messageText", "") and
                   "nondet_uint" not in row["messageText"] for row in data)):
        raise ValueError(f"incomplete bounded proof of {name}")
    print(f"PASS {qq.name} {name} with {len(results)} checked properties")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_slot_proof_") as work:
        folder = Path(work)
        shutil.copyfile(Path(std_path()) / "_core_unsafe.qq", folder / "_core_unsafe.qq")
        for compiler in (seed_copy(folder, args.qqc.resolve()), args.qq.resolve()):
            for name, body in CASES.items():
                check(folder, compiler, name, SOURCE + body)
            check(folder, compiler, "retire", RETIRE)
            check(folder, compiler, "arena", ARENA)


if __name__ == "__main__":
    main()
