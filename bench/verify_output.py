#!/usr/bin/env python3
"""Adversarial soundness & verification receipt test suite for `qq build --verify-output --receipt`."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Program with non-trivial frame, callee-saved regs across calls, proved bounds, and 0 trust blocks.
SAFE_PROG = """\
work(a []uint, acc uint) uint:
 s = acc
 for i..a.len:
  s = s + a[i] * 3 + i
 s

driver(n uint) uint:
 arr uint[8] = [1, 2, 3, 4, 5, 6, 7, 8]
 mut_s = 0
 for k..n:
  mut_s = work(arr[..], mut_s + k)
 mut_s

main() int uses io:
 r = driver(4)
 if r > 0: io.println("ok")
 0
"""

DESCENDING_INDEX_PROG = """\
octal(v uint) byte:
 h byte[512]
 i=135
 while v>0&&i>124&&i<=135 { i--; h[i]=(48+(v&7)) as byte; v>>=3 }
 h[134]
main() int uses io:
 if octal(538) != '2': return 1
 print_f(123456789012345.0)
 print_f(-0.03125)
 print_f(1.25e-8)
 0
"""

ENCODING_PROG = """\
import std/encoding
import std/str

main() int uses alloc:
 b64 = encoding.b64_decode("+/8=") !bad_base64: return 2
 if b64.len != 2: return 3
 b64.close()
 raw = encoding.b64_raw_decode("+/8") !bad_base64: return 4
 if raw.len != 2: return 5
 raw.close()
 url = encoding.b64url_decode("-_8") !bad_base64: return 6
 if url.len != 2: return 7
 url.close()
 pad = encoding.b64url_pad_decode("-_8=") !bad_base64: return 8
 if pad.len != 2: return 9
 pad.close()
 out = str.buf_new()
 encoding.b64_decode_into("+/8=", &out) !bad_base64: return 10
 if out.len != 2: return 11
 out.clear()
 encoding.b64_raw_decode_into("+/8", &out) !bad_base64: return 12
 if out.len != 2: return 13
 out.clear()
 encoding.b64url_decode_into("-_8", &out) !bad_base64: return 14
 if out.len != 2: return 15
 out.clear()
 encoding.b64url_pad_decode_into("-_8=", &out) !bad_base64: return 16
 if out.len != 2: return 17
 out.close()
 0
"""

TRUST_PROG = """\
peek(p const *uint) uint uses mem:
 trust { *p }

main() int uses mem:
 x = 42
 r = peek(&x)
 if r == 42: 0 else: 1
"""

PROBE_QQ = """\
import receipt
main() int uses io alloc mem:
 if os.argc() < 3: return 2
 tgt = os.argv(1); path = os.argv(2)
 data = fs.read_all(path) !_ { io.eprintln("read error"); return 2 }
 code_len = if os.argc() > 3: str.parse_u64(os.argv(3)) !_ { io.eprintln("bad code length"); return 2 } else: 0
 r = receipt.verify_bytes(tgt, data.as_str(), code_len)
 if r.ok { io.println(f"OK fns={r.fns} insns={r.insns} br={r.branches}"); return 0 }
 receipt.print_verify_err(r)
 1
"""


def parse_macho_text(data: bytes):
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, off)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            for s in range(nsects):
                so = off + 72 + s * 80
                if data[so:so + 6] == b"__text":
                    sz = struct.unpack_from("<Q", data, so + 40)[0]
                    foff = struct.unpack_from("<I", data, so + 48)[0]
                    return foff, sz
        off += csz
    raise AssertionError("Mach-O __text not found")


def parse_elf64_text(data: bytes):
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shent, shnum, shstr = struct.unpack_from("<HHH", data, 58)
    st_off, st_sz = struct.unpack_from("<QQ", data, shoff + shstr * shent + 24)
    for i in range(shnum):
        sh = shoff + i * shent
        nm = struct.unpack_from("<I", data, sh)[0]
        if data[st_off + nm:st_off + nm + 6] == b".text\x00":
            foff, fsz = struct.unpack_from("<QQ", data, sh + 24)
            return foff, fsz
    raise AssertionError("ELF64 .text not found")


def text_entry_word(raw: bytes) -> int:
    entry = struct.unpack_from("<Q", raw, 24)[0]
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    shent, shnum, shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off, shstr_size = struct.unpack_from("<QQ", raw, shoff + shstr * shent + 24)
    for i in range(shnum):
        sh = shoff + i * shent
        name_off = struct.unpack_from("<I", raw, sh)[0]
        if name_off < shstr_size and raw[shstr_off + name_off:shstr_off + shstr_size].split(b"\0", 1)[0] == b".text":
            text_va = struct.unpack_from("<Q", raw, sh + 16)[0]
            text_size = struct.unpack_from("<Q", raw, sh + 32)[0]
            assert text_va <= entry < text_va + text_size and (entry - text_va) % 4 == 0
            return (entry - text_va) // 4
    raise AssertionError("ELF64 .text section not found")


def parse_pe_text(data: bytes):
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    nsect = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sh0 = pe_off + 24 + opt_sz
    for i in range(nsect):
        sh = sh0 + i * 40
        if data[sh:sh + 5] == b".text":
            vsz, _rva, rsz, roff = struct.unpack_from("<IIII", data, sh + 8)
            return roff, min(vsz, rsz)
    raise AssertionError("PE .text not found")


def run_probe(probe_exe: Path, tgt: str, data: bytes, td: Path, name: str, expect_sub: str | None, code_len: int | None = None):
    p = td / f"mut_{tgt}_{name}.bin"
    p.write_bytes(data)
    cmd = [str(probe_exe), tgt, str(p)]
    if code_len is not None:
        cmd.append(str(code_len))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    if expect_sub is None:
        assert r.returncode == 0, f"[{tgt}:{name}] expected PASS, got {r.stderr.strip()}"
        return r.stdout.strip()
    assert r.returncode != 0, f"[{tgt}:{name}] expected failure, got PASS: {r.stdout}"
    assert "error[verify-output]:" in r.stderr and "at offset 0x" in r.stderr, (tgt, name, r.stderr)
    assert expect_sub.lower() in r.stderr.lower(), f"[{tgt}:{name}] expected '{expect_sub}', got: {r.stderr.strip()}"
    return r.stderr.strip()


def rv32_words(*words: int) -> bytes:
    return struct.pack("<" + "I" * len(words), *words)


def rv64_test_elf(code: list[int]) -> bytes:
    return elf64_test_image(struct.pack("<" + "I" * len(code), *code), 243)


def elf64_test_image(text: bytes, machine: int) -> bytes:
    text_off = 0x100
    base_va = 0x10000
    text_va = base_va + text_off
    shstr = b"\0.text\0.shstrtab\0"
    shstr_off = text_off + len(text)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    total = shoff + 3 * 64
    raw = bytearray(total)
    raw[:16] = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 2, machine, 1, text_va, 64, shoff,
                     0, 64, 56, 1, 64, 3, 2)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, base_va, base_va, total, total, 0x1000)
    raw[text_off:text_off + len(text)] = text
    raw[shstr_off:shstr_off + len(shstr)] = shstr
    struct.pack_into("<IIQQQQIIQQ", raw, shoff + 64, 1, 1, 6, text_va, text_off,
                     len(text), 0, 0, 4, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, shoff + 128, 7, 3, 0, 0, shstr_off,
                     len(shstr), 0, 0, 1, 0)
    return bytes(raw)


def mutate_rv64(probe_exe: Path, raw: bytes, foff: int, fsz: int, td: Path):
    words = [struct.unpack_from("<I", raw, foff + i * 4)[0] for i in range(fsz // 4)]
    entry_idx = text_entry_word(raw)

    def with_patch(patches):
        b = bytearray(raw)
        for idx, w in patches:
            struct.pack_into("<I", b, foff + idx * 4, w)
        return bytes(b)

    def addi(rd, rs1, imm):
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13

    def addiw(rd, rs1, imm):
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x1B

    def ld(rd, rs1, imm):
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (3 << 12) | (rd << 7) | 0x03

    def sd(rs2, rs1, imm):
        u = imm & 0xFFF
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (3 << 12) | ((u & 31) << 7) | 0x23

    def beq(rs1, rs2, imm):
        u = imm & 0x1FFF
        return (((u >> 12) & 1) << 31) | (((u >> 5) & 63) << 25) | (rs2 << 20) | (rs1 << 15) | (((u >> 1) & 15) << 8) | (((u >> 11) & 1) << 7) | 0x63

    def jal(rd, imm):
        u = imm & 0x1FFFFF
        return (((u >> 20) & 1) << 31) | (((u >> 1) & 1023) << 21) | (((u >> 11) & 1) << 20) | (((u >> 12) & 255) << 12) | (rd << 7) | 0x6F

    def check_entry(name, code, expected=None):
        # Prepend the test entry. Overwriting a short _start can span two functions.
        run_probe(probe_exe, "riscv64-linux", rv64_test_elf(code + words), td, name, expected)

    # A conditional branch reaches the same return with t6 unknown on both paths.
    # The stale values are 12 and 0, so the verifier must merge using t6_ok.
    check_entry("merge_with_invalid_t6",
                [0x00050863, 0x00C10F93, 0x00000F93, 0x0080006F, 0x00000F93, 0x00008067])

    # Save s0 before branching, then restore it on each path. The restores clear
    # the frame-pointer validity flag while leaving stale values 0 and 12.
    check_entry("merge_with_invalid_s0",
                [0xFF010113, 0x00813423, 0x00050863, 0x01010413, 0x00813403,
                 0x00C0006F, 0x01C10413, 0x00813403, 0x01010113, 0x00008067])

    # Reject a reserved FMV.W.X rs2 field and writes to unsupported callee-saved FP registers.
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0xF01000D3)]), td,
              "reserved_fmv_rs2", "illegal")
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0x02B50453)]), td,
              "callee_saved_fp_write", "illegal")
    br_idx = next(i for i, w in enumerate(words) if (w & 0x7F) in (0x63, 0x6F))
    run_probe(probe_exe, "riscv64-linux", with_patch([(br_idx, 0x7FFFF06F)]), td,
              "branch_oob", "branch target out of bounds")

    # A .text section needs an executable load mapping and an executable file type.
    b = bytearray(raw)
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    for i in range(phnum):
        ph = phoff + i * phent
        p_type, flags = struct.unpack_from("<II", b, ph)
        if p_type == 1:
            struct.pack_into("<I", b, ph + 4, flags & ~1)
    run_probe(probe_exe, "riscv64-linux", bytes(b), td, "no_exec_load", "executable PT_LOAD")

    b = bytearray(raw)
    struct.pack_into("<H", b, 16, 1)
    run_probe(probe_exe, "riscv64-linux", bytes(b), td, "relocatable_elf", "not an executable")
    call_idx = next(i for i, w in enumerate(words[:-1])
                    if (w & 0x7F) == 0x17
                    and (words[i + 1] & 0x707F) == 0x67
                    and ((words[i + 1] >> 15) & 31) == ((w >> 7) & 31)
                    and ((words[i + 1] >> 7) & 31) == 1)
    run_probe(probe_exe, "riscv64-linux", with_patch([(call_idx, (words[call_idx] & 0xFFF) | 0x1000)]),
              td, "call_oob", "direct JALR target out of bounds")
    # Both direct call and no-link JALR targets must remain inside .text.
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0x00001297), (1, 0x00028067)]),
              td, "no_link_jalr_oob", "direct JALR target out of bounds")
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0x00000017), (1, 0x00000067)]),
              td, "discarded_auipc_target", "direct JALR target out of bounds")
    # Absolute target and tail-to-root paths must not bypass range or frame checks.
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0x000000E7 | (0x100 << 20))]),
              td, "absolute_jalr_oob", "direct JALR target out of bounds")
    # Writes through a stack-pointer alias must still be checked against live save slots.
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0xFF010113), (1, 0x00113423), (2, 0x00810293),
                                                       (3, 0x0002B023), (4, 0x00813083), (5, 0x01010113),
                                                       (6, 0x00008067)]),
              td, "stack_alias_overwrite", "overwrites a saved register")
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0xFE013C23), (1, 0x00008067)]),
              td, "store_outside_frame", "outside allocated stack frame")
    # A direct tail transfer to a discovered function must validate the caller frame first.
    run_probe(probe_exe, "riscv64-linux", with_patch([(0, 0xFF010113), (1, 0x00113423), (2, 0x00C000EF),
                                                       (3, 0x0080006F), (4, 0x00100073), (5, 0x00008067)]),
              td, "tail_root_skips_restore", "unrestored RV64 frame at tail call")

    # Large aligned frames use a LUI constant for both allocation and restoration.
    check_entry("wide_frame_alloc_restore",
                [0xFFFFFFB7, 0x01F10133, 0x00001FB7, 0x01F10133, 0x00008067])
    wide_frame_base = [0x00001FB7, 0x000F8F9B, 0x41F10133, 0x01F10FB3,
                       addi(10, 31, 0), 0x00001FB7, 0x01F10133, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(wide_frame_base), td,
              "wide_frame_addiw_and_base_setup", None)
    wide_frame_saved_ra = [0x00001FB7, 0x000F8F9B, 0x41F10133, 0x01F10FB3,
                           sd(1, 31, -8), ld(1, 31, -8), 0x00001FB7,
                           0x01F10133, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(wide_frame_saved_ra), td,
              "wide_frame_t6_base_save_restore", None)
    page_frame = wide_frame_saved_ra[:1] + wide_frame_saved_ra[2:]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(page_frame), td,
              "wide_frame_folded_zero_addiw", None)
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf([jal(0, 8)] + page_frame), td,
              "wide_frame_skipped_page_size", "invalid wide RV64 frame size")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(page_frame[:2] + page_frame[3:]), td,
              "wide_frame_missing_base", "invalid wide RV64 frame prologue")
    stale_t6_after_addw = [addi(2, 2, -16), 0x00000FB7, addiw(31, 31, 16),
                           0x00000FBB, 0x01F10133, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(stale_t6_after_addw), td,
              "addw_invalidates_wide_frame_fact", "untracked RV64 stack pointer modification")
    run_probe(probe_exe, "riscv64-linux", with_patch([(entry_idx, 0x00001FB7), (entry_idx + 1, 0x01F10133)]),
              td, "wide_frame_positive_alloc", "invalid wide RV64 frame size")
    run_probe(probe_exe, "riscv64-linux", with_patch([(entry_idx, 0xFFFFFF37), (entry_idx + 1, 0x01F10133)]),
              td, "wide_frame_wrong_lui_register", "untracked RV64 stack pointer modification")
    skipped_lui_frame = [0x00001FB7, 0x00100513, 0x00051463, 0xFFFFFFB7,
                         0x01F10133, 0x00001FB7, 0x01F10133, 0x00008067]
    check_entry("wide_frame_skips_lui", skipped_lui_frame, "untracked RV64 stack pointer modification")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(skipped_lui_frame),
              td, "minimal_wide_frame_skips_lui", "untracked RV64 stack pointer modification")

    # Pointer aliases stored in a stack local can later be used as store bases.
    saved_alias_roundtrip = [0xFF010113, 0x00913423, 0x00810293, 0x00513023, 0x00013303,
                             0x00033023, 0x00813483, 0x01010113, 0x00008067]
    check_entry("saved_alias_stack_roundtrip", saved_alias_roundtrip, "overwrites a saved register")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(saved_alias_roundtrip),
              td, "minimal_saved_alias_stack_roundtrip", "overwrites a saved register")
    escaped_slot = [addi(2, 2, -16), sd(9, 2, 8), addi(5, 2, 8), sd(5, 2, 0),
                    addi(10, 2, 0), jal(1, 24), ld(6, 2, 0), sd(10, 6, 0),
                    ld(9, 2, 8), addi(2, 2, 16), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(escaped_slot),
              td, "call_escapes_saved_pointer_slot", "untracked store may overwrite RV64 saved register")

    # Floating-point stores must be checked against integer callee-save slots too.
    floating_saved = [0xFF010113, 0x00913423, 0x00013427, 0x00813483,
                      0x01010113, 0x00008067]
    check_entry("floating_store_saved_slot", floating_saved, "overwrites a saved register")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(floating_saved),
              td, "minimal_floating_store_saved_slot", "overwrites a saved register")

    # Atomic read-modify-write instructions must check their memory destination
    # against live callee-save slots before the later restore can hide the write.
    amo_saved_slot = [addi(2, 2, -16), sd(1, 2, 8), addi(5, 2, 8),
                      (1 << 27) | (11 << 20) | (5 << 15) | (3 << 12) | (10 << 7) | 0x2F,
                      ld(1, 2, 8), addi(2, 2, 16), 0x00008067]
    check_entry("amo_overwrites_saved_slot", amo_saved_slot,
                "unrestored RV64 callee-saved register")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(amo_saved_slot), td,
              "minimal_amo_saved_slot", "unrestored RV64 callee-saved register")
    amo_outside_frame = [addi(2, 2, -16), sd(1, 2, 8), addi(5, 2, -8),
                         (1 << 27) | (11 << 20) | (5 << 15) | (3 << 12) | (10 << 7) | 0x2F,
                         ld(1, 2, 8), addi(2, 2, 16), 0x00008067]
    check_entry("amo_outside_stack_frame", amo_outside_frame,
                "RV64 AMO outside allocated stack frame")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(amo_outside_frame), td,
              "minimal_amo_outside_frame", "RV64 AMO outside allocated stack frame")
    amo_above_frame = [addi(2, 2, -16), sd(1, 2, 8), addi(5, 2, 16),
                       (1 << 27) | (11 << 20) | (5 << 15) | (3 << 12) | (10 << 7) | 0x2F,
                       ld(1, 2, 8), addi(2, 2, 16), 0x00008067]
    check_entry("amo_above_stack_frame", amo_above_frame,
                "RV64 AMO outside allocated stack frame")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(amo_above_frame), td,
              "minimal_amo_above_frame", "RV64 AMO outside allocated stack frame")
    amo_bounded_frame = [addi(2, 2, -32), beq(10, 0, 8), addi(5, 2, -40),
                         jal(0, 8), addi(5, 2, -48),
                         (1 << 27) | (11 << 20) | (5 << 15) | (3 << 12) | (10 << 7) | 0x2F,
                         addi(2, 2, 32), 0x00008067]
    check_entry("amo_bounded_outside_frame", amo_bounded_frame,
                "RV64 AMO outside allocated stack frame")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(amo_bounded_frame), td,
              "minimal_amo_bounded_outside_frame", "RV64 AMO outside allocated stack frame")
    lr_bounded_frame = [addi(2, 2, -32), beq(10, 0, 8), addi(5, 2, -40),
                        jal(0, 8), addi(5, 2, -48),
                        (2 << 27) | (5 << 15) | (3 << 12) | (10 << 7) | 0x2F,
                        addi(2, 2, 32), 0x00008067]
    check_entry("lr_bounded_outside_frame", lr_bounded_frame)
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(lr_bounded_frame), td,
              "minimal_lr_bounded_outside_frame", None)
    lr_saved_slot = [addi(2, 2, -16), sd(1, 2, 8), addi(5, 2, 8),
                     (2 << 27) | (5 << 15) | (3 << 12) | (10 << 7) | 0x2F,
                     ld(1, 2, 8), addi(2, 2, 16), 0x00008067]
    check_entry("lr_reads_saved_slot", lr_saved_slot)
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(lr_saved_slot), td,
              "minimal_lr_saved_slot", None)

    # At a join, a register may point at a saved slot on one path and local data on the other.
    join_saved_alias = [0xFF010113, 0x00113423, 0x00050663, 0x00010293, 0x00C0006F,
                        0x00810293, 0x0040006F, 0x00B2B023, 0x00813083, 0x01010113, 0x00008067]
    check_entry("join_saved_slot_alias", join_saved_alias, "untracked store may overwrite RV64 saved register")

    # Disjoint full alias sets at a join must retain uncertainty when their union exceeds capacity.
    alias_union = [addi(2, 2, -1024), sd(8, 2, 1016), addi(5, 2, 1016), beq(10, 0, 264)]
    alias_union += [sd(5, 2, off) for off in range(0, 512, 8)]
    alias_union.append(jal(0, 264))
    alias_union += [sd(5, 2, off) for off in range(0, 504, 8)]
    alias_union += [sd(5, 2, 512), jal(0, 4), ld(6, 2, 512), sd(10, 6, 0),
                    ld(8, 2, 1016), addi(2, 2, 1024), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(alias_union),
              td, "joined_alias_union_overflow", "untracked store may overwrite RV64 saved register")

    # Adversarial soundness probes for interval/escape tracking:
    # 1. Joined local pointers [-32, -16] with +8 store offset overwrite saved ra at -8.
    join_local_off = [addi(2, 2, -32), sd(1, 2, 24), beq(10, 0, 12), addi(5, 2, 0), jal(0, 8),
                      addi(5, 2, 16), sd(0, 5, 8), ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(join_local_off),
              td, "joined_local_offset_overwrites_saved", "untracked store may overwrite RV64 saved register")
    # 2. Passing a saved-register slot pointer directly in a0 to a call, then storing via returned a0.
    call_saved_arg = [addi(2, 2, -16), sd(1, 2, 8), sd(9, 2, 0), addi(10, 2, 0), jal(1, 24),
                      sd(0, 10, 0), ld(9, 2, 0), ld(1, 2, 8), addi(2, 2, 16), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(call_saved_arg),
              td, "call_escapes_saved_reg_arg", "untracked store may overwrite RV64 saved register")
    # 3. Bitwise ori on a saved-slot pointer must not launder provenance.
    ori_saved = [addi(2, 2, -16), sd(1, 2, 8), addi(5, 2, 8), (5 << 15) | (6 << 12) | (5 << 7) | 0x13,
                 sd(0, 5, 0), ld(1, 2, 8), addi(2, 2, 16), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(ori_saved),
              td, "ori_on_saved_slot_ptr", "untracked store may overwrite RV64 saved register")
    # 4. Escaping a struct base below a slot that holds &saved_ra must still poison calls.
    struct_saved_esc = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 24), sd(5, 2, 8), addi(10, 2, 0),
                        jal(1, 20), sd(0, 10, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(struct_saved_esc),
              td, "struct_field_escapes_saved_ptr", "untracked store may overwrite RV64 saved register")
    # 5. Late save overlapping a previously joined local-pointer interval must still reject stores.
    late_save_bound = [addi(2, 2, -32), sd(1, 2, 24), beq(10, 0, 12), addi(5, 2, 0), jal(0, 8),
                       addi(5, 2, 16), sd(9, 2, 16), sd(0, 5, 0), ld(9, 2, 16), ld(1, 2, 24),
                       addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(late_save_bound),
              td, "late_save_overlaps_bound_ptr", "untracked store may overwrite RV64 saved register")
    # 6. Indirect store of &saved_ra through a bounded local pointer into a stack slot, then reload and store.
    bound_store_saved = [addi(2, 2, -32), sd(1, 2, 24), beq(10, 0, 12), addi(5, 2, 8), jal(0, 8),
                         addi(5, 2, 0), addi(6, 2, 24), sd(6, 5, 0), ld(7, 2, 0), sd(0, 7, 0),
                         ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(bound_store_saved),
              td, "bound_store_saved_ptr_roundtrip", "untracked store may overwrite RV64 saved register")
    # 7. Bitwise ori on a non-saved local stack pointer can reach a saved slot and must not drop provenance.
    ori_local_to_saved = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 0),
                          (24 << 20) | (5 << 15) | (6 << 12) | (5 << 7) | 0x13,
                          sd(0, 5, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(ori_local_to_saved),
              td, "ori_on_local_ptr_reaches_saved", "untracked store may overwrite RV64 saved register")
    # 8. Narrow store overlapping an overflowed bounded local-pointer slot must poison ovf_kind to unbounded.
    def sb(rs2, rs1, imm):
        u = imm & 0xFFF
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | ((u & 31) << 7) | 0x23
    ovf_narrow = [addi(2, 2, -1024), sd(8, 2, 1016), addi(5, 2, 768)]
    ovf_narrow += [sd(5, 2, off) for off in range(0, 520, 8)]
    ovf_narrow += [sb(0, 2, 512), ld(6, 2, 512), sd(10, 6, 0), ld(8, 2, 1016), addi(2, 2, 1024), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(ovf_narrow),
              td, "narrow_store_poisons_ovf_slot", "untracked store may overwrite RV64 saved register")
    # 9. Outgoing stack argument carrying &saved_ra with non-stack a0..a7 must still poison the call.
    stack_arg_saved = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 24), sd(5, 2, 0),
                       addi(10, 0, 0), jal(1, 20), sd(0, 10, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(stack_arg_saved),
              td, "stack_arg_escapes_saved_ptr", "untracked store may overwrite RV64 saved register")
    # 10. Hole 3: unbounded (k=2) pointer stored at sp+8 escapes across call with non-stack a0..a7.
    def ori(rd, rs1, imm):
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (6 << 12) | (rd << 7) | 0x13
    def add_r(rd, rs1, rs2):
        return (rs2 << 20) | (rs1 << 15) | (rd << 7) | 0x33
    sp8_escape = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 0), ori(5, 5, 24), sd(5, 2, 8),
                  addi(10, 0, 0), jal(1, 20), sd(0, 10, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(sp8_escape),
              td, "stack_arg_sp8_unbounded_escape", "untracked store may overwrite RV64 saved register")
    # 11. Hole 4: AMO through k=0 register after addr_uncertain must be rejected.
    amo_k0_uncertain = [addi(2, 2, -16), sd(1, 2, 8), addi(10, 2, 8), jal(1, 20),
                        (1 << 27) | (0 << 20) | (10 << 15) | (3 << 12) | (0 << 7) | 0x2F,
                        ld(1, 2, 8), addi(2, 2, 16), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(amo_k0_uncertain),
              td, "amo_k0_after_uncertain_call", "untracked AMO may overwrite RV64 saved register")
    # 12. Hole 5: struct base a0 below a field holding a k=2 pointer must poison the call.
    below_mk2_escape = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 0), ori(5, 5, 24), sd(5, 2, 16),
                        addi(10, 2, 8), jal(1, 20), sd(0, 10, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(below_mk2_escape),
              td, "struct_field_below_unbounded_escape", "untracked store may overwrite RV64 saved register")
    # 13. Hole 6: bounded (k=3) stores in leaf functions must still stay within [sp, 0).
    leaf_k3_above = [addi(2, 2, -32), beq(10, 0, 12), addi(5, 2, 0), jal(0, 8),
                     addi(5, 2, 16), sd(0, 5, 16), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(leaf_k3_above),
              td, "leaf_bounded_store_above_frame", "RV64 store outside allocated stack frame")
    leaf_k3_below = [addi(2, 2, -32), beq(10, 0, 12), addi(5, 2, 16), jal(0, 8),
                     addi(5, 2, 0), sd(0, 5, -8), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(leaf_k3_below),
              td, "leaf_bounded_store_below_sp", "RV64 store outside allocated stack frame")
    # 14. Hole 7: positive sp via addi sp, sp, +16 must be rejected.
    pos_sp_ecall = [addi(2, 2, 16), 0x00000073, addi(2, 2, -16), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(pos_sp_ecall),
              td, "positive_sp_before_syscall", "misaligned RV64 stack pointer")
    # 15. Hole 8a: caller-saved t6_imm_ok must not survive across a call.
    t6_imm_call = [addi(2, 2, -32), sd(1, 2, 24), addi(31, 0, 32), jal(1, 16),
                   ld(1, 2, 24), add_r(2, 2, 31), 0x00008067, addi(31, 0, 999), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(t6_imm_call),
              td, "t6_imm_clobbered_across_call", "untracked RV64 stack pointer modification")
    # 16. Hole 8b: add t6, sp, t6 must not be skipped outside wide-frame prologue.
    unguarded_add_t6 = [addi(2, 2, -32), sd(1, 2, 24), addi(31, 2, 8), add_r(31, 2, 31),
                        ld(1, 2, 24), addi(2, 31, 24), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(unguarded_add_t6),
              td, "unguarded_add_t6_sp_skip", "untracked RV64 stack pointer modification")
    unguarded_add_t6_ra = [addi(2, 2, -32), sd(1, 2, 24), addi(31, 2, 24), add_r(31, 2, 31),
                           sd(0, 31, -8), ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(unguarded_add_t6_ra),
              td, "unguarded_add_t6_saved_launder", "untracked store may overwrite RV64 saved register")
    # 17. Non-ra call link registers (e.g. jal sp / jal t0 / jalr sp) must be rejected.
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf([jal(2, 8), 0x00008067, 0x00008067]),
              td, "jal_sp_clobbers_sp", "unsupported RV64 call link register")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf([jal(5, 8), 0x00008067, addi(2, 2, -8), 0x00028067]),
              td, "jal_t0_skips_callee_verify", "unsupported RV64 call link register")
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf([addi(5, 0, 0), (5 << 15) | (2 << 7) | 0x67, 0x00008067]),
              td, "jalr_sp_clobbers_sp", "unsupported RV64 indirect-call link register")
    # 18. Narrow loads from pointer slots and FP register moves must not launder saved-slot provenance.
    split_lwu = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 24), sd(5, 2, 0),
                 (2 << 15) | (6 << 12) | (6 << 7) | 0x03, (4 << 20) | (2 << 15) | (6 << 12) | (7 << 7) | 0x03,
                 (32 << 20) | (7 << 15) | (1 << 12) | (7 << 7) | 0x13,
                 (7 << 20) | (6 << 15) | (6 << 12) | (6 << 7) | 0x33,
                 sd(0, 6, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(split_lwu),
              td, "split_lwu_launders_saved_ptr", "untracked store may overwrite RV64 saved register")
    fmv_d_x = (0x79 << 25) | (5 << 15) | 0x53
    fmv_x_d = (0x71 << 25) | (6 << 7) | 0x53
    fp_launder = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 24), fmv_d_x, fmv_x_d,
                  sd(0, 6, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(fp_launder),
              td, "fp_fmv_launders_saved_ptr", "untracked store may overwrite RV64 saved register")
    fld_launder = [addi(2, 2, -32), sd(1, 2, 24), addi(5, 2, 24), sd(5, 2, 0),
                   (2 << 15) | (3 << 12) | 0x07, fmv_x_d,
                   sd(0, 6, 0), ld(1, 2, 24), addi(2, 2, 32), 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(fld_launder),
              td, "fld_fmv_launders_saved_ptr", "untracked store may overwrite RV64 saved register")
    # 19. Wide prologue pc+1 must not be a separate function entry.
    wide_pc1_fn = [beq(10, 0, 8), jal(1, 12), 0x00001FB7, 0x41F10133, 0x01F10FB3, 0x00008067]
    run_probe(probe_exe, "riscv64-linux", rv64_test_elf(wide_pc1_fn),
              td, "wide_prologue_pc1_is_fn", "invalid wide RV64 frame prologue")

    # Catch a 24-byte frame and a missing s0 restore.
    frame_idx = next(i for i, w in enumerate(words)
                     if (w & 0x707F) == 0x0013 and ((w >> 7) & 31) == 2
                     and ((w >> 15) & 31) == 2 and (w >> 31) != 0)
    frame_imm = (words[frame_idx] >> 20) & 0xFFF
    frame_imm = frame_imm - 0x1000 if frame_imm & 0x800 else frame_imm
    bad_frame = (words[frame_idx] & 0x000FFFFF) | (((frame_imm + 8) & 0xFFF) << 20)
    run_probe(probe_exe, "riscv64-linux", with_patch([(frame_idx, bad_frame)]),
              td, "misaligned_stack", "misaligned RV64 stack pointer")
    restore_idx = next(i for i, w in enumerate(words)
                       if (w & 0x707F) == 0x3003 and ((w >> 7) & 31) == 8
                       and ((w >> 15) & 31) == 8 and ((w >> 20) & 0x800) != 0)
    run_probe(probe_exe, "riscv64-linux", with_patch([(restore_idx, 0x00000413)]),
              td, "missing_saved_s0_restore", "unrestored RV64 callee-saved register")
    write_a0 = next(i for i, w in enumerate(words)
                    if (w & 0x7F) in (0x13, 0x17, 0x33, 0x37, 0x03) and ((w >> 7) & 31) == 10)
    bad_s1 = (words[write_a0] & ~(31 << 7)) | (9 << 7)
    run_probe(probe_exe, "riscv64-linux", with_patch([(write_a0, bad_s1)]), td,
              "unsaved_s1_clobber", "clobbered unsaved RV64 callee-saved register")


def check_rv64_sret_and_std(qq, env, td):
    src = td / "rv64_sret_std.qq"
    src.write_text(
        "import std/os\n"
        "import std/url\n"
        "import std/yaml\n"
        "import std/regex\n"
        "import std/template\n"
        "_read(p *uint) uint:\n"
        " acc = *p\n"
        " for i..4: acc += i\n"
        " acc\n"
        "struct S80: x uint[10]\n"
        "_iter_s80(i, j, v uint) uint:\n"
        " a S80[2]; s = 0\n"
        " for e in a[..]: s += e.x[j]\n"
        " a[i].x[j] = v + s; a[i].x[j]\n"
        "_f(s str, c bool) str:\n"
        " a uint = 1; b uint = 2; p = &a\n"
        " if c: p = &b\n"
        " _ = _read(p)\n"
        " s\n"
        "main() int uses io alloc:\n"
        " n = os.argc() & 1\n"
        " if _iter_s80(n, n, 1) != 1: return 9\n"
        " _ = _f(\"abcdef\", true)\n"
        " _ = _f(\"abcdef\", false)\n"
        " if os.argc() > 999999 { _ = os.exec([\"true\"]) !_ { return 6 }; _ = os.exec_stderr([\"true\"]) !_ { return 7 } }\n"
        " u = url.parse(\"https://example.com/a?x=1\") !_ { return 1 }\n"
        " if u.host != \"example.com\": return 2\n"
        " d = yaml.parse(\"k: v\\n\") !_ { return 3 }\n"
        " _ = d\n"
        " r = regex.compile(\"ab+c\") !_ { return 4 }\n"
        " _ = template.compile(\"hi {{ user }}\") !_ { return 8 }\n"
        " ok = r.is_match(\"abbc\")\n"
        " r.close()\n"
        " if ok: 0 else: 5\n"
    )
    for rel in (True, False):
        out = td / ("rv64_sret_std_rel" if rel else "rv64_sret_std_dbg")
        cmd = [qq, "build", "-t", "riscv64-linux", "--verify-output", "-o", str(out), str(src)]
        if rel:
            cmd.insert(2, "--release")
        subprocess.run(cmd, env=env, check=True)
    print("  PASS riscv64-linux  : sret + std/{url,yaml,regex,template} verified (release + debug)!")


def check_rv64_fp_rtz(qq, env, td):
    # Exercise FCVT.L.S with RTZ and a dynamically dispatched scoped closure.
    rv_fp = td / "rv64_fcvt.qq"
    rv_fp.write_text(
        "_apply(n int, f Fn(int) int) int: f(n)\n"
        "_to_int(x f32) int: x as int\n"
        "main() int uses io alloc:\n"
        " x f32 = 3.75\n"
        " y = _to_int(x)\n"
        " z = _apply(2, |n| n + 1)\n"
        " io.println(f\"{y + z}\")\n"
        " 0\n"
    )
    rv_fp_out = td / "rv64_fcvt"
    rv_fp_rcp = td / "rv64_fcvt.json"
    subprocess.run(
        [qq, "build", "--release", "-t", "riscv64-linux", "--verify-output", "--receipt", str(rv_fp_rcp), "-o", str(rv_fp_out), str(rv_fp)],
        env=env, check=True,
    )
    rv_fp_receipt = json.loads(rv_fp_rcp.read_text())
    check_receipt_schema(rv_fp_receipt, rv_fp_out, "riscv64-linux", True)
    assert rv_fp_receipt["verified_indirect_calls"] > 0, rv_fp_receipt
    fp_raw = rv_fp_out.read_bytes()
    fp_off, fp_size = parse_elf64_text(fp_raw)
    fp_words = [struct.unpack_from("<I", fp_raw, fp_off + i * 4)[0] for i in range(fp_size // 4)]
    assert any((w & 0x7F) == 0x53 and (w >> 25) == 0x60 and ((w >> 12) & 7) == 1
               and ((w >> 20) & 31) == 2 for w in fp_words), "missing FCVT.L.S with RTZ rounding"


def check_rv64_sync_atomic(qq, env, td, probe_exe):
    src = td / "rv64_sync.qq"
    src.write_text(
        "import std/sync\n"
        "_worker(raw uint): x = raw + 1\n"
        "main() int uses io alloc mem sync:\n"
        " t = sync.spawn(_worker, 41) !thread { return 1 }\n"
        " _ = t.join()\n"
        " io.println(\"ok\")\n"
        " 0\n"
    )
    out = td / "rv64_sync"
    receipt = td / "rv64_sync.json"
    subprocess.run(
        [qq, "build", "--release", "-t", "riscv64-linux", "--verify-output", "--receipt", str(receipt), "-o", str(out), str(src)],
        env=env, check=True,
    )
    check_receipt_schema(json.loads(receipt.read_text()), out, "riscv64-linux", True)
    raw = out.read_bytes()
    off, size = parse_elf64_text(raw)
    words = [struct.unpack_from("<I", raw, off + i * 4)[0] for i in range(size // 4)]
    amo_idx = next((i for i, w in enumerate(words)
                    if (w & 0x7F) == 0x2F and ((w >> 12) & 7) == 3
                    and ((w >> 27) & 31) == 1 and ((w >> 25) & 3) == 3), None)
    assert amo_idx is not None, "missing AMOSWAP.D.AQRL from sync runtime"
    bad = bytearray(raw)
    amo = words[amo_idx]
    struct.pack_into("<I", bad, off + amo_idx * 4, (amo & ~(31 << 27)) | (5 << 27))
    run_probe(probe_exe, "riscv64-linux", bytes(bad), td, "reserved_amo", "illegal")
    bad = bytearray(raw)
    struct.pack_into("<I", bad, off, 0xFF810113)
    run_probe(probe_exe, "riscv64-linux", bytes(bad), td, "indirect_worker_bad_frame", "misaligned RV64 stack pointer")


def check_rv64_trap_noreturn(qq, env, td):
    src = td / "rv64_trap_nr.qq"
    src.write_text(
        "import std/csv\n"
        "main() int uses io alloc panic:\n"
        " out = Buf{}\n"
        " csv.write_row(&out, [\"a\", \"b,c\", \"123\"], ',') !badquote { trap() }\n"
        " t = csv.parse_all(out, ',') !_ { trap() }\n"
        " assert(t.rows() == 1 && t.row_len(0) == 3 && t.get(0, 1) == \"b,c\")\n"
        " io.println(\"ok\")\n"
        " 0\n"
    )
    for mode, flags in (("rel", ["--release"]), ("dbg", [])):
        out = td / f"rv64_trap_nr_{mode}"
        rcp = td / f"rv64_trap_nr_{mode}.json"
        subprocess.run(
            [qq, "build", *flags, "-t", "riscv64-linux", "--verify-output", "--receipt", str(rcp), "-o", str(out), str(src)],
            env=env, check=True,
        )
        check_receipt_schema(json.loads(rcp.read_text()), out, "riscv64-linux", True)
    print("  PASS riscv64-linux  : noreturn trap thunk verified (release + debug)!")


def pe64_text_image(code: bytes) -> bytes:
    pe_off = 0x80
    opt_off = pe_off + 24
    sh_off = opt_off + 240
    text_off = 0x200
    image = bytearray(text_off + len(code))
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_off)
    image[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, pe_off + 4, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    struct.pack_into("<H", image, opt_off, 0x20B)
    struct.pack_into("<I", image, opt_off + 16, 0x1000)
    struct.pack_into("<I", image, opt_off + 108, 0)
    image[sh_off:sh_off + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, sh_off + 8, len(code), 0x1000, len(code), text_off)
    image[text_off:text_off + len(code)] = code
    return bytes(image)


def chkstk_code(helper: bytes, prefix: bytes | None = None, suffix: bytes | None = None) -> bytes:
    if prefix is None:
        prefix = bytes.fromhex("48 83 ec 28 b8 08 00 00 00 85 c0 e8")
    if suffix is None:
        suffix = bytes.fromhex("48 83 c4 30 c3")
    return prefix + struct.pack("<i", len(suffix)) + suffix + helper


def check_x64_frames(probe_exe: Path, td: Path) -> None:
    def elf(name, code, err=None):
        run_probe(probe_exe, "x86_64-linux", elf64_test_image(code, 62), td, name, err)

    def pe(name, code, err=None):
        run_probe(probe_exe, "x86_64-windows", pe64_text_image(code), td, name, err)

    max_text = bytearray(elf64_test_image(b"\xc3", 62))
    shoff = struct.unpack_from("<Q", max_text, 40)[0]
    struct.pack_into("<Q", max_text, shoff + 64 + 32, 0xffff_ffff)
    run_probe(probe_exe, "x86_64-linux", bytes(max_text), td, "elf64_text_at_u32_index_limit",
              "invalid or missing ELF64 .text section")
    oversized_text = bytearray(max_text)
    struct.pack_into("<Q", oversized_text, shoff + 64 + 32, 0x1_0000_0000)
    run_probe(probe_exe, "x86_64-linux", bytes(oversized_text), td, "elf64_text_over_u32_index",
              "ELF64 .text exceeds 32-bit instruction-index capacity")

    # Fallthrough reaches the store with a small index. A later predecessor
    # must revisit the join when it has a wider or unknown index.
    prefix = bytes.fromhex("53 48 83 ec 10 85 c0 74 07 b9 03 00 00 00 eb 05")
    suffix = bytes.fromhex("c6 04 0c 01 48 83 c4 10 5b c3")
    for limit, err in ((15, None), (16, "write overlaps saved register slot")):
        second = b"\xb9" + struct.pack("<I", limit)
        elf(f"merged_index_{limit}", prefix + second + suffix, err)
    elf("merged_unknown_index", prefix + bytes.fromhex("48 89 f9 90 90") + suffix,
        "untracked indexed stack write")

    # Equal stack depth and push layout do not make saved-register facts equal.
    saved_reg_join = bytes.fromhex(
        "85 c0 74 02 eb 09 53 bb 00 00 00 00 59 eb 00 c3"
    )
    elf("merge_saved_register_facts", saved_reg_join,
        "inconsistent RSP frame state at control-flow merge")
    # The fallthrough reaches the join without an RBP base. The taken path sets
    # one, so a later write through RBP must stay classified as an unknown alias.
    bp_join = bytes.fromhex(
        "55 85 c0 74 02 eb 05 48 89 e5 eb 00 c6 45 00 01 5d c3"
    )
    elf("merge_rbp_base_facts", bp_join, "write through unknown stack alias")
    bp_join_set_first = bytes.fromhex(
        "55 48 83 ec 08 85 c0 75 08 48 89 e5 eb 05 90 90 90 eb 00 "
        "c6 45 00 01 48 83 c4 08 5d c3"
    )
    elf("merge_rbp_base_facts_set_first", bp_join_set_first,
        "write through unknown stack alias")

    bad_rbp = bytes.fromhex(
        "e8 02 00 00 00 0f 0b 55 48 89 e5 85 c0 74 07 "
        "48 c7 c5 00 00 00 00 c9 c3"
    )
    elf("rbp_clobber_before_leave", bad_rbp, "leave without active RBP frame")

    overwrite_rbx = bytes.fromhex(
        "e8 02 00 00 00 0f 0b 53 48 c7 04 24 01 00 00 00 5b c3"
    )
    elf("overwrite_pushed_rbx", overwrite_rbx, "write overlaps saved register slot")

    overwrite_rbx_offset = bytes.fromhex(
        "53 48 83 ec 08 48 c7 44 24 08 01 00 00 00 48 83 c4 08 5b c3"
    )
    elf("overwrite_pushed_rbx_nonzero_displacement", overwrite_rbx_offset, "write overlaps saved register slot")

    overwrite_rbx_via_rax = bytes.fromhex(
        "53 48 89 e0 48 c7 00 01 00 00 00 5b c3"
    )
    elf("overwrite_pushed_rbx_via_rsp_alias", overwrite_rbx_via_rax, "write overlaps saved register slot")

    overwrite_rbx_via_sib = bytes.fromhex(
        "53 48 c7 c0 f8 ff ff ff 48 c7 44 04 08 01 00 00 00 5b c3"
    )
    elf("overwrite_pushed_rbx_via_sib_index", overwrite_rbx_via_sib, "untracked indexed stack write")

    overwrite_return = bytes.fromhex(
        "53 48 c7 44 24 08 01 00 00 00 5b c3"
    )
    elf("overwrite_return_address", overwrite_return, "write overlaps return address")

    elf("untracked_sub_rsp_register", bytes.fromhex("48 29 c4 c3"), "untracked RSP modification")

    elf("swapped_nonvolatile_pops", bytes.fromhex("53 41 54 5b 41 5c c3"), "unrestored callee-saved")
    elf("release_timespec", bytes.fromhex("52 50 48 89 e7 0f 05 48 83 c4 10 c3"))

    cmov_bounded_index = bytes.fromhex(
        "53 48 83 ec 10 48 89 e2 b8 08 00 00 00 48 83 ff 08 "
        "48 0f 42 c7 31 c9 48 39 c1 73 09 88 0c 0a 48 83 c1 01 eb f2 "
        "48 83 c4 10 5b c3"
    )
    elf("cmov_bounded_indexed_stack_write", cmov_bounded_index)

    cmov_unknown_index = bytes.fromhex(
        "53 48 83 ec 10 48 89 e2 48 89 f0 48 83 ff 08 48 0f 42 c6 "
        "88 0c 02 48 83 c4 10 5b c3"
    )
    elf("cmov_unknown_indexed_stack_write", cmov_unknown_index, "untracked indexed stack write")

    cmov_unknown_source = bytes.fromhex(
        "53 48 83 ec 10 b8 00 00 00 00 48 85 ff 48 0f 45 c6 "
        "c6 04 04 01 48 83 c4 10 5b c3"
    )
    elf("cmov_unknown_source_invalidates_bound", cmov_unknown_source, "untracked indexed stack write")

    cmov_after_move = bytes.fromhex(
        "53 48 83 ec 10 48 83 ff 08 b8 08 00 00 00 48 0f 42 c7 "
        "c6 04 04 01 48 83 c4 10 5b c3"
    )
    elf("cmov_guard_survives_unrelated_move", cmov_after_move)
    cmov_changed_operand = cmov_after_move[:9] + bytes.fromhex(
        "48 bf 00 00 00 00 01 00 00 00"
    ) + cmov_after_move[9:]
    elf("cmov_guard_loses_overwritten_operand", cmov_changed_operand, "untracked indexed stack write")

    # A byte spilled before the guard already has an upper bound of 255.
    # Reloading it after the guard must recover the tighter bound as well.
    frame = bytes.fromhex("55 48 89 e5 48 81 ec 40 01 00 00")
    dead = b"".join(bytes.fromhex("48 8b 85") + struct.pack("<i", -40 - i * 8) for i in range(35))
    spill = bytes.fromhex("40 0f b6 c7 48 89 45 f8 48 8b 45 f8 48 83 f8 10")
    body = bytes.fromhex("48 8b 55 f8 31 c9 48 39 d1 73 0e 88 44 0d e0 48 83 c1 01 48 3b 4d f8 72 f2")
    for name, update, err in (("tight", b"", None), ("partial_write", bytes.fromhex("c6 45 fe 01"), "write overlaps")):
        code = frame + dead + spill + bytes((0x73, len(update + body))) + update + body + b"\xc9\xc3"
        elf(f"spilled_loop_bound_{name}", code, err)
    # Guard the length before copying a pointer/length pair via XMM0.
    pair = bytes.fromhex("48 89 7d f8 48 83 7d f8 10 73 10 0f 10 45 f0 0f 11 45 e0 "
                         "48 8b 55 e8 88 44 15 d0 c9 c3")
    elf("checked_pair_copy", frame + pair)
    elf("narrow_guard_before_dynamic", frame + bytes.fromhex(
        "48 89 f9 40 0f b6 d6 48 83 f9 10 73 09 48 39 d1 73 04 88 44 0d e0 c9 c3"))
    # A non-power-of-two trip count cannot be rounded past the guard.
    elf("twenty_byte_loop", bytes.fromhex(
        "53 48 83 ec 14 31 c9 88 0c 0c 48 83 c1 01 48 83 f9 14 72 f3 48 83 c4 14 5b c3"))

    bounded_copy_index = bytes.fromhex(
        "53 48 83 ec 20 48 89 f1 48 83 f9 04 73 04 "
        "48 89 04 f4 48 83 c4 20 5b c3"
    )
    elf("bounded_copy_indexed_stack_write", bounded_copy_index)

    bounded_backedge_range = bytes.fromhex(
        "41 54 53 55 48 89 e5 48 83 ec 20 45 31 e4 49 83 c4 06 "
        "31 db 48 83 fb 08 73 13 4d 8d 14 1c 42 88 44 15 e0 "
        "48 83 c3 01 48 83 fb 08 72 ed 48 83 c4 20 5d 5b 41 5c c3"
    )
    elf("bounded_backedge_indexed_stack_write", bounded_backedge_range)

    # RCX advances by three and is compared with RCX+1. Clipping to
    # that moving bound on every visit used to prevent convergence.
    loop_setup = bytes.fromhex("48 83 ec 15 31 c0 31 c9 48 89 0c 24")
    advance = bytes.fromhex("48 83 c1 03 48 89 0c 24")
    end_loop = bytes.fromhex("48 83 c4 15 c3")
    for name, reload, jump in (("register", b"", 0xeb), ("spill", bytes.fromhex("48 8b 0c 24"), 0xe7)):
        elf(f"moving_limit_{name}", loop_setup + reload + bytes.fromhex("88 44 04 08") + advance
            + bytes.fromhex("48 8d 51 01 48 39 d1 72") + bytes([jump]) + end_loop)
    # Both fixed bounds must survive at a shared loop head. The second
    # permits RCX up to 12 in a 13-byte frame.
    elf("two_fixed_limits", bytes.fromhex(
        "48 83 ec 0d 31 c9 88 0c 0c 48 83 c1 01 48 83 f9 0a 72 f3 48 83 f9 0d 72 ed 48 83 c4 0d c3"))
    # Decreasing floors must widen as well, retaining the guard before SUB.
    elf("count_down_from_int_max", bytes.fromhex(
        "48 83 ec 10 31 c9 b8 ff ff ff 7f 88 04 0c 48 83 e8 01 48 85 c0 75 f4 48 83 c4 10 c3"))
    elf("two_fixed_floors_before_subtract_three", bytes.fromhex(
        "48 83 ec 20 b8 20 00 00 00 48 83 e8 03 88 04 04 "
        "48 83 f8 05 73 f3 48 83 f8 03 73 ed 48 83 c4 20 c3"))
    # RCX >= spill proves a positive floor for a literal 7, but the other
    # path may spill any value in [0, 7], including zero.
    frame = bytes.fromhex("48 83 ec 20")
    seven = bytes.fromhex("48 c7 04 24 07 00 00 00")
    mixed = bytes.fromhex("85 c0 74 0a") + seven + bytes.fromhex("eb 08 48 83 e7 07 48 89 3c 24")
    use_floor = bytes.fromhex("48 83 e1 0f 48 3b 0c 24 72 08 48 83 e9 01 88 4c 0c 09 48 83 c4 20 c3")
    elf("exact_spill_floor", frame + seven + use_floor)
    elf("merged_spill_ceiling_is_not_floor", frame + mixed + use_floor, "untracked indexed stack write")
    # Overwriting a previously exact stack slot with a ranged register must clear exactness.
    overwrite_slot = bytes.fromhex("48 83 e7 07 48 89 3c 24")
    elf("overwritten_exact_spill_is_not_floor", frame + seven + overwrite_slot + use_floor, "untracked indexed stack write")

    narrow_cmp_index = bytes.fromhex(
        "53 48 83 ec 10 48 bb 00 00 00 00 01 00 00 00 "
        "83 fb 08 73 04 c6 04 1c 01 48 83 c4 10 5b c3"
    )
    elf("32bit_cmp_does_not_bound_64bit_index", narrow_cmp_index, "untracked indexed stack write")

    narrow_backedge_cmp_index = bytes.fromhex(
        "53 48 83 ec 10 48 bb 00 00 00 00 01 00 00 00 eb 04 "
        "c6 04 1c 01 83 fb 08 72 f7 48 83 c4 10 5b c3"
    )
    elf("32bit_backedge_cmp_does_not_bound_64bit_index", narrow_backedge_cmp_index, "untracked indexed stack write")

    narrow_reverse_cmp_index = bytes.fromhex(
        "53 48 83 ec 10 b9 08 00 00 00 48 ba 00 00 00 00 01 00 00 00 "
        "39 d1 72 04 c6 04 14 01 48 83 c4 10 5b c3"
    )
    elf("32bit_reverse_cmp_does_not_bound_64bit_index", narrow_reverse_cmp_index, "untracked indexed stack write")

    floor_zero_underflow = bytes.fromhex(
        "53 48 83 ec 10 31 db 48 83 eb 01 c6 04 1c 01 48 83 c4 10 5b c3"
    )
    elf("lower_bound_zero_then_subtract_one", floor_zero_underflow, "untracked indexed stack write")
    signed_upper_guard = bytes.fromhex(
        "53 48 83 ec 10 48 89 fb 48 83 fb 08 7f 08 48 83 eb 01 "
        "c6 04 1c 01 48 83 c4 10 5b c3"
    )
    elf("signed_branch_does_not_make_unsigned_index_bound", signed_upper_guard,
        "untracked indexed stack write")
    bypassed_floor_guard = bytes.fromhex(
        "53 48 83 ec 10 48 89 fb 48 83 fb 08 77 12 85 f6 75 06 "
        "48 83 fb 00 74 08 48 83 eb 01 c6 04 1c 01 48 83 c4 10 5b c3"
    )
    elf("join_drops_bypassed_positive_floor", bypassed_floor_guard,
        "untracked indexed stack write")
    copied_floor_index = bytes.fromhex(
        "53 48 83 ec 10 48 89 fb 48 89 d9 48 83 fb 08 77 0e "
        "48 83 fb 00 74 08 48 83 e9 01 c6 04 0c 01 48 83 c4 10 5b c3"
    )
    elf("full_width_copy_preserves_guarded_index", copied_floor_index)
    narrow_copied_floor_index = bytes.fromhex(
        "53 48 83 ec 10 48 89 fb 89 d9 83 f9 08 77 0d 83 f9 00 74 08 "
        "48 83 eb 01 c6 04 1c 01 48 83 c4 10 5b c3"
    )
    elf("32bit_copy_does_not_preserve_full_width_floor", narrow_copied_floor_index,
        "untracked indexed stack write")

    bounded_header_only_r13 = bytes.fromhex(
        "55 48 89 e5 41 55 48 81 ec 80 00 00 00 45 31 ed "
        "49 83 fd 03 73 10 90 90 90 90 90 4a 89 44 ed 80 "
        "49 83 c5 01 eb ea 48 81 c4 80 00 00 00 41 5d 5d c3"
    )
    elf("bounded_header_only_r13_indexed_stack_write", bounded_header_only_r13)

    bounded_copied_index = bytes.fromhex(
        "41 55 48 83 ec 10 45 31 ed 4c 89 e8 48 83 f8 10 73 0a "
        "42 88 14 2c 49 83 c5 01 eb ed 48 83 c4 10 41 5d c3"
    )
    elf("bounded_stack_index_after_loop_header_copy", bounded_copied_index)
    unrelated_copied_index = bytearray(bounded_copied_index)
    unrelated_copied_index[11] = 0xe0
    elf("unrelated_guard_does_not_bound_stack_index", bytes(unrelated_copied_index), "write overlaps return address")

    changed_copy_index = bytes.fromhex(
        "53 48 83 ec 20 48 89 f1 48 83 f9 04 73 08 "
        "48 83 c6 01 48 89 04 f4 48 83 c4 20 5b c3"
    )
    elf("changed_copy_indexed_stack_write", changed_copy_index, "write overlaps saved register slot")

    # The Base64 loops scale a counter spilled before the backedge test.
    # End the last group exactly at the saved RBX slot.
    def scaled_index(stride, scale, extra=0):
        size = 8 + 4 * stride
        body = bytes.fromhex("48 8b 04 24 " + scale + " 88 54 0c") + bytes([7 + stride + extra])
        body += bytes.fromhex("48 83 c0 01 48 89 04 24 48 83 f8 04")
        return (bytes.fromhex("53 48 83 ec") + bytes([size]) + bytes.fromhex("31 c0 48 89 04 24")
                + body + bytes([0x72, 254 - len(body)]) + bytes.fromhex("48 83 c4") + bytes([size, 0x5b, 0xc3]))

    for stride, scale in ((12, "48 6b c8 0c"), (16, "48 89 c1 48 c1 e1 04")):
        elf(f"scaled_spill_{stride}", scaled_index(stride, scale))
        pe(f"scaled_spill_{stride}", scaled_index(stride, scale))
        elf(f"scaled_spill_over_{stride}", scaled_index(stride, scale, 1),
            "write overlaps saved register slot")
    elf("scaled_spill_imm32", scaled_index(12, "48 69 c8 0c 00 00 00"))
    elf("scale_overflow", bytes.fromhex("b8 03 00 00 00 48 69 c8 ff ff ff 7f 88 04 0c c3"),
        "untracked indexed stack write")
    for name, scale in (("other_register", "48 6b ca 0c"), ("negative", "48 6b c8 ff"),
                        ("partial", "66 6b c8 0c"), ("large_shift", "48 89 c1 48 c1 e1 1f")):
        elf(f"unproved_scale_{name}", scaled_index(12, scale), "untracked indexed stack write")

    # Each frame fits exactly one byte for each possible unsigned remainder.
    # Exercise the LEA, shift/add, shift/sub and IMUL forms of q*d.
    def rem_index(d, shift, product, pre=False, add=False):
        power = 1 << (64 + shift + int(add))
        divisor = d // 2 if pre else d
        factor = ((power + divisor - 1) // divisor) & ((1 << 64) - 1)
        frame_size = struct.pack("<I", d)
        code = bytes.fromhex("48 81 ec") + frame_size + bytes.fromhex("48 89 c1")
        if pre:
            code += bytes.fromhex("48 d1 e8")
        code += bytes.fromhex("49 bb") + struct.pack("<Q", factor) + bytes.fromhex("49 f7 e3")
        if add:
            code += bytes.fromhex("49 89 ca 49 29 d2 49 d1 ea 4c 01 d2")
        code += bytes.fromhex("48 d1 ea") if shift == 1 else bytes.fromhex("48 c1 ea") + bytes([shift])
        code += bytes.fromhex(product + " 48 89 c8 4c 29 d0 88 04 04 48 81 c4") + frame_size + b"\xc3"
        elf(f"remainder_{d}", code)
        return code

    rem_index(3, 1, "4c 8d 14 52")
    mod7 = rem_index(7, 2, "49 89 d2 49 c1 e2 03 49 29 d2", add=True)
    rem_index(10, 3, "4c 6b d2 0a")
    mod1000 = rem_index(1000, 8, "4c 69 d2 e8 03 00 00", pre=True)
    mod17 = rem_index(17, 4, "49 89 d2 49 c1 e2 04 49 01 d2")
    pe("remainder_17", mod17)
    for name, code in (
        ("factor", mod17.replace(b"\x49\xbb\xf1", b"\x49\xbb\xf2")),
        ("correction", mod7.replace(b"\x49\x89\xca", b"\x49\x89\xda")),
        ("preshift", mod1000.replace(b"\x48\xd1\xe8", b"")),
        ("numerator", mod17.replace(b"\x48\x89\xc8", b"\x48\x89\xd8")),
        ("join", mod17[:7] + bytes.fromhex("74 03") + mod17[7:]),
    ):
        elf(f"remainder_mismatch_{name}", code, "untracked indexed stack write")

    decimal_digit_loop = bytes.fromhex(
        "41 57 41 54 48 83 ec 20 49 89 e4 "
        "49 bf cd cc cc cc cc cc cc cc "
        "31 ff 4c 89 f6 48 85 f6 76 35 "
        "48 89 f0 49 f7 e7 48 c1 ea 03 4c 6b d2 0a "
        "48 89 f0 4c 29 d0 48 83 c0 30 0f b6 c0 41 88 04 3c "
        "48 89 f0 49 f7 e7 48 c1 ea 03 48 89 d6 48 83 c7 01 "
        "48 85 f6 77 cb 48 83 c4 20 41 5c 41 5f c3"
    )
    elf("bounded_decimal_digit_stack_loop", decimal_digit_loop)
    # A jump bypassing the only multiplier load invalidates the division proof.
    skip_divisor = decimal_digit_loop[:11] + bytes.fromhex("eb 0a") + decimal_digit_loop[11:]
    elf("decimal_loop_skips_divisor", skip_divisor, "write overlaps return address")
    wrong_decimal_divisor = bytearray(decimal_digit_loop)
    wrong_decimal_divisor[13] ^= 1
    elf("unproved_decimal_digit_stack_loop", bytes(wrong_decimal_divisor), "write overlaps return address")
    wrong_decimal_shift = bytearray(decimal_digit_loop)
    shift_at = wrong_decimal_shift.rfind(bytes.fromhex("48 c1 ea 03"))
    assert shift_at >= 0
    wrong_decimal_shift[shift_at + 3] = 2
    elf("wrong_decimal_quotient_shift", bytes(wrong_decimal_shift), "write overlaps return address")
    wrong_decimal_mul = bytearray(decimal_digit_loop)
    mul_at = wrong_decimal_mul.rfind(bytes.fromhex("49 f7 e7"))
    assert mul_at >= 0
    wrong_decimal_mul[mul_at + 2] = 0xe6
    elf("wrong_decimal_quotient_multiplier", bytes(wrong_decimal_mul), "write overlaps return address")
    nonterminating_digit_loop = bytearray(decimal_digit_loop)
    nonterminating_digit_loop[-11] = 0x73
    elf("nonterminating_decimal_digit_stack_loop", bytes(nonterminating_digit_loop), "write overlaps return address")
    init = bytes.fromhex("31 ff 4c 89 f6")
    skip_index_init = (
        decimal_digit_loop[:decimal_digit_loop.index(init)]
        + bytes.fromhex("eb 02")
        + decimal_digit_loop[decimal_digit_loop.index(init):]
    )
    elf("decimal_digit_loop_skips_index_init", skip_index_init, "untracked indexed stack write")
    # A separate edge to the indexed store must not inherit the loop-header bound.
    init_at = decimal_digit_loop.index(init)
    store_at = decimal_digit_loop.index(bytes.fromhex("41 88 04 3c"))
    bypass_size = 6
    bypass_disp = store_at + bypass_size - (init_at + 2)
    assert -128 <= bypass_disp < 128
    alternate_body_entry = (
        decimal_digit_loop[:init_at]
        + bytes((0x74, bypass_disp, 0x90, 0x90, 0x90, 0x90))
        + decimal_digit_loop[init_at:]
    )
    elf("decimal_digit_loop_alternate_body_entry", alternate_body_entry, "write overlaps return address")

    bounded_indexed_zero = bytes.fromhex(
        "53 48 83 ec 10 31 c9 88 0c 0c 48 83 c4 10 5b c3"
    )
    elf("bounded_indexed_zero", bounded_indexed_zero)

    bounded_indexed_local = bytes.fromhex(
        "53 48 83 ec 10 31 c9 ba 04 00 00 00 39 d1 73 09 "
        "88 0c 0c 48 83 c1 01 eb f3 48 83 c4 10 5b c3"
    )
    elf("bounded_indexed_local_loop", bounded_indexed_local)

    bounded_indexed_saved_slot = bytes.fromhex(
        "53 48 83 ec 10 31 c9 ba 04 00 00 00 39 d1 73 0a "
        "88 4c 0c 10 48 83 c1 01 eb f2 48 83 c4 10 5b c3"
    )
    elf("bounded_indexed_saved_overlap", bounded_indexed_saved_slot, "write overlaps saved register slot")

    popped_index = bytes.fromhex(
        "53 48 83 ec 10 31 ff 5f 88 14 3c 48 83 c4 08 5b c3"
    )
    elf("pop_invalidates_index_bound", popped_index, "untracked indexed stack write")

    # PUSH and CALL overwrite stack memory at/below RSP, so tracked spill bounds
    # for those slots must be cleared before a later reload can trust them.
    push_overwrites_slot = bytes.fromhex(
        "53 48 83 ec 10 48 c7 04 24 03 00 00 00 48 83 c4 08 "
        "57 48 8b 0c 24 58 c6 04 0c 01 48 83 c4 08 5b c3"
    )
    elf("push_invalidates_tracked_stack_slot", push_overwrites_slot, "untracked indexed stack write")
    call_prefix = bytes.fromhex("53 48 83 ec 18 48 c7 04 24 03 00 00 00 48 83 c4 10")
    call_suffix = bytes.fromhex("48 83 ec 10 48 8b 0c 24 c6 04 0c 01 48 83 c4 18 5b c3")
    elf("call_invalidates_stack_slot_below_rsp",
        call_prefix + b"\xe8" + struct.pack("<i", len(call_suffix)) + call_suffix + b"\xc3",
        "untracked indexed stack write")

    # RBP-modifying special opcodes must kill stale stack-slot aliases for RBP
    # before a subsequent memory compare can narrow RBP via `_mem_cap`.
    elf("bp_sp_kills_rbp_mem_alias", bytes.fromhex(
        "55 48 83 ec 10 48 8b 2c 24 48 89 e5 48 83 3c 24 07 77 04 "
        "c6 04 2c 01 48 83 c4 10 5d c3"), "untracked indexed stack write")
    elf("adj_bp_kills_rbp_mem_alias", bytes.fromhex(
        "55 48 83 ec 10 48 8b 2c 24 48 83 c5 40 48 83 3c 24 07 75 04 "
        "c6 04 2c 01 48 83 c4 10 5d c3"), "untracked indexed stack write")
    elf("leave_kills_rbp_mem_alias", bytes.fromhex(
        "55 48 89 e5 48 83 ec 10 48 89 2c 24 c9 55 48 83 ec 10 "
        "48 83 3c 24 07 77 04 c6 04 2c 01 48 83 c4 10 5d c3"), "untracked indexed stack write")
    elf("lea_bp_kills_rbp_mem_alias", bytes.fromhex(
        "55 48 89 e5 48 83 ec 10 48 89 2c 24 48 8d 6d 10 "
        "48 83 3c 24 07 77 04 c6 04 2c 01 48 83 c4 10 5d c3"), "untracked indexed stack write")
    # Valid equality branch on a stack slot still narrows the slot and reloads safely.
    elf("cmp7_eq_branch_narrows_slot", bytes.fromhex(
        "55 48 89 e5 48 83 ec 10 48 83 7d f8 07 75 09 "
        "48 8b 4d f8 c6 44 0d f0 01 c9 c3"))
    elf("cmp7_store_clears_slot_compare", bytes.fromhex(
        "55 48 89 e5 48 83 ec 10 48 83 7d f8 07 48 89 7d f8 75 09 "
        "48 8b 4d f8 c6 44 0d f0 01 c9 c3"), "untracked indexed stack write")

    # Pick one of several stack slots and store through a register copy.
    # The first 40 bytes are local. The saved RBX begins at offset 40.
    def alias_write(offsets):
        code = bytearray.fromhex("53 48 83 ec 28")
        for i, offset in enumerate(offsets):
            code.extend((0x48, 0x8d, 0x44, 0x24, offset))  # LEA RAX,[RSP+offset]
            left = len(offsets) - i - 1
            if left:
                code.extend((0x83, 0xff, i, 0x74, 10 * left - 5))  # CMP EDI,i / JE store
        code.extend(bytes.fromhex("48 89 c1 c7 01 01 00 00 00 48 83 c4 28 5b c3"))
        return bytes(code)

    elf("merged_local_offsets", alias_write((0, 8, 16, 24)))
    elf("merged_offset_limit", alias_write((0, 8, 16, 24, 32)), "write through unknown stack alias")
    for a, b in ((8, 40), (40, 8)):
        elf(f"merged_saved_slot_{a}_{b}", alias_write((a, b)), "write overlaps saved register slot")

    # R8 still points at the previous element when the two paths meet.
    # MOV R8,RAX replaces it before the current iteration stores a value.
    alias_loop = bytes.fromhex(
        "48 83 ec 10 31 c9 f7 c1 01 00 00 00 75 06 48 8d 04 24 eb 05 "
        "48 8d 44 24 08 49 89 c0 48 8d 41 05 49 89 00 48 83 c1 01 "
        "48 83 f9 08 72 d9 48 83 c4 10 c3"
    )
    elf("alternating_local_alias_loop", alias_loop)

    merge_unused_alias = bytes.fromhex(
        "53 48 83 ec 10 48 89 e0 85 c0 74 05 48 8d 44 24 08 "
        "48 c7 44 24 08 01 00 00 00 48 83 c4 10 5b c3"
    )
    elf("merged_unused_stack_alias", merge_unused_alias)

    and_rsp_fallthrough = bytes.fromhex(
        "e8 06 00 00 00 e8 09 00 00 00 c3 48 31 db 48 83 e4 f0 90 c3"
    )
    elf("and_rsp_hides_rbx_at_fallthrough", and_rsp_fallthrough, "ret after unrecoverable and rsp alignment")

    and_rsp_tail = bytes.fromhex(
        "e8 06 00 00 00 e8 0d 00 00 00 c3 48 31 db 48 83 e4 f0 "
        "e9 00 00 00 00 c3"
    )
    elf("and_rsp_hides_rbx_at_tail_call", and_rsp_tail, "ret after unrecoverable and rsp alignment")

    and_rsp_indirect_tail = bytes.fromhex(
        "e8 06 00 00 00 e8 0e 00 00 00 c3 48 83 e4 f0 "
        "48 8d 05 02 00 00 00 ff e0 c3"
    )
    elf("and_rsp_hides_indirect_tail", and_rsp_indirect_tail, "unbalanced frame at indirect jmp")

    and_rsp_saved_indirect_tail = bytes.fromhex(
        "e8 02 00 00 00 0f 0b 53 48 83 e4 f0 ff e0"
    )
    elf("and_rsp_loses_saved_state_at_indirect_tail", and_rsp_saved_indirect_tail, "unbalanced frame at indirect jmp")

    unmatched_saved_tail = bytes.fromhex("53 48 83 c4 08 ff e3")
    elf("unmatched_saved_slot_at_indirect_tail", unmatched_saved_tail, "unbalanced frame at indirect jmp")

    tail_jmp_bounded = bytes.fromhex(
        "e8 02 00 00 00 0f 0b e9 00 00 00 00 "
        "55 48 89 e5 48 83 ec 48 49 83 ff 08 73 05 4a 89 44 fd b8 c9 c3"
    )
    elf("tail_jmp_bounded_indexed_stack_write", tail_jmp_bounded)
    pe("tail_jmp_bounded_indexed_stack_write", bytes.fromhex("48 83 ec 28") + tail_jmp_bounded)
    tail_jmp_unbounded = bytes.fromhex(
        "e8 02 00 00 00 0f 0b e9 00 00 00 00 "
        "55 48 89 e5 48 83 ec 48 4a 89 44 fd b8 c9 c3"
    )
    elf("tail_jmp_unbounded_indexed_stack_write", tail_jmp_unbounded, "untracked indexed stack write")
    pe("tail_jmp_unbounded_indexed_stack_write", bytes.fromhex("48 83 ec 28") + tail_jmp_unbounded, "untracked indexed stack write")

    pe("no_indirect_shadow", bytes.fromhex("48 83 ec 08 ff d0 48 83 c4 08 c3"), "shadow space")
    overlap_home = bytes.fromhex(
        "53 50 48 83 ec 08 e8 07 00 00 00 48 83 c4 08 58 5b c3 "
        "48 c7 44 24 20 00 00 00 00 c3"
    )
    pe("volatile_push_overlaps_home_space", overlap_home, "shadow space")

    valid_chkstk = bytes.fromhex(
        "41 5a 48 3d 00 10 00 00 0f 82 13 00 00 00 "
        "48 81 ec 00 10 00 00 48 89 04 24 48 2d 00 10 00 00 "
        "eb e1 48 29 c4 48 89 04 24 41 ff e2"
    )
    stale_prefix = bytes.fromhex("48 83 ec 28 b8 00 10 00 00 45 31 c0 41 90 e8")
    stale_eax = chkstk_code(valid_chkstk, stale_prefix, bytes.fromhex("48 83 c4 28 c3"))
    pe("xchg_invalidates_chkstk_size", stale_eax, "chkstk call with unknown frame size")

    fake_chkstk = bytes.fromhex(
        "b8 08 00 00 00 e8 05 00 00 00 48 83 c4 08 c3 41 5a 41 ff e2"
    )
    pe("chkstk_without_rsp_allocation", fake_chkstk, "misaligned RSP at call site")

    unchecked_chkstk = bytes.fromhex("41 5a 75 03 48 29 c4 41 ff e2")
    pe("chkstk_branch_skips_allocation", chkstk_code(unchecked_chkstk), "unbalanced RSP at ret")
    pe("chkstk_helper_stack_effect", chkstk_code(valid_chkstk))

    elf("lock_nop", b"\xf0\x90\xc3", "illegal or truncated")
    valid_lock = bytes.fromhex("f0 48 0f b1 0b c3")
    elf("lock_cmpxchg_memory", valid_lock)

    clobber_xmm6 = bytes.fromhex("0f 10 f0 c3")
    pe("unsaved_xmm6_clobber", clobber_xmm6, "clobbered unsaved XMM")
    saved_xmm6 = bytes.fromhex(
        "48 83 ec 28 f3 0f 7f 34 24 f3 0f 6f 34 24 48 83 c4 28 c3"
    )
    pe("saved_xmm6_restore", saved_xmm6)
    saved_xmm6_partial_repeat = bytes.fromhex(
        "48 83 ec 28 f3 0f 7f 34 24 f3 0f 11 34 24 f3 0f 6f 34 24 "
        "48 83 c4 28 c3"
    )
    pe("saved_xmm6_partial_repeat", saved_xmm6_partial_repeat)
    overwritten_xmm6 = bytes.fromhex(
        "48 83 ec 28 f3 0f 7f 34 24 48 c7 04 24 01 00 00 00 "
        "f3 0f 6f 34 24 48 83 c4 28 c3"
    )
    pe("overwrite_saved_xmm6", overwritten_xmm6, "write overlaps saved XMM register slot")

    for name, store in (
        ("movq", bytes.fromhex("66 0f d6 04 24")),
        ("movlps", bytes.fromhex("0f 13 04 24")),
        ("movhps", bytes.fromhex("0f 17 04 24")),
        ("movntps", bytes.fromhex("0f 2b 04 24")),
        ("pextrb", bytes.fromhex("66 0f 3a 14 04 24 00")),
        ("stmxcsr", bytes.fromhex("0f ae 1c 24")),
    ):
        code = bytes.fromhex("48 83 ec 28 f3 0f 7f 34 24") + store
        code += bytes.fromhex("f3 0f 6f 34 24 48 83 c4 28 c3")
        pe(f"overwrite_saved_xmm6_{name}", code, "write overlaps saved XMM register slot")


def mutate_rv32(probe_exe: Path, raw: bytes, code_len: int, td: Path):
    assert 0 < code_len <= len(raw) and code_len % 4 == 0
    # A raw image carries no section table. The exact linker-provided prefix is code.
    # An illegal word at the first rodata byte must stay outside the decode range.
    assert code_len + 4 <= len(raw), "RV32 fixture needs appended rodata/global bytes"
    data = bytearray(raw)
    data[code_len:code_len + 4] = struct.pack("<I", 0x0000001B)
    run_probe(probe_exe, "riscv32-raw", bytes(data), td, "rodata_is_not_code", None, code_len)

    # Reject reserved encodings, including RV64 OP-IMM-32 and LD which share the base ISA.
    for name, word in (("bad_slli", 0x02001093), ("rv64_addiw", 0x0000001B), ("rv64_ld", 0x00003003), ("rv32_amo", 0x00B5202F)):
        run_probe(probe_exe, "riscv32-raw", struct.pack("<I", word), td, name, "illegal", 4)

    # A JAL whose target is exactly the code/data boundary must be rejected.
    run_probe(probe_exe, "riscv32-raw", struct.pack("<I", 0x0040006F), td, "oob_jal", "out of bounds", 4)

    # Misaligned stack frames are rejected before a return can hide the invalid adjustment.
    run_probe(probe_exe, "riscv32-raw", struct.pack("<I", 0xFE810113), td, "misaligned_sp", "misaligned", 4)
    # Every integer callee-saved register must be tracked independently.
    for reg in (1, 8, 9, *range(18, 28)):
        word = (1 << 20) | (reg << 7) | 0x13  # addi sN, zero, 1
        run_probe(probe_exe, "riscv32-raw", struct.pack("<II", word, 0x00008067), td,
                  f"unsaved_s{reg}", "clobbered unsaved", 8)
    # Static absolute JALR must not escape, and the cold-start SP exception is prefix-specific.
    run_probe(probe_exe, "riscv32-raw", rv32_words(0xFF010113, 0x100000E7, 0x00008067), td,
              "absolute_jalr_oob", "JALR target out of bounds", 12)
    run_probe(probe_exe, "riscv32-raw", rv32_words(0xFF010113, 0x80100137, 0x01010113, 0x00008067), td,
              "non_entry_lui_sp", "untracked RV32 stack pointer", 16)
    # A save in a function with no allocated frame would overlap the caller's frame.
    run_probe(probe_exe, "riscv32-raw", rv32_words(0x00112023, 0x00008067), td,
              "save_without_frame", "outside allocated stack frame", 8)
    run_probe(probe_exe, "riscv32-raw", rv32_words(0xFE012E23, 0x00008067), td,
              "store_outside_frame", "outside allocated stack frame", 8)
    run_probe(probe_exe, "riscv32-raw", rv32_words(0xFF010113, 0x00112623, 0x00C10293, 0x0002A023, 0x00C12083, 0x01010113, 0x00008067), td,
              "stack_alias_overwrite", "overwrites a saved register", 28)
    run_probe(probe_exe, "riscv32-raw", rv32_words(0xFF010113, 0x00112623, 0x00C000EF, 0x0080006F, 0x00100073, 0x00008067), td,
              "tail_root_skips_restore", "unrestored RV32 frame at tail call", 24)


def mutate_a64(probe_exe: Path, tgt: str, raw: bytes, foff: int, fsz: int, td: Path):
    words = [struct.unpack_from("<I", raw, foff + i * 4)[0] for i in range(fsz // 4)]

    def with_patch(patches):
        b = bytearray(raw)
        for idx, w in patches:
            struct.pack_into("<I", b, foff + idx * 4, w)
        return bytes(b)

    # (a) Illegal / UDF instruction word (0x00000000)
    run_probe(probe_exe, tgt, with_patch([(0, 0x00000000)]), td, "illegal_udf", "illegal")

    # (b) Out-of-bounds direct branch target
    b_idx = next(i for i, w in enumerate(words) if (w & 0xFC000000) == 0x94000000)
    run_probe(probe_exe, tgt, with_patch([(b_idx, 0x14000000 | 0x01FFFFFF)]), td, "oob_branch", "out of bounds")

    # (d1) Misaligned SP (`sub sp, sp, #8` = 0xd10023ff) replacing a non-SP insn before a `bl`
    bl_idx = next(i for i in range(2, len(words)) if (words[i] & 0xFC000000) == 0x94000000 and (words[i - 1] & 0x1C000000) != 0x14000000)
    run_probe(probe_exe, tgt, with_patch([(bl_idx - 1, 0xD10023FF)]), td, "misaligned_sp", "misaligned sp")

    # (d2) Unbalanced stack frame before `ret` (corrupt `ldp x29, x30, [sp], #imm` imm7 to +16 less)
    ep_idx = next(
        i for i in range(len(words) - 1)
        if (words[i] & 0xFFC07FFF) == 0xA8C07BFD and words[i + 1] == 0xD65F03C0 and ((words[i] >> 15) & 0x7F) >= 4
    )
    bad_ldp = (words[ep_idx] & ~(0x7F << 15)) | ((((words[ep_idx] >> 15) & 0x7F) - 2) << 15)
    run_probe(probe_exe, tgt, with_patch([(ep_idx, bad_ldp)]), td, "unbalanced_ret", "unbalanced stack pointer")

    # (e) Missing callee-saved register restore before `ret` (NOP out `ldp x19, x20, [x29/sp, #off]`)
    cs_idx = next(
        i for i in range(len(words) - 1)
        if (words[i] & 0xFFC003E0) in (0xA94003A0, 0xA94003E0)
        and 19 <= (words[i] & 31) <= 28
        and 19 <= ((words[i] >> 10) & 31) <= 28
    )
    run_probe(probe_exe, tgt, with_patch([(cs_idx, 0xD503201F)]), td, "missing_cs_restore", "unrestored callee-saved")
    # (f) Crafted 64-bit integer-wrap header attack: shoff = 2^64 - shnum*shent wraps shoff + shnum*shent to 0!
    if tgt == "aarch64-linux":
        b = bytearray(raw)
        shent, shnum = struct.unpack_from("<HH", b, 58)
        struct.pack_into("<Q", b, 40, (1 << 64) - shnum * shent)
        run_probe(probe_exe, tgt, bytes(b), td, "elf64_shoff_wrap", "section header table")

    # (g) Untracked SP modifications (`sub sp, sp, x0, uxtx`, `add sp, x0, #0`, `and sp, sp, #imm`)
    run_probe(probe_exe, tgt, with_patch([(bl_idx - 1, 0xCB2063FF)]), td, "untracked_sub_sp_ext", "untracked sp")
    run_probe(probe_exe, tgt, with_patch([(bl_idx - 1, 0x9100001F)]), td, "untracked_add_sp_reg", "untracked sp")
    run_probe(probe_exe, tgt, with_patch([(bl_idx - 1, 0x924003FF)]), td, "untracked_and_sp_imm", "untracked sp")
    # (h) Unsaved callee-saved base writeback (`str x0, [x28], #8` = 0xF8008780) clobbering x28
    run_probe(probe_exe, tgt, with_patch([(bl_idx - 1, 0xF8008780)]), td, "unsaved_wb_x28", "clobbered unsaved callee-saved")


def mutate_x64(probe_exe: Path, tgt: str, raw: bytes, foff: int, fsz: int, td: Path, is_pe: bool):
    code = raw[foff:foff + fsz]

    def patch_bytes(off_in_text: int, repl: bytes):
        b = bytearray(raw)
        b[foff + off_in_text:foff + off_in_text + len(repl)] = repl
        return bytes(b)

    # (a) Illegal x86-64 opcode byte (0x06 invalid in 64-bit mode) at start of .text
    run_probe(probe_exe, tgt, patch_bytes(0, b"\x06"), td, "illegal_op", "illegal")

    # Find a framed function prologue `55 48 89 e5` (`push rbp; mov rbp, rsp`) followed by `e8` call and `5d c3` (`pop rbp; ret`).
    # Also find a `push rbx` (`53`) / `pop rbx` (`5b`) or `push r12` (`41 54`) / `pop r12` (`41 5c`) pair.
    call_off = None
    for i in range(len(code) - 8):
        if code[i:i + 4] == b"\x55\x48\x89\xe5":
            # Search inside next 160 bytes for a `call rel32` (`e8`)
            for j in range(i + 4, min(i + 160, len(code) - 5)):
                if code[j] == 0xE8:
                    rel = struct.unpack_from("<i", code, j + 1)[0]
                    tgt_off = j + 5 + rel
                    if 0 <= tgt_off < len(code):
                        call_off = j
                        break
            if call_off is not None:
                break
    assert call_off is not None, f"no call rel32 found in {tgt}"

    # (b) Out-of-bounds direct branch target
    run_probe(probe_exe, tgt, patch_bytes(call_off + 1, struct.pack("<i", len(code) + 4096)), td, "oob_branch", "out of bounds")

    # (c) Mid-instruction direct branch target (target shifted +1 byte inside a multi-byte prologue `48 89 e5`)
    orig_rel = struct.unpack_from("<i", code, call_off + 1)[0]
    tgt_off = call_off + 5 + orig_rel
    # Find any multi-byte instruction target (e.g. `48 89 e5` after `55`)
    mid_rel = orig_rel + (2 if code[tgt_off:tgt_off + 4] == b"\x55\x48\x89\xe5" else 1)
    run_probe(probe_exe, tgt, patch_bytes(call_off + 1, struct.pack("<i", mid_rel)), td, "mid_insn_branch", "mid-instruction")

    # (d) Unbalanced stack frame before `ret`: replace `5d c3` (`pop rbp; ret`) with `90 c3` (`nop; ret`)
    ret_idx = code.find(b"\x5d\xc3")
    assert ret_idx >= 0, f"no pop rbp; ret found in {tgt}"
    run_probe(probe_exe, tgt, patch_bytes(ret_idx, b"\x90\xc3"), td, "unbalanced_ret", "unbalanced rsp")

    # (e) Missing callee-saved register restore before `ret` while keeping RSP balanced:
    # Find `41 5c 5d c3` (`pop r12; pop rbp; ret`) or `5b 5d c3` (`pop rbx; pop rbp; ret`) or `41 5d 41 5c 5d c3`
    # Look for `48 8d 65` (`lea rsp, [rbp+disp8]`) followed by `41 5c` or `5b` (`pop r12`/`pop rbx`) and `5d c3`:
    # Replace `48 8d 65 d8` + `pop rX` with `48 8d 65 (d8+8)` + NOPs -> RSP is balanced (0), RBP restored, rX unrestored!
    mut_e = None
    for i in range(len(code) - 8):
        if code[i:i + 3] == b"\x48\x8d\x65":
            disp = struct.unpack_from("<b", code, i + 3)[0]
            if code[i + 4:i + 6] == b"\x41\x5c":  # pop r12 (2 bytes)
                mut_e = patch_bytes(i, b"\x48\x8d\x65" + struct.pack("<b", disp + 8) + b"\x90\x90")
                break
            if code[i + 4] == 0x5B:  # pop rbx (1 byte)
                mut_e = patch_bytes(i, b"\x48\x8d\x65" + struct.pack("<b", disp + 8) + b"\x90")
                break
    if mut_e is None:
        # Fallback: `48 83 c4 imm8` (`add rsp, imm8`) followed by `pop r12` (`41 5c`) or `pop rbx` (`5b`)
        for i in range(len(code) - 7):
            if code[i:i + 3] == b"\x48\x83\xc4":
                imm = struct.unpack_from("<b", code, i + 3)[0]
                if imm <= 112 and code[i + 4:i + 6] == b"\x41\x5c":
                    mut_e = patch_bytes(i, b"\x48\x83\xc4" + struct.pack("<b", imm + 8) + b"\x90\x90")
                    break
                if imm <= 112 and code[i + 4] == 0x5B:
                    mut_e = patch_bytes(i, b"\x48\x83\xc4" + struct.pack("<b", imm + 8) + b"\x90")
                    break
    assert mut_e is not None, f"no callee-saved epilogue found in {tgt}"
    run_probe(probe_exe, tgt, mut_e, td, "missing_cs_restore", "unrestored callee-saved")

    # (f) Win64 PE32+ 32-byte shadow-space check on `call [rip + iat]` (`FF 15 disp32`)
    if is_pe:
        # Find `55 48 89 e5 48 83 ec 20` (`push rbp; mov rbp, rsp; sub rsp, 32`) followed by `ff 15`
        sh_idx = code.find(b"\x55\x48\x89\xe5\x48\x83\xec\x20")
        assert sh_idx >= 0, "no Win64 32B shadow-space prologue found in PE32+"
        # Shrink shadow space from 32 (0x20) to 16 (0x10) — still 16B aligned, but violates 32B Win64 shadow space!
        run_probe(probe_exe, tgt, patch_bytes(sh_idx + 7, b"\x10"), td, "win64_shadow_space", "shadow space")
    else:
        # (g) Crafted 64-bit integer-wrap ELF64 header attack (`shoff + shnum*shent == 0 mod 2^64`)
        b = bytearray(raw)
        shent, shnum = struct.unpack_from("<HH", b, 58)
        struct.pack_into("<Q", b, 40, (1 << 64) - shnum * shent)
        run_probe(probe_exe, tgt, bytes(b), td, "elf64_shoff_wrap", "section header table")

    # (h) Ret after `and rsp, -16`, `ret imm16` (`C2 08 00`), untracked `mov rsp, rax`, and `pop rsp`
    fn_pos = tgt_off
    assert fn_pos + 6 <= len(code), f"target function too short in {tgt}"
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, b"\x48\x83\xe4\xf0\xc3"), td, "and_rsp_ret", "and rsp")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, b"\xc2\x08\x00\x90\x90"), td, "ret_imm16", "non-zero immediate")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, b"\x48\x89\xc4\xc3\x90"), td, "untracked_mov_rsp", "untracked rsp")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, b"\x5c\xc3\x90\x90\x90"), td, "untracked_pop_rsp", "untracked pop rsp")

    # 0F 71/72/73 accept unprefixed MMX and 66-prefixed SSE forms.
    # Only the documented subops are valid, and memory operands are rejected.
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 71 c8 01 c3 90")),
              td, "reserved_0f71_no_66", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 71 c8 01 c3")),
              td, "reserved_0f71_reg1", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 71 08 01 c3")),
              td, "reserved_0f71_memory", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 38 f1 c0 c3")),
              td, "missing_f2_crc32", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 3a 08 c0 01 c3")),
              td, "missing_66_0f3a", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 72 f0 01 c3")),
              td, "valid_0f72_sse", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 71 d0 01 c3")),
              td, "valid_0f71_mmx", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 3a 0f c0 01 c3")),
              td, "valid_palignr_mmx", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f3 0f 3a 0a c0 01 c3")),
              td, "valid_roundss", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 3a 0b c0 01 c3")),
              td, "valid_roundsd", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 3a 0a c0 01 c3")),
              td, "missing_f3_roundss", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 3a 0b c0 01 c3")),
              td, "missing_f2_roundsd", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 3a 08 c0 04 c3")),
              td, "valid_roundps_sae", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 3a 08 c0 08 c3")),
              td, "reserved_roundps_imm", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f c2 c0 08 c3")),
              td, "reserved_sse_cmp_imm", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 90 c8 c3")),
              td, "reserved_setcc_modrm", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 1f c8 c3")),
              td, "reserved_nop_modrm", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f ba c0 01 c3")),
              td, "reserved_bt_imm_modrm", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f ae f0 c3")),
              td, "valid_mfence", None)
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f ae c0 c3")),
              td, "reserved_0fae_register", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f6 c8 c3")),
              td, "reserved_group3_modrm", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 6f c0 c3")),
              td, "reserved_movdqu_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 28 c0 c3")),
              td, "reserved_movaps_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 50 00 c3")),
              td, "movmsk_memory", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 13 c0 c3")),
              td, "movlps_register", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f3 0f e7 c0 c3")),
              td, "reserved_movnt_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 12 c0 c3")),
              td, "reserved_movlpd_register", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 14 c0 c3")),
              td, "reserved_unpck_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 16 c0 c3")),
              td, "reserved_movhpd_register", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 50 c0 c3")),
              td, "reserved_movmsk_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("66 0f 52 c0 c3")),
              td, "reserved_rsqrt_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 54 c0 c3")),
              td, "reserved_logic_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 60 c0 c3")),
              td, "reserved_pack_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f 6c c0 c3")),
              td, "missing_66_punpckq", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 74 c0 c3")),
              td, "reserved_pcmpeq_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f 7e c0 c3")),
              td, "reserved_movd_prefix", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("0f b8 c0 c3")),
              td, "missing_f3_popcnt", "illegal")
    run_probe(probe_exe, tgt, patch_bytes(fn_pos, bytes.fromhex("f2 0f bc c0 c3")),
              td, "reserved_bsf_prefix", "illegal")


def check_receipt_schema(d: dict, art_path: Path, expected_target: str, expected_verified: bool):
    req_keys = {
        "schema", "compiler", "target", "release", "source_sha256", "artifact_sha256",
        "artifact_bytes", "bounds_proved", "bounds_retained", "reachable_trust_count",
        "reachable_extern_count", "backend_verified", "verified_functions",
        "verified_instructions", "verified_branches", "verified_syscalls", "verified_indirect_calls",
    }
    assert set(d.keys()) == req_keys, (set(d.keys()) ^ req_keys)
    assert d["schema"] == 1
    assert isinstance(d["compiler"], str) and len(d["compiler"]) > 0
    assert d["target"] == expected_target
    assert re.fullmatch(r"[0-9a-f]{64}", d["source_sha256"])
    assert re.fullmatch(r"[0-9a-f]{64}", d["artifact_sha256"])
    art = art_path.read_bytes()
    assert d["artifact_bytes"] == len(art)
    assert d["artifact_sha256"] == hashlib.sha256(art).hexdigest()
    assert d["backend_verified"] is expected_verified
    if expected_verified:
        assert d["verified_functions"] > 0 and d["verified_instructions"] > 0
    else:
        assert d["verified_functions"] == 0 and d["verified_instructions"] == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = ap.parse_args()
    qq = str(args.qq.resolve())
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        # 1. Build independent verifier probe driver calling production `receipt.verify_bytes`.
        probe_src = td / "probe.qq"
        probe_src.write_text(PROBE_QQ)
        probe_exe = td / "probe"
        sh_src = ROOT / "selfhost/src"
        subprocess.run(
            [qq, "build", "--release", "-t", "native", "-O2", "-o", str(probe_exe),
             str(probe_src), str(sh_src / "receipt.qq"), str(sh_src / "verify_mc_a64.qq"), str(sh_src / "verify_mc_x64.qq"), str(sh_src / "verify_mc_rv64.qq"), str(sh_src / "verify_mc_rv32.qq")],
            cwd=ROOT, env=env, check=True,
        )

        # 2. Build real emitted binaries for every verifiable target and test adversarial mutations.
        dir_a = td / "dir_alpha"
        dir_b = td / "dir_beta"
        dir_a.mkdir(); dir_b.mkdir()
        src_a = dir_a / "prog.qq"
        src_b = dir_b / "prog.qq"
        src_a.write_text(SAFE_PROG)
        src_b.write_text(SAFE_PROG)
        src_rv32 = dir_a / "raw.qq"
        src_rv32.write_text(SAFE_PROG[:SAFE_PROG.index("main()") ] + "main() int:\n driver(4) as int\n")
        # Keep appended globals in the raw fixture without depending on a host I/O runtime.
        src_rv32.write_text("g uint[2] = [7, 9]\n" + src_rv32.read_text().replace("driver(4) as int", "(driver(g[0]) + g[1]) as int"))

        for tgt in ("aarch64", "aarch64-linux", "x86_64-linux", "x86_64-windows", "riscv64-linux", "riscv32-raw", "wasm32"):
            out = td / f"prog_{tgt}"
            rcp = td / f"rcp_{tgt}.json"
            subprocess.run(
                [qq, "build", "--release", "-t", tgt, "--verify-output", "--receipt", str(rcp), "-o", str(out), str(src_rv32 if tgt == "riscv32-raw" else src_a)],
                env=env, check=True,
            )
            d = json.loads(rcp.read_text())
            check_receipt_schema(d, out, tgt, True)
            assert d["bounds_proved"] >= 1, d
            assert d["reachable_trust_count"] == 0, d
            assert d["reachable_extern_count"] == 0, d
            if tgt == "riscv64-linux":
                assert d["verified_syscalls"] > 0, d
            raw = out.read_bytes()
            if tgt == "aarch64":
                foff, fsz = parse_macho_text(raw)
                mutate_a64(probe_exe, tgt, raw, foff, fsz, td)
            elif tgt == "aarch64-linux":
                foff, fsz = parse_elf64_text(raw)
                mutate_a64(probe_exe, tgt, raw, foff, fsz, td)
            elif tgt == "x86_64-linux":
                foff, fsz = parse_elf64_text(raw)
                mutate_x64(probe_exe, tgt, raw, foff, fsz, td, is_pe=False)
            elif tgt == "x86_64-windows":
                foff, fsz = parse_pe_text(raw)
                mutate_x64(probe_exe, tgt, raw, foff, fsz, td, is_pe=True)
            elif tgt == "riscv64-linux":
                foff, fsz = parse_elf64_text(raw)
                mutate_rv64(probe_exe, raw, foff, fsz, td)
            elif tgt == "riscv32-raw":
                mutate_rv32(probe_exe, raw, d["verified_instructions"] * 4, td)
            elif tgt == "wasm32":
                run_probe(probe_exe, tgt, b"\x00bad" + raw[4:], td, "bad_magic", "magic")
                run_probe(probe_exe, tgt, raw[:-5], td, "trunc_sec", "out of bounds")
                # Corrupt final END byte (0x0b -> 0x01) of code section
                b_mut = bytearray(raw)
                # Find code section (id=10) and corrupt last byte of first body
                p = 8
                while p < len(b_mut):
                    sid = b_mut[p]; p += 1
                    slen = 0; sh = 0
                    while True:
                        x = b_mut[p]; p += 1
                        slen |= (x & 0x7F) << sh
                        if not (x & 0x80): break
                        sh += 7
                    if sid == 10:
                        q = p
                        # skip body count
                        while b_mut[q] & 0x80: q += 1
                        q += 1
                        # read body 0 size
                        bsz = 0; sh = 0
                        while True:
                            x = b_mut[q]; q += 1
                            bsz |= (x & 0x7F) << sh
                            if not (x & 0x80): break
                            sh += 7
                        b_mut[q + bsz - 1] = 0x01
                        break
                    p += slen
                run_probe(probe_exe, tgt, bytes(b_mut), td, "missing_end", "missing end")
                # Structural Wasm bypass probes: orphan code sec, missing code sec, local eating 0x0b, invalid valtype
                run_probe(probe_exe, tgt, b"\x00asm\x01\x00\x00\x00" + bytes([10, 4, 1, 2, 0, 0x0b]), td, "orphan_code", "mismatch")
                run_probe(probe_exe, tgt, b"\x00asm\x01\x00\x00\x00" + bytes([1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0]), td, "missing_code", "mismatch")
                run_probe(probe_exe, tgt, b"\x00asm\x01\x00\x00\x00" + bytes([1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 5, 1, 3, 1, 1, 0x0b]), td, "local_eat_end", "valtype")
                run_probe(probe_exe, tgt, b"\x00asm\x01\x00\x00\x00" + bytes([1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 6, 1, 4, 1, 1, 0x55, 0x0b]), td, "bad_valtype", "valtype")
            print(f"  PASS {tgt:15s}: verified + all adversarial mutations caught!")

        enc_src = td / "encoding.qq"
        enc_src.write_text(ENCODING_PROG)
        for tgt in ("x86_64-linux", "x86_64-windows"):
            out = td / f"encoding_{tgt}"
            rcp = td / f"encoding_{tgt}.json"
            subprocess.run(
                [qq, "build", "--release", "-t", tgt, "--verify-output", "--receipt", str(rcp), "-o", str(out), str(enc_src)],
                env=env, check=True,
            )
            d = json.loads(rcp.read_text())
            check_receipt_schema(d, out, tgt, True)
            assert d["bounds_proved"] >= 1, d
            print(f"  PASS {tgt:15s}: std/encoding Base64 decode APIs verified!")

        check_x64_frames(probe_exe, td)
        check_rv64_fp_rtz(qq, env, td)
        check_rv64_sync_atomic(qq, env, td, probe_exe)
        check_rv64_trap_noreturn(qq, env, td)
        check_rv64_sret_and_std(qq, env, td)

        # 3. Receipt determinism across two separate directories + zero absolute host path leaks + stdout `-`
        out_a = td / "det_a"; out_b = td / "det_b"
        rcp_a = td / "det_a.json"; rcp_b = td / "det_b.json"
        subprocess.run([qq, "build", "--release", "-t", "aarch64", "--verify-output", "--receipt", str(rcp_a), "-o", str(out_a), str(src_a)], env=env, check=True)
        subprocess.run([qq, "build", "--release", "-t", "aarch64", "--verify-output", "--receipt", str(rcp_b), "-o", str(out_b), str(src_b)], env=env, check=True)
        txt_a = rcp_a.read_text(); txt_b = rcp_b.read_text()
        assert txt_a == txt_b, f"receipt mismatch:\n{txt_a}\nvs\n{txt_b}"
        for forbidden in ("dir_alpha", "dir_beta", str(td), "/Users/", "/tmp/", "/var/"):
            assert forbidden not in txt_a, f"path leak in receipt: {forbidden}"
        stdout_r = subprocess.run(
            [qq, "build", "--release", "-t", "aarch64", "--verify-output", "--receipt", "-", "-o", str(out_a), str(src_a)],
            env=env, capture_output=True, text=True, check=True,
        )
        assert stdout_r.stdout == txt_a, "stdout `--receipt -` differs from file receipt"

        # 4. Receipt without `--verify-output` sets `backend_verified: false`
        rcp_nv = td / "no_verify.json"
        subprocess.run([qq, "build", "--release", "-t", "aarch64", "--receipt", str(rcp_nv), "-o", str(out_a), str(src_a)], env=env, check=True)
        check_receipt_schema(json.loads(rcp_nv.read_text()), out_a, "aarch64", False)

        # 5. Trust axiom count accuracy
        tsrc = td / "trust_prog.qq"
        tsrc.write_text(TRUST_PROG)
        rcp_t = td / "trust.json"
        subprocess.run([qq, "build", "--release", "-t", "aarch64", "--verify-output", "--receipt", str(rcp_t), "-o", str(td / "trust_out"), str(tsrc)], env=env, check=True)
        dt = json.loads(rcp_t.read_text())
        assert dt["reachable_trust_count"] >= 1, dt

        # 6. Unsupported target with `--verify-output` exits non-zero
        bad_r = subprocess.run([qq, "build", "-t", "c11", "--verify-output", "-o", str(td / "a.c"), str(src_a)], env=env, capture_output=True, text=True)
        assert bad_r.returncode == 2, (bad_r.returncode, bad_r.stderr)

        # 7. Release self-host cross-target `--verify-output` gate (prevents release-only Win64/Linux/macOS/RV64 verifier regressions)
        sh_main = ROOT / "selfhost" / "src" / "main.qq"
        for tgt in ("x86_64-windows", "x86_64-linux", "aarch64-linux", "aarch64", "riscv64-linux"):
            subprocess.run(
                [qq, "build", "--release", "-t", tgt, "--verify-output", "-o", str(td / f"qq_{tgt}"), str(sh_main)],
                env=env, check=True,
            )
            print(f"  PASS {tgt:15s}: selfhost/src/main.qq --release --verify-output!")

        descending_src = td / "descending_index.qq"
        descending_src.write_text(DESCENDING_INDEX_PROG)
        for tgt in ("x86_64-linux", "x86_64-windows"):
            exe = td / f"descending_{tgt}"
            subprocess.run(
                [qq, "build", "--release", "-t", tgt, "--verify-output", "-o", str(exe), str(descending_src)],
                env=env, check=True,
            )
            if tgt == "x86_64-linux":
                output = subprocess.check_output([str(exe)], env=env, timeout=10)
                assert output == b"123456789012345\n-0.03125\n1.25e-08\n", output
            print(f"  PASS {tgt} descending stack writes in octal and print_f")

    print("ALL adversarial verification & receipt checks PASSED!")


if __name__ == "__main__":
    main()
