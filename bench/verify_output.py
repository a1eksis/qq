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

from verify_rv64 import check_fp_rtz, check_sync_atomic, mutate_rv64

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
 defer: pkg_cache.free_str(data)
 code_len = if os.argc() > 3: str.parse_u64(os.argv(3)) !_ { io.eprintln("bad code length"); return 2 } else: 0
 r = receipt.verify_bytes(tgt, data, code_len)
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
    r = subprocess.run(cmd, capture_output=True, text=True)
    if expect_sub is None:
        assert r.returncode == 0, f"[{tgt}:{name}] expected PASS, got {r.stderr.strip()}"
        return r.stdout.strip()
    assert r.returncode != 0, f"[{tgt}:{name}] expected failure, got PASS: {r.stdout}"
    assert "error[verify-output]:" in r.stderr and "at offset 0x" in r.stderr, (tgt, name, r.stderr)
    assert expect_sub.lower() in r.stderr.lower(), f"[{tgt}:{name}] expected '{expect_sub}', got: {r.stderr.strip()}"
    return r.stderr.strip()


def rv32_words(*words: int) -> bytes:
    return struct.pack("<" + "I" * len(words), *words)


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
    cs_pat = None
    for pat, repl in [
        (b"\x41\x5c\x5d\xc3", b"\x48\x83\xc4\x08"),  # cannot fit in 2B; instead find `48 83 c4 XX 41 5c` or `48 8d 65 f0 41 5c 5b 5d c3`
    ]:
        pass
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
                mutate_rv64(probe_exe, raw, foff, fsz, td, run_probe)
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

        check_fp_rtz(qq, env, td, check_receipt_schema, parse_elf64_text)
        check_sync_atomic(qq, env, td, check_receipt_schema, parse_elf64_text, probe_exe, run_probe)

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

    print("ALL adversarial verification & receipt checks PASSED!")


if __name__ == "__main__":
    main()
