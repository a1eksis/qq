#!/usr/bin/env python3
"""Strict structural & objdump decode validator for ELF64, PE32+, and raw flat binaries."""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile


def _objdump_cmd() -> str:
    for cand in (
        "llvm-objdump",
        "llvm-objdump-20",
        "llvm-objdump-19",
        "llvm-objdump-18",
        "llvm-objdump-17",
        "objdump",
    ):
        found = shutil.which(cand)
        if found:
            return found
    return "objdump"


def check_objdump(path: str, label: str) -> int:
    tool = _objdump_cmd()
    r = subprocess.run([tool, "-d", "-h", path], capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError(f"{label}: {os.path.basename(tool)} failed ({r.returncode}):\n{r.stderr}")
    bad = [
        ln for ln in r.stdout.splitlines()
        if "<unknown>" in ln or "(bad)" in ln or "\t.byte\t" in ln or "\t.word\t" in ln
    ]
    if bad:
        raise AssertionError(f"{label}: {os.path.basename(tool)} decode errors:\n" + "\n".join(bad[:10]))
    return sum(1 for ln in r.stdout.splitlines() if ":\t" in ln or (": " in ln and "\t" in ln))


def wrap_raw_elf64(code: bytes, machine: int) -> bytes:
    """Wrap raw machine code in a minimal ELF64 ET_REL container for `objdump -d`."""
    shstr = b"\x00.text\x00.shstrtab\x00"  # 17 bytes
    shstr_off = 64
    text_off = (shstr_off + len(shstr) + 15) & ~15
    sh_off = (text_off + len(code) + 7) & ~7
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        1,          # ET_REL
        machine,    # 62 = x86_64, 183 = aarch64
        1,          # EV_CURRENT
        0,          # e_entry
        0,          # e_phoff
        sh_off,     # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        3,          # e_shnum
        2,          # e_shstrndx
    )
    sh_null = b"\x00" * 64
    sh_text = struct.pack(
        "<IIQQQQIIQQ",
        1, 1, 0x6, 0, text_off, len(code), 0, 0, 16, 0,  # SHT_PROGBITS, SHF_ALLOC|EXECINSTR
    )
    sh_str = struct.pack(
        "<IIQQQQIIQQ",
        7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0,    # SHT_STRTAB
    )
    pad1 = b"\x00" * (text_off - (shstr_off + len(shstr)))
    pad2 = b"\x00" * (sh_off - (text_off + len(code)))
    return ehdr + shstr + pad1 + code + pad2 + sh_null + sh_text + sh_str


def validate_raw(path: str, machine: int, label: str, code_end: int | None = None) -> str:
    data = open(path, "rb").read()
    assert len(data) > 0, f"{label}: empty raw binary"
    if code_end is not None:
        assert 0 < code_end <= len(data), f"{label}: --code-end {code_end:#x} out of range (file {len(data):#x})"
        code = data[:code_end]
        note = f", decoded 0..{code_end:#x}"
    else:
        code = data
        note = ""
    if machine == 183:
        assert len(code) % 4 == 0, f"{label}: aarch64 code length {len(code)} not 4-byte aligned"
    elf = wrap_raw_elf64(code, machine)
    fd, tmp_path = tempfile.mkstemp(prefix="qq_raw_", suffix=".o")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(elf)
        insns = check_objdump(tmp_path, label)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return f"{label}: OK ({len(data)} B{note}, {insns} decoded insns)"


def validate_elf64(path: str, expect_machine: int, label: str) -> str:
    data = open(path, "rb").read()
    assert len(data) >= 64, f"{label}: too small ({len(data)} B)"
    assert data[:4] == b"\x7fELF", f"{label}: bad magic"
    assert data[4] == 2 and data[5] == 1 and data[6] == 1, f"{label}: not ELF64 LE v1"
    (
        e_type, e_machine, e_ver, e_entry, e_phoff, e_shoff, _,
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    assert e_type == 2, f"{label}: expected ET_EXEC (2), got {e_type}"
    assert e_machine == expect_machine, f"{label}: expected machine {expect_machine}, got {e_machine}"
    assert e_ver == 1, f"{label}: expected ELF version 1, got {e_ver}"
    assert e_ehsize == 64 and e_phentsize == 56 and e_shentsize == 64, f"{label}: bad header sizes"
    assert e_phoff + e_phnum * 56 <= len(data), f"{label}: phdrs OOB"
    assert e_shoff + e_shnum * 64 <= len(data), f"{label}: shdrs OOB"
    assert e_shnum > 0 and e_shstrndx < e_shnum, f"{label}: bad e_shstrndx"
    entry_covered = False
    gnu_stack_nx = False
    load_aligns = []
    for i in range(e_phnum):
        p_type, p_flags, p_off, p_va, _, p_fsz, p_msz, p_align = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * 56)
        if p_type == 1:  # PT_LOAD
            assert p_fsz <= p_msz, f"{label}: phdr {i} filesz > memsz"
            assert p_off + p_fsz <= len(data), f"{label}: phdr {i} OOB"
            assert (p_flags & 3) != 3, f"{label}: phdr {i} is W^X violating (flags={p_flags:#x})"
            if p_align:
                assert (p_off % p_align) == (p_va % p_align), f"{label}: phdr {i} unaligned off={p_off:#x} va={p_va:#x}"
            load_aligns.append(p_align)
            if (p_flags & 1) and p_va <= e_entry < p_va + p_fsz:
                entry_covered = True
        elif p_type == 0x6474E551:  # PT_GNU_STACK
            assert p_flags == 6, f"{label}: PT_GNU_STACK flags expected 6 (RW), got {p_flags:#x}"
            gnu_stack_nx = True
    assert entry_covered, f"{label}: entry {e_entry:#x} not in executable PT_LOAD"
    assert gnu_stack_nx, f"{label}: missing non-executable PT_GNU_STACK"
    if expect_machine == 183:
        assert all(a >= 0x10000 for a in load_aligns), f"{label}: aarch64 PT_LOAD p_align < 64KiB: {load_aligns}"
    ft = subprocess.check_output(["file", "-b", path], text=True).strip()
    assert "ELF 64-bit LSB executable" in ft and "statically linked" in ft, f"{label}: file='{ft}'"
    insns = check_objdump(path, label)
    return f"{label}: OK ({len(data)} B, entry={e_entry:#x}, {insns} decoded insns) [{ft}]"


def _read_cstr(data: bytes, off: int, label: str) -> str:
    end = data.find(b"\x00", off)
    assert end != -1, f"{label}: unterminated string at {off:#x}"
    return data[off:end].decode("ascii")


def _read_thunk_table(data: bytes, off: int, label: str) -> list[int]:
    out: list[int] = []
    while True:
        assert off + 8 <= len(data), f"{label}: thunk table OOB at {off:#x}"
        ent = struct.unpack_from("<Q", data, off)[0]
        if ent == 0:
            return out
        out.append(ent)
        off += 8


def validate_pe64(path: str, label: str) -> str:
    data = open(path, "rb").read()
    assert len(data) >= 0x180, f"{label}: too small ({len(data)} B)"
    assert data[:2] == b"MZ", f"{label}: bad DOS magic"
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert lfanew + 24 <= len(data) and data[lfanew:lfanew + 4] == b"PE\x00\x00", f"{label}: bad PE signature"
    machine, nsect, timestamp, _, _, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, lfanew + 4)
    assert machine == 0x8664, f"{label}: expected AMD64 0x8664, got {machine:#x}"
    assert timestamp == 0, f"{label}: expected TimeDateStamp == 0 (reproducible), got {timestamp:#x}"
    assert chars & 0x0002, f"{label}: missing IMAGE_FILE_EXECUTABLE_IMAGE"
    opt_off = lfanew + 24
    assert opt_off + opt_sz + nsect * 40 <= len(data), f"{label}: optional/section headers OOB"
    magic = struct.unpack_from("<H", data, opt_off)[0]
    assert magic == 0x20B, f"{label}: expected PE32+ 0x20b, got {magic:#x}"
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    sect_align, file_align = struct.unpack_from("<II", data, opt_off + 32)
    size_img, size_hdrs = struct.unpack_from("<II", data, opt_off + 56)
    subsys, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
    assert sect_align == 0x1000 and file_align == 0x200, f"{label}: unexpected align {sect_align:#x}/{file_align:#x}"
    assert size_img % sect_align == 0 and size_hdrs % file_align == 0, f"{label}: unaligned image/headers"
    assert subsys == 3, f"{label}: expected console subsystem 3, got {subsys}"
    assert dll_chars & 0x0100, f"{label}: missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT ({dll_chars:#x})"
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    assert num_dd >= 13 and opt_sz >= 112 + 13 * 8, f"{label}: fewer than 13 data directories ({num_dd})"
    imp_rva, imp_sz = struct.unpack_from("<II", data, opt_off + 112 + 1 * 8)
    iat_dd_rva, iat_dd_sz = struct.unpack_from("<II", data, opt_off + 112 + 12 * 8)
    sects = []
    soff = opt_off + opt_sz
    for i in range(nsect):
        name = data[soff + i * 40:soff + i * 40 + 8].rstrip(b"\0").decode("ascii", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, soff + i * 40 + 8)
        assert va % sect_align == 0 and rsz % file_align == 0, f"{label}: sect {name} unaligned"
        assert rptr == 0 or rptr + rsz <= len(data), f"{label}: sect {name} OOB"
        sects.append((name, vsz, va, rsz, rptr))

    def rva_to_off(rva: int) -> int:
        for _, vsz, va, rsz, rptr in sects:
            if va <= rva < va + max(vsz, rsz):
                return rptr + (rva - va)
        raise AssertionError(f"{label}: RVA {rva:#x} unmapped")

    assert any(va <= entry_rva < va + rsz for _, _, va, rsz, _ in sects), f"{label}: entry RVA unmapped"
    dll_counts: list[tuple[str, int]] = []
    iat_spans: list[tuple[int, int]] = []
    if imp_rva or imp_sz:
        assert imp_rva != 0 and imp_sz >= 20, f"{label}: malformed DataDirectory[1] ({imp_rva:#x}, {imp_sz})"
        off = rva_to_off(imp_rva)
        while True:
            assert off + 20 <= len(data), f"{label}: import descriptor OOB at {off:#x}"
            desc = struct.unpack_from("<IIIII", data, off)
            if all(v == 0 for v in desc):
                break
            ilt_rva, _, _, name_rva, iat_rva = desc
            assert name_rva != 0, f"{label}: import descriptor with null Name RVA"
            assert ilt_rva != 0 and iat_rva != 0, f"{label}: import descriptor missing ILT/IAT"
            assert ilt_rva % 8 == 0 and iat_rva % 8 == 0, (
                f"{label}: unaligned ILT/IAT (ILT={ilt_rva:#x}, IAT={iat_rva:#x})"
            )
            dll = _read_cstr(data, rva_to_off(name_rva), label)
            ilt_ents = _read_thunk_table(data, rva_to_off(ilt_rva), label)
            iat_ents = _read_thunk_table(data, rva_to_off(iat_rva), label)
            assert ilt_ents == iat_ents, f"{label}: {dll} ILT != IAT thunk entries"
            for ent in ilt_ents:
                assert (ent >> 63) == 0, f"{label}: {dll} unexpected ordinal import"
                _read_cstr(data, rva_to_off(ent & 0x7FFF_FFFF) + 2, label)
            dll_counts.append((dll, len(ilt_ents)))
            iat_spans.append((iat_rva, (len(iat_ents) + 1) * 8))
            off += 20
        want_imp_sz = (len(dll_counts) + 1) * 20
        assert imp_sz == want_imp_sz, (
            f"{label}: DataDirectory[1] size {imp_sz} != ({len(dll_counts)} + 1) * 20 = {want_imp_sz}"
        )
        if iat_spans:
            iat_spans.sort()
            cur = iat_spans[0][0]
            total_iat = 0
            for start, sz in iat_spans:
                assert start == cur, f"{label}: non-contiguous IAT (expected {cur:#x}, got {start:#x})"
                cur += sz
                total_iat += sz
            assert iat_dd_rva == iat_spans[0][0] and iat_dd_sz == total_iat, (
                f"{label}: DataDirectory[12] IAT ({iat_dd_rva:#x}, {iat_dd_sz}) != "
                f"({iat_spans[0][0]:#x}, {total_iat})"
            )
    ft = subprocess.check_output(["file", "-b", path], text=True).strip()
    assert "PE32+ executable" in ft and "x86-64" in ft, f"{label}: file='{ft}'"
    insns = check_objdump(path, label)
    imp_desc = ", ".join(f"{d}({c})" for d, c in dll_counts) if dll_counts else "0 imports"
    return (
        f"{label}: OK ({len(data)} B, entry_rva={entry_rva:#x}, ts=0, "
        f"imports=[{imp_desc}], {insns} decoded insns) [{ft}]"
    )


def parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Strict structural & objdump decode validator for ELF64, PE32+, and raw flat binaries."
    )
    ap.add_argument("legacy", nargs="*", metavar="BIN", help="Optional legacy 3 args: <x86_64-elf> <aarch64-elf> <x86_64-pe>")
    ap.add_argument("--elf-x64", action="append", default=[], metavar="FILE", help="Validate x86_64 ELF64 binary (repeatable)")
    ap.add_argument("--elf-a64", action="append", default=[], metavar="FILE", help="Validate aarch64 ELF64 binary (repeatable)")
    ap.add_argument("--pe-x64", action="append", default=[], metavar="FILE", help="Validate x86_64 PE32+ binary (repeatable)")
    ap.add_argument("--raw-a64", action="append", default=[], metavar="FILE", help="Validate raw aarch64 flat binary (repeatable)")
    ap.add_argument("--raw-x64", action="append", default=[], metavar="FILE", help="Validate raw x86_64 flat binary (repeatable)")
    ap.add_argument("--code-end", type=parse_int, default=None, metavar="N", help="Decode raw binaries up to byte offset N (dec or 0x hex)")
    args = ap.parse_args(argv)

    if len(args.legacy) not in (0, 3):
        ap.error("expected 0 or 3 positional args: <x86_64-elf> <aarch64-elf> <x86_64-pe>")
    has_any = bool(args.legacy or args.elf_x64 or args.elf_a64 or args.pe_x64 or args.raw_a64 or args.raw_x64)
    if not has_any:
        ap.error("no binaries specified")

    if len(args.legacy) == 3:
        print(validate_elf64(args.legacy[0], 62, "x86_64-linux"))
        print(validate_elf64(args.legacy[1], 183, "aarch64-linux"))
        print(validate_pe64(args.legacy[2], "x86_64-windows"))
    for p in args.elf_x64:
        print(validate_elf64(p, 62, f"elf-x64:{os.path.basename(p)}"))
    for p in args.elf_a64:
        print(validate_elf64(p, 183, f"elf-a64:{os.path.basename(p)}"))
    for p in args.pe_x64:
        print(validate_pe64(p, f"pe-x64:{os.path.basename(p)}"))
    for p in args.raw_a64:
        print(validate_raw(p, 183, f"raw-a64:{os.path.basename(p)}", args.code_end))
    for p in args.raw_x64:
        print(validate_raw(p, 62, f"raw-x64:{os.path.basename(p)}", args.code_end))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
