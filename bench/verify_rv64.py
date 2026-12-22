"""RV64 ELF verifier and receipt regressions shared by the backend suite."""
import json
import struct
import subprocess
from pathlib import Path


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


def mutate_rv64(probe_exe: Path, raw: bytes, foff: int, fsz: int, td: Path, run_probe):
    words = [struct.unpack_from("<I", raw, foff + i * 4)[0] for i in range(fsz // 4)]
    entry_idx = text_entry_word(raw)

    def with_patch(patches):
        b = bytearray(raw)
        for idx, w in patches:
            struct.pack_into("<I", b, foff + idx * 4, w)
        return bytes(b)

    def valid_merge(name, code):
        assert entry_idx + len(code) <= len(words), (name, entry_idx, len(code), len(words))
        patches = [(entry_idx + i, word) for i, word in enumerate(code)]
        run_probe(probe_exe, "riscv64-linux", with_patch(patches), td, name, None)

    # A conditional branch reaches the same return with t6 unknown on both paths.
    # The stale values are 12 and 0, so the verifier must merge using t6_ok.
    valid_merge("merge_with_invalid_t6",
                [0x00050863, 0x00C10F93, 0x00000F93, 0x0080006F, 0x00000F93, 0x00008067])

    # Save s0 before branching, then restore it on each path. The restores clear
    # the frame-pointer validity flag while leaving stale values 0 and 12.
    valid_merge("merge_with_invalid_s0",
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


def check_fp_rtz(qq, env, td, check_receipt_schema, parse_elf64_text):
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


def check_sync_atomic(qq, env, td, check_receipt_schema, parse_elf64_text, probe_exe, run_probe):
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
