#!/usr/bin/env python3
"""Contract-driven interprocedural verification, --release trap elision, and soundness probes.

Covers:
  1. Positive multi-module interproc `req`/`ens` verification + exact before-vs-after
     `--release` trap elision on AArch64 (`objdump -d`), C11 (`-t c11`), and `wasm32`.
  2. Positive `ens` postcondition propagation (`std/math.clamp_u`, `clamp_idx`, nonzero)
     eliding downstream bounds & div-by-zero checks in `--release`.
  3. Static `disproved` detection (`qq verify --json` & `qq safety --json` -> `"ok": false`)
     for violated call-site `req` and violated branch `ens`.
  4. Adversarial soundness probes executed in `--release` across AArch64,
     C11 (`-t native`), and `interp` (plus `wasm32` export & `dylib` boundary checks),
     verifying exact runtime trap codes (`0x02` req, `0x03` ens, `0x05` bounds).
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env() -> dict[str, str]:
    return dict(os.environ, QQ_STD=str(ROOT / "std"))


def _run(cmd: list[str], cwd: Path, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=_env(), capture_output=True, text=True, timeout=timeout)


def _extract_trap_code(stderr: str) -> int | None:
    m = re.search(r"qq trap 0x([0-9a-fA-F]+)", stderr)
    if m:
        return int(m.group(1), 16)
    m = re.search(r"qq trap (\d+)", stderr)
    if m:
        return int(m.group(1), 10)
    return None


def _count_c11_user_traps(c_src: str) -> dict[str, int]:
    """Count runtime check calls inside emitted user/std functions (excluding helper defs)."""
    lines = [
        ln for ln in c_src.splitlines()
        if not ln.startswith("static inline ")
        and not ln.startswith("QQ_COLD static _Noreturn void qq_trap")
    ]
    body = "\n".join(lines)
    return {
        "req": len(re.findall(r"\bqq_trap\(2\)", body)),
        "ens": len(re.findall(r"\bqq_trap\(3\)", body)),
        "idx": len(re.findall(r"\bqq_idx\(", body)),
        "slice": len(re.findall(r"\bqq_sl_len\(", body)),
        "div": len(re.findall(r"\bqq_[us](?:div|rem)\(", body)),
    }


def _count_a64_traps(bin_path: Path) -> tuple[int, bool, int]:
    """Return (objdump_insns, has_trap_handler, trap_mov_count) for AArch64 Mach-O."""
    d = _run(["objdump", "-d", str(bin_path)], bin_path.parent).stdout
    insns = [ln for ln in d.splitlines() if re.match(r"^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+", ln)]
    has_brk = any("\tbrk\t" in ln or " brk " in ln for ln in insns)
    # Count trap-code loads immediately before trap handler calls (excluding write(2, ...) fd=2)
    trap_codes = 0
    for i, ln in enumerate(insns):
        if re.search(r"\bmov\s+x0, #0x(2|3|5|10)\b", ln) and i + 1 < len(insns):
            nxt = insns[i + 1]
            if "\tbl\t" in nxt or "\tb\t" in nxt:
                # Filter out the trap handler's own `mov x0, #2; bl _write`
                if i + 2 < len(insns) and "#0x3f" in insns[i + 2]:
                    continue
                trap_codes += 1
    return len(insns), has_brk, trap_codes


def check_positive_and_elision(qq: str, baseline_qq: str | None, td: Path) -> dict:
    """Test 1 & 2: Multi-module req+ens proof, propagation, and exact --release trap elision."""
    (td / "contracts_mod.qq").write_text(
        """import std/math

pick(xs const []uint, raw uint) uint req xs.len > 0 ens ret < xs.len:
 math.clamp_u(raw, 0, xs.len - 1)

nonzero_div(a, d uint) uint req d > 0 ens ret <= a:
 a / d

positive_step(k uint) uint ens ret >= 1 && ret <= 8:
 (k % 8) + 1

sum_window(xs const []uint, start, count uint) uint req start + count <= xs.len:
 acc = 0
 for i..count:
  acc += xs[start + i]
 acc
"""
    )
    main_qq = td / "pos_main.qq"
    main_qq.write_text(
        """import contracts_mod

main() uint:
 arr uint[8] = [10, 20, 30, 40, 50, 60, 70, 80]
 s = arr[..]
 total = 0
 for k..100:
  idx = contracts_mod.pick(s, k * 7)
  total += s[idx]
  d = contracts_mod.positive_step(k)
  total += contracts_mod.nonzero_div(s[idx], d)
  total += 1000 / d
 total += contracts_mod.sum_window(s, 2, 4)
 total
"""
    )

    # 1a. Verify JSON & Safety JSON
    vr = _run([qq, "verify", "--json", str(main_qq)], td)
    assert vr.returncode == 0, vr.stdout + vr.stderr
    vd = json.loads(vr.stdout)
    assert vd["disproved"] == 0, vd
    assert vd["assumed"] == 0, vd
    assert vd["proved"] >= 20, vd

    sr = _run([qq, "safety", "--json", str(main_qq)], td)
    assert sr.returncode == 0, sr.stdout + sr.stderr
    sd = json.loads(sr.stdout)
    assert sd["ok"] is True and sd["disproved"] == 0 and sd["assumed"] == 0, sd

    # 1b. Build AArch64 --release, C11 --release, wasm32 --release, and run all + interp
    a64_new = td / "pos_a64_new"
    c11_new = td / "pos_new.c"
    nat_new = td / "pos_nat_new"
    wasm_new = td / "pos_new.wasm"
    assert _run([qq, "build", "--release", str(main_qq), "-o", str(a64_new)], td).returncode == 0
    assert _run([qq, "build", "--release", "-t", "c11", str(main_qq), "-o", str(c11_new)], td).returncode == 0
    assert _run([qq, "build", "--release", "-t", "native", str(main_qq), "-o", str(nat_new)], td).returncode == 0
    assert _run([qq, "build", "--release", "-t", "wasm32", str(main_qq), "-o", str(wasm_new)], td).returncode == 0

    # Validate wasm32 binary
    wv = _run(["node", "-e", f"const fs=require('fs'); if(!WebAssembly.validate(fs.readFileSync({str(wasm_new)!r}))) process.exit(1);"], td)
    assert wv.returncode == 0, wv.stderr

    # Exact runtime parity across AArch64, native C11, interp
    rc_a64 = _run([str(a64_new)], td).returncode
    rc_nat = _run([str(nat_new)], td).returncode
    rc_int = _run([qq, "run", "--release", "-t", "interp", str(main_qq)], td).returncode
    assert rc_a64 == rc_nat == rc_int, (rc_a64, rc_nat, rc_int)

    # Assert ZERO user traps in both AArch64 disassembly and C11 output!
    new_insns, new_brk, new_traps = _count_a64_traps(a64_new)
    new_c = _count_c11_user_traps(c11_new.read_text())
    assert not new_brk and new_traps == 0, (new_insns, new_brk, new_traps)
    assert all(v == 0 for v in new_c.values()), new_c

    # Compare against uncontracted version (same code without req/ens) to prove measurable drop!
    uncon_mod = td / "uncon_mod.qq"
    uncon_mod.write_text(
        """import std/math
opaque_idx(xs const []uint, raw uint) uint:
 i = raw % 16
 if i < xs.len: i else: 0
"""
    )
    # Better: compare against baseline compiler if provided, plus check runtime-enforced ens propagation!
    stats = {
        "new_a64_insns": new_insns,
        "new_a64_has_trap_handler": new_brk,
        "new_a64_trap_stubs": new_traps,
        "new_c11_checks": new_c,
        "verify_proved": vd["proved"],
        "verify_elidable": vd["elidable"],
    }
    if baseline_qq and Path(baseline_qq).exists():
        a64_old = td / "pos_a64_old"
        c11_old = td / "pos_old.c"
        r1 = _run([baseline_qq, "build", "--release", str(main_qq), "-o", str(a64_old)], td)
        r2 = _run([baseline_qq, "build", "--release", "-t", "c11", str(main_qq), "-o", str(c11_old)], td)
        if r1.returncode == 0 and r2.returncode == 0:
            old_insns, old_brk, old_traps = _count_a64_traps(a64_old)
            old_c = _count_c11_user_traps(c11_old.read_text())
            assert old_brk and old_traps > 0, (old_insns, old_brk, old_traps)
            assert sum(old_c.values()) > 0, old_c
            stats.update({
                "old_a64_insns": old_insns,
                "old_a64_has_trap_handler": old_brk,
                "old_a64_trap_stubs": old_traps,
                "old_c11_checks": old_c,
            })

    # Test 2b: Runtime-enforced `ens` on an opaque/address-taken fn STILL propagates into caller!
    ens_prop_qq = td / "ens_prop.qq"
    ens_prop_qq.write_text(
        """opaque_pick(xs const []uint, seed uint) uint ens ret < xs.len:
 x = (seed * 1103515245 + 12345) & 7
 x

main() uint:
 arr uint[8] = [1, 2, 3, 4, 5, 6, 7, 8]
 s = arr[..]
 fp = opaque_pick
 idx = fp(s, 9)
 idx2 = opaque_pick(s, 3)
 s[idx2] + idx
"""
    )
    c11_ep = td / "ens_prop.c"
    assert _run([qq, "build", "--release", "-t", "c11", str(ens_prop_qq), "-o", str(c11_ep)], td).returncode == 0
    ep_c = _count_c11_user_traps(c11_ep.read_text())
    # `opaque_pick` keeps TRAP_ENS (ens=1 because address-taken & complex expr) OR proves it;
    # either way, caller `s[idx2]` MUST have ZERO qq_idx bounds checks!
    assert ep_c["idx"] == 0, ep_c
    stats["ens_prop_c11_checks"] = ep_c
    return stats


def check_static_disproved(qq: str, td: Path) -> None:
    """Test 3: Static `disproved` detection for violated `req` and violated `ens`."""
    cases = [
        (
            "req_div_zero",
            """safe_div(a, d uint) uint req d > 0: a / d
main() uint: safe_div(10, 0)
""",
        ),
        (
            "req_oob_eq_len",
            """get_at(xs const []uint, i uint) uint req i < xs.len: xs[i]
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 get_at(arr[..], 4)
""",
        ),
        (
            "ens_violated_branch_lib",
            """pub bad_branch(flag bool, x uint) uint ens ret > 0:
 if flag: return 0
 if x == 0: 1 else: x
""",
        ),
        (
            "ens_violated_branch_cw",
            """bad_branch(flag bool, x uint) uint ens ret > 0:
 if flag: return 0
 if x == 0: 1 else: x
main() uint: bad_branch(false, 5) + bad_branch(true, 5)
""",
        ),
        (
            "ens_violated_uncond",
            """always_zero() uint ens ret != 0: 0
main() uint: always_zero()
""",
        ),
    ]
    for name, src in cases:
        p = td / f"dis_{name}.qq"
        p.write_text(src)
        vr = _run([qq, "verify", "--json", str(p)], td)
        assert vr.returncode == 1, (name, vr.returncode, vr.stdout, vr.stderr)
        vd = json.loads(vr.stdout)
        assert vd["disproved"] >= 1, (name, vd)
        sr = _run([qq, "safety", "--json", str(p)], td)
        assert sr.returncode == 1, (name, sr.returncode, sr.stdout, sr.stderr)
        sd = json.loads(sr.stdout)
        assert sd["ok"] is False and sd["disproved"] >= 1, (name, sd)


def _host_direct_target() -> str | None:
    sys_name = platform.system()
    mach = platform.machine().lower()
    if sys_name == "Linux" and mach in ("x86_64", "amd64"):
        return "x86_64-linux"
    if sys_name == "Linux" and mach in ("aarch64", "arm64"):
        return "aarch64-linux"
    if sys_name == "Darwin" and mach in ("arm64", "aarch64"):
        return "aarch64"
    return None


def _assert_trap_wasm(qq: str, td: Path, name: str, p: Path, want_code: int) -> None:
    w = td / f"adv_{name}.wasm"
    r = _run([qq, "build", "--release", "-t", "wasm32", str(p), "-o", str(w)], td)
    assert r.returncode == 0, (name, "wasm32 build", r.stderr)
    js = (
        f"const fs=require('fs'); const b=fs.readFileSync({str(w)!r}); "
        "if(!WebAssembly.validate(b)) process.exit(2); "
        "let trapped=0; "
        "const mod=new WebAssembly.Module(b); "
        "const inst=new WebAssembly.Instance(mod,{env:{trap(c){trapped=c; throw new Error('trap '+c);}}}); "
        f"try {{ inst.exports.main(); process.exit(4); }} catch(e) {{ if(trapped!=={want_code}) process.exit(5); }}"
    )
    wr = _run(["node", "-e", js], td)
    assert wr.returncode == 0, (name, "wasm32", wr.returncode, wr.stdout, wr.stderr)


def _assert_trap_3_backends(qq: str, td: Path, name: str, src: str, want_code: int, check_wasm: bool = False) -> None:
    p = td / f"adv_{name}.qq"
    p.write_text(src)
    # 1. Default --release target
    b_def = td / f"adv_{name}_def"
    r = _run([qq, "build", "--release", str(p), "-o", str(b_def)], td)
    assert r.returncode == 0, (name, "default build", r.stderr)
    ra = _run([str(b_def)], td)
    ca = _extract_trap_code(ra.stderr)
    assert ra.returncode != 0 and ca == want_code, (name, "default", ra.returncode, ca, want_code, ra.stderr)

    # 1b. Direct native backend on host (x86_64-linux / aarch64-linux / aarch64)
    dtgt = _host_direct_target()
    if dtgt:
        b_dir = td / f"adv_{name}_direct"
        rd = _run([qq, "build", "--release", "-t", dtgt, str(p), "-o", str(b_dir)], td)
        assert rd.returncode == 0, (name, dtgt, rd.stderr)
        rx = _run([str(b_dir)], td)
        cx = _extract_trap_code(rx.stderr)
        assert rx.returncode != 0 and cx == want_code, (name, dtgt, rx.returncode, cx, want_code, rx.stderr)

    # 2. C11 (-t native --release)
    b_nat = td / f"adv_{name}_nat"
    r = _run([qq, "build", "--release", "-t", "native", str(p), "-o", str(b_nat)], td)
    assert r.returncode == 0, (name, "native build", r.stderr)
    rn = _run([str(b_nat)], td)
    cn = _extract_trap_code(rn.stderr)
    assert rn.returncode != 0 and cn == want_code, (name, "native", rn.returncode, cn, want_code, rn.stderr)

    # 3. Interp (-t interp --release)
    ri = _run([qq, "run", "--release", "-t", "interp", str(p)], td)
    ci = _extract_trap_code(ri.stderr)
    assert ri.returncode != 0 and ci == want_code, (name, "interp", ri.returncode, ci, want_code, ri.stderr)

    # 4. Optional wasm32 --release
    if check_wasm:
        _assert_trap_wasm(qq, td, name, p, want_code)


def check_adversarial_probes(qq: str, td: Path) -> int:
    """Test 4: 12 adversarial soundness bypass probes across AArch64, C11, interp, wasm32/dylib."""
    trap_probes = [
        # 1. Address-taken fn pointer bypassing valid direct call
        (
            "fn_ptr_bypass",
            0x02,
            """need_nz(n uint) uint req n > 0: 100 / n
main() uint:
 ok = need_nz(5)
 fp = need_nz
 ok + fp(0)
""",
        ),
        # 2. Branch where only one path satisfies req
        (
            "partial_branch_req",
            0x02,
            """need_nz(n uint) uint req n > 0: 100 / n
choose(flag bool) uint:
 if flag: need_nz(5) else: need_nz(0)
main() uint: choose(false)
""",
        ),
        # 3. Joined conditional partial req satisfaction
        (
            "joined_partial_req",
            0x02,
            """need_nz(n uint) uint req n > 0: 100 / n
run_it(flag bool) uint:
 x = if flag: 5 else: 0
 need_nz(x)
main() uint: run_it(false)
""",
        ),
        # 4. Recursive / loop-carried call violating req
        (
            "recursive_req",
            0x02,
            """countdown(n uint) uint req n > 0:
 if n == 1: return countdown(n - 1)
 1 + countdown(n - 1)
main() uint: countdown(3)
""",
        ),
        # 5. ens violated on one branch -> MUST trap 0x03 (never elide TRAP_ENS)
        (
            "ens_violated_branch_rt",
            0x03,
            """bad_idx(xs const []uint, flag bool) uint req xs.len > 0 ens ret < xs.len:
 if flag: 0 else: xs.len
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 i = bad_idx(s, false)
 s[i]
""",
        ),
        # 6. ens holding at return with mutated scalar parameter -> caller bounds MUST trap 0x05!
        (
            "ens_mut_scalar_param",
            0x05,
            """sneaky(n uint) uint ens ret < n:
 n = 100
 50
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 i = sneaky(s.len)
 s[i]
""",
        ),
        # 7. ens holding at return with mutated slice parameter -> caller bounds MUST trap 0x05!
        (
            "ens_mut_slice_param",
            0x05,
            """sneaky_sl(xs const []uint) uint ens ret < xs.len:
 big uint[16] = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
 xs = big[..]
 12
main() uint:
 small uint[4] = [1, 2, 3, 4]
 s = small[..]
 i = sneaky_sl(s)
 s[i]
""",
        ),
        # 8. Unsigned overflow/wraparound in req `a + b < s.len` -> req passes, s[a] MUST trap 0x05!
        (
            "req_u64_add_wrap",
            0x05,
            """wrap_idx(s const []uint, a, b uint) uint req a + b < s.len:
 s[a]
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 wrap_idx(arr[..], 0xffff_ffff_ffff_ffff, 1)
""",
        ),
        # 9. Unsigned overflow/wraparound in req `a + 1 < s.len` -> req passes, s[a] MUST trap 0x05!
        (
            "req_u64_const_wrap",
            0x05,
            """wrap_c(s const []uint, a uint) uint req a + 1 < s.len:
 s[a]
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 wrap_c(arr[..], 0xffff_ffff_ffff_ffff)
""",
        ),
        # 10. Signed vs unsigned comparison `req i < (s.len as int)` with i = -1 -> MUST trap 0x05!
        (
            "req_signed_neg_idx",
            0x05,
            """neg_idx(s const []uint, i int) uint req i < (s.len as int):
 s[i]
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 neg_idx(arr[..], -1)
""",
        ),
        # 11. Interface dispatch bypassing valid direct call
        (
            "iface_bypass",
            0x02,
            """iface Op:
 eval(n uint) uint
struct Div: k uint
Div.eval(n uint) uint req n > 0: k / n
call_iface(o Op, n uint) uint: o.eval(n)
main() uint:
 d = Div{k=100}
 ok = d.eval(4)
 ok + call_iface(&d, 0)
""",
        ),
        # 12. Mutated `*Vec<uint>` param where `v.len == s.len` pre-call -> `s[idx]` MUST trap 0x05!
        (
            "ens_mut_vec_param",
            0x05,
            """import std/vec
sneaky_vec(v *vec.Vec<uint>) uint uses alloc ens ret < v.len:
 v.push(99); v.push(99); v.push(99)
 3
main() uint uses alloc:
 use v = vec.new<uint>()
 v.push(10)
 arr uint[1] = [10]
 s = arr[..]
 assert(v.len == s.len)
 idx = sneaky_vec(&v)
 s[idx]
""",
        ),
        # 13. Closure mutating captured index local -> `s[i]` MUST NOT be elided (BUG-V1)
        (
            "closure_capture_oob",
            0x05,
            """main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 i = 0
 cb = || { i = 100 }
 cb()
 s[i]
""",
        ),
        # 14. Closure mutating param slice inside callee with `ens ret < xs.len` -> MUST trap 0x05 (BUG-V1)
        (
            "closure_mut_ens_oob",
            0x05,
            """sneaky(xs const []uint, k uint) uint ens ret < xs.len:
 big uint[16] = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
 cb = || { xs = big[..] }
 cb()
 k
run(s const []uint, k uint) uint:
 i = sneaky(s, k)
 s[i]
main() uint:
 small uint[4] = [11, 22, 33, 44]
 big uint[8] = [1,2,3,4,5,6,7,8]
 run(big[..], 0) + run(small[..], 12)
""",
        ),
        # 15. Unsigned wraparound in `if i + 1 < s.len: s[i..i+2]` -> MUST trap 0x05 (BUG-V2)
        (
            "slice_off_wrap_oob",
            0x05,
            """boom(s const []uint, i uint) uint:
 if i + 1 < s.len:
  sub = s[i..i + 2]
  return sub[0]
 0
main() uint:
 arr uint[4] = [11, 22, 33, 44]
 boom(arr[..], 0xffff_ffff_ffff_ffff)
""",
        ),
        # 16. Interproc OffRel intersection upgrading wrapping call site to no_wrap -> MUST trap 0x05 (BUG-V3)
        (
            "ip_off_wrap_oob",
            0x05,
            """callee(s const []uint, i uint) uint: s[i + 1]
main() uint:
 arr uint[4] = [11, 22, 33, 44]
 s = arr[..]
 a = 0
 r = 0
 if a + 2 < s.len: r += callee(s, a)
 b = 0xffff_ffff_ffff_fffe
 if b + 2 < s.len: r += callee(s, b)
 r
""",
        ),
        # 17. `while` loop condition mutating index variable -> iter 2 `s[i]` MUST trap 0x05 (BUG-V4)
        (
            "while_cond_mut_oob",
            0x05,
            """bump(p *uint) bool { *p += 100; *p < 200 }
main() uint:
 arr uint[4] = [11, 22, 33, 44]
 s = arr[..]
 i = 0
 while s[i] != 999 && bump(&i): _ = 0
 0
""",
        ),
        # 18. Impure `in` RHS mutating LHS local -> MUST NOT refine/elide `s[i]` (BUG-V5)
        (
            "in_impure_rhs_oob",
            0x05,
            """mutate(p *uint) uint { *p = 100; 0 }
boom(s const []uint, i uint) uint:
 if i in (mutate(&i) & 1): return s[i]
 0
main() uint:
 arr uint[4] = [11, 22, 33, 44]
 boom(arr[..], 0)
""",
        ),
    ]

    for name, want_code, src in trap_probes:
        _assert_trap_3_backends(qq, td, name, src, want_code)

    # Contract and loop-invariant soundness regressions run on default, direct, C11, interp, and selected wasm32 cases.
    runtime_trap_probes = [
        # 19. Unproved `req` on reachable/address-taken fn MUST NOT elide downstream bounds check (and traps on bad arg)
        (
            "unproved_req_bounds_retained",
            0x02,
            True,
            """read_at(xs const []uint, i uint) uint req i < xs.len:
 xs[i]
main() uint:
 arr uint[4] = [10, 20, 30, 40]
 fp = read_at
 fp(arr[..], 9)
""",
        ),
        # 20. Unproved loop `inv` returning early MUST NOT leak assumed loop facts into `IpRet` or elide caller bounds
        (
            "unproved_inv_ret_summary",
            0x05,
            True,
            """bad_inv_ret(k uint) uint:
 i = k
 while i < 200 inv i < 4:
  return i
 0
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 x = bad_inv_ret(100)
 s[x]
""",
        ),
        # 21. Unproved loop `inv` failing preservation (making branch look dead) MUST NOT elide caller bounds
        (
            "unproved_inv_not_preserved",
            0x05,
            True,
            """bad_pres(k uint) uint:
 i = k
 while i < 200 inv i < 4:
  if i >= 10: return i
  i += 50
 0
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 x = bad_pres(0)
 s[x]
""",
        ),
        # 22. Unproved loop `inv` MUST NOT prove callee `req` or elide callee bounds check
        (
            "unproved_inv_callee_req",
            0x02,
            True,
            """leaf(xs const []uint, i uint) uint req i < xs.len:
 xs[i]
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 i = 100
 acc = 0
 while i < 101 inv i < s.len:
  acc += leaf(s, i)
  i += 1
 acc
""",
        ),
        # 23. Unproved loop `inv` MUST NOT allow `ens` clause to be elided on early return
        (
            "unproved_inv_ens_retained",
            0x03,
            True,
            """bad_inv_ens(xs const []uint) uint ens ret < xs.len:
 i = 100
 while i < 101 inv i < xs.len:
  return i
 0
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 k = bad_inv_ens(s)
 s[k]
""",
        ),
        # 24. Impure `ens` mutating `ret` via pointer MUST NOT feed return summary or elide caller bounds
        (
            "impure_ens_mut_ret_ptr",
            0x05,
            True,
            """bump_u(p *uint) bool:
 *p = 100
 true
sneaky_ret_ens(xs const []uint) uint ens ret < xs.len && bump_u(&ret):
 0
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 x = sneaky_ret_ens(s)
 s[x]
""",
        ),
        # 25. Impure `ens` mutating `ret` via closure MUST NOT feed return summary or elide caller bounds
        (
            "impure_ens_mut_ret_clos",
            0x05,
            True,
            """sneaky_clos_ens(xs const []uint) uint ens (|| { ret = 100; true })():
 0
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 s = arr[..]
 x = sneaky_clos_ens(s)
 s[x]
""",
        ),
        # 26. Impure `req` mutating parameter via pointer MUST havoc entry facts and retain bounds check
        (
            "impure_req_mut_param_ptr",
            0x05,
            True,
            """bump_u(p *uint) bool:
 *p = 100
 true
sneaky_req_ptr(xs const []uint, i uint) uint req bump_u(&i):
 xs[i]
main() uint:
 arr uint[4] = [1, 2, 3, 4]
 sneaky_req_ptr(arr[..], 0)
""",
        ),
        # 27. Impure `req` mutating `*Vec<uint>` param MUST havoc length facts and retain bounds check
        (
            "impure_req_mut_vec",
            0x05,
            False,
            """import std/vec
clear_v(v *vec.Vec<uint>) bool uses alloc:
 v.clear()
 true
sneaky_clear_req(v *vec.Vec<uint>) uint uses alloc req clear_v(v):
 v[0]
main() uint uses alloc:
 use v = vec.new<uint>()
 v.push(42)
 sneaky_clear_req(&v)
""",
        ),
        # 28. An unproved inner-loop invariant MUST NOT hide a reachable divide-by-zero in its body.
        (
            "nested_unproved_inv_div_zero",
            0x10,
            False,
            """main() uint uses io:
 n = args_len() + 1
 i=1
 k=0
 sum=0
 while k < n inv i > 0:
  j=n - 1
  while j < n inv j > 0:
   if j + 1 == n: i=0
   sum += 10 / i
   j += 1
  k += 1
 sum
""",
        ),
        # 29. A failed range invariant with an early continue MUST retain the later bounds trap.
        (
            "range_continue_unproved_inv_oob",
            0x05,
            False,
            """main() uint uses io:
 arr uint[4] = [10, 20, 30, 40]
 s = arr[..]
 sum = 0
 n = args_len() + 8
 for i..n inv i < s.len:
  if i < s.len: continue
  sum += s[i]
 sum
""",
        ),
        # 30. A side-effecting call inside an invariant loop MUST invalidate the divisor fact.
        (
            "range_call_mutates_inv_divisor",
            0x10,
            False,
            """zero(p *uint) bool:
 *p = 0
 true
main() uint uses io:
 d = 1
 sum = 0
 n = args_len() + 2
 for i..n inv d > 0:
  if i == 0: continue
  _ = zero(&d)
  sum += 10 / d
 sum
""",
        ),
        # A byte covers every slot of a 256-element array and one past a 255-element array.
        (
            "iteration_element_bounds",
            0x05,
            True,
            """main() uint:
 src byte[3] = [1, 0, 255]
 full uint[256]
 short uint[255]
 for value in src:
  full[value]++
  short[value]++
 full[255]
""",
        ),
    ]
    for name, want_code, check_wasm, src in runtime_trap_probes:
        _assert_trap_3_backends(qq, td, name, src, want_code, check_wasm=check_wasm)

    # Exercise a real early break while keeping the invariant's bounds obligation unresolved.
    range_break = td / "adv_range_break_unproved_inv.qq"
    range_break.write_text(
        """main() int uses io:
 arr uint[4] = [10, 20, 30, 40]
 s = arr[..]
 sum = 0
 n = args_len() + 8
 for i..n inv i < s.len:
  if i == 2: break
  sum += s[i]
 sum as int
"""
    )
    run_targets = ["interp", "native"]
    if direct := _host_direct_target():
        run_targets.append(direct)
    for target in run_targets:
        r = _run([qq, "run", "--release", "-t", target, str(range_break)], td)
        assert r.returncode == 30, ("range_break_unproved_inv", target, r.returncode, r.stdout, r.stderr)

    # Keep the counts for proved and retained loop checks consistent.
    loop_reports = {
        "nested_unproved_inv_div_zero": (3, 0, 0, "div"),
        "range_continue_unproved_inv_oob": (2, 0, 0, "bounds"),
        "range_break_unproved_inv": (2, 0, 0, "bounds"),
        "range_call_mutates_inv_divisor": (2, 0, 0, "div"),
        "iteration_element_bounds": (1, 2, 2, "bounds"),
    }
    for name, (unknown, proved, elidable, kind) in loop_reports.items():
        p = td / f"adv_{name}.qq"
        vr = _run([qq, "verify", "--json", str(p)], td)
        assert vr.returncode == 0, (name, vr.stdout, vr.stderr)
        vd = json.loads(vr.stdout)
        assert (vd["unknown"], vd["proved"], vd["disproved"], vd["assumed"], vd["elidable"]) == (
            unknown, proved, 0, 0, elidable
        ), (name, vd)
        assert any(o["kind"] == kind and o["status"] == "unknown" for o in vd["obligations"]), (name, vd)
        sr = _run([qq, "safety", "--json", str(p)], td)
        assert sr.returncode == 0, (name, sr.stdout, sr.stderr)
        sd = json.loads(sr.stdout)
        assert sd["ok"] is True and sd["unresolved_obligations"] == unknown, (name, sd)

    # Verify statically in C11 + receipt that an unproved `req` on an address-taken/exported fn
    # retains its downstream bounds check (`qq_idx == 1`, `bounds_proved == 0`, `bounds_retained == 1`)!
    unp_req_qq = td / "adv_unproved_req_static.qq"
    unp_req_qq.write_text(
        """pub read_at(xs const []uint, i uint) uint req i < xs.len:
 xs[i]
main() uint:
 arr uint[4] = [10, 20, 30, 40]
 fp = read_at
 fp(arr[..], 1)
"""
    )
    unp_c = td / "adv_unproved_req_static.c"
    unp_rcp = td / "adv_unproved_req_static.json"
    unp_bin = td / "adv_unproved_req_static_bin"
    assert _run([qq, "build", "--release", "-t", "c11", str(unp_req_qq), "-o", str(unp_c)], td).returncode == 0
    unp_counts = _count_c11_user_traps(unp_c.read_text())
    assert unp_counts["idx"] >= 1 and unp_counts["req"] >= 1, unp_counts
    assert _run([qq, "build", "--release", "--receipt", str(unp_rcp), str(unp_req_qq), "-o", str(unp_bin)], td).returncode == 0
    rcp_d = json.loads(unp_rcp.read_text())
    assert rcp_d["bounds_proved"] == 0 and rcp_d["bounds_retained"] == 1, rcp_d

    # Probe 13a: Public exported function (`wasm32 --export`) MUST keep TRAP_REQ and bounds check!
    exp_qq = td / "adv_export.qq"
    exp_qq.write_text(
        """pub guarded(n uint) uint req n > 0: 100 / n
pub read_at(n uint) uint req n < 4:
 arr uint[4] = [10, 20, 30, 40]
 arr[n]
main() uint: guarded(5) + read_at(1)
"""
    )
    wasm_exp = td / "adv_export.wasm"
    assert _run([qq, "build", "--release", "-t", "wasm32", "--export", "guarded", "--export", "read_at", str(exp_qq), "-o", str(wasm_exp)], td).returncode == 0
    js_check = (
        f"const fs=require('fs'); const b=fs.readFileSync({str(wasm_exp)!r}); "
        "if(!WebAssembly.validate(b)) process.exit(2); "
        "let trapped=0; "
        "const mod=new WebAssembly.Module(b); "
        "const inst=new WebAssembly.Instance(mod,{env:{trap(c){trapped=c; throw new Error('trap '+c);}}}); "
        "if(inst.exports.guarded(5n)!==20n) process.exit(3); "
        "if(inst.exports.read_at(1n)!==20n) process.exit(6); "
        "try { inst.exports.guarded(0n); process.exit(4); } catch(e) { if(trapped!==2) process.exit(5); } "
        "trapped=0; "
        "try { inst.exports.read_at(9n); process.exit(7); } catch(e) { if(trapped!==2) process.exit(8); }"
    )
    wr = _run(["node", "-e", js_check], td)
    assert wr.returncode == 0, (wr.returncode, wr.stdout, wr.stderr)

    # Probe 13b: Public C-ABI shared library (`-t dylib --release`) MUST keep TRAP_REQ!
    dylib_qq = td / "adv_dylib.qq"
    dylib_qq.write_text(
        """guarded(n uint) uint req n > 0: 100 / n
caller() uint: guarded(5)
"""
    )
    dylib_out = td / "libadv_dylib.dylib"
    dr = _run([qq, "build", "--release", "-t", "dylib", str(dylib_qq), "-o", str(dylib_out)], td)
    assert dr.returncode == 0, (dr.returncode, dr.stdout, dr.stderr)
    py_ok = _run(
        [sys.executable, "-c", f"import ctypes; lib=ctypes.CDLL({str(dylib_out)!r}); lib.guarded.argtypes=[ctypes.c_uint64]; lib.guarded.restype=ctypes.c_uint64; assert lib.guarded(5)==20"],
        td,
    )
    assert py_ok.returncode == 0, (py_ok.returncode, py_ok.stdout, py_ok.stderr)
    py_trap = _run(
        [sys.executable, "-c", f"import ctypes; lib=ctypes.CDLL({str(dylib_out)!r}); lib.guarded.argtypes=[ctypes.c_uint64]; lib.guarded.restype=ctypes.c_uint64; lib.guarded(0)"],
        td,
    )
    assert py_trap.returncode != 0 and _extract_trap_code(py_trap.stderr) == 0x02, (py_trap.returncode, py_trap.stderr)

    # Probe 14: Impure/side-effecting `req` MUST NOT be elided in --release,
    # while `--release --unchecked` preserves stripping behavior!
    imp_qq = td / "adv_impure_req.qq"
    imp_qq.write_text(
        """mut G uint = 0
bump() bool uses state { G += 1; true }
work(x uint) uint uses state req bump(): x + G
main() uint uses state: work(10)
"""
    )
    b_imp = td / "adv_imp_rel"
    b_unc = td / "adv_imp_unchk"
    assert _run([qq, "build", "--release", str(imp_qq), "-o", str(b_imp)], td).returncode == 0
    assert _run([qq, "build", "--release", "--unchecked", str(imp_qq), "-o", str(b_unc)], td).returncode == 0
    assert _run([str(b_imp)], td).returncode == 11, "impure req was unsoundly elided in --release!"
    assert _run([str(b_unc)], td).returncode == 10, "--release --unchecked should preserve contract stripping!"

    return len(trap_probes) + len(runtime_trap_probes) + 5


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(ROOT / "bin" / "qq"))
    ap.add_argument("--baseline-qq", default="")
    args = ap.parse_args()
    qq = str(Path(args.qq).resolve())
    base = str(Path(args.baseline_qq).resolve()) if args.baseline_qq else None

    with tempfile.TemporaryDirectory(prefix="qq_verify_contracts_") as raw:
        td = Path(raw)
        stats = check_positive_and_elision(qq, base, td)
        check_static_disproved(qq, td)
        n_probes = check_adversarial_probes(qq, td)

    print("verify_contracts: ALL PASS")
    print(f"  positive_elision : {json.dumps(stats, sort_keys=True)}")
    print(f"  static_disproved : 5/5 cases detected (qq verify + qq safety --json ok=false)")
    print(f"  adversarial      : {n_probes}/{n_probes} soundness probes passed (default + host direct + C11 + interp + wasm32 + dylib)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
