#!/usr/bin/env python3
"""Adversarial Compiler Frontend, Formatter, and Agent-CLI Crash/Hang Fuzzer (`bench/torture_frontend.py`).

Tests BOTH Stage 0 (`./target/release/qqc`) and Selfhost (`./bin/qq`) with strict
per-process-group timeouts (`start_new_session=True`, `os.killpg`) across 4 suites:
  1. parser_lexer    : deep nesting (200/500/1500), 30k postfix array chains,
                       lexical hazards (invalid UTF-8, NUL, unclosed literals,
                       huge numbers, bad escapes).
  2. sema_mono_const : cyclic structs/enums/aliases/imports, infinite generic
                       instantiation, exponential tuple DAG & reflection unroll
                       blowups, 40k error-alias chains, 60k call-graph stack-limit
                       DFS, const-eval overflow comparison wrong-code, ZST huge
                       arrays, duplicates, privacy.
  3. fmt_audit       : `fmt --canon`, `fmt --pretty`, and `fmt --dense` crash,
                       idempotence, check-preservation, runtime semantic
                       preservation (multi-line raw strings, f-strings with
                       nested quotes/slashes, >64 indent depth), and Stage 0 vs
                       Selfhost parity across std, examples, tests/qq, bench/kernels and
                       synthetic probes (copied to temp dir; NEVER mutates repo!).
  4. agent_cli       : `check --json`, `check --jsonl`, `safety --json`,
                       `cost --json`, `impact --json`, `sigs --json`, `map --json`,
                       `audit --json`, `s`, `m`, `x`, `refs --json`, `find` on
                       valid, broken, empty, malformed UTF-8, `\xff` test-name,
                       deep call-chain, and deep postfix-array inputs.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

if __package__:
    from .torture_output import compiler_env
else:
    from torture_output import compiler_env


@dataclass
class Finding:
    suite: str
    case: str
    compiler: str
    severity: str  # P0_CRASH | P0_HANG | P0_SOUNDNESS | P1_FMT_CORRUPT | P1_WRONG | P2_EDGE
    status: str    # CRASH | HANG | ACCEPTED_INVALID | WRONG_CODE | FMT_NONIDEMP | FMT_CORRUPT | FMT_PARITY | BAD_JSON | FAIL
    detail: str
    elapsed_s: float = 0.0


def run_cmd(
    cmd: Sequence[str],
    timeout_s: float,
    cwd: str,
) -> Tuple[int, bytes, bytes, bool, float]:
    """Run subprocess in its own process group with guaranteed SIGKILL cleanup."""
    t0 = time.monotonic()
    proc = subprocess.Popen(
        list(cmd),
        cwd=cwd,
        env=compiler_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out_b, err_b = proc.communicate(timeout=timeout_s)
        dt = time.monotonic() - t0
        return proc.returncode, out_b, err_b, False, dt
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out_b, err_b = proc.communicate(timeout=2.0)
        except Exception:
            out_b, err_b = b"", b""
        return -9, out_b, err_b, True, time.monotonic() - t0


def dec(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


def detect_crash(rc: int, out_b: bytes, err_b: bytes) -> Optional[str]:
    """Return crash reason if process crashed, panicked, stack-overflowed, or trapped."""
    combined = dec(err_b) + "\n" + dec(out_b)
    if rc < 0:
        return f"killed by signal SIG{-rc}"
    if rc > 128:
        return f"killed by signal SIG{rc - 128} (rc={rc})"
    low = combined.lower()
    for needle in (
        "panicked at",
        "thread '",
        "stack overflow",
        "has overflowed its stack",
        "fatal runtime error",
        "segmentation fault",
        "bus error",
        "illegal instruction",
        "abort trap",
        "qq trap",
        "trapped with code",
        "internal compiler error",
    ):
        if needle in low:
            for line in combined.splitlines():
                if needle in line.lower():
                    return line.strip()[:160]
            return needle
    return None


def first_line(out_b: bytes, err_b: bytes) -> str:
    txt = (dec(err_b) or dec(out_b) or "").strip()
    if not txt:
        return ""
    return txt.splitlines()[0][:140]


# =============================================================================
# Suite 1: Parser & Lexer Crash / Stack-Overflow / Hang Probes
# =============================================================================

def build_parser_lexer_probes() -> List[Tuple[str, bytes, bool]]:
    """Return list of (name, raw_bytes, must_reject)."""
    probes: List[Tuple[str, bytes, bool]] = []

    for depth in (200, 500, 1500):
        probes.append((
            f"deep_parens_{depth}",
            (f"main(): _ = {'(' * depth}1{')' * depth}\n").encode(),
            False,
        ))
        probes.append((
            f"deep_blocks_{depth}",
            (f"main(): {'{ ' * depth}1{' }' * depth}\n").encode(),
            False,
        ))
        probes.append((
            f"deep_generics_{depth}",
            (f"struct Box<T>: x *T\nf(a {'Box<' * depth}uint{'>' * depth}): _ = a\nmain(): _ = 0\n").encode(),
            False,
        ))
        probes.append((
            f"deep_ptrs_{depth}",
            (f"f(a {'*' * depth}uint): _ = a\nmain(): _ = 0\n").encode(),
            False,
        ))
        probes.append((
            f"deep_opts_{depth}",
            (f"f(a {'?' * depth}uint): _ = a\nmain(): _ = 0\n").encode(),
            False,
        ))
        probes.append((
            f"deep_binop_{depth}",
            (f"main(): _ = {'1+' * depth}1\n").encode(),
            False,
        ))
        probes.append((
            f"deep_if_{depth}",
            (f"main(): _ = {'if true: ' * depth}1{' else: 0' * depth}\n").encode(),
            False,
        ))
        probes.append((
            f"deep_match_{depth}",
            (f"main(): _ = {'match 0 { 0: ' * depth}1{' _: 0 }' * depth}\n").encode(),
            False,
        ))
        probes.append((
            f"deep_arr_{depth}",
            (f"main(): _ = {'[' * depth}1{']' * depth}\n").encode(),
            False,
        ))

    # Unbounded postfix array type chain (30k `[1]`s -> crashes unguarded selfhost walks)
    probes.append((
        "deep_postfix_arr_30k",
        ("f(x u8" + "[1]" * 30000 + "):\n _ = x\nmain() uint: 0\n").encode(),
        False,
    ))

    # Indented nesting (200 and 500 levels)
    for depth in (200, 500):
        lines = ["main():"]
        for i in range(1, depth + 1):
            lines.append((" " * i) + "if true:")
        lines.append((" " * (depth + 1)) + "_ = 1")
        probes.append((f"deep_indent_{depth}", ("\n".join(lines) + "\n").encode(), False))

    # Nested f-strings (2, 10, 50, 120)
    for depth in (2, 10, 50, 120):
        s = "1"
        for _ in range(depth):
            s = f'f"{{{s}}}"'
        probes.append((f"nested_fstr_{depth}", f"main() uses alloc: _ = {s}\n".encode(), False))

    # Lexical hazards
    probes.extend([
        ("lex_invalid_utf8_raw", b"\x80\xff\xfe\xc0\xaf\xed\xa0\x80\n", True),
        ("lex_invalid_utf8_in_str", b'main() uses io: puts("\x80\xff\xfe")\n', False),
        ("lex_embedded_nul_code", b"main():\n \x00\n", True),
        ("lex_embedded_nul_str", b'main(): _ = "a\x00b"\n', False),
        ("lex_all_nuls_128", b"\x00" * 128, True),
        ("lex_unclosed_str", b'main(): _ = "hello\n', True),
        ("lex_unclosed_char", b"main(): _ = 'a\n", True),
        ("lex_unclosed_fstr", b'main() uses alloc: _ = f"hi {1 +\n', True),
        ("lex_1000digit_int", f"main(): _ = {'9' * 1000}\n".encode(), True),
        ("lex_500hex_int", f"main(): _ = 0x{'f' * 500}\n".encode(), True),
        ("lex_huge_float_exp", b"main(): _ = 1e99999999\n", False),
        ("lex_tiny_float_exp", b"main(): _ = 1e-99999999\n", False),
        ("lex_1000digit_float", f"main(): _ = 1.{'0' * 1000}1e999999\n".encode(), False),
        ("lex_bad_esc_hex", b'main(): _ = "\\xZZ"\n', True),
        ("lex_bad_esc_q", b'main(): _ = "\\q"\n', True),
        ("lex_bad_esc_eof", b'main(): _ = "\\', True),
        ("lex_empty_file", b"", False),
        ("lex_whitespace_only", b"   \n\t\n  \n", False),
        ("lex_crlf_file", b"main():\r\n _ = 1\r\n", False),
        ("lex_bare_cr_file", b"main():\r _ = 1\r", False),
        ("lex_trailing_backslash_eof", b"main(): _ = 1 \\", True),
        ("lex_huge_ident_10k", f"{'a' * 10000}() uint: 1\nmain(): _ = 0\n".encode(), False),
        ("lex_bom_prefix", b"\xef\xbb\xbfmain(): _ = 1\n", False),
        ("lex_5000_semis", b"main(): " + b";" * 5000 + b"\n", False),
    ])
    return probes


def run_parser_lexer_suite(
    compilers: List[Tuple[str, str]],
    workdir: Path,
    timeout_s: float,
    repo_root: str,
) -> Tuple[int, List[Finding]]:
    findings: List[Finding] = []
    probes = build_parser_lexer_probes()
    pdir = workdir / "parser_lexer"
    pdir.mkdir(parents=True, exist_ok=True)
    runs = 0

    for name, raw, must_reject in probes:
        fpath = pdir / f"{name}.qq"
        fpath.write_bytes(raw)
        for cname, cbin in compilers:
            runs += 1
            rc, out, err, to, dt = run_cmd([cbin, "check", str(fpath)], timeout_s, repo_root)
            if to:
                findings.append(Finding("parser_lexer", name, cname, "P0_HANG", "HANG", f"check timed out after {dt:.2f}s", dt))
                continue
            crash = detect_crash(rc, out, err)
            if crash:
                findings.append(Finding("parser_lexer", name, cname, "P0_CRASH", "CRASH", crash, dt))
                continue
            if must_reject and rc == 0:
                findings.append(Finding("parser_lexer", name, cname, "P1_WRONG", "ACCEPTED_INVALID", "silently accepted malformed lexical input", dt))
    return runs, findings


# =============================================================================
# Suite 2: Sema / Type-Checker / Monomorphizer / Const-Eval / Module Resolver
# =============================================================================

@dataclass
class SemaProbe:
    name: str
    entry: Path
    must_reject: bool = True
    extra_check_args: Tuple[str, ...] = ()
    severity_on_accept: str = "P1_WRONG"


def build_sema_probes(sdir: Path) -> List[SemaProbe]:
    """Create adversarial single- and multi-file semantic probe programs."""
    probes: List[SemaProbe] = []

    single_files: List[Tuple[str, str, bool, str]] = [
        ("cyclic_struct_self", "struct A:\n a A\nmain(): _ = A{}\n", True, "P0_SOUNDNESS"),
        ("cyclic_struct_mutual", "struct A:\n b B\nstruct B:\n a A\nmain(): _ = A{}\n", True, "P0_SOUNDNESS"),
        ("cyclic_struct_arr3", "struct A:\n b B[2]\nstruct B:\n c C\nstruct C:\n a A\nmain(): _ = A{}\n", True, "P0_SOUNDNESS"),
        ("cyclic_generic_struct", "struct G<T>:\n x G<T>\nmain(): _ = G<uint>{}\n", True, "P0_SOUNDNESS"),
        ("cyclic_generic_expand", "struct H<T>:\n x H<H<T>>\nmain(): _ = H<uint>{}\n", True, "P0_SOUNDNESS"),
        ("cyclic_enum_self", "enum E:\n A(E)\n B\nmain(): _ = E.B\n", True, "P0_SOUNDNESS"),
        ("cyclic_enum_struct", "struct S:\n e E\nenum E:\n A(S)\n B\nmain(): _ = E.B\n", True, "P0_SOUNDNESS"),
        ("cyclic_err_alias_intra", "type A = B\ntype B = A\nmain() uint: 0\n", True, "P0_SOUNDNESS"),
        ("inf_generic_direct", "struct Box<T>: x T\nf<T>(n uint) uint: if n == 0: 0 else: f<Box<T>>(n - 1)\nmain(): _ = f<uint>(1)\n", True, "P0_SOUNDNESS"),
        ("inf_generic_mutual", "struct W<T>: v T\nf<T>(n uint) uint: if n == 0: 0 else: g<W<T>>(n - 1)\ng<T>(n uint) uint: f<W<T>>(n)\nmain(): _ = f<uint>(1)\n", True, "P0_SOUNDNESS"),
        ("exp_tuple_dag_mono", "f<T>(x T) uint: f<(T, T)>((x, x))\nmain() uint: f<uint>(1)\n", True, "P0_SOUNDNESS"),
        ("exp_tuple_dag_name", "f<T>(x T, n uint) str:\n if n == 0: return T.name\n f<(T, T)>((x, x), n - 1)\nmain() uint:\n s = f<uint>(1, 28)\n s.len\n", False, "P1_WRONG"),
        ("const_div_zero", "const X = 1 / 0\nmain(): _ = X\n", True, "P0_SOUNDNESS"),
        ("const_mod_zero", "const Y = 1 % 0\nmain(): _ = Y\n", True, "P0_SOUNDNESS"),
        ("const_imin_div_neg1_typed", "const OV int = (-9223372036854775807 - 1) / -1\nmain(): _ = OV\n", True, "P0_SOUNDNESS"),
        ("const_imin_mod_neg1", "const OV int = (-9223372036854775807 - 1) % -1\nmain(): _ = OV\n", False, "P1_WRONG"),
        ("const_shift_masked", "const SH uint = 1 << 64\nmain(): _ = SH\n", False, "P1_WRONG"),
        ("const_cycle_self", "const Z = Z + 1\nmain(): _ = Z\n", True, "P0_SOUNDNESS"),
        ("const_cycle_mutual", "const A = B + 1\nconst B = A + 1\nmain(): _ = A\n", True, "P0_SOUNDNESS"),
        ("arr_size_1shl62", "main():\n a byte[1 << 62]\n _ = a.len\n", True, "P0_SOUNDNESS"),
        ("arr_size_u64max", "main():\n a byte[0xFFFFFFFFFFFFFFFF]\n _ = a.len\n", True, "P0_SOUNDNESS"),
        ("arr_size_neg1", "main():\n a byte[-1]\n _ = a.len\n", True, "P0_SOUNDNESS"),
        ("zst_huge_array", "struct Z:\nmain() uint:\n a Z[18446744073709551615]\n a.len\n", True, "P0_SOUNDNESS"),
        ("tuple_1_2gib", "main() uint:\n x (byte[600000000], byte[600000000])\n 0\n", True, "P0_SOUNDNESS"),
        ("struct_huge_u64_arr", "struct Huge: a uint[1 << 60]\nmain(): _ = Huge.size\n", True, "P0_SOUNDNESS"),
        ("struct_layout_ovf", "struct Huge2:\n a byte[0x7fffffff_ffffffff]\n b byte[0x7fffffff_ffffffff]\nmain(): _ = Huge2.size\n", True, "P0_SOUNDNESS"),
        ("reflect_int_fields", "main(): _ = int.fields\n", True, "P1_WRONG"),
        ("reflect_nosuch_size", "main(): _ = NoSuch.size\n", True, "P1_WRONG"),
        ("reflect_for_int_fields", "main():\n for f in int.fields: _ = f.name\n", False, "P2_EDGE"),
        ("reflect_expr_size", "main(): _ = (1 + 2).size\n", False, "P2_EDGE"),
        ("dup_struct", "struct A: x uint\nstruct A: y uint\nmain(): _ = 0\n", True, "P0_SOUNDNESS"),
        ("dup_fn", "f() uint: 1\nf() uint: 2\nmain(): _ = f()\n", True, "P0_SOUNDNESS"),
        ("dup_field", "struct A: x uint, x uint\nmain(): _ = A{}\n", True, "P1_WRONG"),
        ("dup_variant", "enum E: A, A\nmain(): _ = E.A\n", True, "P1_WRONG"),
        ("dup_param", "f(x uint, x uint) uint: x\nmain(): _ = f(1, 2)\n", True, "P1_WRONG"),
        ("recursive_const_arr", "const N = N\nmain(): a byte[N]; _ = a.len\n", True, "P0_SOUNDNESS"),
    ]

    for name, src, must_rej, sev in single_files:
        p = sdir / f"{name}.qq"
        p.write_text(src)
        probes.append(SemaProbe(name, p, must_rej, (), sev))

    # 25 nested compile-time reflection loops on 2-field struct -> 2^25 AST blowup
    ref_lines = ["struct S: a uint, b uint", "main() uint:", " x = 0"]
    for i in range(25):
        ref_lines.append(" " * (i + 1) + f"for f{i} in S.fields:")
    ref_lines.append(" " * 26 + "x += 1")
    ref_lines.append(" x")
    p_ref = sdir / "reflect_nested_25.qq"
    p_ref.write_text("\n".join(ref_lines) + "\n")
    probes.append(SemaProbe("reflect_nested_25", p_ref, False, (), "P0_HANG"))

    # 40k chained error aliases -> Stage 0 dfs_err_alias stack overflow
    ea_lines = [f"type E{i} = E{i+1}" for i in range(40000)]
    ea_lines.append("type E40000 = E40000")
    ea_lines.append("main() uint: 0")
    p_ea = sdir / "err_alias_chain_40k.qq"
    p_ea.write_text("\n".join(ea_lines) + "\n")
    probes.append(SemaProbe("err_alias_chain_40k", p_ea, False, (), "P0_CRASH"))

    # 60k non-cyclic call chain with `--stack-limit` -> unbounded call-graph DFS stack overflow
    cc_lines = [f"f{i}() uint: f{i+1}()" for i in range(60000)]
    cc_lines.append("f60000() uint: 0")
    cc_lines.append("main() uint: f0()")
    p_cc = sdir / "call_chain_60k.qq"
    p_cc.write_text("\n".join(cc_lines) + "\n")
    probes.append(SemaProbe("call_chain_60k_stack_limit", p_cc, True, ("--stack-limit", "4096"), "P1_WRONG"))

    # Cross-module cyclic error aliases (a.qq <-> b.qq)
    xe = sdir / "xerr"; xe.mkdir(parents=True, exist_ok=True)
    (xe / "a.qq").write_text("import b.*\ntype A = B\nmain() uint: 0\n")
    (xe / "b.qq").write_text("import a.*\ntype B = A\n")
    probes.append(SemaProbe("cyclic_err_alias_xmod", xe / "a.qq", True, (), "P0_SOUNDNESS"))

    # Cyclic imports (supported by qq; test for zero crash/hang!)
    c1 = sdir / "cyc1"; c1.mkdir(parents=True, exist_ok=True)
    (c1 / "self_imp.qq").write_text("import self_imp\nmain(): _ = 0\n")
    probes.append(SemaProbe("cyclic_import_self", c1 / "self_imp.qq", False))

    c2 = sdir / "cyc2"; c2.mkdir(parents=True, exist_ok=True)
    (c2 / "a.qq").write_text("import b\nfa() uint: b.fb()\nmain(): _ = fa()\n")
    (c2 / "b.qq").write_text("import a\nfb() uint: a.fa()\n")
    probes.append(SemaProbe("cyclic_import_2way", c2 / "a.qq", False))

    c3 = sdir / "cyc3"; c3.mkdir(parents=True, exist_ok=True)
    (c3 / "a.qq").write_text("import b\nfa() uint: b.fb()\nmain(): _ = fa()\n")
    (c3 / "b.qq").write_text("import c\nfb() uint: c.fc()\n")
    (c3 / "c.qq").write_text("import a\nfc() uint: a.fa()\n")
    probes.append(SemaProbe("cyclic_import_3way", c3 / "a.qq", False))

    # Cross-module private helper & private struct access
    pm = sdir / "priv"; pm.mkdir(parents=True, exist_ok=True)
    (pm / "secret.qq").write_text("struct _Hidden: x uint\n_helper() uint: 42\npub_fn() uint: _helper()\n")
    (pm / "call_priv_fn.qq").write_text("import secret\nmain(): _ = secret._helper()\n")
    (pm / "use_priv_struct.qq").write_text("import secret\nmain(): _ = secret._Hidden{x=1}\n")
    probes.append(SemaProbe("privacy_call_private_fn", pm / "call_priv_fn.qq", True, (), "P0_SOUNDNESS"))
    probes.append(SemaProbe("privacy_use_private_struct", pm / "use_priv_struct.qq", True, (), "P0_SOUNDNESS"))

    return probes


def run_sema_suite(
    compilers: List[Tuple[str, str]],
    workdir: Path,
    timeout_s: float,
    repo_root: str,
) -> Tuple[int, List[Finding]]:
    findings: List[Finding] = []
    sdir = workdir / "sema"
    sdir.mkdir(parents=True, exist_ok=True)
    probes = build_sema_probes(sdir)
    runs = 0

    for pr in probes:
        for cname, cbin in compilers:
            runs += 1
            cmd = [cbin, "check", *pr.extra_check_args, str(pr.entry)]
            rc, out, err, to, dt = run_cmd(cmd, timeout_s, repo_root)
            if to:
                findings.append(Finding("sema_mono_const", pr.name, cname, "P0_HANG", "HANG", f"check timed out after {dt:.2f}s", dt))
                continue
            crash = detect_crash(rc, out, err)
            if crash:
                findings.append(Finding("sema_mono_const", pr.name, cname, "P0_CRASH", "CRASH", crash, dt))
                continue
            if pr.must_reject and rc == 0:
                findings.append(Finding(
                    "sema_mono_const", pr.name, cname, pr.severity_on_accept,
                    "ACCEPTED_INVALID", "compiler silently accepted invalid code (rc=0)", dt,
                ))

    # Build+run const-eval overflow comparison wrong-code probe:
    # `(18446744073709551615 + 1) < 1` MUST NOT evaluate to `true`!
    p_ovf = sdir / "const_ovf_cmp.qq"
    p_ovf.write_text("const B = (18446744073709551615 + 1) < 1\nmain() uint: if B: 42 else: 0\n")
    for cname, cbin in compilers:
        runs += 1
        out_bin = sdir / f"const_ovf_cmp_{cname}.bin"
        rc, out, err, to, dt = run_cmd([cbin, "build", str(p_ovf), "-o", str(out_bin)], max(timeout_s, 10.0), repo_root)
        if to:
            findings.append(Finding("sema_mono_const", "const_ovf_cmp", cname, "P0_HANG", "HANG", f"build timed out after {dt:.2f}s", dt))
            continue
        crash = detect_crash(rc, out, err)
        if crash:
            findings.append(Finding("sema_mono_const", "const_ovf_cmp", cname, "P0_CRASH", "CRASH", crash, dt))
            continue
        if rc == 0:
            rrc, rout, rerr, rto, rdt = run_cmd([str(out_bin)], timeout_s, repo_root)
            if not rto and rrc == 42:
                findings.append(Finding(
                    "sema_mono_const", "const_ovf_cmp", cname, "P1_WRONG", "WRONG_CODE",
                    "const `(u64::MAX + 1) < 1` evaluated to `true` (rc=42; ExactInt cmp ignores ovf flag)", rdt,
                ))

    return runs, findings


# =============================================================================
# Suite 3: Formatter (`--canon`, `--pretty`, `--dense`) Idempotence & Semantic Audit
# =============================================================================

SYNTHETIC_FMT_PROBES: Dict[str, str] = {
    "syn_fstr_escapes.qq": '''import std/str
main() uses alloc io:
 x = 42
 s = f"val={x} hex={x:x} braces={{ok}} quote=\\"hi\\""
 puts(s.as_str())
''',
    "syn_closures_contracts.qq": '''add_pos(a, b uint) uint req a > 0 ens r: r >= a:
 a + b

apply(x uint, f fn(uint) uint) uint: f(x)

main():
 v = apply(add_pos(3, 4), |n| n * 2 + 1)
 assert(v == 15)
''',
    "syn_match_catch_defer.qq": '''enum Msg: Ping(uint), Pong(uint, uint), Quit

risky(x uint) uint!bad|zero:
 if x == 0: fail zero
 if x > 10: fail bad
 x * 2

main() uses io:
 defer puts("done")
 m = Msg.Pong(3, 4)
 v = match m:
  Msg.Ping(a): a
  Msg.Pong(a, b): a + b
  Msg.Quit: 0
 r = risky(v) catch { zero: 1 bad: 2 }
 assert(r == 14)
''',
    "syn_comments_dense.qq": '''// leading file comment
struct Pt:
 x, y int // inline field comment

// fn doc comment
sum(p Pt) int:
 // inside body
 a = p.x + p.y // trailing comment
 a

main():
 _ = sum(Pt{x=1 y=2})
''',
}

# Semantic-preservation probes: build + run BEFORE vs AFTER `fmt` MUST match exit code!
SEMANTIC_FMT_PROBES: Dict[str, str] = {
    "sem_multiline_shorthand.qq": (
        "struct Pair: x, y uint\n"
        "main() uint:\n"
        " x = 2; y = 7\n"
        " p = Pair{\n  =x =y\n }\n"
        " q = (Pair{\n  x\n  = y\n })\n"
        " p.x * 10 + p.y + q.x\n"
    ),
    "sem_trust_catch_indent.qq": (
        "main() int uses alloc:\n"
        " if false:\n"
        "  trust arena {1\n"
        "} catch 2\n"
        "  return 5\n"
        " 3\n"
    ),
    "sem_checked_index_indent.qq": (
        "bump(p *int, ok bool):\n"
        "    if ok:\n"
        "        a int[1] = [5]\n"
        "        *p = a?[\n"
        "  0] ?? 7\n"
        "    *p += 1\n"
        "main() int { n int = 3; bump(&n, false); n }\n"
    ),
    "sem_multiline_interpolation.qq": (
        "echo(n int) int: n\n"
        "main() int uses alloc:\n"
        "  if false:\n"
        '    use b = f"{echo(1 // f"{"\n)}"\n'
        "    return 5\n"
        "  3\n"
    ),
    "sem_multiline_raw_str.qq": (
        'main() uint:\n'
        ' s = r"a\n'
        '  x = 1 // keep\n'
        '\n'
        'b"\n'
        ' s.len\n'
    ),
    "sem_fstr_nested_quotes.qq": (
        'foo(s str) str: s\n'
        'main() uint uses alloc:\n'
        ' s = f"{foo("http://x")}"\n'
        ' if s.as_str() == "http://x": return 0\n'
        ' 1\n'
    ),
    "sem_indent_depth_66.qq": (
        "main() uint:\n x = 0\n"
        + "".join(" " * (i + 1) + "if true:\n" for i in range(66))
        + " " * 67 + "x = 1\n"
        + " if x == 1: return 0\n 1\n"
    ),
}


def run_fmt_suite(
    compilers: List[Tuple[str, str]],
    workdir: Path,
    timeout_s: float,
    repo_root: str,
) -> Tuple[int, List[Finding]]:
    findings: List[Finding] = []
    fdir = workdir / "fmt_test"
    fdir.mkdir(parents=True, exist_ok=True)
    runs = 0

    root = Path(repo_root)
    targets: List[Tuple[str, Path]] = []
    for sub in ("std", "examples", "tests/qq", "bench/kernels"):
        for src in sorted((root / sub).glob("*.qq")):
            label = f"{sub}/{src.name}"
            dst = fdir / label.replace("/", "__")
            shutil.copy2(src, dst)
            targets.append((label, dst))
    for sname, scode in SYNTHETIC_FMT_PROBES.items():
        dst = fdir / sname
        dst.write_text(scode)
        targets.append((f"synthetic/{sname}", dst))

    selfhost_bin = dict(compilers).get("selfhost", compilers[0][1])
    orig_check_ok: Dict[str, bool] = {}
    for label, path in targets:
        rc, _o, _e, to, _dt = run_cmd([selfhost_bin, "check", str(path)], timeout_s, repo_root)
        orig_check_ok[label] = (not to and rc == 0)

    fmt_modes = (("canon", ["--canon"]), ("pretty", ["--pretty"]), ("dense", ["--dense"]))
    fmt_outputs: Dict[Tuple[str, str], Dict[str, str]] = {}

    for label, path in targets:
        for mode, extra in fmt_modes:
            fmt_outputs[(label, mode)] = {}
            for cname, cbin in compilers:
                runs += 1
                rc1, out1_b, err1_b, to1, dt1 = run_cmd([cbin, "fmt"] + extra + [str(path)], timeout_s, repo_root)
                if to1:
                    findings.append(Finding("fmt_audit", f"{label}[{mode}]", cname, "P0_HANG", "HANG", f"fmt timed out after {dt1:.2f}s", dt1))
                    continue
                crash1 = detect_crash(rc1, out1_b, err1_b)
                if crash1:
                    findings.append(Finding("fmt_audit", f"{label}[{mode}]", cname, "P0_CRASH", "CRASH", crash1, dt1))
                    continue
                if rc1 != 0:
                    findings.append(Finding("fmt_audit", f"{label}[{mode}]", cname, "P1_FMT_CORRUPT", "FAIL", f"fmt failed rc={rc1}: {first_line(out1_b, err1_b)}", dt1))
                    continue

                out1 = dec(out1_b)
                fmt_outputs[(label, mode)][cname] = out1

                p1 = fdir / f"p1_{cname}_{mode}_{path.name}"
                p1.write_text(out1)

                # (b) Idempotence: fmt(fmt(src)) == fmt(src)
                runs += 1
                rc2, out2_b, err2_b, to2, dt2 = run_cmd([cbin, "fmt"] + extra + [str(p1)], timeout_s, repo_root)
                if to2:
                    findings.append(Finding("fmt_audit", f"{label}[{mode}]:idemp", cname, "P0_HANG", "HANG", f"fmt pass 2 timed out after {dt2:.2f}s", dt2))
                else:
                    crash2 = detect_crash(rc2, out2_b, err2_b)
                    out2 = dec(out2_b)
                    if crash2:
                        findings.append(Finding("fmt_audit", f"{label}[{mode}]:idemp", cname, "P0_CRASH", "CRASH", crash2, dt2))
                    elif rc2 != 0:
                        findings.append(Finding("fmt_audit", f"{label}[{mode}]:idemp", cname, "P1_FMT_CORRUPT", "FMT_CORRUPT", f"fmt pass 2 failed rc={rc2}: {first_line(out2_b, err2_b)}", dt2))
                    elif out2 != out1:
                        l1, l2 = out1.splitlines(), out2.splitlines()
                        diff_ln = next((idx for idx, (a, b) in enumerate(zip(l1, l2), 1) if a != b), min(len(l1), len(l2)) + 1)
                        a_s = l1[diff_ln - 1][:55] if diff_ln <= len(l1) else "<EOF>"
                        b_s = l2[diff_ln - 1][:55] if diff_ln <= len(l2) else "<EOF>"
                        findings.append(Finding(
                            "fmt_audit", f"{label}[{mode}]:idemp", cname,
                            "P1_FMT_CORRUPT", "FMT_NONIDEMP",
                            f"line {diff_ln}: pass1={a_s!r} != pass2={b_s!r}", dt2,
                        ))

                # (c) Check preservation
                if orig_check_ok[label]:
                    runs += 1
                    rcc, outc_b, errc_b, toc, dtc = run_cmd([cbin, "check", str(p1)], timeout_s, repo_root)
                    if toc:
                        findings.append(Finding("fmt_audit", f"{label}[{mode}]:check", cname, "P0_HANG", "HANG", f"check after fmt timed out after {dtc:.2f}s", dtc))
                    else:
                        crashc = detect_crash(rcc, outc_b, errc_b)
                        if crashc:
                            findings.append(Finding("fmt_audit", f"{label}[{mode}]:check", cname, "P0_CRASH", "CRASH", crashc, dtc))
                        elif rcc != 0:
                            findings.append(Finding(
                                "fmt_audit", f"{label}[{mode}]:check", cname,
                                "P1_FMT_CORRUPT", "FMT_CORRUPT",
                                f"formatted code broke `check` (rc={rcc}): {first_line(outc_b, errc_b)}", dtc,
                            ))

            # (d) Stage 0 vs Selfhost fmt parity
            outs = fmt_outputs[(label, mode)]
            if "stage0" in outs and "selfhost" in outs and outs["stage0"] != outs["selfhost"]:
                l0, l1 = outs["stage0"].splitlines(), outs["selfhost"].splitlines()
                diff_ln = next((idx for idx, (a, b) in enumerate(zip(l0, l1), 1) if a != b), min(len(l0), len(l1)) + 1)
                a_s = l0[diff_ln - 1][:50] if diff_ln <= len(l0) else "<EOF>"
                b_s = l1[diff_ln - 1][:50] if diff_ln <= len(l1) else "<EOF>"
                findings.append(Finding(
                    "fmt_audit", f"{label}[{mode}]:parity", "stage0 vs selfhost",
                    "P2_EDGE", "FMT_PARITY",
                    f"line {diff_ln}: stage0={a_s!r} != selfhost={b_s!r}", 0.0,
                ))

    # (e) Runtime semantic-preservation probes (compare runtime behavior before vs after fmt!)
    for sname, scode in SEMANTIC_FMT_PROBES.items():
        orig_p = fdir / sname
        orig_p.write_text(scode)
        orig_bin = fdir / f"{sname}.orig.bin"
        rc0, _, _, to0, _ = run_cmd([selfhost_bin, "build", str(orig_p), "-o", str(orig_bin)], max(timeout_s, 10.0), repo_root)
        if to0 or rc0 != 0:
            continue
        run0_rc, _, _, run0_to, _ = run_cmd([str(orig_bin)], timeout_s, repo_root)
        if run0_to:
            continue

        for mode, extra in fmt_modes:
            runs += 1
            rcf, outf_b, errf_b, tof, dtf = run_cmd([selfhost_bin, "fmt"] + extra + [str(orig_p)], timeout_s, repo_root)
            if tof:
                findings.append(Finding("fmt_audit", f"semantic/{sname}[{mode}]", "selfhost", "P0_HANG", "HANG", f"fmt timed out after {dtf:.2f}s", dtf))
                continue
            crashf = detect_crash(rcf, outf_b, errf_b)
            if crashf:
                findings.append(Finding("fmt_audit", f"semantic/{sname}[{mode}]", "selfhost", "P0_CRASH", "CRASH", crashf, dtf))
                continue
            p_fmt = fdir / f"{sname}.{mode}.qq"
            p_fmt.write_bytes(outf_b)
            b_fmt = fdir / f"{sname}.{mode}.bin"
            rcb, outb_b, errb_b, tob, dtb = run_cmd([selfhost_bin, "build", str(p_fmt), "-o", str(b_fmt)], max(timeout_s, 10.0), repo_root)
            if tob or rcb != 0:
                findings.append(Finding(
                    "fmt_audit", f"semantic/{sname}[{mode}]", "selfhost",
                    "P1_FMT_CORRUPT", "FMT_CORRUPT",
                    f"fmt broke compilation (rc={rcb}): {first_line(outb_b, errb_b)}", dtb,
                ))
                continue
            run1_rc, _, _, run1_to, rdt = run_cmd([str(b_fmt)], timeout_s, repo_root)
            if run1_to or run1_rc != run0_rc:
                findings.append(Finding(
                    "fmt_audit", f"semantic/{sname}[{mode}]", "selfhost",
                    "P1_FMT_CORRUPT", "FMT_CORRUPT",
                    f"fmt silently mutated program behavior (orig rc={run0_rc} -> formatted rc={run1_rc})", rdt,
                ))

    return runs, findings


# =============================================================================
# Suite 4: Agent-CLI Subcommand Fuzzing
# =============================================================================

def run_agent_cli_suite(
    compilers: List[Tuple[str, str]],
    workdir: Path,
    timeout_s: float,
    repo_root: str,
) -> Tuple[int, List[Finding]]:
    findings: List[Finding] = []
    cdir = workdir / "cli_fuzz"
    cdir.mkdir(parents=True, exist_ok=True)
    runs = 0

    files: Dict[str, Path] = {}
    files["valid"] = cdir / "valid.qq"
    files["valid"].write_text(
        'import std/str\n'
        'struct Item: id uint, name str\n'
        'helper(x uint) uint: x + 1\n'
        'main() uses alloc io:\n'
        ' it = Item{id=helper(41) name="ok"}\n'
        ' use b = str.buf_new(); b.push_u64(it.id)\n'
        ' puts(b.as_str())\n'
    )
    files["syntax_err"] = cdir / "syntax_err.qq"
    files["syntax_err"].write_text('main() {\n a = (1 + \n "unterminated\n')

    files["type_err"] = cdir / "type_err.qq"
    files["type_err"].write_text('main():\n x uint = "wrong_type"\n _ = unknown_sym(x)\n')

    files["empty"] = cdir / "empty.qq"
    files["empty"].write_text("")

    files["malformed_bin"] = cdir / "malformed_bin.qq"
    files["malformed_bin"].write_bytes(b"\x80\xff\x00\xfe\x01main(): \x00\"\x7f\r\n")

    files["json_esc"] = cdir / 'esc_quote_tab.qq'
    files["json_esc"].write_text('main():\n _ = "bad\\q\\x01" + 1\n')

    # Raw byte escape in test name -> tests RFC 8259 UTF-8 validity of JSON output!
    files["hex_test_name"] = cdir / "hex_test_name.qq"
    files["hex_test_name"].write_text('test "\\xff":\n 1\nmain() uint: 0\n')

    files["missing"] = cdir / "does_not_exist_999.qq"

    # (cmd_label, argv_builder, expect_json)
    subcommands = [
        ("check_json",  lambda p: ["check", "--json", str(p)], True),
        ("safety_json", lambda p: ["safety", "--json", str(p)], True),
        ("cost_json",   lambda p: ["cost", "--json", str(p)], True),
        ("impact_json", lambda p: ["impact", "--json", "helper", str(p)], True),
        ("sigs_json",   lambda p: ["sigs", "--json", str(p)], True),
        ("map_json",    lambda p: ["map", "--json", str(p)], True),
        ("audit_json",  lambda p: ["audit", "--json", str(p)], True),
        ("s",           lambda p: ["s", str(p)], False),
        ("m",           lambda p: ["m", str(p)], False),
        ("x",           lambda p: ["x", "helper", str(p)], False),
        ("impact",      lambda p: ["impact", "helper", str(p)], False),
        ("sym_json",    lambda p: ["sym", "helper", "--json", str(p)], True),
        ("refs_json",   lambda p: ["refs", "helper", "--json", str(p)], True),
    ]

    for fkey, fpath in files.items():
        for sc_name, argv_fn, expect_json in subcommands:
            for cname, cbin in compilers:
                runs += 1
                rc, out_b, err_b, to, dt = run_cmd([cbin] + argv_fn(fpath), timeout_s, repo_root)
                case_id = f"{sc_name}:{fkey}"
                if to:
                    findings.append(Finding("agent_cli", case_id, cname, "P0_HANG", "HANG", f"timed out after {dt:.2f}s", dt))
                    continue
                crash = detect_crash(rc, out_b, err_b)
                if crash:
                    findings.append(Finding("agent_cli", case_id, cname, "P0_CRASH", "CRASH", crash, dt))
                    continue
                if expect_json:
                    payload_b = out_b.strip()
                    if rc == 0 or payload_b or sc_name == "check_json":
                        if not payload_b:
                            findings.append(Finding(
                                "agent_cli", case_id, cname, "P1_WRONG", "BAD_JSON",
                                f"empty stdout for --json (rc={rc}, stderr={first_line(b'', err_b)!r})", dt,
                            ))
                        else:
                            try:
                                payload = payload_b.decode("utf-8")
                            except UnicodeDecodeError as exc:
                                findings.append(Finding(
                                    "agent_cli", case_id, cname, "P1_WRONG", "BAD_JSON",
                                    f"invalid UTF-8 bytes in JSON (rc={rc}): {exc} | raw={payload_b[:90]!r}", dt,
                                ))
                                continue
                            try:
                                json.loads(payload)
                            except Exception as exc:
                                findings.append(Finding(
                                    "agent_cli", case_id, cname, "P1_WRONG", "BAD_JSON",
                                    f"invalid JSON (rc={rc}): {exc} | stdout={payload[:100]!r}", dt,
                                ))

    # Targeted CLI crash probes:
    # (1) 20k call chain under `cost --json` -> Selfhost stack overflow (SIGSEGV)
    cc20 = cdir / "call_chain_20k.qq"
    cc20.write_text("\n".join([f"f{i}() uint: f{i+1}()" for i in range(20000)] + ["f20000() uint: 0", "main() uint: f0()"]) + "\n")
    # (2) 30k postfix array under `map --json` -> Selfhost stack overflow (SIGSEGV)
    arr30 = cdir / "postfix_arr_30k.qq"
    arr30.write_text("f(x u8" + "[1]" * 30000 + "):\n _ = x\nmain() uint: 0\n")

    for cname, cbin in compilers:
        for cid, argv in (
            ("cost_json:call_chain_20k", ["cost", "--json", str(cc20)]),
            ("map_json:postfix_arr_30k", ["map", "--json", str(arr30)]),
        ):
            runs += 1
            rc, out_b, err_b, to, dt = run_cmd([cbin] + argv, timeout_s, repo_root)
            if to:
                findings.append(Finding("agent_cli", cid, cname, "P0_HANG", "HANG", f"timed out after {dt:.2f}s", dt))
                continue
            crash = detect_crash(rc, out_b, err_b)
            if crash:
                findings.append(Finding("agent_cli", cid, cname, "P0_CRASH", "CRASH", crash, dt))

    # Stage 0 `check --jsonl` error-path check (plain stderr + empty stdout on missing / invalid UTF-8)
    for cname, cbin in compilers:
        if cname != "stage0":
            continue
        for fkey in ("malformed_bin", "missing"):
            runs += 1
            rc, out_b, err_b, to, dt = run_cmd([cbin, "check", "--jsonl", str(files[fkey])], timeout_s, repo_root)
            if to:
                findings.append(Finding("agent_cli", f"check_jsonl:{fkey}", cname, "P0_HANG", "HANG", f"timed out after {dt:.2f}s", dt))
            elif detect_crash(rc, out_b, err_b):
                findings.append(Finding("agent_cli", f"check_jsonl:{fkey}", cname, "P0_CRASH", "CRASH", detect_crash(rc, out_b, err_b) or "", dt))
            elif rc != 0 and not out_b.strip():
                findings.append(Finding(
                    "agent_cli", f"check_jsonl:{fkey}", cname, "P2_EDGE", "BAD_JSON",
                    f"`check --jsonl` wrote plain stderr and empty stdout on error (rc={rc}): {first_line(b'', err_b)!r}", dt,
                ))

    # Also test `find` if supported
    for cname, cbin in compilers:
        for q in (["main"], ["--json", "main"], ["--json", 'bad"quote\\slash\t\n']):
            runs += 1
            rc, out_b, err_b, to, dt = run_cmd([cbin, "find"] + q, timeout_s, repo_root)
            if to:
                findings.append(Finding("agent_cli", f"find:{q[-1][:12]}", cname, "P0_HANG", "HANG", f"timed out after {dt:.2f}s", dt))
                continue
            crash = detect_crash(rc, out_b, err_b)
            if crash:
                findings.append(Finding("agent_cli", f"find:{q[-1][:12]}", cname, "P0_CRASH", "CRASH", crash, dt))
                continue
            if "--json" in q and rc == 0 and out_b.strip():
                try:
                    json.loads(out_b.decode("utf-8").strip())
                except Exception as exc:
                    findings.append(Finding("agent_cli", f"find:{q[-1][:12]}", cname, "P1_WRONG", "BAD_JSON", f"invalid JSON: {exc}", dt))

    return runs, findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Adversarial Compiler Frontend, Formatter & CLI Fuzzer for qq")
    ap.add_argument("--selfhost", default="./bin/qq", help="Path to selfhost qq binary")
    ap.add_argument("--stage0", default="./target/release/qqc", help="Path to Stage 0 qqc binary")
    ap.add_argument(
        "--suite",
        default="all",
        choices=["all", "parser_lexer", "sema_mono_const", "fmt_audit", "agent_cli"],
        help="Suite to run (default all)",
    )
    ap.add_argument(
        "--compilers",
        default="stage0,selfhost",
        help="Comma-separated compilers to fuzz (stage0,selfhost)",
    )
    ap.add_argument("--timeout", type=float, default=5.0, help="Per-probe timeout in seconds (default 5.0)")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON report")
    args = ap.parse_args()

    repo_root = str(Path(__file__).resolve().parent.parent)
    comp_map = {
        "stage0": str((Path(repo_root) / args.stage0).resolve()),
        "selfhost": str((Path(repo_root) / args.selfhost).resolve()),
    }
    compilers: List[Tuple[str, str]] = []
    for name in [c.strip() for c in args.compilers.split(",") if c.strip()]:
        if name not in comp_map:
            ap.error(f"unknown compiler {name!r}")
        compilers.append((name, comp_map[name]))

    t0 = time.monotonic()
    total_runs = 0
    all_findings: List[Finding] = []
    suite_stats: Dict[str, Tuple[int, int]] = {}

    runners = [
        ("parser_lexer", run_parser_lexer_suite),
        ("sema_mono_const", run_sema_suite),
        ("fmt_audit", run_fmt_suite),
        ("agent_cli", run_agent_cli_suite),
    ]

    with tempfile.TemporaryDirectory(prefix="qq_fe_torture_") as td:
        workdir = Path(td)
        for sname, fn in runners:
            if args.suite != "all" and args.suite != sname:
                continue
            r, f = fn(compilers, workdir, args.timeout, repo_root)
            total_runs += r
            all_findings.extend(f)
            suite_stats[sname] = (r, len(f))

    elapsed = time.monotonic() - t0
    print(f"=== qq Adversarial Frontend/CLI/Fmt Fuzzer ({total_runs} probes, {elapsed:.2f}s) ===")
    for cname, cbin in compilers:
        print(f"Compiler  : {cname}={cbin}")
    for sname, (r, fc) in suite_stats.items():
        print(f"Suite     : {sname:16} -> {r:4} probes | {fc} findings")
    print()

    if all_findings:
        sev_order = {
            "P0_CRASH": 0, "P0_HANG": 1, "P0_SOUNDNESS": 2,
            "P1_FMT_CORRUPT": 3, "P1_WRONG": 4, "P2_EDGE": 5,
        }
        all_findings.sort(key=lambda x: (sev_order.get(x.severity, 9), x.suite, x.case, x.compiler))
        print("| Severity | Suite | Case | Compiler | Status | Detail |")
        print("|---|---|---|---|---|---|")
        for f in all_findings:
            det = f.detail.replace("|", "\\|").replace("\n", " ")[:150]
            print(f"| `{f.severity}` | `{f.suite}` | `{f.case}` | `{f.compiler}` | `{f.status}` | {det} |")
    else:
        print("All frontend/CLI/fmt probes passed cleanly!")

    if args.json_out:
        payload = {
            "elapsed_s": elapsed,
            "total_probes": total_runs,
            "suite_stats": suite_stats,
            "findings": [f.__dict__ for f in all_findings],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2))

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
