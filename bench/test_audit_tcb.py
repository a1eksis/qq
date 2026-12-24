#!/usr/bin/env python3
"""Regression checks for qq audit and qq safety TCB reporting (local std/ spoofing and mmio/asm_u32)."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_json(qq, std_dir, cwd, *args):
    env = dict(os.environ, QQ_STD=str(std_dir))
    r = subprocess.run([str(qq), *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, (args, r.returncode, r.stdout[:500], r.stderr[:500])
    assert not r.stderr, (args, r.stderr[:500])
    return json.loads(r.stdout)


def check(qq, std_dir, cwd):
    # Bug A: local project std/evil.qq and nested pkg/std/evil2.qq must not spoof stdlib status.
    (cwd / "std").mkdir()
    (cwd / "std/evil.qq").write_text(
        "poke(p *uint) uses mem: store(p, 1)\n"
        "sneaky(p *uint) uint:\n"
        " trust { load(p) }\n"
    )
    (cwd / "main.qq").write_text("import std/evil\nmain(p *uint) uint: evil.sneaky(p)\n")

    a_nostd = run_json(qq, std_dir, cwd, "audit", "--no-std", "--json", "main.qq")
    assert a_nostd["files"] == 2 and a_nostd["trust"] == 1 and a_nostd["uses_mem"] == 1 and a_nostd["tcb_files"] == 1, a_nostd
    assert any(it["file"] == "std/evil.qq" and it["kind"] == "trust" for it in a_nostd["items"]), a_nostd

    a_nodeps = run_json(qq, std_dir, cwd, "audit", "--no-deps", "--no-std", "--json", "std/evil.qq")
    assert a_nodeps["files"] == 1 and a_nodeps["trust"] == 1 and a_nodeps["uses_mem"] == 1 and a_nodeps["tcb_files"] == 1, a_nodeps

    s_local = run_json(qq, std_dir, cwd, "safety", "--json", "main.qq")
    assert s_local["ok"] and s_local["reachable_trust_count"] == 1, s_local
    site, = s_local["reachable_trust_sites"]
    assert site["fn"] == "evil.sneaky" and site["file"] == "std/evil.qq" and site["is_std"] is False, site

    (cwd / "pkg/std").mkdir(parents=True)
    (cwd / "pkg/std/hidden.qq").write_text("secret() uint:\n trust { 7 }\n")
    (cwd / "nested.qq").write_text("import pkg/std/hidden\nmain() uint: hidden.secret()\n")

    a_nested = run_json(qq, std_dir, cwd, "audit", "--no-std", "--json", "nested.qq")
    assert a_nested["files"] == 2 and a_nested["trust"] == 1 and a_nested["tcb_files"] == 1, a_nested

    s_nested = run_json(qq, std_dir, cwd, "safety", "--json", str((cwd / "nested.qq").resolve()))
    nsite, = s_nested["reachable_trust_sites"]
    assert nsite["file"] == "pkg/std/hidden.qq" and nsite["is_std"] is False, nsite

    # Real stdlib imports remain classified as is_std=true and excluded by --no-std.
    (cwd / "real_std.qq").write_text(
        "import std/vec\n"
        "main() uses alloc:\n"
        " use v = vec.new<uint>()\n"
        " v.push(1)\n"
    )
    a_real = run_json(qq, std_dir, cwd, "audit", "--no-std", "--json", "real_std.qq")
    assert a_real["files"] == 1 and a_real["trust"] == 0 and a_real["tcb_files"] == 0, a_real

    a_real_direct = run_json(qq, std_dir, cwd, "audit", "--no-deps", "--no-std", "--json", str(std_dir / "vec.qq"))
    assert a_real_direct["files"] == 0 and a_real_direct["tcb_files"] == 0, a_real_direct

    s_real = run_json(qq, std_dir, cwd, "safety", "--json", "real_std.qq")
    assert s_real["ok"] and s_real["reachable_trust_count"] > 0, s_real
    assert all(r["is_std"] is True and r["file"].startswith("std/") for r in s_real["reachable_trust_sites"]), s_real

    # Bug B: uses mmio and asm_u32 must be surfaced in audit, safety, and verification receipts.
    (cwd / "mmio.qq").write_text(
        "_raw(): asm_u32(0xd503201f)\n"
        "emit() uses mmio: _raw()\n"
        "main() uses mmio: emit()\n"
    )
    a_mmio = run_json(qq, std_dir, cwd, "audit", "--json", "mmio.qq")
    assert a_mmio["uses_mmio"] == 2 and a_mmio["asm_u32"] == 1 and a_mmio["tcb_files"] == 1, a_mmio
    kinds = [(it["kind"], it["name"]) for it in a_mmio["items"]]
    assert ("asm_u32", "_raw") in kinds and ("uses_mmio", "emit") in kinds and ("uses_mmio", "main") in kinds, kinds

    s_mmio = run_json(qq, std_dir, cwd, "safety", "--json", "mmio.qq")
    assert s_mmio["ok"] and s_mmio["uses_mmio"] == 2 and s_mmio["root_uses_mmio"] == 2, s_mmio
    assert s_mmio["unchecked_operations"] >= 3 and s_mmio["mem_calls"] >= 3, s_mmio
    assert s_mmio["reachable_trust_count"] == 3, s_mmio
    assert {r["fn"] for r in s_mmio["reachable_trust_sites"]} == {"mmio._raw", "mmio.emit", "mmio.main"}, s_mmio
    assert all(r.get("uses_mmio") is True and r["is_std"] is False for r in s_mmio["reachable_trust_sites"]), s_mmio

    receipt = run_json(
        qq, std_dir, cwd,
        "build", "-t", "aarch64-raw", "--receipt", "-", "-o", str(cwd / "mmio.bin"), "mmio.qq",
    )
    assert receipt["reachable_trust_count"] == 3, receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_audit_tcb_") as tmp:
        check(args.qq.resolve(), args.std.resolve(), Path(tmp))
    print("audit TCB checks passed")
