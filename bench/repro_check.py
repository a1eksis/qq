#!/usr/bin/env python3
"""Permanent bit-for-bit reproducibility check suite for `qq`.

Builds identical fixtures across two contrasting environments (`dir_a/proj` vs
`dir_b/other_name`, distinct TZ/LC_ALL/USER/HOME/TMPDIR/SOURCE_DATE_EPOCH) with
both identical and distinct `-o` basenames, plus consecutive runs 1s apart,
`qq` vs `qq-a64` parity, Stage 0 `qqc`, `selfhost` self-compile, tooling outputs,
`strings` path-leak checks, and PE32+ `TimeDateStamp == 0`.

Usage:
  python3 bench/repro_check.py
  python3 bench/repro_check.py --skip-stage0 --skip-selfhost
  python3 bench/repro_check.py --qq ./bin/qq --qq-a64 ./bin/qq-a64 --stage0 ./target/release/qqc --strict
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_QQ = os.path.join(ROOT, "bin", "qq")
IS_LINUX_X64 = platform.system() == "Linux" and platform.machine() == "x86_64"
DIRECT_NAME = "qq-x64" if IS_LINUX_X64 else "qq-a64"
DIRECT_TAG = "x64" if IS_LINUX_X64 else "a64"
DEFAULT_QQ_DIRECT = os.path.join(ROOT, "bin", DIRECT_NAME)
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qqc")
SELFHOST_MAIN = os.path.join(ROOT, "selfhost", "src", "main.qq")
VERIFY_EX = os.path.join(ROOT, "examples", "contracts.qq")

HELLO_SRC = 'main() uses io:\n puts("hello from qq")\n'

BARE_SRC = """\
const K word[4] = [1, 2, 3, 4]
addk(x uint) uint: x + (K[x & 3] as uint)
main() uint: addk(40)
"""

SUB_SRC = "val() uint: 123\n"

MM_SRC = """\
import sub
const K word[2] = [1, 2]
main() uses io:
 assert(sub.val() == 123)
 _ = K[0]
 puts("ok")
"""

RICH_SRC = """\
import std/crypto
import std/io

const K word[4] = [0x11, 0x22, 0x33, 0x44]

iface Acc:
 add(v uint) uint

struct Sum:
 total uint

Sum.add(v uint) uint:
 total += v
 total

/// Compute a tagged value.
helper(a Acc, x uint) uint uses panic req x > 0:
 assert(x > 0)
 if x == 999999: trap()
 a.add(x) + (K[x & 3] as uint)

main() uses io alloc mem panic:
 s = Sum{total=7}
 r = helper(&s, 5)
 d byte[32]
 crypto.sha256_str("repro", &d[0])
 puts("ok")
 _ = r + (d[0] as uint)
"""

ERR_SRC = "f(): _ = 0 as *int\n"
DEP_SRC = "/// Local path dependency.\nmagic() uint: 42\n"

DIRECT_TARGETS = (
    "aarch64",
    "aarch64-linux",
    "aarch64-raw",
    "x86_64-linux",
    "x86_64-windows",
    "x86_64-raw",
    "riscv64-linux",
    "riscv64-raw",
    "riscv32-raw",
    "wasm32",
    "wasm32-wasi",
)


@dataclass
class Row:
    name: str
    status: str  # PASS | FAIL | SKIP
    sha_a: str
    sha_b: str
    detail: str


def sha12(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:12]


def diff_summary(da: bytes, db: bytes) -> str:
    n = min(len(da), len(db))
    diffs = [i for i in range(n) if da[i] != db[i]]
    total = len(diffs) + abs(len(da) - len(db))
    ranges: list[list[int]] = []
    for i in diffs:
        if not ranges or i > ranges[-1][1] + 1:
            ranges.append([i, i])
        else:
            ranges[-1][1] = i
    rstr = ", ".join(f"0x{a:x}..0x{b:x}" for a, b in ranges[:4])
    if len(ranges) > 4:
        rstr += f" +{len(ranges) - 4}"
    if len(da) != len(db):
        return f"{total:,} B diff ({len(da):,} vs {len(db):,}; {rstr})"
    return f"{total:,} B diff ({rstr})"


def make_env(home: str, tmp: str, tz: str, lc: str, user: str, sde: int) -> dict[str, str]:
    os.makedirs(home, exist_ok=True)
    os.makedirs(tmp, exist_ok=True)
    return {
        "PATH": os.environ["PATH"],
        "QQ_STD": STD_DIR,
        "TZ": tz,
        "LC_ALL": lc,
        "LANG": lc,
        "USER": user,
        "LOGNAME": user,
        "HOME": home,
        "TMPDIR": tmp,
        "SOURCE_DATE_EPOCH": str(sde),
    }


def setup_proj(d: str, *, with_dep: bool = False) -> None:
    files = [
        ("hello.qq", HELLO_SRC),
        ("bare.qq", BARE_SRC),
        ("sub.qq", SUB_SRC),
        ("mm.qq", MM_SRC),
        ("rich.qq", RICH_SRC),
        ("err.qq", ERR_SRC),
        ("bad.qq", 'f() uint: "text"\n'),
        ("suite.qq", 'test "filtered": assert(false)\ntest "cli": puts("test output")\n'),
        ("skip.qq", 'extern getpid() i32 uses io\ntest "foreign": _=getpid()\n'),
        ("fix.qq", 'main(): puts("preview")\n'),
        ("qq.toml", 'name = "proj"\nversion = "0.1.0"\n'),
    ]
    if with_dep:
        os.makedirs(os.path.join(d, "dep"), exist_ok=True)
        files[-1] = ("qq.toml", 'name = "proj"\nversion = "0.1.0"\n\n[deps]\ndep = { path = "dep" }\n')
        files.extend((
            ("dep/lib.qq", DEP_SRC),
            ("dep/qq.toml", 'name = "dep"\nversion = "0.1.0"\n'),
        ))
    else:
        os.makedirs(d, exist_ok=True)
    for rel, txt in files:
        with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
            fh.write(txt)


def run(cmd: list[str], cwd: str, env: dict[str, str], timeout: float = 60.0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def file_result(name: str, ra: subprocess.CompletedProcess[bytes], pa: str,
                rb: subprocess.CompletedProcess[bytes], pb: str, *, must_replace: bool = False) -> Row:
    if ra.returncode != 0 or rb.returncode != 0:
        msg = (ra.stderr or ra.stdout if ra.returncode else rb.stderr or rb.stdout).decode("utf-8", "replace").strip()
        msg = msg.splitlines()[0][:80] if msg else "no output"
        return Row(name, "FAIL", "—", "—", f"rc={ra.returncode}/{rb.returncode}: {msg}")
    for path in (pa, pb):
        if not os.path.isfile(path) or not os.path.getsize(path):
            return Row(name, "FAIL", "—", "—", f"missing or empty output: {os.path.basename(path)}")
    if must_replace and os.path.samefile(pa, pb):
        return Row(name, "FAIL", "—", "—", "rewrote previous output in place")
    da = Path(pa).read_bytes()
    db = Path(pb).read_bytes()
    ha, hb = sha12(da), sha12(db)
    if da == db:
        return Row(name, "PASS", ha, hb, f"{len(da):,} B")
    return Row(name, "FAIL", ha, hb, diff_summary(da, db))


def stdout_result(name: str, cmd_a: list[str], ra: subprocess.CompletedProcess[bytes],
                  rb: subprocess.CompletedProcess[bytes],
                  expect_rc: Optional[int] = 0, expect_json: Optional[dict] = None) -> Row:
    if expect_rc is not None and (ra.returncode != expect_rc or rb.returncode != expect_rc):
        return Row(name, "FAIL", "—", "—", f"rc={ra.returncode}/{rb.returncode} (want {expect_rc})")
    da, db = ra.stdout + b"\x00" + ra.stderr, rb.stdout + b"\x00" + rb.stderr
    ha, hb = sha12(da), sha12(db)
    if da != db:
        return Row(name, "FAIL", ha, hb, diff_summary(da, db))
    if "--json" in cmd_a:
        try:
            data = json.loads(ra.stdout)
        except ValueError as err:
            return Row(name, "FAIL", ha, hb, f"invalid JSON: {err}")
        if expect_json and (not isinstance(data, dict) or any(data.get(k) != v for k, v in expect_json.items())):
            return Row(name, "FAIL", ha, hb, f"unexpected result: {str(data)[:240]}")
    return Row(name, "PASS", ha, hb, f"{len(ra.stdout):,} B")


def compare_stdout(name: str, cmd_a: list[str], cmd_b: list[str],
                   cwd_a: str, cwd_b: str, ea: dict[str, str], eb: dict[str, str],
                   expect_rc: Optional[int] = 0, expect_json: Optional[dict] = None) -> Row:
    ra = run(cmd_a, cwd_a, ea)
    rb = run(cmd_b, cwd_b, eb)
    return stdout_result(name, cmd_a, ra, rb, expect_rc=expect_rc, expect_json=expect_json)


def check_strings_leak(path: str, label: str) -> Row:
    r = subprocess.run(["strings", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        return Row(f"strings:{label}", "FAIL", "—", "—", f"strings rc={r.returncode}")
    hits = [ln for ln in r.stdout.splitlines() if "/Users/" in ln or "/tmp/" in ln]
    h = sha12(open(path, "rb").read())
    if not hits:
        return Row(f"strings:{label}", "PASS", h, "—", "0 /Users/ or /tmp/ hits")
    return Row(f"strings:{label}", "FAIL", h, "—", f"{len(hits)} hits (e.g. {hits[0][:50]})")


def check_pe_timestamp(path: str) -> Row:
    data = open(path, "rb").read()
    h = sha12(data)
    if len(data) < 0x40:
        return Row("pe:TimeDateStamp", "FAIL", h, "—", "truncated PE")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\x00\x00":
        return Row("pe:TimeDateStamp", "FAIL", h, "—", "bad PE signature")
    ts = struct.unpack_from("<I", data, pe + 8)[0]
    if ts == 0:
        return Row("pe:TimeDateStamp", "PASS", h, "—", "0x00000000")
    return Row("pe:TimeDateStamp", "FAIL", h, "—", f"0x{ts:08x} != 0")


def is_exec(p: Optional[str]) -> bool:
    return bool(p and os.path.isfile(p) and os.access(p, os.X_OK))


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="qq bit-for-bit reproducibility check suite")
    ap.add_argument("--qq", default=DEFAULT_QQ, help=f"Primary qq binary (default {DEFAULT_QQ})")
    ap.add_argument("--qq-a64", "--qq-direct", dest="qq_direct", default=DEFAULT_QQ_DIRECT,
                    help=f"Direct-backend qq binary (default {DEFAULT_QQ_DIRECT})")
    ap.add_argument("--stage0", default=DEFAULT_STAGE0, help=f"Stage 0 qqc binary (default {DEFAULT_STAGE0})")
    ap.add_argument("--skip-stage0", action="store_true", help="Skip Stage 0 qqc checks")
    ap.add_argument("--skip-selfhost", action="store_true", help="Skip selfhost/src/main.qq self-compile checks")
    ap.add_argument("--include-selfhost", action="store_true", help="Force-enable selfhost self-compile checks")
    ap.add_argument("--strict", action="store_true", help="Treat missing optional binaries/fixtures as FAIL")
    ap.add_argument("-j", "--jobs", type=int, default=min(os.cpu_count() or 1, 8),
                    help="Parallel worker count (default: min(cpu_count, 8))")
    args = ap.parse_args(argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    qq = os.path.abspath(args.qq)
    qq_direct = os.path.abspath(args.qq_direct) if args.qq_direct else ""
    stage0 = os.path.abspath(args.stage0) if args.stage0 else ""
    if not is_exec(qq):
        print(f"error: qq binary not found or not executable: {qq}", file=sys.stderr)
        return 2

    rows: list[Row] = []
    t0 = time.monotonic()
    tmp = tempfile.mkdtemp(prefix="qq_repro_")
    try:
        da = os.path.join(tmp, "dir_a", "proj")
        db = os.path.join(tmp, "dir_b", "other_name")
        sync_a = os.path.join(tmp, "sync_a", "proj")
        sync_b = os.path.join(tmp, "sync_b", "other_name")
        oa = os.path.join(tmp, "out_a")
        ob = os.path.join(tmp, "out_b")
        os.makedirs(oa); os.makedirs(ob)
        setup_proj(da); setup_proj(db)
        setup_proj(sync_a, with_dep=True); setup_proj(sync_b, with_dep=True)
        ea = make_env(f"{tmp}/home_a", f"{tmp}/tmp_a", "UTC", "C", "alice", 1700000000)
        eb = make_env(f"{tmp}/home_b", f"{tmp}/tmp_b", "Asia/Tokyo", "en_US.UTF-8", "bob", 1800000000)

        # Schedule heavy builds first (LPT) while keeping final table rows in exact canonical order.
        resolvers: list[Callable[[], list[Row]]] = []

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            def add_row(row: Row) -> None:
                resolvers.append(lambda r=row: [r])

            def add_skip(name: str, reason: str) -> None:
                add_row(Row(name, "FAIL" if args.strict else "SKIP", "—", "—", reason))

            def submit_files(name: str, cmd_a: list[str], pa: str, cmd_b: list[str], pb: str,
                             cwd_a: str, cwd_b: str, env_a: dict[str, str], env_b: dict[str, str]):
                fa = pool.submit(run, cmd_a, cwd_a, env_a)
                fb = pool.submit(run, cmd_b, cwd_b, env_b)
                return lambda: [file_result(name, fa.result(), pa, fb.result(), pb)]

            def submit_stdout(name: str, cmd_a: list[str], cmd_b: list[str],
                              cwd_a: str, cwd_b: str, env_a: dict[str, str], env_b: dict[str, str],
                              expect_rc: Optional[int] = 0, expect_json: Optional[dict] = None):
                fa = pool.submit(run, cmd_a, cwd_a, env_a)
                fb = pool.submit(run, cmd_b, cwd_b, env_b)
                return lambda: [stdout_result(name, cmd_a, fa.result(), fb.result(), expect_rc=expect_rc, expect_json=expect_json)]

            direct_resolvers: dict[str, Callable[[], list[Row]]] = {}
            have_direct = is_exec(qq_direct)
            if have_direct:
                os.mkdir(f"{tmp}/direct")

            def submit_basenames(label: str, stem: str, cmd: list[str], direct_target: str | None = None):
                pa = f"{oa}/{stem}_alpha"
                ps = f"{ob}/{stem}_alpha"
                pd = f"{ob}/{stem}_beta"
                fa = pool.submit(run, [*cmd, "-o", pa], da, ea)
                fs = pool.submit(run, [*cmd, "-o", ps], db, eb)
                fd = pool.submit(run, [*cmd, "-o", pd], db, eb)
                if have_direct and direct_target:
                    # Reuse the primary artifact and match its basename and build environment.
                    pv = f"{tmp}/direct/{stem}_alpha"
                    fv = pool.submit(run, [qq_direct, *cmd[1:], "-o", pv], da, ea)
                    direct_resolvers[direct_target] = lambda: [
                        file_result(f"qq-vs-{DIRECT_TAG}:{direct_target}", fa.result(), pa, fv.result(), pv)
                    ]
                return fa, pa, (lambda: [
                    file_result(f"{label}:same", fa.result(), pa, fs.result(), ps),
                    file_result(f"{label}:diff", fa.result(), pa, fd.result(), pd),
                ])

            consec_targets = (
                ("aarch64", ("-t", "aarch64")),
                ("x86_64-windows", ("-t", "x86_64-windows")),
                ("c11", ("-t", "c11")),
                ("native-O0", ("-t", "native", "-O0")),
                ("native-O3", ("-t", "native", "-O3", "--release")),
            )

            def first_build(label: str, flags: tuple[str, ...]) -> tuple[str, subprocess.CompletedProcess[bytes], float]:
                path = f"{oa}/con_{label}"
                cmd = [qq, "build", *flags, "hello.qq", "-o", path]
                result = run(cmd, da, ea)
                if result.returncode == 0 and os.path.isfile(path):
                    os.link(path, f"{path}.ref")  # Keep the old inode to catch in-place writes.
                return path, result, time.monotonic()

            # Start the one-second interval early so it overlaps the selfhost builds.
            first_futs = {label: pool.submit(first_build, label, flags) for label, flags in consec_targets}

            def _resolve_consec() -> list[Row]:
                # A pool worker waiting for these jobs would deadlock at -j1.
                first = {label: fut.result() for label, fut in first_futs.items()}
                remaining = max(end for _, _, end in first.values()) + 1.05 - time.monotonic()
                if remaining > 0:
                    time.sleep(remaining)
                second = {label: pool.submit(run, result.args, da, ea)
                          for label, (_, result, _) in first.items()}
                return [
                    file_result(f"consec-1s:{label}", result, f"{path}.ref",
                                second[label].result(), path, must_replace=True)
                    for label, (path, result, _) in first.items()
                ]

            do_selfhost = args.include_selfhost or (not args.skip_selfhost)
            selfhost_resolvers: list[Callable[[], list[Row]]] = []
            if do_selfhost and os.path.isfile(SELFHOST_MAIN):
                sh_map: dict[str, Callable[[], list[Row]]] = {}
                for t in ("wasm32", "aarch64", "c11"):
                    pa, pb = f"{oa}/sh_{t}_alpha", f"{ob}/sh_{t}_beta"
                    sh_map[t] = submit_files(f"selfhost:{t}:diff", [qq, "build", "-t", t, SELFHOST_MAIN, "-o", pa], pa,
                                             [qq, "build", "-t", t, SELFHOST_MAIN, "-o", pb], pb, da, db, ea, eb)
                for t in ("c11", "aarch64", "wasm32"):
                    selfhost_resolvers.append(sh_map[t])

            # 1. All direct targets (hello/bare), same & diff basename
            # Schedule native clang builds early (before small direct builds) so clang links overlap with selfhost.
            native_resolvers: list[Callable[[], list[Row]]] = []
            for lbl, flags in (
                ("c11", ("-t", "c11")),
                ("native-O0", ("-t", "native", "-O0")),
                ("native-O2", ("-t", "native", "-O2")),
                ("native-O3", ("-t", "native", "-O3", "--release")),
            ):
                _, _, res_fn = submit_basenames(f"hello.qq:{lbl}", f"h_{lbl}", [qq, "build", *flags, "hello.qq"],
                                                 "c11" if lbl == "c11" else None)
                native_resolvers.append(res_fn)

            stage0_resolvers: list[Callable[[], list[Row]]] = []
            if args.skip_stage0:
                stage0_resolvers.append(lambda: [Row("stage0:*", "SKIP", "—", "—", "--skip-stage0")])
            elif is_exec(stage0):
                stage0_resolvers.append(submit_stdout("tool:version", [qq, "--version"], [stage0, "-V"], da, db, ea, eb))
                for lbl, flags in (
                    ("c11", ("-t", "c11")),
                    ("native-O0", ("-t", "native", "-O0")),
                    ("native-O3", ("-t", "native", "-O3", "--release")),
                ):
                    _, _, res_fn = submit_basenames(f"stage0:{lbl}", f"s0_{lbl}", [stage0, "build", *flags, "hello.qq"])
                    stage0_resolvers.append(res_fn)
            else:
                stage0_resolvers.append(lambda: [Row("stage0:*", "FAIL" if args.strict else "SKIP", "—", "—", f"missing {stage0}")])

            pe_fut = None
            pe_path = f"{oa}/d_x86_64-windows_alpha"
            for t in DIRECT_TARGETS:
                src = "bare.qq" if t.endswith("-raw") else "hello.qq"
                fa, pa, res_fn = submit_basenames(f"{src}:{t}", f"d_{t}", [qq, "build", "-t", t, src], t)
                resolvers.append(res_fn)
                if t == "x86_64-windows":
                    pe_fut = fa
                    pe_path = pa

            # PE32+ TimeDateStamp == 0
            def _resolve_pe(f=pe_fut, p=pe_path) -> list[Row]:
                if f is not None:
                    f.result()
                return [check_pe_timestamp(p)] if os.path.isfile(p) else []

            resolvers.append(_resolve_pe)

            # 1b. Multi-module (const + assert) & rich (iface + std/crypto + req + trap) fixtures
            for t in (*DIRECT_TARGETS, "c11"):
                if t.endswith("-raw"):
                    continue
                pa, pb = f"{oa}/mm_{t}_alpha", f"{ob}/mm_{t}_beta"
                resolvers.append(submit_files(f"mm.qq:{t}:diff", [qq, "build", "-t", t, "mm.qq", "-o", pa], pa,
                                              [qq, "build", "-t", t, "mm.qq", "-o", pb], pb, da, db, ea, eb))
            for t in ("aarch64", "aarch64-linux", "c11"):
                pa, pb = f"{oa}/rich_{t}_alpha", f"{ob}/rich_{t}_beta"
                resolvers.append(submit_files(f"rich.qq:{t}:diff", [qq, "build", "-t", t, "rich.qq", "-o", pa], pa,
                                              [qq, "build", "-t", t, "rich.qq", "-o", pb], pb, da, db, ea, eb))

            # 2. c11 & native (-O0, -O2, -O3 --release) on bin/qq
            resolvers.extend(native_resolvers)

            resolvers.append(submit_files(
                "hello.qq:c11:abs-path",
                [qq, "build", "-t", "c11", f"{da}/hello.qq", "-o", f"{oa}/abs.c"], f"{oa}/abs.c",
                [qq, "build", "-t", "c11", f"{db}/hello.qq", "-o", f"{ob}/abs.c"], f"{ob}/abs.c",
                da, db, ea, eb,
            ))

            # 3. Consecutive runs 1s apart in Env A (identical output path)
            resolvers.append(_resolve_consec)

            # 4. bin/qq vs direct-backend binary across all direct targets + c11
            if have_direct:
                resolvers.extend(direct_resolvers[t] for t in (*DIRECT_TARGETS, "c11"))
            else:
                add_skip(f"qq-vs-{DIRECT_TAG}:*", f"missing {qq_direct}")

            # 5. Stage 0 qqc (c11, native-O0, native-O3)
            resolvers.extend(stage0_resolvers)

            # 6. Selfhost self-compile (c11, aarch64, wasm32)
            if not do_selfhost:
                add_row(Row("selfhost:*", "SKIP", "—", "—", "--skip-selfhost"))
            elif selfhost_resolvers:
                resolvers.extend(selfhost_resolvers)
            else:
                add_skip("selfhost:*", f"missing {SELFHOST_MAIN}")

            # 7. Tooling outputs
            for lbl, targs, erc in (
                ("tool:sigs", ["sigs", "--no-deps", "rich.qq"], 0),
                ("tool:sigs-lines-json", ["sigs", "--lines", "--json", "mm.qq"], 0),
                ("tool:map", ["map", "rich.qq"], 0),
                ("tool:map-summary", ["map", "--summary", "rich.qq"], 0),
                ("tool:map-lines-json", ["map", "--lines", "--json", "mm.qq"], 0),
                ("tool:fmt", ["fmt", "rich.qq"], 0),
                ("tool:check-json-ok", ["check", "--json", "mm.qq"], 0),
                ("tool:check-json-err", ["check", "--json", "err.qq"], 1),
                ("tool:safety-json", ["safety", "--json", "rich.qq"], 0),
            ):
                resolvers.append(submit_stdout(lbl, [qq, *targs], [qq, *targs], da, db, ea, eb, expect_rc=erc))

            # Presets preserve status, stdout and stderr, including diagnostics.
            for key, full, tail, rc in (
                ("c", ["check", "--compact"], ["err.qq"], 1),
                ("t", ["test", "--fail-only"], ["-t", "interp", "-k", "cli", "bare.qq", "suite.qq"], 0),
                ("d", ["test", "--diff", "--fail-only"], ["-t", "interp", "-k", "cli", "--json", "suite.qq"], 0),
                ("s", ["sigs", "--no-deps", "--lines"], ["mm.qq"], 0),
                ("m", ["map", "--summary"], ["rich.qq"], 0),
                ("x", ["context", "--dense"], ["helper", "rich.qq"], 0),
                ("v", ["verify", "--brief"], ["bare.qq"], 0),
            ):
                resolvers.append(submit_stdout(f"tool:preset-{key}", [qq, key, *tail], [qq, *full, *tail],
                                               da, db, ea, eb, expect_rc=rc))

            cmd_mixed = [qq, "test", "-t", "interp", "--json", "suite.qq", "skip.qq", "err.qq"]
            resolvers.append(submit_stdout("tool:test-json-mixed", cmd_mixed, cmd_mixed, da, db, ea, eb, expect_rc=1, expect_json={
                "total": 4, "passed": 1, "failed": 2, "skipped": 1,
                "cases": [{"file": "suite.qq", "name": "filtered", "detail": "assert failed at suite.qq:1", "ok": False},
                          {"file": "suite.qq", "name": "cli", "ok": True},
                          {"file": "skip.qq", "name": "foreign", "skipped": True, "ok": False},
                          {"file": "err.qq", "name": "<check>", "ok": False}],
            }))

            def _run_fix_chain() -> list[Row]:
                out_rows: list[Row] = []
                cmd = [qq, "c", "--fix", "--dry-run", "--json", "fix.qq"]
                out_rows.append(compare_stdout("tool:fix-json-preview", cmd, cmd, da, db, ea, eb, expect_rc=1,
                                               expect_json={"ok": False, "fixed": 1,
                                                            "edits": [{"file": "fix.qq", "p": [6, 6], "s": " uses io"}]}))
                for label, extra, rc, want in (
                    ("reject", ["bad.qq"], 1, b'main(): puts("preview")\n'),
                    ("accept", [], 0, b'main() uses io: puts("preview")\n'),
                ):
                    cmd = [qq, "c", "--fix", "--atomic", "--json", "fix.qq", *extra]
                    row = compare_stdout(f"tool:fix-{label}", cmd, cmd, da, db, ea, eb, expect_rc=rc,
                                         expect_json={"ok": False} if rc else {"ok": True, "fixed": 1})
                    if any((Path(d) / "fix.qq").read_bytes() != want for d in (da, db)):
                        row = Row(row.name, "FAIL", "—", "—", "unexpected source after repair")
                    out_rows.append(row)
                return out_rows

            f_fix = pool.submit(_run_fix_chain)
            resolvers.append(lambda f=f_fix: f.result())

            cmd_ctx = [qq, "x", "helper", "-b", "32", "rich.qq"]
            f_ctx_a = pool.submit(run, cmd_ctx, da, ea)
            f_ctx_b = pool.submit(run, cmd_ctx, db, eb)

            def _resolve_ctx(fa=f_ctx_a, fb=f_ctx_b, c=cmd_ctx) -> list[Row]:
                ra, rb = fa.result(), fb.result()
                row = stdout_result("tool:context-budget", c, ra, rb)
                sample = ra.stdout
                if len(sample) > 32 or not sample.endswith(b"...\n") or b"helper" not in sample:
                    row = Row(row.name, "FAIL", "—", "—", "unexpected bounded context")
                return [row]

            resolvers.append(_resolve_ctx)

            resolvers.append(submit_files("tool:doc", [qq, "doc", "-o", f"{oa}/doc.md", "rich.qq"], f"{oa}/doc.md",
                                          [qq, "doc", "-o", f"{ob}/doc.md", "rich.qq"], f"{ob}/doc.md", da, db, ea, eb))

            if os.path.isfile(VERIFY_EX):
                sa, sb = f"{oa}/smt", f"{ob}/smt"
                os.makedirs(sa); os.makedirs(sb)
                f_va = pool.submit(run, [qq, "verify", "--smt-dir", sa, VERIFY_EX], da, ea)
                f_vb = pool.submit(run, [qq, "verify", "--smt-dir", sb, VERIFY_EX], db, eb)

                def _resolve_smt(fa=f_va, fb=f_vb, d_a=sa, d_b=sb) -> list[Row]:
                    rva, rvb = fa.result(), fb.result()
                    fl_a, fl_b = sorted(os.listdir(d_a)), sorted(os.listdir(d_b))
                    if rva.returncode != 0 or rvb.returncode != 0:
                        return [Row("tool:verify-smt", "FAIL", "—", "—", f"rc={rva.returncode}/{rvb.returncode}")]
                    ba = rva.stdout + b"".join(f.encode() + open(f"{d_a}/{f}", "rb").read() for f in fl_a)
                    bb = rvb.stdout + b"".join(f.encode() + open(f"{d_b}/{f}", "rb").read() for f in fl_b)
                    ha, hb = sha12(ba), sha12(bb)
                    if ba == bb and fl_a == fl_b:
                        return [Row("tool:verify-smt", "PASS", ha, hb, f"{len(fl_a)} .smt2 files")]
                    return [Row("tool:verify-smt", "FAIL", ha, hb, f"files={len(fl_a)}/{len(fl_b)} {diff_summary(ba, bb)}")]

                resolvers.append(_resolve_smt)
            else:
                add_skip("tool:verify-smt", f"missing {VERIFY_EX}")

            resolvers.append(submit_files("tool:sync-lock", [qq, "sync"], f"{sync_a}/qq.lock",
                                          [qq, "sync"], f"{sync_b}/qq.lock", sync_a, sync_b, ea, eb))

            # 8. strings leak checks on bin/qq and direct-backend binary
            f_str_qq = pool.submit(check_strings_leak, qq, "qq")
            resolvers.append(lambda f=f_str_qq: [f.result()])
            if have_direct:
                f_str_dir = pool.submit(check_strings_leak, qq_direct, DIRECT_NAME)
                resolvers.append(lambda f=f_str_dir: [f.result()])
            else:
                add_skip(f"strings:{DIRECT_NAME}", f"missing {qq_direct}")

            for resolve in resolvers:
                rows.extend(resolve())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    elapsed = time.monotonic() - t0
    print("| Check | Status | SHA-256 A | SHA-256 B | Detail |")
    print("|---|---|---|---|---|")
    passed = failed = skipped = 0
    for r in rows:
        if r.status == "PASS":
            passed += 1
        elif r.status == "FAIL":
            failed += 1
        else:
            skipped += 1
        print(f"| `{r.name}` | {r.status} | `{r.sha_a}` | `{r.sha_b}` | {r.detail} |")
    print(f"\nTotal: {len(rows)} checks — {passed} PASS, {failed} FAIL, {skipped} SKIP ({elapsed:.2f}s)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
