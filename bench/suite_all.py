#!/usr/bin/env python3
"""Benchmark the qq CLI, code generators, package manager and standard library."""
import argparse
import gzip
import io
import os
import statistics
import subprocess
import tarfile
import tempfile
import time

if __package__:
    from .measure import BENCH_QQ, ROOT, RUN_A64, bench, fmt_rss, host, peak_rss, require_tools, run
else:
    from measure import BENCH_QQ, ROOT, RUN_A64, bench, fmt_rss, host, peak_rss, require_tools, run

SELFHOST = os.path.join(ROOT, "selfhost", "src", "main.qq")
HELLO_QQ = os.path.join(ROOT, "examples", "hello.qq")
STD_DIR = os.path.join(ROOT, "std")

CROSS_TARGETS = [
    "x86_64-linux",
    "aarch64-linux",
    "x86_64-windows",
    "wasm32",
    "aarch64-raw",
    "x86_64-raw",
]

ALL_SECTIONS = ("cli", "cross", "pkg", "stdlib")


def default_qq():
    cand = os.path.join(ROOT, "bin", "qq")
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return cand
    return os.path.join(ROOT, "target", "release", "qq")


def make_env(extra=None):
    env = os.environ.copy()
    env["QQ_STD"] = os.path.abspath(env.get("QQ_STD") or STD_DIR)
    if extra:
        env.update(extra)
    return env


def is_unsupported(msg):
    low = msg.lower()
    return any(k in low for k in (
        "unknown subcommand", "unknown target", "unsupported", "unknown flag",
        "not implemented", "no such file", "cannot find", "not supported",
    ))


def fmt_ms(med, mn):
    return f"{med:.2f} / {mn:.2f}"


def fmt_mbs(nbytes, ms):
    if not nbytes or ms <= 0:
        return "—"
    return f"{(nbytes / (1024 * 1024)) / (ms / 1e3):,.1f}"


def gen_synthetic_qq(path, n_fns):
    parts = [
        f"fn_{k}(x):\n a=x+{k}\n b=a*3+1\n c=b^(a>>2)\n if c>100: c-=50\n for i..4: c+=i+{k}\n c\n"
        for k in range(n_fns)
    ]
    parts.append(
        "main() uses io:\n s=0\n"
        + "".join(f" s+=fn_{k}({k})\n" for k in range(n_fns))
        + " print_u(s)\n"
    )
    txt = "".join(parts)
    with open(path, "w") as f:
        f.write(txt)
    return txt.count("\n")


def safe_bench(cmd, runs, warmup, cwd=ROOT, env=None, ok_codes=(0,)):
    try:
        med, mn, result = bench(cmd, runs, warmup, cwd, env, ok_codes, stable=False)
        tag = " *(rc=1)*" if result.returncode == 1 else ""
        return fmt_ms(med, mn) + tag, med, mn
    except (RuntimeError, OSError) as e:
        msg = str(e).splitlines()[0]
        return ("N/A" if is_unsupported(msg) else f"ERR ({msg[:48]})"), None, None


# ---------------------------------------------------------------------------
# Section 1: Compiler & ecosystem CLI commands
# ---------------------------------------------------------------------------

def run_cli(tmp, bins, runs, warmup):
    print("## 1. Compiler & Ecosystem CLI (median / min ms)\n")
    s5 = os.path.join(tmp, "syn5k.qq")
    s20 = os.path.join(tmp, "syn20k.qq")
    loc5 = gen_synthetic_qq(s5, 625)
    loc20 = gen_synthetic_qq(s20, 2500)
    env = make_env()

    cases = [
        ("selfhost: `check`", lambda b, t: [b, "check", SELFHOST], (0,)),
        ("selfhost: `sigs --no-deps`", lambda b, t: [b, "sigs", "--no-deps", SELFHOST], (0,)),
        ("selfhost: `sym emit_c_ex`", lambda b, t: [b, "sym", "emit_c_ex", SELFHOST], (0,)),
        ("selfhost: `map --summary`", lambda b, t: [b, "map", "--summary", SELFHOST], (0,)),
        ("selfhost: `fmt --check`", lambda b, t: [b, "fmt", "--check", SELFHOST], (0, 1)),
        ("selfhost: `verify --brief`", lambda b, t: [b, "verify", "--brief", SELFHOST], (0, 1)),
        ("selfhost: `doc`", lambda b, t: [b, "doc", "-o", f"{tmp}/doc_{t}.md", SELFHOST], (0,)),
        ("selfhost: `build -t aarch64`", lambda b, t: [b, "build", "-t", "aarch64", "-o", f"{tmp}/sh_{t}_a64", SELFHOST], (0,)),
        ("selfhost: `build -t c11`", lambda b, t: [b, "build", "-t", "c11", "-o", f"{tmp}/sh_{t}.c", SELFHOST], (0,)),
        ("selfhost: `build -t native -O3`", lambda b, t: [b, "build", "-t", "native", "-O3", "-o", f"{tmp}/sh_{t}_nat", SELFHOST], (0,)),
        (f"5k LOC ({loc5}): `check`", lambda b, t: [b, "check", s5], (0,)),
        (f"5k LOC ({loc5}): `build -t aarch64`", lambda b, t: [b, "build", "-t", "aarch64", "-o", f"{tmp}/s5_{t}_a64", s5], (0,)),
        (f"5k LOC ({loc5}): `build -t c11`", lambda b, t: [b, "build", "-t", "c11", "-o", f"{tmp}/s5_{t}.c", s5], (0,)),
        (f"5k LOC ({loc5}): `build -t native -O3`", lambda b, t: [b, "build", "-t", "native", "-O3", "-o", f"{tmp}/s5_{t}_nat", s5], (0,)),
        (f"20k LOC ({loc20}): `check`", lambda b, t: [b, "check", s20], (0,)),
        (f"20k LOC ({loc20}): `build -t aarch64`", lambda b, t: [b, "build", "-t", "aarch64", "-o", f"{tmp}/s20_{t}_a64", s20], (0,)),
        (f"20k LOC ({loc20}): `build -t c11`", lambda b, t: [b, "build", "-t", "c11", "-o", f"{tmp}/s20_{t}.c", s20], (0,)),
        (f"20k LOC ({loc20}): `build -t native -O3`", lambda b, t: [b, "build", "-t", "native", "-O3", "-o", f"{tmp}/s20_{t}_nat", s20], (0,)),
    ]

    hdr = "| Command | " + " | ".join(f"`{lbl}`" for lbl, _ in bins)
    sep = "|---|" + "---:|" * len(bins)
    if len(bins) == 2:
        hdr += " | Ratio (a64/qq) |"
        sep += "---:|"
    else:
        hdr += " |"
    print(hdr)
    print(sep)
    for title, mk, okc in cases:
        cells, meds = [], []
        for idx, (_, bpath) in enumerate(bins):
            cell, med, _ = safe_bench(mk(bpath, idx), runs=runs, warmup=warmup, env=env, ok_codes=okc)
            cells.append(cell)
            meds.append(med)
        row = f"| {title} | " + " | ".join(cells)
        if len(bins) == 2:
            rat = f"{meds[1]/meds[0]:.2f}×" if (meds[0] and meds[1]) else "—"
            row += f" | {rat} |"
        else:
            row += " |"
        print(row)

    rss_notes = []
    for idx, (lbl, bpath) in enumerate(bins):
        try:
            size = peak_rss([bpath, "build", "-t", "aarch64", "-o", f"{tmp}/rss_{idx}", SELFHOST], env=env)
        except (OSError, subprocess.CalledProcessError):
            size = None
        if size is not None:
            rss_notes.append(f"`{lbl}` selfhost `-t aarch64` RSS = {fmt_rss(size)}")
    if rss_notes:
        print("\n- " + " | ".join(rss_notes))
    print()


# ---------------------------------------------------------------------------
# Section 2: Cross-compilation targets
# ---------------------------------------------------------------------------

def run_cross(tmp, bins, runs, warmup):
    print("## 2. Cross-Targets (compile median / min ms & binary bytes)\n")
    env = make_env()
    raw_hello = os.path.join(tmp, "raw_hello.qq")
    with open(raw_hello, "w") as f:
        f.write("main() int: 42\n")
    raw_bench = os.path.join(tmp, "raw_bench.qq")
    with open(raw_bench, "w") as f:
        f.write("main(n uint) uint:\n a=0\n for i..n: a^=i*0x9e3779b97f4a7c15\n a\n")
    progs = [("hello.qq", HELLO_QQ, raw_hello), (os.path.basename(BENCH_QQ), BENCH_QQ, raw_bench)]
    hdr = "| Program | Target | " + " | ".join(f"`{lbl}` ms | `{lbl}` B" for lbl, _ in bins) + " |"
    sep = "|---|---|" + "---:|---:|" * len(bins)
    print(hdr)
    print(sep)
    for pname, ppath, rpath in progs:
        for tgt in CROSS_TARGETS:
            src = rpath if tgt.endswith("-raw") else ppath
            cells = []
            for idx, (_, bpath) in enumerate(bins):
                out = os.path.join(tmp, f"x_{pname}_{tgt}_{idx}.out")
                cell, med, _ = safe_bench([bpath, "build", "-t", tgt, "-o", out, src], runs=runs, warmup=warmup, env=env)
                sz = f"{os.path.getsize(out):,}" if (med is not None and os.path.isfile(out)) else "—"
                cells.extend([cell, sz])
            print(f"| `{pname}` | `{tgt}` | " + " | ".join(cells) + " |")
    print()


# ---------------------------------------------------------------------------
# Section 3: Package manager (temp file:// sparse index + real .tar.gz)
# ---------------------------------------------------------------------------

def _make_sparse_registry(reg_dir):
    os.makedirs(os.path.join(reg_dir, "index"), exist_ok=True)
    os.makedirs(os.path.join(reg_dir, "pkgs"), exist_ok=True)
    tgz_path = os.path.join(reg_dir, "pkgs", "tiny-0.1.0.tar.gz")
    toml_bytes = b'name = "tiny"\nversion = "0.1.0"\nentry = "src/tiny.qq"\nsrc = "src"\n'
    src_lines = ["/// Tiny benchmark package.\n"]
    for k in range(120):
        src_lines.append(f"helper_{k}(x uint) uint: x * {k + 3} ^ {k * 17 + 1}\n")
    src_lines.append("answer() uint: helper_0(42) + helper_119(7)\n")
    src_bytes = "".join(src_lines).encode("utf-8")
    with tarfile.open(tgz_path, "w:gz", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in (("tiny-0.1.0/qq.toml", toml_bytes), ("tiny-0.1.0/src/tiny.qq", src_bytes)):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o644
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(data))
    idx = '[[version]]\nnum = "0.1.0"\nsource = "tar:pkgs/tiny-0.1.0.tar.gz"\n'
    with open(os.path.join(reg_dir, "index", "tiny.toml"), "w") as f:
        f.write(idx)
    return os.path.getsize(tgz_path)


def run_pkg(tmp, bins, runs, warmup):
    print("## 3. Package Manager (temp `file://` sparse index + `.tar.gz`, median / min ms)\n")
    reg_dir = os.path.join(tmp, "registry")
    tgz_sz = _make_sparse_registry(reg_dir)
    reg_url = f"file://{reg_dir}"

    ops = [
        "init",
        "get (cold .tar.gz)",
        "sync (warm)",
        "pkg-verify",
        "list --json",
        "cache ls",
    ]
    results = {op: [] for op in ops}

    for idx, (lbl, bpath) in enumerate(bins):
        def _measure_init():
            ts = []
            for k in range(warmup + runs):
                name = f"p_init_{idx}_{k}"
                t0 = time.perf_counter()
                run([bpath, "init", name], cwd=tmp, env=make_env())
                dt = (time.perf_counter() - t0) * 1e3
                if k >= warmup:
                    ts.append(dt)
            return fmt_ms(statistics.median(ts), min(ts))

        def _measure_cold_get():
            ts = []
            last_proj, last_cache = None, None
            for k in range(warmup + runs):
                name = f"p_get_{idx}_{k}"
                proj = os.path.join(tmp, name)
                cache = os.path.join(tmp, f"p_cache_{idx}_{k}")
                os.makedirs(cache, exist_ok=True)
                run([bpath, "init", name], cwd=tmp, env=make_env())
                env = make_env({"QQ_REGISTRY": reg_url, "QQ_CACHE": cache})
                t0 = time.perf_counter()
                run([bpath, "get", "tiny@0.1.0"], cwd=proj, env=env)
                dt = (time.perf_counter() - t0) * 1e3
                if k >= warmup:
                    ts.append(dt)
                last_proj, last_cache = proj, cache
            return fmt_ms(statistics.median(ts), min(ts)), last_proj, last_cache

        try:
            results["init"].append(_measure_init())
        except (RuntimeError, OSError) as e:
            msg = str(e).splitlines()[0]
            results["init"].append("N/A" if is_unsupported(msg) else f"ERR ({msg[:42]})")

        warm_proj, warm_cache = None, None
        try:
            cell, warm_proj, warm_cache = _measure_cold_get()
            results["get (cold .tar.gz)"].append(cell)
        except (RuntimeError, OSError) as e:
            msg = str(e).splitlines()[0]
            results["get (cold .tar.gz)"].append("N/A" if is_unsupported(msg) else f"ERR ({msg[:42]})")

        for op, args in (
            ("sync (warm)", ["sync"]),
            ("pkg-verify", ["pkg-verify"]),
            ("list --json", ["list", "--json"]),
            ("cache ls", ["cache", "ls"]),
        ):
            if warm_proj is None:
                results[op].append("SKIP")
                continue
            env = make_env({"QQ_REGISTRY": reg_url, "QQ_CACHE": warm_cache})
            cell, _, _ = safe_bench([bpath, *args], runs=runs, warmup=warmup, cwd=warm_proj, env=env)
            results[op].append(cell)

    print(f"- Fixture: `tiny@0.1.0` (`tiny-0.1.0.tar.gz`, {tgz_sz:,} B compressed, USTAR)\n")
    print("| Operation | " + " | ".join(f"`{lbl}`" for lbl, _ in bins) + " |")
    print("|---|" + "---:|" * len(bins))
    for op in ops:
        print(f"| `{op}` | " + " | ".join(results[op]) + " |")
    print()


# ---------------------------------------------------------------------------
# Section 4: Stdlib microbenchmarks (in-process clock_ns, setup excluded)
# ---------------------------------------------------------------------------

def _stdlib_sources(gz_path, tar_path):
    """Return list of (name, bytes_per_iter, qq_source, extra_args, required_std_file)."""
    specs = []

    specs.append(("crypto.sha256 (16 MiB)", 16 * 1024 * 1024, """\
import std/crypto
main() uses io alloc mem:
 n = 16777216 + (args_len() >> 20)
 buf = alloc(n)
 x = 0x123456789abcdef
 for i..n:
  x = x * 6364136223846793005 + 1442695040888963407
  buf[i] = (x >> 56) as byte
 dig byte[32]
 crypto.sha256(buf, n, dig.ptr)
 t0 = clock_ns()
 crypto.sha256(buf, n, dig.ptr)
 dt = clock_ns() - t0
 chk = (dig[0] as uint) | ((dig[1] as uint) << 8) | ((dig[2] as uint) << 16) | ((dig[3] as uint) << 24)
 print_u(dt); print_u(chk)
 free(buf)
""", [], "crypto.qq"))

    specs.append(("crypto.hmac_sha256 (100k)", 100_000 * 64, """\
import std/crypto
main() uses io mem:
 iters = 100000 + (args_len() >> 20)
 key byte[32]; msg byte[64]; tag byte[32]
 for i..32: key[i] = (i * 7 + 3) as byte
 for i..64: msg[i] = (i * 13 + 5) as byte
 t0 = clock_ns()
 chk = 0
 for _i..iters:
  crypto.hmac_sha256(key.ptr, 32, msg.ptr, 64, tag.ptr)
  msg[0] ^= tag[0]
  chk += tag[0] as uint
 dt = clock_ns() - t0
 print_u(dt); print_u(chk)
""", [], "crypto.qq"))

    specs.append(("crypto.b64_encode (8 MiB)", 8 * 1024 * 1024, """\
import std/crypto
import std/str
main() uses io alloc mem:
 n = 8388608 + (args_len() >> 20)
 buf = alloc(n)
 for i..n: buf[i] = ((i * 31 + 17) & 255) as byte
 out = str.buf_with_cap(((n + 2) / 3) * 4)
 crypto.b64_encode(buf, n, &out)
 out.clear()
 t0 = clock_ns()
 crypto.b64_encode(buf, n, &out)
 dt = clock_ns() - t0
 print_u(dt); print_u(out.len ^ (out.ptr[0] as uint) ^ (out.ptr[out.len - 1] as uint))
 out.close(); free(buf)
""", [], "crypto.qq"))

    specs.append(("crypto.b64_decode (8 MiB)", 8 * 1024 * 1024, """\
import std/crypto
import std/str
main() uses io alloc mem:
 n = 8388608 + (args_len() >> 20)
 buf = alloc(n)
 for i..n: buf[i] = ((i * 31 + 17) & 255) as byte
 enc = str.buf_with_cap(((n + 2) / 3) * 4)
 crypto.b64_encode(buf, n, &enc)
 dec = str.buf_with_cap(n)
 _=crypto.b64_decode(enc.as_str(), &dec)
 dec.clear()
 t0 = clock_ns()
 ok = crypto.b64_decode(enc.as_str(), &dec)
 dt = clock_ns() - t0
 chk = (if ok: 1 else: 0) ^ dec.len ^ (dec.ptr[n - 1] as uint)
 print_u(dt); print_u(chk)
 dec.close(); enc.close(); free(buf)
""", [], "crypto.qq"))

    specs.append(("crypto.hex_encode (8 MiB)", 8 * 1024 * 1024, """\
import std/crypto
main() uses io alloc mem:
 n = 8388608 + (args_len() >> 20)
 buf = alloc(n)
 out = alloc(n * 2)
 for i..n: buf[i] = ((i * 29 + 11) & 255) as byte
 crypto.hex_encode(buf, n, out)
 t0 = clock_ns()
 crypto.hex_encode(buf, n, out)
 dt = clock_ns() - t0
 print_u(dt); print_u((out[0] as uint) | ((out[n * 2 - 1] as uint) << 8) | (n << 16))
 free(out); free(buf)
""", [], "crypto.qq"))

    specs.append(("crypto.hex_decode (8 MiB)", 8 * 1024 * 1024, """\
import std/crypto
import std/str
main() uses io alloc mem:
 n = 8388608 + (args_len() >> 20)
 buf = alloc(n)
 hx = alloc(n * 2)
 for i..n: buf[i] = ((i * 29 + 11) & 255) as byte
 crypto.hex_encode(buf, n, hx)
 hs = hx[0..n * 2] as str
 dec = str.buf_with_cap(n)
 _=crypto.hex_decode(hs, &dec)
 dec.clear()
 t0 = clock_ns()
 ok = crypto.hex_decode(hs, &dec)
 dt = clock_ns() - t0
 chk = (if ok: 1 else: 0) ^ dec.len ^ (dec.ptr[n - 1] as uint)
 print_u(dt); print_u(chk)
 dec.close(); free(hx); free(buf)
""", [], "crypto.qq"))

    json_builder = """\
_build_json(n uint) str.Buf uses alloc mem:
 b = str.buf_with_cap(n * 76 + 64)
 b.push_byte('{')
 for i..n:
  b.push("\\"k"); b.push_u64(i)
  b.push("\\":{\\"id\\":"); b.push_u64(i)
  b.push(",\\"name\\":\\"item_abcdef_"); b.push_u64(i)
  b.push("\\",\\"ok\\":true,\\"tags\\":[1,2,3]},")
 b.push("\\"target\\":424242}")
 b
"""
    specs.append(("json.validate (~4 MiB)", -1, f"""\
import std/json
import std/str
{json_builder}
main() uses io alloc mem:
 n = 56000 + (args_len() >> 20)
 b = _build_json(n)
 s = b.as_str()
 t0 = clock_ns()
 ok = json.validate(s)
 dt = clock_ns() - t0
 print_u(dt); print_u(if ok: s.len else: 0); print_u(s.len)
 b.close()
""", [], "json.qq"))

    specs.append(("json.obj_get (~4 MiB)", -1, f"""\
import std/json
import std/str
{json_builder}
main() uses io alloc mem:
 n = 56000 + (args_len() >> 20)
 b = _build_json(n)
 s = b.as_str()
 t0 = clock_ns()
 v = json.obj_get(s, "target") ?? ""
 dt = clock_ns() - t0
 print_u(dt); print_u(v.len * 1000 + (if v.len > 0: v[0] as uint else: 0)); print_u(s.len)
 b.close()
""", [], "json.qq"))

    specs.append(("gzip.crc32 (16 MiB)", 16 * 1024 * 1024, """\
import std/gzip
main() uses io alloc mem:
 n = 16777216 + (args_len() >> 20)
 buf = alloc(n)
 for i..n: buf[i] = ((i * 37 + 13) & 255) as byte
 t0 = clock_ns()
 c = gzip.crc32(buf[0..n])
 dt = clock_ns() - t0
 print_u(dt); print_u(c)
 free(buf)
""", [], "gzip.qq"))

    specs.append(("gzip.decompress (4 MiB)", 4 * 1024 * 1024, """\
import std/gzip
import std/fs
import std/str
main() uses io alloc mem panic:
 raw = fs.read_all(arg(1)) !_: trap()
 t0 = clock_ns()
 out = gzip.decompress_str(raw.as_str(), 8388608) !_: trap()
 dt = clock_ns() - t0
 print_u(dt); print_u(out.len ^ (out.ptr[0] as uint) ^ (out.ptr[out.len - 1] as uint))
 out.close()
""", [gz_path], "gzip.qq"))

    specs.append(("tar.parse (1000 entries)", 0, """\
import std/tar
import std/fs
main() uses io alloc mem panic:
 raw = fs.read_all(arg(1)) !_: trap()
 t0 = clock_ns()
 ents = tar.parse_str(raw.as_str(), 50000, 134217728) !_: trap()
 dt = clock_ns() - t0
 print_u(dt); print_u(ents.len())
 ents.close()
""", [tar_path], "tar.qq"))

    specs.append(("str.is_utf8 (16 MiB)", 16 * 1024 * 1024, """\
import std/str
main() uses io alloc mem:
 n = 16777216 + (args_len() >> 20)
 buf = alloc(n)
 for i..n: buf[i] = ('a' as uint + (i & 15)) as byte
 s = buf[0..n] as str
 t0 = clock_ns()
 ok = str.is_utf8(s)
 dt = clock_ns() - t0
 print_u(dt); print_u(if ok: n else: 0)
 free(buf)
""", [], "str.qq"))

    specs.append(("str.find (16 MiB)", 16 * 1024 * 1024, """\
import std/str
main() uses io alloc mem:
 n = 16777216 + (args_len() >> 20)
 buf = alloc(n)
 for i..n: buf[i] = ('a' as uint + (i & 15)) as byte
 nd = "needle_xyz"
 memcpy((buf as uint + n - 16) as *byte, nd.ptr, nd.len)
 s = buf[0..n] as str
 t0 = clock_ns()
 pos = str.find(s, nd) ?? 0
 dt = clock_ns() - t0
 print_u(dt); print_u(pos)
 free(buf)
""", [], "str.qq"))

    specs.append(("str.parse_u64 (1M)", 1_000_000 * 16, """\
import std/str
main() uses io alloc mem:
 n = 1000000 + (args_len() >> 20)
 tab = alloc(1024 * 16)
 x = 987654321
 for i..1024:
  o = i * 16
  for j..16:
   x = x * 6364136223846793005 + 1442695040888963407
   tab[o + j] = ('0' as uint + ((x >> 56) % 10)) as byte
 t0 = clock_ns()
 sum = 0
 for i..n:
  o = (i & 1023) * 16
  v = str.parse_u64(tab[o..o + 16] as str) !_: 0
  sum += v
 dt = clock_ns() - t0
 print_u(dt); print_u(sum)
 free(tab)
""", [], "str.qq"))

    for kind, fill in (
        ("random", "x = x * 6364136223846793005 + 1442695040888963407; a[i] = x"),
        ("sorted", "a[i] = i"),
        ("reverse", "a[i] = n - i"),
        ("equal", "a[i] = 424242"),
    ):
        specs.append((f"sort.sort_u64 {kind} (2M)", 2_000_000 * 8, f"""\
import std/sort
main() uses io alloc mem:
 n = 2000000 + (args_len() >> 20)
 a = alloc(n * 8) as *uint
 x = 0x123456789abcdef
 _=x
 for i..n:
  {fill}
 before_sum=0; before_sq=0
 for i..n:
  v=a[i]%1000000007
  before_sum=(before_sum+v)%1000000007
  before_sq=(before_sq+v*v)%1000000007
 t0 = clock_ns()
 sort.sort_u64(a, n)
 dt = clock_ns() - t0
 ordered = 1
 for i..n:
  if i > 0 && a[i - 1] > a[i]:
   ordered = 0
   break
 after_sum=0; after_sq=0
 for i..n:
  v=a[i]%1000000007
  after_sum=(after_sum+v)%1000000007
  after_sq=(after_sq+v*v)%1000000007
 valid=if ordered&&before_sum==after_sum&&before_sq==after_sq: 1 else: 0
 print_u(dt); print_u(valid); print_u(a[0] ^ a[n >> 1] ^ a[n - 1]); print_u(n * 8)
 free(a as *byte)
""", [], "sort.qq"))

    specs.append(("sort.sort_u64 dispatch boundaries", sum((192, 193, 2048, 2049, 262143, 262144)) * 8, """\
import std/sort
main() uses io alloc mem:
 sizes uint[6]=[192,193,2048,2049,262143,262144]
 a=alloc(262144*8) as *uint
 valid=1; fingerprint=0; elapsed=0
 for n in sizes:
  x=0x123456789abcdef
  for i..n:
   x=x*6364136223846793005+1442695040888963407
   a[i]=x
  before_sum=0; before_sq=0
  for i..n:
   v=a[i]%1000000007
   before_sum=(before_sum+v)%1000000007
   before_sq=(before_sq+v*v)%1000000007
  t0=clock_ns()
  sort.sort_u64(a,n)
  elapsed+=clock_ns()-t0
  for i in 1..n:
   if a[i-1]>a[i]: valid=0
  after_sum=0; after_sq=0
  for i..n:
   v=a[i]%1000000007
   after_sum=(after_sum+v)%1000000007
   after_sq=(after_sq+v*v)%1000000007
  if before_sum!=after_sum||before_sq!=after_sq: valid=0
  fingerprint^=a[0]^a[n>>1]^a[n-1]
 print_u(elapsed); print_u(valid); print_u(fingerprint); print_u(4230152)
 free(a as *byte)
""", [], "sort.qq"))

    specs.append(("map.U64Map (500k+500k)", 0, """\
import std/map
main() uses io alloc mem:
 n = 500000 + (args_len() >> 20)
 t0 = clock_ns()
 use m = map.u64_new()
 for i..n:
  m.set(i * 0x9e3779b97f4a7c15 + 1, i ^ 0x5a5a5a5a)
 sum = 0
 for i..n:
  sum += m.get((i + 125000) * 0x9e3779b97f4a7c15 + 1) ?? 0
 dt = clock_ns() - t0
 print_u(dt); print_u(sum)
""", [], "map.qq"))

    specs.append(("map.StrMap (200k+200k)", 0, """\
import std/map
main() uses io alloc mem:
 n = 200000 + (args_len() >> 20)
 tot = n + 50000
 arena = alloc(tot * 16)
 for i..tot:
  o = i * 16
  v = i * 0x9e3779b97f4a7c15 + 1
  for j..16:
   arena[o + j] = ('a' as uint + ((v >> (j * 4)) & 15)) as byte
 t0 = clock_ns()
 use m = map.str_new()
 for i..n:
  o = i * 16
  m.set(arena[o..o + 16] as str, i ^ 0x3c3c)
 sum = 0
 for i..n:
  o = (i + 50000) * 16
  sum += m.get(arena[o..o + 16] as str) ?? 0
 dt = clock_ns() - t0
 print_u(dt); print_u(sum)
 free(arena)
""", [], "map.qq"))

    specs.append(("sync.Atomic.add (10M)", 0, """\
import std/sync
main() uses io mem sync:
 n = 10000000 + (args_len() >> 20)
 a = sync.atomic(0)
 t0 = clock_ns()
 for _i..n:
  _=a.add(1)
 dt = clock_ns() - t0
 print_u(dt); print_u(a.load())
""", [], "sync.qq"))

    specs.append(("sync.par_for (64M)", 0, """\
import std/sync
_work(lo uint, hi uint, raw uint):
 out = raw as *sync.Atomic
 acc = 0xcbf29ce484222325
 for i in lo..hi:
  acc ^= i * 0x9e3779b97f4a7c15
  acc *= 0x100000001b3
  acc ^= acc >> 33
 _=out.add(acc)
main() uses io alloc mem sync panic:
 n = 64000000 + (args_len() >> 20)
 p = sync.pool_new(0) !_: trap()
 acc = sync.atomic(0)
 sync.par_for(&p, 1024, _work, (&acc) as uint)
 acc.store(0)
 t0 = clock_ns()
 sync.par_for(&p, n, _work, (&acc) as uint)
 dt = clock_ns() - t0
 print_u(dt); print_u(acc.load())
""", [], "sync.qq"))

    specs.append(("sync.Chan (200k msgs)", 0, """\
import std/sync
struct CArg:
 ch *sync.Chan<uint>
 n uint
_prod(raw uint):
 ca = raw as *CArg
 for i..ca.n:
  _=ca.ch.send(i)
 ca.ch.shutdown()
main() uses io alloc mem sync panic:
 n = 200000 + (args_len() >> 20)
 ch = sync.chan<uint>(1024)
 defer ch.close()
 ca = CArg{ch=&ch n=n}
 t0 = clock_ns()
 th = sync.spawn(_prod, (&ca) as uint) !_: trap()
 sum = 0
 while ch.recv() as v:
  sum += v
 _=th.join()
 dt = clock_ns() - t0
 print_u(dt); print_u(sum)
""", [], "sync.qq"))

    return specs


def _make_archive_fixtures(tmp):
    gz_path = os.path.join(tmp, "payload4m.gz")
    raw = (b"qq-gzip-bench-line-0123456789abcdef\n" * 116509)[: 4 * 1024 * 1024]
    with open(gz_path, "wb") as f:
        f.write(gzip.compress(raw, compresslevel=6))

    tar_path = os.path.join(tmp, "entries1k.tar")
    body = b"x(a uint) uint: a + 1\n"
    with tarfile.open(tar_path, "w", format=tarfile.USTAR_FORMAT) as tf:
        for i in range(1000):
            ti = tarfile.TarInfo(name=f"pkg/f{i:04d}.qq")
            ti.size = len(body)
            ti.mode = 0o644
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(body))
    return gz_path, tar_path


def _bench_timed_bin(bpath, extra_args, runs, warmup):
    cmd = [bpath, *extra_args]
    ts = []
    previous = None
    for i in range(warmup + runs):
        output = run(cmd).stdout
        if output.endswith("\n"):
            output = output[:-1]
        lines = output.splitlines()
        if len(lines) not in (2, 3, 4) or not all(x.isdecimal() for x in lines) or int(lines[0]) == 0:
            raise RuntimeError(f"bad output: {lines}")
        if previous is not None and previous != lines[1:]:
            raise AssertionError(f"Inconsistent checksum or byte count for {bpath}")
        previous = lines[1:]
        if i >= warmup:
            ts.append(int(lines[0]) / 1e6)
    if len(lines) == 4 and lines[1] != "1":
        raise AssertionError(f"sorted order check failed for {bpath}")
    chk = lines[2] if len(lines) == 4 else lines[1]
    nbytes = int(lines[3]) if len(lines) == 4 else int(lines[2]) if len(lines) == 3 else 0
    return statistics.median(ts), min(ts), chk, nbytes


def run_stdlib(tmp, bins, runs, warmup, subfilter=None):
    print("## 4. Stdlib Microbenchmarks (in-process `clock_ns`, median / min ms & MiB/s)\n")
    gz_path, tar_path = _make_archive_fixtures(tmp)
    specs = _stdlib_sources(gz_path, tar_path)
    if subfilter:
        for prefix in subfilter:
            if not any(name.lower().startswith(prefix) for name, *_ in specs):
                raise SystemExit(f"unknown stdlib benchmark prefix {prefix!r}")
    env = make_env()

    cols = []
    for lbl, bpath in bins:
        cols.append((f"{lbl} native -O3", bpath, ["-t", "native", "-O3", "--release"]))
        if RUN_A64:
            cols.append((f"{lbl} aarch64", bpath, ["-t", "aarch64", "--release"]))

    hdr = "| Benchmark | " + " | ".join(f"`{cl}` ms | MiB/s" for cl, _, _ in cols) + " | Checksum |"
    sep = "|---|" + "---:|---:|" * len(cols) + "---:|"
    print(hdr)
    print(sep)

    for si, (name, nbytes, src, extra, req_std) in enumerate(specs):
        if subfilter and not any(name.lower().startswith(sf) for sf in subfilter):
            continue
        if not os.path.isfile(os.path.join(STD_DIR, req_std)):
            na = " | ".join(["SKIP (missing)", "—"] * len(cols))
            print(f"| `{name}` | {na} | — |")
            continue
        pq = os.path.join(tmp, f"std_{si}.qq")
        with open(pq, "w") as f:
            f.write(src)
        cells, chks = [], set()
        for ci, (_, bpath, flags) in enumerate(cols):
            bp = os.path.join(tmp, f"std_{si}_{ci}")
            try:
                run([bpath, "build", *flags, "-o", bp, pq], env=env)
                med, mn, chk, dyn_b = _bench_timed_bin(bp, extra, runs=runs, warmup=warmup)
                if nbytes < 0 and dyn_b <= 0:
                    raise RuntimeError("missing workload byte count")
                nb = dyn_b if nbytes < 0 else nbytes
                chks.add((chk, nb))
                cells.extend([fmt_ms(med, mn), fmt_mbs(nb, med)])
            except (RuntimeError, OSError) as e:
                msg = str(e).splitlines()[0]
                tag = "N/A" if is_unsupported(msg) else f"ERR ({msg[:36]})"
                cells.extend([tag, "—"])
        if len(chks) == 0:
            chk_s = "—"
        elif len(chks) == 1:
            chk_s = f"`{next(iter(chks))[0]}`"
        else:
            raise AssertionError(f"{name} checksum or byte count mismatch: {sorted(chks)}")
        print(f"| `{name}` | " + " | ".join(cells) + f" | {chk_s} |")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_sections(raw_list):
    if not raw_list:
        return set(ALL_SECTIONS), None
    secs, std_sub = set(), []
    for item in raw_list:
        for tok in item.split(","):
            t = tok.strip().lower()
            if not t:
                continue
            if t == "all":
                return set(ALL_SECTIONS), None
            if t.startswith("stdlib:") and t != "stdlib:":
                secs.add("stdlib")
                std_sub.append(t.split(":", 1)[1])
            elif t in ALL_SECTIONS:
                secs.add(t)
            else:
                raise SystemExit(f"unknown section '{t}' (expected: {', '.join(ALL_SECTIONS)}, all)")
    if not secs:
        raise SystemExit("empty --section")
    return secs, (std_sub or None)


def main():
    ap = argparse.ArgumentParser(description="Full qq compiler, cross-target, pkg, and stdlib benchmark suite.")
    ap.add_argument("--qq", default=default_qq(), help="Primary qq compiler binary (default: ./bin/qq or ./target/release/qq)")
    ap.add_argument("--qq-a64", default=None, help="Optional second qq binary (e.g. ./bin/qq-a64 stage3_a64)")
    ap.add_argument("--section", action="append", default=[], help="Comma-separated filter: cli,cross,pkg,stdlib[,stdlib:crypto]")
    ap.add_argument("--runs", type=int, default=5, help="Measured iterations per benchmark (default: 5)")
    ap.add_argument("--warmup", type=int, default=2, help="Warmup iterations per benchmark (default: 2)")
    args = ap.parse_args()
    if args.runs < 1 or args.warmup < 0:
        ap.error("--runs must be positive and --warmup must be nonnegative")

    qq_bin = os.path.abspath(args.qq)
    bins = [("qq", qq_bin)]
    if args.qq_a64:
        bins.append(("qq-a64", os.path.abspath(args.qq_a64)))
    require_tools(*(path for _, path in bins))

    secs, std_sub = parse_sections(args.section)
    print("# qq Full-Feature Benchmark Suite")
    print(f"- Host: {host()}")
    print("- Binaries: " + " | ".join(f"`{lbl}` = `{p}`" for lbl, p in bins))
    print(f"- Sections: `{','.join(sorted(secs))}` | runs={args.runs}, warmup={args.warmup}\n")

    with tempfile.TemporaryDirectory(prefix="qq_all_") as tmp:
        if "cli" in secs:
            run_cli(tmp, bins, args.runs, args.warmup)
        if "cross" in secs:
            run_cross(tmp, bins, args.runs, args.warmup)
        if "pkg" in secs:
            run_pkg(tmp, bins, args.runs, args.warmup)
        if "stdlib" in secs:
            run_stdlib(tmp, bins, args.runs, args.warmup, subfilter=std_sub)


if __name__ == "__main__":
    main()
