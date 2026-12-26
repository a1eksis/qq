#!/usr/bin/env python3
"""Reproducible multi-language benchmark for the default qq build and reference programs."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TASKS_DIR = Path(__file__).resolve().parent / "tasks"

TASK_ARGS = {
    "06_cli_filter": ["WARN", "25000"],
}

# Standalone single-function `tot` snippets for source-token calibration.
TOT_CALIBRATION = [
    ("qq (inferred ret)", "tot(p,q,r f64){s=p*q;t=s*r;s+t}"),
    ("qq (explicit ret)", "tot(p,q,r f64) f64{s=p*q;t=s*r;s+t}"),
    ("ilo (README verbatim, src-only)", None),  # loaded from tasks/01_tot/ilo_calibration.txt
    ("Python (short names)", "def tot(p,q,r):s=p*q;t=s*r;return s+t"),
    ("Python (typed)", "def tot(p: float, q: float, r: float) -> float:\n    s = p * q\n    t = s * r\n    return s + t"),
    ("Rust", "fn tot(p: f64, q: f64, r: f64) -> f64 { let s = p * q; let t = s * r; s + t }"),
    ("Go", "func tot(p, q, r float64) float64 { s := p * q; t := s * r; return s + t }"),
    ("C", "double tot(double p, double q, double r) { double s = p * q; double t = s * r; return s + t; }"),
]


def resolve_tiktoken():
    env_path = os.environ.get("QQ_TIKTOKEN_PATH")
    candidates = [Path(env_path)] if env_path else []
    candidates.append(ROOT / "node_modules" / "js-tiktoken")
    for cand in candidates:
        if cand and cand.is_dir():
            return str(cand.resolve())
    return None


def tokenize_batch(items):
    """Return {key: {o200k, cl100k}} using Node + js-tiktoken, or None if unavailable."""
    mod = resolve_tiktoken()
    if not mod or not shutil.which("node"):
        return None
    js = (
        "const fs = require('fs');"
        "const { getEncoding } = require(process.argv[1]);"
        "const o = getEncoding('o200k_base'), c = getEncoding('cl100k_base');"
        "const data = JSON.parse(fs.readFileSync(0, 'utf8'));"
        "const out = {};"
        "for (const [k, s] of Object.entries(data)) {"
        "  out[k] = { o200k: o.encode(s, [], []).length, cl100k: c.encode(s, [], []).length };"
        "}"
        "process.stdout.write(JSON.stringify(out));"
    )
    proc = subprocess.run(
        ["node", "-e", js, mod],
        input=json.dumps(items).encode("utf-8"),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def timed_run(cmd, cwd=None, env=None, runs=5, warmup=1):
    for _ in range(warmup):
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, check=True, timeout=60)
    times_ms = []
    out = None
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, check=True, timeout=60)
        times_ms.append((time.perf_counter_ns() - t0) / 1e6)
        text = r.stdout.decode("utf-8").strip()
        if out is None:
            out = text
        elif text != out:
            raise ValueError(f"stdout changed across runs of {cmd!r} from {out!r} to {text!r}")
    return statistics.median(times_ms), out


def timed_compile(build_fn, runs=3):
    times_ms = []
    size_bytes = 0
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        out_path = build_fn()
        times_ms.append((time.perf_counter_ns() - t0) / 1e6)
        size_bytes = out_path.stat().st_size
    return statistics.median(times_ms), size_bytes, out_path


def tool_version(cmd):
    if not shutil.which(cmd[0]) and not Path(cmd[0]).is_file():
        return None
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    txt = (r.stdout or r.stderr).strip().splitlines()
    return txt[0] if txt else "unknown"


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_revision():
    try: return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError): return None


def split_qq_tests(src):
    """Separate benchmark fixtures from their top-level indented tests without reformatting."""
    out, tests = [], []
    skipping = False
    for line in src.splitlines(keepends=True):
        if line.startswith(("test ", "test\t")):
            if not line.rstrip().endswith(":"):
                raise ValueError("benchmark fixtures require indented qq test blocks")
            skipping = True
        elif not line[0].isspace():
            skipping = False
        (tests if skipping else out).append(line)
    return "".join(out), "".join(tests)


def strip_qq_tests(src):
    return split_qq_tests(src)[0]


def check_qq_task(qq_bin, src_path, env):
    def report(command):
        result = subprocess.run([str(qq_bin), command, "--json", str(src_path)],
                                cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError(f"qq {command} failed on {src_path}:\n{result.stdout}\n{result.stderr}")
        data = json.loads(result.stdout)
        if not isinstance(data, dict):
            raise ValueError(f"invalid qq {command} report for {src_path}: {data!r}")
        return data

    diff = report("d")
    if (any(type(diff.get(k)) is not int for k in ("total", "passed", "failed"))
            or diff["total"] <= 0 or diff["passed"] != diff["total"]
            or diff["failed"] != 0 or diff.get("skipped", 0) != 0):
        raise ValueError(f"qq d did not pass all tests on {src_path}: {diff!r}")
    safe = report("safety")
    required_zero = ("root_unsafe_blocks", "root_uses_mem", "ownership_errors", "possible_leaks")
    if safe.get("ok") is not True or any(type(safe.get(k)) is not int or safe[k] for k in required_zero):
        raise ValueError(f"{src_path} failed the benchmark safety checks with {safe!r}")
    return safe


def run_suite(qq_bin, compile_runs, exec_runs, warmup):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    tasks = sorted(p.name for p in TASKS_DIR.iterdir() if p.is_dir() and (p / "prog.qq").is_file())
    has_clang = bool(shutil.which("clang"))
    has_rustc = bool(shutil.which("rustc"))
    has_go = bool(shutil.which("go"))
    has_py = bool(shutil.which("python3"))

    # Collect all sources for single-pass tokenization
    tok_inputs = {}
    src_stats = {}
    lang_exts = [("qq", "prog.qq"), ("c", "prog.c"), ("rs", "prog.rs"), ("go", "prog.go"), ("py", "prog.py")]
    for t in tasks:
        src_stats[t] = {}
        for lang, fname in lang_exts:
            p = TASKS_DIR / t / fname
            if p.is_file():
                text = p.read_text(encoding="utf-8")
                tok_inputs[f"{t}:{lang}"] = text
                src_stats[t][lang] = {"chars": len(text), "loc": len(text.splitlines())}
                if lang == "qq":
                    code_only = strip_qq_tests(text)
                    tok_inputs[f"{t}:qq_code"] = code_only
                    src_stats[t]["qq_code"] = {"chars": len(code_only), "loc": len(code_only.splitlines())}

    ilo_tot = (TASKS_DIR / "01_tot" / "ilo_calibration.txt").read_text(encoding="utf-8").strip()
    cal_rows = []
    for label, snippet in TOT_CALIBRATION:
        s = ilo_tot if snippet is None else snippet
        key = f"cal:{label}"
        tok_inputs[key] = s
        cal_rows.append({"label": label, "source": s, "chars": len(s), "key": key})

    toks = tokenize_batch(tok_inputs)
    for row in cal_rows:
        tinfo = toks[row["key"]] if toks else {"o200k": None, "cl100k": None}
        row["o200k"] = tinfo["o200k"]
        row["cl100k"] = tinfo["cl100k"]
        del row["key"]

    results = []
    with tempfile.TemporaryDirectory(prefix="qq_cmp_") as tmp:
        tmp_dir = Path(tmp)
        for t in tasks:
            tdir = TASKS_DIR / t
            args = TASK_ARGS.get(t, [])
            safe = check_qq_task(qq_bin, tdir / "prog.qq", env)
            row = {
                "task": t,
                "args": args,
                "qq_safety": {
                    "ok": safe["ok"],
                    "root_unsafe_blocks": safe["root_unsafe_blocks"],
                    "root_uses_mem": safe["root_uses_mem"],
                    "unsafe_blocks": safe["unsafe_blocks"],
                    "uses_mem": safe["uses_mem"],
                    "ownership_errors": safe["ownership_errors"],
                    "possible_leaks": safe["possible_leaks"],
                    "proved": safe["proved"],
                },
                "qq_code": {
                    "o200k": toks[f"{t}:qq_code"]["o200k"] if toks else None,
                    "cl100k": toks[f"{t}:qq_code"]["cl100k"] if toks else None,
                    "chars": src_stats[t]["qq_code"]["chars"],
                    "loc": src_stats[t]["qq_code"]["loc"],
                },
                "langs": {},
            }
            expected_out = None

            def record(key, src_lang, compile_ms, run_ms, bin_bytes, out_text):
                nonlocal expected_out
                if expected_out is None:
                    expected_out = out_text
                elif out_text != expected_out:
                    raise ValueError(f"{t} {key} printed {out_text!r}, expected {expected_out!r}")
                st = src_stats[t][src_lang]
                tk = toks[f"{t}:{src_lang}"] if toks else {"o200k": None, "cl100k": None}
                row["langs"][key] = {
                    "o200k": tk["o200k"],
                    "cl100k": tk["cl100k"],
                    "chars": st["chars"],
                    "loc": st["loc"],
                    "compile_ms": round(compile_ms, 2) if compile_ms is not None else None,
                    "run_ms": round(run_ms, 2),
                    "bin_bytes": bin_bytes,
                }

            out_qq = tmp_dir / f"{t}_qq"
            def build_qq():
                if out_qq.exists():
                    out_qq.unlink()
                subprocess.run([str(qq_bin), "build", "--release", str(tdir / "prog.qq"), "-o", str(out_qq)],
                               cwd=ROOT, env=env, capture_output=True, check=True, timeout=60)
                return out_qq
            cms, bsz, exe = timed_compile(build_qq, runs=compile_runs)
            rms, out_txt = timed_run([str(exe), *args], runs=exec_runs, warmup=warmup)
            record("qq", "qq", cms, rms, bsz, out_txt)

            # 3. C (clang -O3)
            if has_clang:
                out_c = tmp_dir / f"{t}_c"
                def build_c():
                    if out_c.exists():
                        out_c.unlink()
                    subprocess.run(["clang", "-O3", str(tdir / "prog.c"), "-o", str(out_c)],
                                   capture_output=True, check=True, timeout=60)
                    return out_c
                cms, bsz, exe = timed_compile(build_c, runs=compile_runs)
                rms, out_txt = timed_run([str(exe), *args], runs=exec_runs, warmup=warmup)
                record("c", "c", cms, rms, bsz, out_txt)

            # 4. Rust (rustc -O)
            if has_rustc:
                out_rs = tmp_dir / f"{t}_rs"
                def build_rs():
                    if out_rs.exists():
                        out_rs.unlink()
                    subprocess.run(["rustc", "-O", str(tdir / "prog.rs"), "-o", str(out_rs)],
                                   capture_output=True, check=True, timeout=60)
                    return out_rs
                cms, bsz, exe = timed_compile(build_rs, runs=compile_runs)
                rms, out_txt = timed_run([str(exe), *args], runs=exec_runs, warmup=warmup)
                record("rust", "rs", cms, rms, bsz, out_txt)

            # 5. Go (go build)
            if has_go:
                out_go = tmp_dir / f"{t}_go"
                def build_go():
                    if out_go.exists():
                        out_go.unlink()
                    subprocess.run(["go", "build", "-o", str(out_go), str(tdir / "prog.go")],
                                   capture_output=True, check=True, timeout=60)
                    return out_go
                cms, bsz, exe = timed_compile(build_go, runs=compile_runs)
                rms, out_txt = timed_run([str(exe), *args], runs=exec_runs, warmup=warmup)
                record("go", "go", cms, rms, bsz, out_txt)

            # 6. Python 3
            if has_py:
                rms, out_txt = timed_run(["python3", str(tdir / "prog.py"), *args], runs=exec_runs, warmup=warmup)
                record("python", "py", None, rms, None, out_txt)

            row["stdout"] = expected_out
            results.append(row)

    meta = {
        "platform": f"{platform.system()} {platform.machine()}",
        "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "qq": tool_version([str(qq_bin), "--version"]),
        "qq_source_revision": source_revision(),
        "qq_sha256": file_sha256(qq_bin),
        "qq_build": "qq build --release",
        "clang": tool_version(["clang", "--version"]),
        "rustc": tool_version(["rustc", "--version"]),
        "go": tool_version(["go", "version"]),
        "python3": tool_version(["python3", "--version"]),
        "tokenizer": "js-tiktoken (o200k_base, cl100k_base)" if toks else "unavailable",
        "compile_runs": compile_runs,
        "exec_runs": exec_runs,
        "warmup": warmup,
    }
    return {"meta": meta, "tot_calibration": cal_rows, "tasks": results}


def fmt_num(v, decimals=0):
    if v is None:
        return "—"
    if decimals == 0:
        return f"{int(v):,}"
    return f"{v:,.{decimals}f}"


def render_markdown(report):
    m = report["meta"]
    lines = []
    ver = m["qq"].split()[-1] if m.get("qq") else "unknown"
    lines.append(f"# Shared-task source and runtime (`qq v{ver}`)")
    lines.append("")
    tools = ", ".join(f"`{m[k]}`" for k in ("qq", "clang", "rustc", "go", "python3") if m[k])
    affinity = m.get("cpu_affinity")
    cpu_text = f" CPUs `{','.join(map(str, affinity))}`." if affinity else ""
    lines.append(f"Measured on `{m['platform']}` with {tools}.{cpu_text} The qq source revision is `{m.get('qq_source_revision') or 'unavailable'}` and binary SHA-256 is `{m['qq_sha256']}`. Tokenizer `{m['tokenizer']}`. Each task uses {m['compile_runs']} compile samples and {m['exec_runs']} timed samples after a {m['warmup']}-run warm-up.")
    lines.append("")
    lines.append(f"Tables 1 and 2 count both full `.qq` files and code excluding top-level `test` blocks. The benchmark uses `{m['qq_build']}` and the default target and optimisation settings. On Linux x86-64 that selects `native` with Clang `-O3`. Each build writes a fresh binary. Compiler caches remain enabled where configured. The benchmark compares decoded stdout after trimming surrounding whitespace.")
    lines.append("")

    # Table 1: Aggregate source compactness
    langs_src = [("qq", "`qq` (incl. `test`)"), ("python", "`Python 3`"), ("rust", "`Rust`"), ("go", "`Go`"), ("c", "`C`")]
    count = len(report["tasks"])
    lines.append(f"## 1. Source Token & Size Totals Across {count} {'Task' if count == 1 else 'Tasks'}")
    lines.append("")
    lines.append("| Language | Total `o200k_base` | Total `cl100k_base` | Total Chars | Total LOC | `o200k` vs `qq` (code-only) |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    totals = {}
    totals["qq_code"] = {
        "o200k": sum(r["qq_code"]["o200k"] for r in report["tasks"]) if report["tasks"][0]["qq_code"]["o200k"] is not None else None,
        "cl100k": sum(r["qq_code"]["cl100k"] for r in report["tasks"]) if report["tasks"][0]["qq_code"]["cl100k"] is not None else None,
        "chars": sum(r["qq_code"]["chars"] for r in report["tasks"]),
        "loc": sum(r["qq_code"]["loc"] for r in report["tasks"]),
    }
    for k, _ in langs_src:
        if all(k in r["langs"] for r in report["tasks"]):
            totals[k] = {
                "o200k": sum(r["langs"][k]["o200k"] for r in report["tasks"]) if report["tasks"][0]["langs"][k]["o200k"] is not None else None,
                "cl100k": sum(r["langs"][k]["cl100k"] for r in report["tasks"]) if report["tasks"][0]["langs"][k]["cl100k"] is not None else None,
                "chars": sum(r["langs"][k]["chars"] for r in report["tasks"]),
                "loc": sum(r["langs"][k]["loc"] for r in report["tasks"]),
            }
    qq_code_o = totals["qq_code"]["o200k"]
    qq_o = totals["qq"]["o200k"]
    ordered_rows = [("qq_code", "`qq` (code-only, excl. `test`)"), *langs_src]
    for k, label in ordered_rows:
        if k not in totals:
            continue
        t = totals[k]
        if qq_code_o and t["o200k"] is not None:
            pct = (t["o200k"] - qq_code_o) / qq_code_o * 100.0
            rel = "baseline" if k == "qq_code" else f"{pct:+.1f}%"
        else:
            rel = "—"
        lines.append(f"| {label} | {fmt_num(t['o200k'])} | {fmt_num(t['cl100k'])} | {fmt_num(t['chars'])} | {fmt_num(t['loc'])} | {rel} |")
    lines.append("")

    # Table 2: Per-task o200k_base & cl100k_base tokens
    lines.append("## 2. Per-Task Token Counts (`o200k_base` / `cl100k_base`)")
    lines.append("")
    lines.append("| Task | `qq` (code-only) | `qq` (incl. `test`) | `Python 3` | `Rust` | `Go` | `C` | Matched stdout |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for r in report["tasks"]:
        qc = r["qq_code"]
        cells = [f"{fmt_num(qc['o200k'])} / {fmt_num(qc['cl100k'])}"]
        for k, _ in langs_src:
            d = r["langs"].get(k)
            cells.append(f"{fmt_num(d['o200k'])} / {fmt_num(d['cl100k'])}" if d else "—")
        lines.append(f"| `{r['task']}` | " + " | ".join(cells) + f" | `{r['stdout']}` |")
    lines.append("")

    # Table 3: Compile latency (ms)
    langs_cmp = [("qq", "`qq build --release`"), ("c", "`clang -O3`"), ("rust", "`rustc -O`"), ("go", "`go build`")]
    lines.append("## 3. Compile Latency (Median ms)")
    lines.append("")
    lines.append("| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for r in report["tasks"]:
        cells = [fmt_num(r["langs"][k]["compile_ms"], 1) if k in r["langs"] else "—" for k, _ in langs_cmp]
        lines.append(f"| `{r['task']}` | " + " | ".join(cells) + " |")
    med_cells = []
    for k, _ in langs_cmp:
        vals = [r["langs"][k]["compile_ms"] for r in report["tasks"] if k in r["langs"] and r["langs"][k]["compile_ms"] is not None]
        med_cells.append(fmt_num(statistics.median(vals), 1) if vals else "—")
    lines.append("| **Median** | " + " | ".join(f"**{c}**" for c in med_cells) + " |")
    lines.append("")

    # Table 4: Runtime latency (ms)
    langs_run = [*langs_cmp, ("python", "`Python 3`")]
    lines.append("## 4. Runtime Latency (Median ms, Includes Process Startup)")
    lines.append("")
    lines.append("| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` | `Python 3` |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for r in report["tasks"]:
        cells = [fmt_num(r["langs"][k]["run_ms"], 2) if k in r["langs"] else "—" for k, _ in langs_run]
        lines.append(f"| `{r['task']}` | " + " | ".join(cells) + " |")
    lines.append("")

    # Table 5: Binary size (bytes)
    lines.append("## 5. Output Binary Size (Bytes)")
    lines.append("")
    lines.append("| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for r in report["tasks"]:
        cells = [fmt_num(r["langs"][k]["bin_bytes"]) if k in r["langs"] else "—" for k, _ in langs_cmp]
        lines.append(f"| `{r['task']}` | " + " | ".join(cells) + " |")
    lines.append("")

    # Table 6: Single-function tot calibration including ilo (source-token-only)
    lines.append("## 6. Introductory `tot` Function Calibration (Source-Token-Only for `ilo`)")
    lines.append("")
    lines.append("The `ilo` spelling comes from the `ilo-lang/ilo` README. This calibration compares source text only.")
    lines.append("")
    lines.append("| Source | Characters | `o200k_base` | `cl100k_base` |")
    lines.append("| --- | ---: | ---: | ---: |")
    for c in report["tot_calibration"]:
        lines.append(f"| {c['label']} | {fmt_num(c['chars'])} | {fmt_num(c['o200k'])} | {fmt_num(c['cl100k'])} |")
    lines.append("")

    # Table 7: qq safety & differential verification summary
    lines.append("## 7. `qq` Safety & Differential Verification Summary")
    lines.append("")
    lines.append("| Task | `qq d` | `qq safety --json` `ok` | `root_unsafe_blocks` | `root_uses_mem` | `unsafe_blocks` (incl. `std/`) | `ownership_errors` | `possible_leaks` | `proved` |")
    lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in report["tasks"]:
        sf = r["qq_safety"]
        lines.append(f"| `{r['task']}` | PASS | `{str(sf['ok']).lower()}` | {sf['root_unsafe_blocks']} | {sf['root_uses_mem']} | {sf['unsafe_blocks']} | {sf['ownership_errors']} | {sf['possible_leaks']} | {sf['proved']} |")
    lines.append("")

    lines.append("## 8. qq Summary")
    lines.append("")
    qq = [r["langs"]["qq"] for r in report["tasks"]]
    compile_ms = statistics.median(d["compile_ms"] for d in qq)
    size = statistics.median(d["bin_bytes"] for d in qq)
    lines.append(f"Across tasks, `qq build --release` median compile time was `{compile_ms:.1f} ms` and median binary size was `{size:,} B`.")
    lines.append("")
    lines.append("The `04_kv_json` task uses `std/json` in qq, the Go and Python standard JSON decoders, and task-specific scanners in Rust and C that extract only `ok` and `cost` from this fixed fixture.")
    lines.append("")
    lines.append("The `05_crc32` task uses bundled `std/bytes.crc32`. Rust and C update a 256-entry table one byte at a time, while Go and Python use their standard-library CRC-32 helpers.")
    if m.get("platform") == "Linux x86_64":
        lines.append("")
        lines.append("On Linux x86-64, the default qq C11 runtime uses a CPUID-gated PCLMULQDQ/SSSE3/SSE4.1 CRC-32 path for inputs of 18 bytes or more, with slicing-by-8 as the fallback.")
    if qq_code_o is not None and qq_o is not None:
        lines.append("")
        lines.append(f"qq source totaled `{qq_code_o:,}` `o200k_base` tokens for code alone and `{qq_o:,}` including tests.")
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--compile-runs", type=int, default=3)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--markdown", action="store_true")
    ap.add_argument("--write-md", type=Path)
    args = ap.parse_args()
    if min(args.compile_runs, args.runs) < 1 or args.warmup < 0:
        ap.error("compile and execution runs must be positive and warmup must be nonnegative")

    report = run_suite(args.qq.resolve(), args.compile_runs, args.runs, args.warmup)
    markdown = render_markdown(report) if args.write_md or not args.json else None
    if args.write_md:
        args.write_md.write_text(markdown, encoding="utf-8")
    print(json.dumps(report, indent=2) if args.json else markdown)


if __name__ == "__main__":
    main()
