"""CLI and differential checks shared by all seven builds and upstream ripgrep."""
import os
import subprocess

import fixtures

BYTE = ("qq-direct", "qq-native", "c", "rust", "go", "zig", "blood", "rg")
REPO = ("qq-direct", "qq-native", "rg")
PATTERNS = {
    **fixtures.QUERIES,
    "metacharacters": ("fixed", "literal.*"),
    "anchored": ("regex", "^abc$"),
    "cr_literal": ("regex", r"^abc\r$"),
    "empty_line": ("regex", "^$"),
    "alternation": ("regex", "spin_lock|start_kernel"),
    "quantified_prefix": ("regex", "spin_lock?s?"),
    "repeated_group": ("regex", "^(a|b)*c$"),
    "terminal": ("regex", "$"),
    "optional": ("regex", "x?"),
    "absent": ("fixed", "not present"),
}
INVALID = [
    [], ["1", "fixed"], ["1", "bad", "x"], ["1", "fixed", ""],
    ["1", "fixed", "a\nb"], ["1", "regex", "["], ["1", "fixed", "x", "extra"],
    *[[n, "fixed", "x"] for n in ("0", "-1", "65", "2x", "18446744073709551616")],
]


def command(exe, program, threads, mode, query):
    kind, pattern = query
    if program == "rg":
        flags = ["--no-ignore", "--no-unicode"] if mode == "byte" else ["--no-ignore-parent", "--no-ignore-global"]
        if kind == "fixed":
            flags.append("--fixed-strings")
        return [exe, "--no-config", "--threads", str(threads), "--color=never",
                "--with-filename", "--count", "--null", *flags, "-e", pattern, "."]
    return [exe, str(threads), kind, pattern, *(["repo"] if mode == "repo" else [])]


def compare(out, expected, label):
    actual = fixtures.normalize(out)
    if actual == expected:
        return
    a = set(actual.splitlines())
    e = set(expected.splitlines())
    raise ValueError(f"{label} disagrees with the oracle, extra {sorted(a - e)[:3]!r}, "
                     f"missing {sorted(e - a)[:3]!r}")


def check(folder, programs):
    sample = fixtures.controls(folder)
    # Upstream rg can print results before seeing a late NUL. The seven apps
    # withhold a file's count until they know that all its blocks are text.
    late = folder / "wide/late"
    checks = {}
    for program, exe in programs.items():
        if program != "rg":
            for args in INVALID:
                p = subprocess.run([exe, *args], cwd=folder, capture_output=True, timeout=15)
                if p.returncode <= 0 or p.stdout:
                    raise ValueError(f"{program} failed to reject {args!r}, exit {p.returncode}")
            late.write_bytes(b"spin_lock\n" + b"z" * 65536 + b"\0")
        else:
            late.unlink(missing_ok=True)
        count = 0
        for mode in ("byte", "repo") if program in REPO else ("byte",):
            for k, query in PATTERNS.items():
                expected = fixtures.canonical({
                    path.encode(): fixtures.line_count(data, *query)
                    for path, data in sample.items() if mode == "byte" or fixtures.included(path)
                })
                for n in (1, 4):
                    cmd = command(exe, program, n, mode, query)
                    child = dict(os.environ, GOMAXPROCS=str(n), BLOOD_THREADS=str(n))
                    p = subprocess.run(cmd, cwd=folder, capture_output=True, timeout=25, env=child)
                    if p.returncode != int(program == "rg" and not expected) or p.stderr:
                        raise ValueError(f"{program} {mode}/{k} exit {p.returncode}, {p.stderr[:240]!r}")
                    compare(p.stdout, expected, f"{program} {mode}/{k} workers={n}")
                    count += 1
        checks[program] = dict(searches=count, rejected=0 if program == "rg" else len(INVALID))
        print(f"{program} passed {count} search controls", flush=True)
    return checks
