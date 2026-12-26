#!/usr/bin/env python3
"""Compare native release links with the ordinary driver, including fallback and diagnostics."""
import argparse
import os
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, tmp, require_plan):
    # A space in the staging directory must survive argv substitution.
    work = tmp / "staging with spaces"
    work.mkdir()
    src, exe = tmp / "main.qq", tmp / "out"
    trace = tmp / "calls"
    settings = dict(PATH="/usr/bin:/bin", HOME=str(tmp), TMPDIR=str(work),
                    QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")

    def build(*flags, planned=True, fail=False, release=True, **options):
        if not fail:
            exe.unlink(missing_ok=True)
        cmd = [qq, "build"]
        if release:
            cmd.append("--release")
        cmd.extend([*flags, src, "-o", exe])
        if require_plan:
            cmd = ["strace", "-f", "-e", "execve", "-s", "256", "-o", trace, *cmd]
        p = subprocess.run(cmd, cwd=tmp, env=settings | options, capture_output=True, timeout=30)
        assert p.returncode == int(fail), p.stderr
        assert not list(work.iterdir()), list(work.iterdir())
        if require_plan:
            calls = trace.read_text()
            assert ('"-###"' in calls) == planned, calls
            if planned:
                assert '"-cc1"' not in calls and '"-c"' in calls, calls
                cc = shutil.which("clang", path=options.get("PATH", settings["PATH"]))
                prefix = f'execve("{cc}", ["{cc}",'
                threaded = "thread_spawn(" in src.read_text()
                drivers = [line for line in calls.splitlines() if prefix in line]
                assert len(drivers) == (3 if fail else 2), calls
                assert all(('"-pthread"' in line) == threaded for line in drivers), drivers
                link = next(line for line in calls.splitlines() if '/ld", ["' in line)
                assert ('"-lpthread"' in link) == threaded, link
                # Every subprocess must use the same private directory, including the link retry.
                roots = re.findall(r'execve\("/usr/bin/env", \["/usr/bin/env", "TMPDIR=([^"]+)"', calls)
                assert len(roots) == (4 if fail else 3) and len(set(roots)) == 1, calls
                assert calls.count(f'"TMP={roots[0]}", "TEMP={roots[0]}"') == len(roots), calls
                assert Path(roots[0]).parent == work.resolve() and not Path(roots[0]).exists()
        if fail:
            assert b"qq_missing_symbol" in p.stderr and b"linker command failed" in p.stderr, p.stderr
        else:
            assert subprocess.check_output([exe], timeout=5) == b"42\n"
        return exe.read_bytes()

    for source in (
        "main() uses io: print_u(42)\n",
        "worker(x uint) uses io: print_u(x)\n"
        "main() uses io sync mem:\n"
        " t=thread_spawn(worker,42)\n"
        " assert(t!=0)\n"
        " _=thread_join(t)\n",
    ):
        src.write_text(source)
        ordinary = build(planned=False, CPATH=str(work))
        assert build() == ordinary
        path = settings["PATH"]
        if Path("/bin/clang").is_file() and Path("/bin/ld").is_file():
            path = "/bin:/usr/bin"
            assert build(PATH=path) == build(planned=False, PATH=path, CPATH=str(work))
        assert build("-L", tmp, planned=False) == ordinary
        # Keep the previous executable if the direct link and the driver retry both fail.
        bad = source.replace("print_u(", "print_u(trust { missing() } + ")
        src.write_text('extern "qq_missing_symbol" missing() uint uses mem\n' + bad)
        assert build(fail=True, PATH=path) == ordinary
        src.write_text(source)

    assert build("-O3", release=False) == build("-O3", release=False, planned=False, CPATH=str(work))
    for flags in (("-O2",), ("-g",), ("-lm",)):
        assert build(*flags, planned=False) == build(*flags, planned=False, CPATH=str(work))
    assert build() == ordinary

    # A single CPU has no spare core for the driver query.
    if hasattr(os, "sched_getaffinity"):
        allowed = os.sched_getaffinity(0)
        try:
            os.sched_setaffinity(0, {min(allowed)})
            assert build(planned=False) == ordinary
        finally:
            os.sched_setaffinity(0, allowed)
    assert build(planned=False, TMPDIR=work.name) == ordinary
    assert build(planned=False, TMPDIR="") == ordinary
    # With no TMPDIR, Clang can honor another temp root even though qq chooses /tmp.
    settings.pop("TMPDIR")
    assert build(planned=False, TMP=str(work)) == ordinary
    settings["TMPDIR"] = str(work)

    config = tmp / ".config/clang/clang.cfg"
    config.parent.mkdir(parents=True)
    config.touch()
    assert build(planned=False) == ordinary
    config.unlink()
    # A wrapper must see just the original build, with no dry run or extra compile.
    wrapper = tmp / "clang"
    wrapper.write_text('#!/bin/sh\necho called >>calls.log\nexec /usr/bin/clang "$@"\n')
    wrapper.chmod(0o700)
    assert build(planned=False, PATH=f"{tmp}:/usr/bin:/bin") == ordinary
    assert (tmp / "calls.log").read_text() == "called\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--require-plan", action="store_true", help="Check process selection with strace on a supported system Clang")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not Path("/usr/bin/clang").is_file():
        if args.require_plan:
            parser.error("requires x86_64 Linux and /usr/bin/clang")
        print("SKIP system Clang link comparison")
        return
    if args.require_plan and hasattr(os, "sched_getaffinity") and len(os.sched_getaffinity(0)) < 2:
        parser.error("--require-plan needs at least two available CPUs")
    if args.require_plan and not shutil.which("strace"):
        parser.error("--require-plan requires strace")
    with tempfile.TemporaryDirectory() as root:
        check(args.qq.resolve(), Path(root), args.require_plan)
    print("System Clang links, fallbacks and diagnostics passed")


if __name__ == "__main__":
    main()
