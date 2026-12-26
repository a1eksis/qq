"""Check command names, aliases, help output and error exits for both compiler CLIs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check_help(qq, work, *, seed=False):
    """Check successful help on stdout and usage errors on stderr."""
    env = dict(os.environ, HOME=str(work), USERPROFILE=str(work),
               QQ_CACHE=str(work / "cache"), QQ_STD=str(ROOT / "std"))

    def run(*args, status=0):
        result = subprocess.run([str(qq), *args], env=env, capture_output=True, timeout=15)
        assert result.returncode == status, (args, result)
        if status == 0:
            assert result.stdout and not result.stderr, (args, result)
        else:
            assert result.stderr and not result.stdout, (args, result)
        return result

    top = run().stdout
    assert top.startswith(b"qq ")
    for args in [("-h",), ("--help",), ("help",)]:
        assert run(*args).stdout == top
    unknown = run("__unknown_command__", status=2)
    assert b"unknown" in unknown.stderr and top in unknown.stderr
    api_hint = b"Use qq doc --compact <module...>.\n"
    prefix = b"qqc: unknown subcommand" if seed else b"qq: unknown command"
    retired = prefix + b" 'api'. " + api_hint
    for args in [("api", "std/fs", "std/http"), ("api", "--help"), ("api", "--", "--help")]:
        assert run(*args, status=2).stderr == retired
    if seed:
        assert run("help", "api").stdout == api_hint
        assert run("help", "__unknown_command__").stdout == top
        return
    assert run("help", "api", status=2).stderr == retired
    commands = ("build run test t d check c sigs s explain sym find std impact refs context x "
                "map m verify v ownership cost safety audit doc fmt view init serve lsp update get "
                "add rm sync tidy list pkg-verify cache info vendor why version guide bench "
                "doctor lint refactor").split()
    advertised = {"help": "help"}
    for row in top.decode().splitlines()[1:]:
        for item in row.split(" | "):
            # Multiple aliases can share a command, as in t=test and d=test.
            spellings = item.split()[0].split("=")
            assert len(spellings) <= 2 and all(spellings) and len(set(spellings)) == len(spellings), item
            first, target = spellings[0], spellings[-1]
            assert first not in advertised, ("duplicate command or alias", item)
            assert advertised.get(target, target) == target, ("alias chain", item)
            advertised[first] = advertised[target] = target
    assert set(commands) <= advertised.keys(), set(commands) - advertised.keys()
    pages = {cmd: run("help", cmd).stdout for cmd in advertised}
    for cmd, canonical in advertised.items():
        explicit = pages[cmd]
        if canonical == "get":
            canonical = "add"
        assert pages[canonical] == explicit, (cmd, canonical)
        usage = explicit.splitlines()[0].split()
        assert (len(usage) >= 3 and usage[:2] == [b"usage:", b"qq"]
                and canonical.encode() in usage[2].split(b"|")), (cmd, usage)
        expected = run("version").stdout if cmd == "version" else explicit
        for flag in ("-h", "--help"):
            assert run(cmd, flag).stdout == expected, (cmd, flag)
    assert run("__unknown_command__", "--", "--help", status=2).stderr == unknown.stderr
    for args in [("help", "__unknown_command__"), ("__unknown_command__", "--help"), ("help", ""),
                 ("check", "--unknown-flag"), ("sigs", "--unknown-flag"), ("build", "--target")]:
        run(*args, status=2)


def check_tooling_forwarding(pure, seed, root, run):
    empty_path = dict(os.environ, PATH=str(root / "missing tools"))
    doctor = run(pure, "doctor", "--json", env=empty_path)
    assert doctor[0] == 1 and not doctor[2], doctor
    report = json.loads(doctor[1])
    assert report["ok"] is False and set(report["tools"]) == {"clang", "git", "wasmtime", "curl"}, report
    assert run(seed, "doctor", "--json", env=empty_path) == doctor

    child = root / "bench child.py"
    child.write_text("import sys\nraise SystemExit(0 if sys.argv[1:] == ['--help', 'two words'] else 7)\n")
    args = ("bench", "--json", "--warmup", "0", "--runs", "1", "--",
            sys.executable, child, "--help", "two words")
    for driver in (pure, seed):
        status, out, err = run(driver, *args)
        assert status == 0 and not err, (driver, status, out, err)
        report = json.loads(out)
        assert report["ok"] is True and report["runs"] == 1 and len(report["samples_ns"]) == 1, report

    top = run(seed, "--help")[1]
    for command in ("doctor", "bench"):
        assert f"qq {command} ".encode() in top, top
        expected = run(pure, "help", command)
        assert run(seed, command, "--help") == expected, command


def check_stage0_topics(qq, qqc, root):
    package = root / "install"
    suffix = ".exe" if os.name == "nt" else ""
    pure = package / "bin" / f"qq{suffix}"
    seed = package / "target" / "release" / f"qqc{suffix}"
    sdk = package / "std"
    sdk.mkdir(parents=True)
    shutil.copy2(ROOT / "std" / "math.qq", sdk)
    for source, destination in ((qq, pure), (qqc, seed)):
        destination.parent.mkdir(parents=True)
        shutil.copy2(source, destination)

    def run(exe, *args, env=None):
        result = subprocess.run([exe, *args], cwd=root, env=env, capture_output=True, timeout=15)
        return result.returncode, result.stdout, result.stderr

    for topic, command in (("doc", "doc"), ("guide", "guide"), ("verify", "verify"),
                           ("v", "verify"), ("lint", "lint"),
                           ("doctor", "doctor"), ("bench", "bench")):
        direct = run(pure, "help", topic)
        assert direct[0] == 0 and not direct[2], direct
        assert direct[1].startswith(f"usage: qq {command} ".encode()), direct
        forwarded = run(seed, "help", topic)
        assert forwarded == direct, (topic, forwarded)

    check_tooling_forwarding(pure, seed, root, run)
    pure.unlink()
    native = run(seed, "help", "check")
    assert native[0] == 0 and not native[2] and native[1] == run(seed, "--help")[1], native
    for args, command in ((("help", "doc"), "doc"), (("doctor", "--json"), "doctor"),
                          (("bench", "--help"), "bench")):
        missing = run(seed, *args)
        assert missing[0] == 2 and not missing[1], missing
        assert f"'{command}' is implemented in pure qq".encode() in missing[2], missing


def check_help_pair(qq, qqc, root):
    if qq is not None and qqc is not None:
        check_stage0_topics(qq.resolve(), qqc.resolve(), root)
    for compiler, seed in ((qq, False), (qqc, True)):
        if compiler is not None:
            work = root / ("help_stage0" if seed else "help")
            work.mkdir()
            check_help(compiler.resolve(), work, seed=seed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check_help_pair(args.qq, args.qqc, Path(directory))
