#!/usr/bin/env python3
"""Exercise lint on named roots, imported modules and literal-preserving repairs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APP = b"""import helper
main(): helper.touch()
only_test() uint: 4
test "uses helper": _=only_test()
"""
HELPER = b"""struct Handle: n uint, text str
Handle.close(): n=0
unused() uint: 2
touch():
 h=Handle{2,"used"}
 _=Handle{1,"v"}.text
"""


def check(qq, cwd):
    std = Path(os.environ.get("QQ_STD") or ROOT / "std").resolve()
    settings = dict(os.environ, QQ_NO_CACHE="1", QQ_STD=str(std))

    def run(*args, code=0):
        result = subprocess.run([qq, "lint", *args], cwd=cwd, env=settings, capture_output=True, timeout=20)
        assert result.returncode == code, result
        if "--json" not in args:
            return result.stdout + result.stderr
        assert not result.stderr, result
        data = json.loads(result.stdout)
        assert data["ok"] is (code == 0), data
        if not code:
            assert not data.get("errors") and not data.get("warnings"), data
        return data

    def warnings(*args):
        data = run("--json", *args, code=1)
        assert not data.get("errors"), data
        return data["warnings"]

    # Raw literal bytes include whitespace before CRLF. The comment ends with a quote.
    raw = cwd / "raw.qq"
    prefix = b'main():\r\n _=r"head  \r\nbody\t\r\n// end"'
    tail = '\r\n _="π//" // r"'.encode()
    dirty = prefix + b" \t" + tail
    raw.write_bytes(dirty)
    layout = warnings(raw.name)
    assert [(w["code"], w["line"]) for w in layout] == [("L002", 4), ("L003", 5)], layout
    # Apply the suggested UTF-8 ranges backwards independently of the repair engine.
    preview = dirty
    for item in reversed(layout):
        edit = item["suggest"]
        lo, hi = edit["p"]
        preview = preview[:lo] + edit["s"].encode() + preview[hi:]
    invalid = run("--fix", "--unknown", "--json", raw.name, code=2)
    assert invalid["errors"][0]["code"] == "E001" and "--unknown" in invalid["errors"][0]["msg"], invalid
    assert raw.read_bytes() == dirty
    # Normalizing a missing parent could silently target an unrelated file.
    invalid = run("--fix", "--json", "missing/../raw.qq", code=2)
    assert invalid["errors"][0]["code"] == "E001" and raw.read_bytes() == dirty
    done = run("--json", "--fix", raw.name, "./" + raw.name)
    clean = prefix + tail + b"\r\n"
    assert done["fixed"] == 2 and raw.read_bytes() == preview == clean
    run("--fix", raw.name)
    assert raw.read_bytes() == clean

    # A raw string inside an interpolation belongs to one outer f-string token.
    nested = b'main() uses alloc:\n _=f"good {r"a  \nb"}"'
    raw.write_bytes(nested + b"  ")
    run("--json", "--fix", raw.name)
    assert raw.read_bytes() == nested + b"\n"

    # An exported generic can be the only caller of a private helper in a library.
    api = cwd / "api.qq"
    (cwd / "dep.qq").write_bytes(b"main(): _=0\nanswer() uint: 2\n")
    api.write_bytes(b"import dep\n_bias(n uint) uint: n+1\nwrap<T>(x T) uint: _bias(dep.answer())\n"
                    b"value() uint: dep.answer()\n_spare() uint: 0\n")
    dead, = warnings(api.name)
    assert (dead["code"], dead["line"]) == ("L001", 5) and "_spare" in dead["msg"], dead

    # Only definite exits cut off references, including an unreachable defer registration.
    flow = cwd / "flow.qq"
    flow.write_text(
        "main() uint:\n"
        " defer touch()\n"
        " pick(true) + choose(false) + keep(false,true)\n"
        "pick(flag bool) uint:\n"
        " if flag:\n"
        "  return value()\n"
        "  after_return()\n"
        " else: return value()\n"
        " defer after_branch()\n"
        "choose(flag bool) uint:\n"
        " match flag:\n"
        "  true: return arm()\n"
        "  false: return 1\n"
        " after_match()\n"
        "keep(outer,inner bool) uint:\n"
        " if outer:\n"
        "  if inner: return 2\n"
        "  return 3\n"
        " fallthrough()\n"
        "touch(): _=0\n"
        "value() uint: 7\n"
        "arm() uint: 5\n"
        "fallthrough() uint: 6\n"
        "after_return(): _=0\n"
        "after_branch(): _=0\n"
        "after_match() uint: 0\n",
        encoding="utf-8",
    )
    dead_paths = warnings(flow.name)
    assert [(w["code"], w["line"]) for w in dead_paths] == [("L001", line) for line in (24, 25, 26)], dead_paths
    names = ("after_return", "after_branch", "after_match")
    assert all(name in row["msg"] for name, row in zip(names, dead_paths)), dead_paths
    flow.unlink()

    (cwd / "qq.toml").write_text('name="cli"\nentry="src/app.qq"\n', encoding="utf-8")
    app, helper = "src/app.qq", "src/helper.qq"
    root, dep = cwd / app, cwd / helper
    root.parent.mkdir()
    root.write_bytes(APP)
    dirty_helper = HELPER.rstrip(b"\n") + b" \t"
    dep.write_bytes(dirty_helper)
    # A test-only caller makes only_test reachable. No imported finding belongs to the entry.
    run("--json")
    run("--fix", "--json", app, "./" + app)
    assert dep.read_bytes() == dirty_helper
    root.write_bytes(APP.rstrip(b"\n"))
    run("--json", "--fix")
    assert root.read_bytes() == APP and dep.read_bytes() == dirty_helper

    # Naming the dependency opts it into diagnostics and repair, including on a dotted path.
    args = (app, "./" + helper)
    before = warnings(*args)
    assert sorted(w["code"] for w in before) == ["E131", "L001", "L002", "L003"], before
    assert all(Path(w["file"]) == Path(helper) for w in before), before
    after = warnings("--fix", *args)
    assert sorted((w["code"], w["line"]) for w in after) == [("E131", 6), ("L001", 3)], after
    assert dep.read_bytes() == HELPER and root.read_bytes() == APP
    text = run(*args, code=1)
    assert b"warning[E131]" in text and b"warning[L001]" in text and b"unused" in text, text

    # Errors in a dependency block the whole edit, even when only the caller is a root.
    caller, broken = APP.rstrip(b"\n") + b" ", b"touch(): _=missing  "
    root.write_bytes(caller)
    dep.write_bytes(broken)
    for files in ((app,), args):
        data = run("--fix", "--json", *files, code=1)
        assert any(d["code"] == "E108" and Path(d["file"]) == Path(helper) for d in data["errors"]), data
        assert root.read_bytes() == caller and dep.read_bytes() == broken


def check_stage0_forwarding(qq, qqc, cwd):
    install = cwd / "install"
    ext = ".exe" if os.name == "nt" else ""
    pure = install / "bin" / ("qq" + ext)
    seed = install / "target/release" / ("qqc" + ext)
    for exe, dest in ((qq, pure), (qqc, seed)):
        dest.parent.mkdir(parents=True)
        shutil.copy2(exe, dest)
    std = Path(os.environ.get("QQ_STD") or ROOT / "std").resolve()
    shutil.copytree(std, install / "std", symlinks=True)
    settings = dict(os.environ, QQ_NO_CACHE="1", QQ_STD=str(install / "std"))

    project = cwd / "project"
    project.mkdir()
    raw = project / "layout with spaces.qq"
    dirty, clean = b"main() uint: 7  ", b"main() uint: 7\n"

    def run(exe, *args):
        return subprocess.run([exe, *args], cwd=project, env=settings,
                              capture_output=True, timeout=20)

    def compare(code, *args, fixed=False):
        outputs = []
        for exe in (pure, seed):
            raw.write_bytes(dirty)
            result = run(exe, "lint", *args)
            assert result.returncode == code and not result.stderr, result
            assert raw.read_bytes() == (clean if fixed else dirty), result
            outputs.append(result.stdout)
        assert outputs[0] == outputs[1], (args, outputs)
        return outputs[0]

    report = json.loads(compare(1, "--json", raw.name))
    assert [w["code"] for w in report["warnings"]] == ["L002", "L003"], report
    assert {w["file"] for w in report["warnings"]} == {raw.name}, report
    invalid = json.loads(compare(2, "--fix", "--json", "--unknown", raw.name))
    assert invalid["errors"][0]["code"] == "E001", invalid
    repaired = json.loads(compare(0, "--fix", "--json", raw.name, fixed=True))
    assert repaired == {"ok": True, "fixed": 2}, repaired

    help_text = compare(0, "--help")
    usage = run(seed, "--help")
    lint_usage = b"qq lint [--fix] [--json] [files...]"
    assert help_text.startswith(b"usage: " + lint_usage), help_text
    assert usage.returncode == 0 and not usage.stderr and lint_usage in usage.stdout, usage

    pure.unlink()
    missing = run(seed, "lint", "--fix", "--json", raw.name)
    assert missing.returncode == 2 and not missing.stdout, missing
    assert b"'lint' is implemented in pure qq" in missing.stderr, missing
    assert raw.read_bytes() == dirty, missing


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, help="Check Stage 0 forwarding as well")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-lint-") as tmp:
        cwd = Path(tmp)
        qq = args.qq.resolve()
        if args.qqc:
            check_stage0_forwarding(qq, args.qqc.resolve(), cwd / "forwarding")
            print("PASS Stage 0 lint forwarding, repairs and missing Selfhost")
        check(qq, cwd)
    print("PASS lint root selection, diagnostics, literal preservation and repair boundaries")
