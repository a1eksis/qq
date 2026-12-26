#!/usr/bin/env python3
"""Check the host tool report with isolated PATH entries and version banners."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def check(qq: Path, path: Path) -> None:
    def run(*args: str, code: int = 0) -> str:
        result = subprocess.run(
            [qq, *args], cwd=path.parent, env={"PATH": str(path)},
            capture_output=True, text=True, timeout=10,
        )
        assert result.returncode == code, result
        assert "extra output" not in result.stdout and (code == 2 or not result.stderr), result
        return result.stdout

    def tool(name: str, banner: str, code: int = 0, plan: int = 0) -> None:
        args = ["-q", "--version"] if name == "curl" else ["--version"]
        link = (
            "if sys.argv[1:] == ['-###', '-std=c11', '-x', 'c', '-']:\n"
            "    print('extra output', file=sys.stderr)\n"
            f"    sys.exit({plan})\n"
            if name == "clang" else ""
        )
        exe = path / name
        exe.write_text(
            f"#!{sys.executable} -I\nimport sys\n{link}"
            f"assert sys.argv[1:] == {args!r}\n"
            f"print({banner!r})\nprint('extra output', file=sys.stderr)\n"
            f"sys.exit({code})\n"
        )
        exe.chmod(0o755)

    usage = run("doctor", "--help")
    assert "qq doctor [--json]" in usage and usage == run("help", "doctor"), usage
    for flags in (("--json", "--json"), ("--unknown", "--json")):
        assert json.loads(run("doctor", *flags, code=2))["ok"] is False
    run("doctor", "clang", code=2)

    tool("clang", "Apple clang version 16.0.0 (clang-1600)\r\nextra output")
    tool("git", "git version 2.44.1.windows.1")
    tool("wasmtime", "wasmtime 19.0.2 (build)")
    tool("curl", "curl 8.4.0 (target) libcurl/8.4.0\r\nProtocols: file http\thttps smtp")
    report = json.loads(run("doctor", "--json"))
    assert report["ok"] is True, report
    tools = report["tools"]
    assert {k: t["version"] for k, t in tools.items()} == {
        "clang": "16.0.0", "git": "2.44.1.windows.1", "wasmtime": "19.0.2", "curl": "8.4.0",
    }, tools
    plain = run("doctor")
    for name, item in tools.items():
        assert item["status"] == "ok" and item["feature"] in plain and name in plain, plain
        assert "hint" not in item, item

    tool("clang", "clang version 18.1.3", plan=1)
    broken = json.loads(run("doctor", "--json", code=1))
    clang = broken["tools"]["clang"]
    assert broken["ok"] is False and clang["status"] == "link_plan_failed" and clang["version"] == "18.1.3", broken
    assert "clang -###" in clang["hint"] and "qq run -t interp" in clang["hint"], broken
    assert all(row["status"] == "ok" for name, row in broken["tools"].items() if name != "clang"), broken
    assert clang["hint"] in run("doctor", code=1)

    (path / "clang").unlink()
    missing = json.loads(run("doctor", "--json", code=1))["tools"]["clang"]
    assert missing["status"] == "unavailable" and "qq run -t interp" in missing["hint"], missing
    tool("clang", "clang version 18.1.3")

    tool("curl", "curl 8.7.1\nProtocols: file http https-alt shttps")
    no_https = json.loads(run("doctor", "--json", code=1))
    assert no_https["tools"]["curl"]["status"] == "missing_https", no_https
    tool("curl", "curl 8.7.1")
    (path / "wasmtime").unlink()
    partial = json.loads(run("doctor", "--json", code=1))
    assert partial["ok"] is False and partial["tools"]["wasmtime"]["version"] == "", partial
    assert partial["tools"]["curl"]["status"] == "ok", partial

    tool("clang", "clang version 18.1.3", 7)
    tool("git", "git version 2.45.1\x1b[2J")
    tool("curl", "curl 8.3.99")
    bad = json.loads(run("doctor", "--json", code=1))
    assert bad["ok"] is False, bad
    assert {k: t["status"] for k, t in bad["tools"].items()} == {
        "clang": "failed", "git": "invalid_version",
        "wasmtime": "unavailable", "curl": "unsupported_version",
    }, bad
    assert "8.3.99" in run("doctor", code=1)
    tool("clang", "clang version 18.1.3\n" + "x" * 8192)
    oversized = json.loads(run("doctor", "--json", code=1))
    assert oversized["tools"]["clang"]["status"] == "failed", oversized


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=Path("bin/qq"))
    args = parser.parse_args()
    if os.name != "posix":
        print("SKIP doctor fixtures need executable scripts on PATH")
    else:
        with tempfile.TemporaryDirectory(prefix="qq doctor ") as tmp:
            path = Path(tmp) / "tools on PATH"
            path.mkdir()
            check(args.qq.resolve(), path)
        print("doctor host tool checks passed")
