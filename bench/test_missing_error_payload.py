#!/usr/bin/env python3
"""Check diagnostics for missing payloads on declared error tags."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ACCEPTED = """with_payload() uint!bad(uint): fail bad(7)
bare() uint!bad: fail bad
!inferred() uint: fail missing
forward() uint!bad(uint): with_payload()?
remap() uint!bad(uint): bare() !bad: fail bad(9)
guard(x ?uint) uint!bad(uint): x else fail bad(8)
"""
MISSING = (
    ("direct", "read() uint!bad(uint): fail bad\n", (1, 24), "direct.qq:1"),
    ("guard", "read(x bool) uint!bad(uint):\n x else bad\n 0\n", (2, 2), "guard.qq:1"),
    ("propagated", "read() uint!bad: fail bad\nprobe() uint!bad(uint): read()?\n",
     (2, 25), "propagated.qq:2"),
    ("alias", "import schema\nread() uint!schema.Read: fail bad\n", (2, 26), "schema.qq:1"),
)
MISMATCH = 'read() uint!bad(uint): fail bad("text")\n'


def check(exe, source):
    result = subprocess.run(
        [exe, "check", "--json", "--no-cache", source.name], cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True, text=True, timeout=25,
    )
    assert result.stdout, (exe, source, result)
    return result.returncode, json.loads(result.stdout)


def rejection(exe, root, name, text, site):
    source = root / f"{name}.qq"
    source.write_text(text, encoding="utf-8")
    rc, report = check(exe, source)
    case = (exe, name, rc, report)
    errors = report.get("errors", [])
    assert rc == 1 and report.get("ok") is False and len(errors) == 1, case
    error = errors[0]
    assert (error["code"], error["line"], error["col"]) == ("E116", *site), case
    return error["msg"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-missing-error-payload-") as raw:
        root = Path(raw)
        source = root / "accepted.qq"
        source.write_text(ACCEPTED, encoding="utf-8")
        (root / "schema.qq").write_text("type Read=bad(uint)\n", encoding="utf-8")
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            rc, report = check(exe, source)
            assert rc == 0 and report.get("ok") is True and not report.get("errors"), (exe, source, rc, report)
            for name, text, site, origin in MISSING:
                msg = rejection(exe, root, name, text, site)
                assert msg.startswith("error 'bad' requires a payload of type 'uint' (declared at "), (exe, name, msg)
                assert msg.endswith(f"{origin}). Use 'fail bad(value)' or catch and remap the error"), (exe, name, msg)
            msg = rejection(exe, root, "mismatch", MISMATCH, (1, 24))
            assert msg.startswith("error 'bad(str)' conflicts with 'bad(uint)' at "), (exe, msg)
    print("PASS missing error payload diagnostics in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
