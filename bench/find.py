#!/usr/bin/env python3
"""Exercise lexical std discovery, public visibility and seed forwarding."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from query_session import same, session

ROOT = Path(__file__).resolve().parents[1]


def check(exe, wd):
    def run(*args, std=wd, status=0):
        p = subprocess.run([exe, *args], cwd=wd, env=dict(os.environ, QQ_STD=str(std)),
                           capture_output=True, text=True, timeout=8)
        assert p.returncode == status and not p.stderr, (args, p)
        return json.loads(p.stdout) if "--json" in args else p.stdout

    # Reverse creation order, plus private names, private receivers and test bodies.
    for name in ("z", "a"):
        (wd / f"{name}.qq").write_text("""struct Box: size uint
Box.pack_more(x str) uint: x.len
/// Encode chunks
/// into a borrowed view.
Box.pack(x str) uint: x.len
struct _Internal: n uint
_Internal.hidden() uint: 0
_hidden() uint: 0
test "hidden": assert(true)
""")
    rows = run("find", "Box.pack", "--json")
    assert [(r["mod"], r["name"]) for r in rows] == [
        ("a", "Box.pack"), ("z", "Box.pack"), ("a", "Box.pack_more"), ("z", "Box.pack_more")]
    assert rows[:2] == run("find", "--json", "cHUnk borrowed", "str")
    assert [rows[0]] == run("find", "a.BOX.pack", "view", "--json")
    assert rows[0]["line"] == 5 and rows[0]["sig"] == "Box.pack(x str) uint", rows[0]
    assert run("find", "hidden", "--json") == run("find", "pack", "absent", "--json") == []
    for args in ((), ("  ",), ("--all",)):
        assert run("find", *args, "--json", status=2)["errors"][0]["code"] == "E001"

    std = ROOT / "std"
    real = run("find", "Buf.push", "--json", std=std)
    assert 1 <= len(real) <= 5 and real[0]["name"] == "Buf.push"
    assert [f"std/str.qq:{r['line']} {r['sig']}" for r in real] == run("find", "Buf.push", std=std).splitlines()
    sigs = run("std", "str", std=std).splitlines()
    assert all(f"{r['sig']}:{r['line']}" in sigs for r in real)
    assert run("find", "vec.Vec.push", "--json", std=std)[0]["name"] == "Vec.push"
    decimals = run("find", "parse decimal without allocation", "--json", std=std)
    assert {"parse_u64", "parse_i64"} <= {r["name"] for r in decimals if r["mod"] == "str"}
    assert any(r["name"] == "split_once" for r in run("find", "borrowed substring", "--json", std=std))
    before = run("std", "--json")
    assert [r["name"] for r in before] == ["a", "z"]
    # Discover the whole SDK even when project roots are missing or broken.
    root = wd / "app"
    root.mkdir()
    entry = root / "main.qq"
    with session(exe, wd, "app/main.qq", std=wd) as query:
        assert same(query, "find Box.pack")["out"] == rows
        assert not query("c")["ok"]
        entry.write_text("main(): assert(true)\n")
        assert same(query, "find hidden", "c", "find chunk borrowed str", "impact main", "find Box.pack")["out"] == rows
        for line in ("find", "find --all", "find Box.pack --json"):
            assert query(line) == {"ok": False, "err": "expected find TERMS..."}
        path = wd / "a.qq"
        saved = path.stat()
        path.write_text(path.read_text().replace("chunks", "slices"))
        os.utime(path, ns=(saved.st_atime_ns, saved.st_mtime_ns))
        assert same(query, "find chunk", "find slices")["out"] == [rows[0]]
        extra = wd / "extra.qq"
        extra.mkdir()
        assert same(query, "find slices")["out"] == [rows[0]]
        extra.rmdir()
        extra.write_text("slices() uint: 42\n")
        assert same(query, "find slices")["out"][0]["mod"] == "extra"
        extra.write_text("oops(\n")
        assert not same(query, "find pack")["ok"]
        extra.unlink()
        assert same(query, "find slices", "find pack")["out"] == rows
        entry.write_text("oops(\n")
        assert not same(query, "c")["ok"]
        assert same(query, "find Box.pack")["out"] == rows
    sdk = root / "std"
    sdk.symlink_to(wd, target_is_directory=True)
    with session(exe, wd, std=sdk) as query:
        assert same(query, "find pack")["out"] == rows
        sdk.unlink()
        sdk.symlink_to(std, target_is_directory=True)
        assert same(query, "find Buf.push")["out"] == real
        assert same(query, "find borrowed substring", "find parse decimal without allocation")["out"] == decimals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    args = parser.parse_args()
    for exe in filter(None, (args.qq, args.qqc)):
        with tempfile.TemporaryDirectory() as tmp:
            check(exe.resolve(), Path(tmp))
        print(f"{exe}: find passed")
