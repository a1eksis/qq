#!/usr/bin/env python3
"""Keep nested SDK diagnostics portable and literal repair targets replayable."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .query_session import same, session
else:
    from query_session import same, session

ROOT = Path(__file__).resolve().parents[1]


def check(qq, qqc, work):
    sdk = work / "sdk"
    names = ["std/one/item.qq", "std/two/item.qq"]
    source = b"emit(): print_u(1)\n"
    first = sdk / "one/item.qq"
    local = work / "std/local.qq"
    for file in (first, sdk / "two/item.qq", local):
        file.parent.mkdir(parents=True)
        file.write_bytes(source)
    (work / "main.qq").write_text("import std/one/item as a\nimport std/two/item as b\n"
                                  "main() uses io:\n a.emit()\n b.emit()\n", encoding="utf-8")

    def run(tool, *args, code=1, stdin="", literal=False):
        r = subprocess.run([tool, *args], cwd=work, input=stdin, capture_output=True, text=True,
                           env=dict(QQ_STD=str(sdk), QQ_NO_CACHE="1"), timeout=15)
        assert r.returncode == code and not r.stderr, r
        assert literal or str(work) not in r.stdout, r
        return json.loads(r.stdout)

    def locations(data, expected):
        assert not data["ok"], data
        rows = data["errors"]
        assert sorted(row["file"] for row in rows) == expected, rows
        assert all(row["code"] == "E105" and row["origin"]["file"] == row["file"] for row in rows), rows

    (sdk / "stale.qq").write_bytes(b"read():\n x=1\n p=&x\n x=3\n _=*p\n")
    (work / "caller.qq").write_bytes(b"import std/stale\nmain(): stale.read()\n")
    tools = (qq, qqc) if qqc else (qq,)
    for tool in tools:
        for path in (first, local):
            locations(run(tool, "check", "--json", path, literal=True), [str(path)])
            dry = run(tool, "check", "--json", "--fix", "--dry-run", path, literal=True)
            locations(dry, [str(path)])
            edit, = dry["edits"]
            assert (edit["file"], edit["p"], edit["s"]) == (str(path), [6, 6], " uses io"), dry
            assert path.read_bytes() == source
        for command in ("check", "sigs"):
            locations(run(tool, command, "--json", "main.qq"), names)
        locations(run(tool, "check", "--json", "std/one/item"), names[:1])
        err, = run(tool, "check", "--json", "caller.qq")["errors"]
        assert err["code"] == "E130" and err["file"] == "std/stale.qq", err
        assert err["mutation"]["file"] == err["binding"]["file"] == err["file"], err
    locations(run(qq, "serve", "main.qq", code=0, stdin="c\n"), names)
    matches = run(qq, "sym", "emit", "main.qq", "--json", code=0)
    assert sorted(row["file"] for row in matches) == names, matches

    literal = run(qq, "c", "--json", first, literal=True)
    served = run(qq, "serve", first, code=0, stdin="c\n", literal=True)
    assert served == literal, (served, literal)

    # A manifest entry can also be a writable source in a local SDK checkout.
    manifest = work / "qq.toml"
    manifest.write_bytes(b'entry="sdk/one/item.qq"\nsrc="sdk/one"\n')
    for tool in tools:
        dry = run(tool, "check", "--json", "--fix", "--dry-run", literal=True)
        edit, = dry["edits"]
        locations(dry, [edit["file"]])
        assert (work / edit["file"]).resolve() == first and first.read_bytes() == source, dry
    manifest.unlink()

    if os.name == "posix":
        # Only the canonical path changes when both modules have the same bytes.
        (work / "via.qq").write_bytes(b"import std/alias/item as x\nmain() uses io: x.emit()\n")
        link = sdk / "alias"
        with session(qq, work, "via.qq", std=sdk) as query:
            for directory, name in zip(("one", "two"), names):
                link.unlink(missing_ok=True)
                link.symlink_to(directory, target_is_directory=True)
                locations(same(query, "c"), [name])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.qqc and args.qqc.resolve(), Path(tmp).resolve())
    print("SDK diagnostic and repair paths passed")
