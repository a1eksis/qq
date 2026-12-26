#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check exact method notes against the const-receiver rule."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(qq, sdk, root):
    def run(command, *args, std=sdk, status=0):
        result = subprocess.run(
            [qq, command, *args], cwd=root, env=dict(os.environ, QQ_STD=str(std)),
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == status and not result.stderr, (command, args, result)
        return result.stdout

    def witness(imports, definition, std=sdk, rejected=False):
        src = root / "receiver.qq"
        src.write_text(f"{imports}\n{definition}\n", encoding="utf-8")
        data = json.loads(run("check", "--json", src, std=std, status=int(rejected)))
        assert data["ok"] != rejected, data
        if rejected:
            assert [row["code"] for row in data["errors"]] == ["E114"], data

    def card(query, signature, receiver=None, std=sdk):
        output = run("doc", query, std=std)
        assert output.startswith(f"Signature: {signature}\n"), output
        notes = [line for line in output.splitlines() if line.startswith(("Accepts a const *", "A const *"))]
        assert notes == ([] if receiver is None else [receiver]), output
        return output

    find = "std/regex.Regex.find_from"
    close = "std/regex.Regex.close"
    allowed = "Accepts a const *Regex receiver."
    mutable = "A const *Regex receiver requires the mem effect."
    find_text = card(find, "Regex.find_from(s str, pos uint) ?Match uses alloc", allowed)
    close_text = card(close, "Regex.close() uses alloc", mutable)
    assert run("doc", find, close) == f"{find}\n{find_text}{close}\n{close_text}"
    witness("import std/regex", "read(r const *regex.Regex,s str) ?regex.Match uses alloc: r.find_from(s,0)")
    witness("import std/regex", "close(r const *regex.Regex) uses alloc: r.close()", rejected=True)
    witness("import std/regex", "close(r const *regex.Regex) uses alloc mem: r.close()")

    custom = root / "sdk"
    custom.mkdir()
    (custom / "counter.qq").write_text(
        "struct Counter: value uint\n"
        "Counter.read() uint: value\n"
        "Counter.clear(): self.value=0\n"
        "Counter.reset(): clear()\n"
        "struct Open<T>: value T\n"
        "Open<T>.read() T: value\n"
        "struct DefaultClose: value uint\n"
        "DefaultClose.close(marker uint=0): _=marker\n"
        "fn_read() uint: 7\n",
        encoding="utf-8",
    )
    card("std/counter.Counter.read", "Counter.read() uint", "Accepts a const *Counter receiver.", std=custom)
    card("std/counter.Counter.reset", "Counter.reset()", "A const *Counter receiver requires the mem effect.", std=custom)
    card("std/counter.Open.read", "Open<T>.read() T", std=custom)
    card("std/counter.DefaultClose.close", "DefaultClose.close(marker uint = 0)", std=custom)
    card("std/counter.fn_read", "fn_read() uint", std=custom)
    witness("import std/counter", "read(c const *counter.Counter) uint: c.read()", std=custom)
    witness("import std/counter", "close(c const *counter.DefaultClose): c.close(9)", std=custom)
    witness("import std/counter", "reset(c const *counter.Counter): c.reset()", std=custom, rejected=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--std", type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-doc-receiver-") as path:
        check(args.qq, args.std, Path(path))
    print("receiver documentation agrees with checked const calls")


if __name__ == "__main__":
    main()
