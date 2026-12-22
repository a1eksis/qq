#!/usr/bin/env python3
"""Check closed workspace references, versioned ranges and generic rename boundaries."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .lsp_rename import CAPABILITIES, Client, apply_plan, rename
    from .query_session import ROOT, stdio_process
else:
    from lsp_rename import CAPABILITIES, Client, apply_plan, rename
    from query_session import ROOT, stdio_process


def environment(cache):
    return dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))


def checked(qq, cache, root, entry, expected_stderr):
    result = subprocess.run([str(qq), "check", entry], cwd=root, env=environment(cache),
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    assert result.returncode == 0 and result.stderr == expected_stderr, result.stderr


@contextmanager
def workspace(qq, cache, files, mode="folders", expected_stderr=b""):
    cache.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rename-workspace-", dir=cache.parent) as tmp:
        root = Path(tmp)
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        params = {"capabilities": CAPABILITIES}
        if mode == "folders":
            params["workspaceFolders"] = [{"uri": root.as_uri(), "name": "test"}]
        elif mode == "uri":
            params["rootUri"] = root.as_uri()
        with stdio_process([str(qq), "lsp"], cwd=root, env=environment(cache),
                           expected_stderr=expected_stderr) as proc:
            client = Client(proc)
            assert client.call("initialize", params)["capabilities"]["renameProvider"]
            client.send("initialized", {})
            yield root, client
            assert client.call("shutdown", None) is None
            client.send("exit", None)
        assert all((root / name).read_bytes() == text.encode() for name, text in files.items())


def check_closed(qq, cache, expected_stderr):
    files = {
        "helper.qq": "old() uint:1\n",
        "other.qq": 'import helper\nf() uint { _="🦘é"; helper.old() }\n',
        "main.qq": "main():_=0\n",
    }
    for mode in ("folders", "uri", "fallback"):
        with workspace(qq, cache, files, mode, expected_stderr) as (root, client):
            helper, other = ((root / name).as_uri() for name in ("helper.qq", "other.qq"))
            assert not client.edit("Open", files["helper.qq"], v=17, uri=helper)
            reply = rename(client, files["helper.qq"], "old", "renamed", uri=helper)
            originals = {helper: files["helper.qq"], other: files["other.qq"]}
            changed = apply_plan(reply, originals, {helper: 17, other: None})
            assert changed == {uri: text.replace("old", "renamed") for uri, text in originals.items()}


def check_versions(qq, cache, expected_stderr):
    files = {
        "helper.qq": "old() uint:1\r\n",
        "other.qq": 'import helper\r\nf() uint { _="🦘é"; helper.old() }\r\n',
        "main.qq": "main():_=0\r\n",
    }
    with workspace(qq, cache, files, expected_stderr=expected_stderr) as (root, client):
        helper, other = ((root / name).as_uri() for name in ("helper.qq", "other.qq"))
        assert not client.edit("Open", files["helper.qq"], v=-2147483648, uri=helper)
        assert not client.edit("Open", files["other.qq"], v=2147483647, uri=other)
        client.send("textDocument/didChange", {
            "textDocument": {"uri": other, "version": 2147483646},
            "contentChanges": [{"text": "broken"}],
        })
        reply = rename(client, files["helper.qq"], "old", "renamed", uri=helper)
        originals = {helper: files["helper.qq"], other: files["other.qq"]}
        changed = apply_plan(reply, originals, {helper: -2147483648, other: 2147483647})
        assert changed == {uri: text.replace("old", "renamed") for uri, text in originals.items()}


def check_rejections(qq, cache, expected_stderr):
    cases = (
        ({"helper.qq": "struct S: n uint\nS.old() uint:n\n",
          "other.qq": "import helper\niface I:old() uint\nf<T>(x T) uint:\n i I=&x\n i.old()\n"},
         "old() uint"),
        ({"helper.qq": "old() uint:1\n",
          "other.qq": "import helper\nf() uint:helper.old()\nbad(\n"}, "old"),
    )
    for files, needle in cases:
        files = {**files, "main.qq": "main():_=0\n"}
        with workspace(qq, cache, files, expected_stderr=expected_stderr) as (root, client):
            helper = (root / "helper.qq").as_uri()
            assert not client.edit("Open", files["helper.qq"], v=5, uri=helper)
            reply = rename(client, files["helper.qq"], needle, "renamed", uri=helper)
            assert reply.get("error", {}).get("code") == -32803, reply


def check_source_count(qq, cache, expected_stderr):
    files = {"helper.qq": "old() uint:1\n", "main.qq": "main():_=0\n"}
    files.update({f"unrelated_{i}.qq": f"f{i}() uint:{i}\n" for i in range(260)})
    with workspace(qq, cache, files, expected_stderr=expected_stderr) as (root, client):
        helper = (root / "helper.qq").as_uri()
        assert not client.edit("Open", files["helper.qq"], v=7, uri=helper)
        reply = rename(client, files["helper.qq"], "old", "renamed", uri=helper)
        changed = apply_plan(reply, {helper: files["helper.qq"]}, {helper: 7})
        assert changed[helper] == files["helper.qq"].replace("old", "renamed")


def check_structural_roots(qq, cache, expected_stderr):
    files = {
        "model.qq": "struct S:n uint\nS.old() uint:n\n",
        "protocol.qq": "iface I:old() uint\ncall_it(i I) uint:i.old()\n",
        "other.qq": "import model\nimport protocol as contract\nf() uint:\n s=model.S{1}\n contract.call_it(&s)\n",
        "main.qq": "main():_=0\n",
    }
    with workspace(qq, cache, files, expected_stderr=expected_stderr) as (root, client):
        checked(qq, cache, root, "other.qq", expected_stderr)
        model = (root / "model.qq").as_uri()
        assert not client.edit("Open", files["model.qq"], v=5, uri=model)
        reply = rename(client, files["model.qq"], "old", "renamed", uri=model)
        assert reply.get("error", {}).get("code") == -32803, reply


def check_generic_roots(qq, cache, expected_stderr):
    for kind, mention in (("field", False), ("field", True), ("pattern", False), ("value", False)):
        arg_a = "model.A{1}" if kind == "field" else "model.A.old"
        arg_b = "model.B{2}" if kind == "field" else "model.B.new"
        call_a, call_b = (f"helper.get({arg})" for arg in (arg_a, arg_b))
        helpers = {"field": "get<T>(v T) uint:v.old\n",
                   "pattern": "get<T>(v T) uint:match v { .old:1,_:0 }\n",
                   "value": "get<T>() T:.old\n"}
        if kind == "value":
            call_a, call_b = "helper.get<model.A>()", "helper.get<model.B>()"
        body = f'{{ _="old"; {call_b} }}' if mention else f":{call_b}"
        returns = "model.B" if kind == "value" else "uint"
        files = {
            "helper.qq": helpers[kind],
            "model.qq": "struct A: old uint\nstruct B: old uint\n" if kind == "field" else "enum A: old,new\nenum B: old,new\n",
            "main.qq": f"import helper\nimport model\nmain():_={call_a}\n",
            "other.qq": f"import helper\nimport model\nother() {returns}{body}\n",
        }
        with workspace(qq, cache, files, expected_stderr=expected_stderr) as (root, client):
            checked(qq, cache, root, "other.qq", expected_stderr)
            for name, version in (("main.qq", 7), ("model.qq", 11)):
                assert not client.edit("Open", files[name], v=version, uri=(root / name).as_uri())
            reply = rename(client, files["model.qq"], "old", "item", uri=(root / "model.qq").as_uri())
            assert reply.get("error", {}).get("code") == -32803, reply


def run_checks(qq, cache, expected_stderr=b""):
    qq, cache = Path(qq).resolve(), Path(cache).resolve()
    for check in (check_closed, check_versions, check_rejections, check_source_count,
                  check_structural_roots, check_generic_roots):
        check(qq, cache, expected_stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--resources", action="store_true", help="also count outstanding CLI allocations")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        qq, expected_stderr = args.qq.resolve(), b""
        if args.resources:
            if __package__:
                from .cli_resources import build
            else:
                from cli_resources import build
            qq = build(qq, root, dict(os.environ, QQ_STD=str(ROOT / "std")))
            expected_stderr = b"\nlive=0\n"
        run_checks(qq, root / "cache", expected_stderr)
    print("LSP workspace rename checks passed")


if __name__ == "__main__":
    main()
