"""Exercise CLI refactoring and LSP semantic rename plans."""
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .lsp_harness import (
        Client, RENAME_CAPABILITIES, ROOT, VIRTUAL_RENAME, _apply_rename_plan, _rename, _rename_client,
        _rename_offset, _rename_position, _rename_workspace, apply, invoke, report, span, stdio_process,
    )
    from .lsp_workspace_cases import _check_closed_workspace_references
else:
    from lsp_harness import (
        Client, RENAME_CAPABILITIES, ROOT, VIRTUAL_RENAME, _apply_rename_plan, _rename, _rename_client,
        _rename_offset, _rename_position, _rename_workspace, apply, invoke, report, span, stdio_process,
    )
    from lsp_workspace_cases import _check_closed_workspace_references


def check_extraction(qq, root):
    cases = (
        ('main() uses io { _="🦘é"; a=3; b=4; print_u((b+a)*2) }\r\n',
         "b+a", "14\n", b"calc(b, a)", b"calc(b uint, a uint) uint"),
        ("main() uses io { n byte=255; print_u(n as uint) }\n", "255", "255\n",
         b"calc()", b"calc() byte"),
        ("main() uses io { x=0; _=false&&(10/x>0); print_u(x) }\n",
         "10/x>0", "0\n", b"calc(x)", b"calc(x uint) bool"),
        ("const K=2\nf(n word) word:n*K\nmain() uses io:print_u(f(7) as uint)\n",
         "n*K", "14\n", b"calc(n)", b"calc(n word) word"),
        ("f(x i16) bool:0<x<10\nmain():assert(f(5))\n",
         "0<x<10", "", b"calc(x)", b"calc(x i16) bool"),
        ("f(x byte) bool:x in (1,2,3)\nmain():assert(f(2))\n",
         "x in (1,2,3)", "", b"calc(x)", b"calc(x byte)"),
        ("f(x f32) f32:(x+1.5)*2.0\nmain():assert(f(2.0)==7.0)\n",
         "x+1.5", "", b"calc(x)", b"calc(x f32) f32"),
        ("f(a uint) uint:(a+2)*3\nmain() uses io:print_u(f(4))\n",
         "(a+2)", "18\n", b"calc(a)", b"calc(a uint) uint"),
        ("f(a uint) uint:(a+\n 2)*3\nmain() uses io:print_u(f(4))\n",
         "a+\n 2", "18\n", b"calc(a)", b"calc(a uint) uint"),
        ("f(n byte) uint:(n+1) as uint\nmain() uses io:print_u(f(255))\n",
         "1", "0\n", b"calc()", b"calc() byte"),
    )
    for index, (text, needle, expected, call, signature) in enumerate(cases):
        case = root / f"extract_{index}"
        case.mkdir()
        source = case / "main.qq"
        original = text.encode()
        source.write_bytes(original)
        invoke(qq, case, "check", source.name)
        before = invoke(qq, case, "run", "-t", "interp", source.name)
        assert before == expected, (index, before, expected)
        start = original.index(needle.encode())
        end = start + len(needle.encode())
        args = ("extract", source.name, str(start), str(end), "calc")
        preview = report(qq, case, *args)
        assert preview == report(qq, case, *args, "--dry-run")
        assert not preview["written"] and len(preview["edits"]) == 2, preview
        changed = apply(preview["edits"], {source: original})[source]
        assert source.read_bytes() == original
        assert changed[start:start + len(call)] == call, changed
        assert signature in changed[start + len(call):], changed
        invoke(qq, case, "check", source.name)
        written = report(qq, case, *args, "--write")
        assert written == dict(preview, written=True), written
        assert source.read_bytes() == changed
        invoke(qq, case, "check", source.name)
        after = invoke(qq, case, "run", "-t", "interp", source.name)
        assert after == before, (index, before, after)

    rejected = (
        ("f(a,b uint) uint:a+b*3\n", "a+b", "calc"),
        ("f(value uint) uint:value+1\n", "alue", "calc"),
        ('main() uses alloc {x=2;_=f"value={x+1}"}\n', "x+1", "calc"),
        ("f(x uint=1+2) uint:x\nmain():_=f()\n", "1+2", "calc"),
        ("f(x uint) uint req x>0:x\n", "x>0", "calc"),
        ("f<T>(x T) T:x+1\nmain():_=f(2)\n", "x+1", "calc"),
        ("f(x uint) uint:trust { x+1 }\n", "x+1", "calc"),
        ("f(x uint) uint {cb=|y uint|x+y;cb(2)}\n", "x+y", "calc"),
        ("mut hits uint=0\nf() uint uses state:hits+1\n", "hits+1", "calc"),
        ("f() uint:1\ng() uint:f()+1\n", "f()+1", "calc"),
        ("f(p *uint) uint uses mem:*p+1\n", "*p+1", "calc"),
        ("f(xs []uint) uint:xs[0]+1\n", "xs[0]+1", "calc"),
        ("struct R:n uint\nf(r R) uint:r.n+1\n", "r.n+1", "calc"),
        ("f(calc uint) uint:calc+1\n", "calc+1", "calc"),
        ("f(x uint) uint:x+1\n", "x+1", "if"),
        ("f(x uint) uint:x+1\n", "x+1", "main"),
        ("side(x uint) uint:x\nf() uint:side(1)+1\n", "side(1)+1", "calc"),
        ("f(x uint) uint:x+1\n", "x+", "calc"),
    )
    for index, (text, needle, name) in enumerate(rejected):
        case = root / f"reject_{index}"
        case.mkdir()
        source = case / "main.qq"
        original = text.encode()
        source.write_bytes(original)
        invoke(qq, case, "check", source.name)
        start = original.index(needle.encode())
        result = report(qq, case, "extract", source.name, str(start),
                        str(start + len(needle.encode())), name, "--write", code=1)
        assert not result["ok"] and result["err"], (index, result)
        assert source.read_bytes() == original

    case = root / "workspace_capture"
    case.mkdir()
    helper, entry = case / "helper.qq", case / "main.qq"
    before = {
        helper: b"old(x uint) uint:x+1\n",
        entry: b"import helper.*\nmain() uses io:print_u(1)\n",
    }
    for path, text in before.items():
        path.write_bytes(text)
    invoke(qq, case, "check", entry.name)
    start = before[helper].index(b"x+1")
    result = report(qq, case, "extract", helper.name, str(start), str(start + 3),
                    "print_u", "--write", code=1)
    assert not result["ok"] and result["err"], result
    assert all(path.read_bytes() == text for path, text in before.items())

def check_rename_and_rollback(qq, root):
    root.chmod(0o755)
    case = root / "cli_rename"
    case.mkdir()
    helper, entry = case / "helper.qq", case / "main.qq"
    originals = {
        helper: b"old(x uint) uint:x+1\r\n",
        entry: "import helper.*\r\nmain() uses io:print_u(old(2))\r\n".encode(),
    }
    for path, text in originals.items():
        path.write_bytes(text)
    assert invoke(qq, case, "run", "-t", "interp", entry.name) == "3\n"
    args = ("rename", helper.name, "1", "renamed")
    preview = report(qq, case, *args)
    assert len(preview["edits"]) == 2, preview
    changed = apply(preview["edits"], originals)
    assert all(path.read_bytes() == text for path, text in originals.items())
    assert changed[helper] == originals[helper].replace(b"old", b"renamed")
    assert changed[entry] == originals[entry].replace(b"old", b"renamed")
    for invalid, status in (
        (("extract", helper.name, "-1", "2", "calc"), 2),
        (("extract", helper.name, "0", "18446744073709551616", "calc"), 2),
        (("rename", helper.name, "1", "bad name"), 1),
        (("rename", helper.name, "1", "renamed", "--write", "--dry-run"), 2),
        (("rename", helper.name, "1"), 2),
    ):
        result = report(qq, case, *invalid, code=status)
        assert not result["ok"] and (result.get("err") or result.get("errors")), result
        assert all(path.read_bytes() == text for path, text in originals.items())
    if os.name == "posix":
        link = case / "linked.qq"
        link.symlink_to(helper.name)
        result = report(qq, case, "rename", link.name, "1", "renamed", code=1)
        assert not result["ok"] and result["err"], result
        assert all(path.read_bytes() == text for path, text in originals.items())
    written = report(qq, case, *args, "--write")
    assert written == dict(preview, written=True), written
    assert all(path.read_bytes() == text for path, text in changed.items())
    invoke(qq, case, "check", entry.name)
    assert invoke(qq, case, "run", "-t", "interp", entry.name) == "3\n"

    if os.name != "posix":
        return
    blocked = root / "rollback"
    blocked.mkdir(mode=0o777)
    blocked.chmod(0o777)
    (blocked / "cache").mkdir(mode=0o777)
    (blocked / "cache").chmod(0o777)
    helper, entry = blocked / "helper.qq", blocked / "main.qq"
    before = {
        helper: b"old(x uint) uint:x+1\n",
        entry: b"import helper.*\nmain() uses io:print_u(old(2))\n",
    }
    for path, text in before.items():
        path.write_bytes(text)
    helper.chmod(0o666)
    entry.chmod(0o444)
    user = None
    run_qq = qq
    if os.name == "posix" and os.geteuid() == 0:
        import pwd
        import shutil
        user = pwd.getpwnam("nobody").pw_uid
        if not all((p.stat().st_mode & 0o111) == 0o111 for p in [qq, *qq.parents]):
            run_qq = root / "qq_nobody"
            shutil.copy2(qq, run_qq)
            run_qq.chmod(0o755)
    result = report(run_qq, blocked, "rename", helper.name, "1", "renamed", "--write",
                    code=1, user=user)
    assert not result["ok"] and "write failed" in result["err"], result
    assert Path(result["file"]) == entry.resolve() and result["rollback_failed"] == [], result
    assert all(path.read_bytes() == text for path, text in before.items())


def _check_rename_local(c):
    cases = (
        ('f(x uint) uint { _="🦘é"; x+1 }\nmain(): assert(f(2)==3)\n', "x+1", "count", "x", "count"),
        ("struct Box: value uint\nf(b Box) uint: b.value\n", "value uint", "item", "value", "item"),
        ("enum Kind: one,two\nf() Kind: Kind.one\n", "one,two", "first", "one", "first"),
        ("const LIMIT=3\nf() uint: LIMIT+1\n", "LIMIT=", "MAX", "LIMIT", "MAX"),
        ("id<T>(x T) T: x\nf() uint: id(3)\n", "T>", "Item", "T", "Item"),
        ("struct Box: value uint\nBox.get() uint: value\nf(b Box) uint: b.get()\n", "get() uint", "read", "get", "read"),
        ("f(x uint) uint: x+1\ng() uint: f(x=2)\n", "x uint", "count", "x", "count"),
        ("f(x uint) uint:\n y=3\n cb=|z uint| x+y+z\n cb(2)\n", "y=3", "amount", "y", "amount"),
        ("f(long_name uint) uint: long_name\n", "ong_name uint", "x", "long_name", "x"),
        ('extern "strlen" length(p const *byte) uint uses mem\nf(p const *byte) uint uses mem: length(p)\n',
         "length(p const", "measure", "length", "measure"),
        ("f(x uint) uint req x>0 ens ret>x: x+1\nmain():_=f(1)\n", "x uint", "count", "x", "count"),
    )
    for version, (source, needle, new_name, old, new) in enumerate(cases, 1):
        assert not c.edit("Open", source, v=version, uri=VIRTUAL_RENAME)
        at = _rename_position(source, needle)
        prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME}, "position": at})
        assert prepared["placeholder"] == old, prepared
        assert source[_rename_offset(source, prepared["range"]["start"]):_rename_offset(source, prepared["range"]["end"])] == old
        reply = _rename(c, source, needle, new_name)
        changed = _apply_rename_plan(reply, {VIRTUAL_RENAME: source}, {VIRTUAL_RENAME: version})[VIRTUAL_RENAME]
        expected = source.replace(old, new)
        assert changed == expected, (source, reply, changed, expected)
        assert not c.edit("Change", changed, v=version + 100, uri=VIRTUAL_RENAME)
        after = _rename_position(changed, new)
        assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME}, "position": after})["placeholder"] == new
        c.edit("Close", uri=VIRTUAL_RENAME)


def _check_rename_rejections(c):
    cases = (
        ("f(x,y uint) uint: x+y\n", "x+y", "y"),
        ("const y=8\nf(x uint) uint: x+y\n", "x+y", "y"),
        ("f(x uint) uint:\n if true:\n  y=1\n  _=x+y\n x\n", "x+y", "y"),
        ("struct A: x uint\nstruct B: x uint\nget<T>(v T) uint: v.x\nmain(): _=get(A{1})+get(B{2})\n", "x uint", "item"),
        ("struct R: old,fresh uint\nf() uint:\n old=7\n r=R{=old}\n r.old\n", "old=7", "fresh"),
        ("struct R: old,fresh uint\nf() uint:\n old=7\n r=R{=old}\n r.old\n", "old,fresh", "other"),
        ("struct R: n uint\nR.close(): _=n\nf(): _=R{7}\n", "close()", "dispose"),
        ("struct R: n uint\nR.dispose(): _=n\nf(): _=R{7}\n", "dispose()", "close"),
        ("main(): _=1\n", "main()", "start"),
        ("f(): _=1\n", "f()", "main"),
        ("extern strlen(p const *byte) uint uses mem\nf(p const *byte) uint uses mem: strlen(p)\n",
         "strlen(p const", "length"),
        ("identity<T>(x T) T: x\n", "x T", "y"),
        ("struct A: value uint\nget<T>(v T) uint: v.value\n", "value uint", "item"),
        ("enum E: old,new\nf<T>(x E) uint:\n match x { E.old:1,E.new:2 }\nmain():_=0\n",
         "old,new", "fresh"),
        ("const OLD=1\nf<T>(v uint) uint:\n match v { OLD:1,_:2 }\nmain():_=0\n", "OLD=", "FRESH"),
        ("struct It: n uint\nIt.next() ?uint:\n if n==0:return none\n n--\n n\n"
         "walk<T>(xs T):\n for item in xs: _=item\nmain():_=0\n", "next()", "advance"),
    )
    for source, needle, new_name in cases:
        assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
        answer = _rename(c, source, needle, new_name)
        assert answer.get("error", {}).get("code") == -32803, answer
        assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME},
                                                     "position": _rename_position(source, needle)}) is not None
        c.edit("Close", uri=VIRTUAL_RENAME)
    # Imported virtual roots support parsing but have no import-resolution base.
    source = "import missing\nf() uint: 1\ng() uint: f()\n"
    assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
    answer = _rename(c, source, "f() uint", "fresh")
    assert answer.get("error", {}).get("code") == -32803, answer
    assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME},
                                                 "position": _rename_position(source, "f() uint")}) is None
    assert c.fmt(uri=VIRTUAL_RENAME)
    c.edit("Close", uri=VIRTUAL_RENAME)
    source = 'f(x uint) uint { _="🦘"; x }\n'
    assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
    for name in ("", "_", "if", "two words", "1x", "x-y", "🦘"):
        answer = _rename(c, source, "x }", name)
        assert answer.get("error", {}).get("code") == -32803, answer
    inside_surrogate = _rename_position(source, "🦘")
    inside_surrogate["character"] += 1
    answer = c.request_raw("textDocument/rename", {"textDocument": {"uri": VIRTUAL_RENAME},
                                                   "position": inside_surrogate, "newName": "name"})
    assert answer.get("error", {}).get("code") == -32602, answer
    c.edit("Close", uri=VIRTUAL_RENAME)


def _check_rename_imports(c, cwd):
    helper = cwd / "helper.qq"
    entry = cwd / "main.qq"
    original_helper = "leaf(n uint) uint: n+1\n"
    original_entry = "import helper as h\nmain(): assert(h.leaf(n=2)==3)\n"
    helper.write_text(original_helper)
    entry.write_text(original_entry)
    source = original_entry.replace("2", "4").replace("3", "5")
    assert not c.edit("Open", source, v=7, uri=entry.as_uri())
    reply = _rename(c, source, "leaf", "next", uri=entry.as_uri())
    changed = _apply_rename_plan(reply, {entry.as_uri(): source, helper.as_uri(): original_helper},
                                 {entry.as_uri(): 7, helper.as_uri(): None})
    assert changed == {entry.as_uri(): source.replace("leaf", "next"),
                       helper.as_uri(): original_helper.replace("leaf", "next")}, changed
    assert helper.read_text() == original_helper and entry.read_text() == original_entry
    # Opening a second snapshot gives every edited file a document version.
    assert not c.edit("Open", original_helper, v=-4, uri=helper.as_uri())
    reply = _rename(c, original_helper, "leaf", "next", uri=helper.as_uri())
    _apply_rename_plan(reply, {entry.as_uri(): source, helper.as_uri(): original_helper},
                       {entry.as_uri(): 7, helper.as_uri(): -4})
    c.edit("Close", uri=helper.as_uri())
    c.edit("Close", uri=entry.as_uri())
    source = 'import std/str\nmain() uses alloc: _=str.repeat("x",2)\n'
    assert not c.edit("Open", source, v=1, uri=entry.as_uri())
    prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": entry.as_uri()},
                                                     "position": _rename_position(source, "repeat")})
    assert prepared is None, prepared
    answer = _rename(c, source, "repeat", "other", uri=entry.as_uri())
    assert answer.get("error", {}).get("code") == -32803, answer
    c.edit("Close", uri=entry.as_uri())


def _check_path_dependency_rename(qq, cache, expected_stderr=b""):
    with tempfile.TemporaryDirectory(prefix="rename-path-dep-", dir=cache.parent) as tmp:
        root = Path(tmp).resolve()
        app, beta = root / "app", root / "beta"
        app.mkdir()
        beta.mkdir()
        (beta / "qq.toml").write_text('name="beta"\n', encoding="utf-8")
        (beta / "lib.qq").write_text("old() uint:1\n", encoding="utf-8")
        source = "import beta\nmain():_=beta.old()\n"
        entry = app / "main.qq"
        entry.write_text(source, encoding="utf-8")
        (app / "qq.toml").write_text('name="app"\n[deps]\nbeta={path="../beta"}\n', encoding="utf-8")
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
        sync = subprocess.run([str(qq), "sync"], cwd=app, env=env, capture_output=True,
                              timeout=20)
        assert sync.returncode == 0 and sync.stderr == expected_stderr, sync.stderr
        params = {"capabilities": RENAME_CAPABILITIES, "rootUri": app.as_uri(),
                  "workspaceFolders": [{"uri": app.as_uri(), "name": "app"}]}
        with stdio_process([str(qq), "lsp"], cwd=app, env=env, expected_stderr=expected_stderr) as proc:
            c = Client(proc)
            assert c.call("initialize", params)["capabilities"]["renameProvider"]
            c.send("initialized", {})
            uri = entry.as_uri()
            assert not c.edit("Open", source, v=1, uri=uri)
            position = _rename_position(source, "old")
            target = (beta / "lib.qq").as_uri()
            assert c.definition(position["line"], position["character"], uri) == {
                "uri": target, "range": span(0, 0, 3),
            }
            prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": uri},
                                                               "position": position})
            assert prepared is None, prepared
            reply = c.request_raw("textDocument/rename", {
                "textDocument": {"uri": uri}, "position": position, "newName": "fresh",
            })
            assert reply.get("error", {}).get("code") == -32803, reply
            assert reply["error"]["message"] == "position has no editable symbol", reply
            c.edit("Close", uri=uri)
            assert c.call("shutdown", None) is None
            c.send("exit", None)


def _check_rename_workspaces(qq, cache, expected_stderr=b""):
    def checked(root, entry):
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
        result = subprocess.run([str(qq), "check", entry], cwd=root, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        assert result.returncode == 0 and result.stderr == expected_stderr, result.stderr

    # Closed workspace references across workspaceFolders, rootUri, and fallback discovery.
    files = {
        "helper.qq": "old() uint:1\n",
        "other.qq": 'import helper\nf() uint { _="🦘é"; helper.old() }\n',
        "main.qq": "main():_=0\n",
    }
    for mode in ("folders", "uri", "fallback"):
        with _rename_workspace(qq, cache, files, mode, expected_stderr) as (root, c):
            helper, other = ((root / name).as_uri() for name in ("helper.qq", "other.qq"))
            assert not c.edit("Open", files["helper.qq"], v=17, uri=helper)
            reply = _rename(c, files["helper.qq"], "old", "renamed", uri=helper)
            originals = {helper: files["helper.qq"], other: files["other.qq"]}
            changed = _apply_rename_plan(reply, originals, {helper: 17, other: None})
            assert changed == {uri: text.replace("old", "renamed") for uri, text in originals.items()}

    # Signed 32-bit version extremes and stale didChange rejection.
    crlf_files = {
        "helper.qq": "old() uint:1\r\n",
        "other.qq": 'import helper\r\nf() uint { _="🦘é"; helper.old() }\r\n',
        "main.qq": "main():_=0\r\n",
    }
    with _rename_workspace(qq, cache, crlf_files, expected_stderr=expected_stderr) as (root, c):
        helper, other = ((root / name).as_uri() for name in ("helper.qq", "other.qq"))
        assert not c.edit("Open", crlf_files["helper.qq"], v=-2147483648, uri=helper)
        assert not c.edit("Open", crlf_files["other.qq"], v=2147483647, uri=other)
        c.send("textDocument/didChange", {
            "textDocument": {"uri": other, "version": 2147483646},
            "contentChanges": [{"text": "broken"}],
        })
        reply = _rename(c, crlf_files["helper.qq"], "old", "renamed", uri=helper)
        originals = {helper: crlf_files["helper.qq"], other: crlf_files["other.qq"]}
        changed = _apply_rename_plan(reply, originals, {helper: -2147483648, other: 2147483647})
        assert changed == {uri: text.replace("old", "renamed") for uri, text in originals.items()}

    # Workspace rejections: structural interface in generic peer and unparseable peer.
    for extra, needle in (
        ({"helper.qq": "struct S: n uint\nS.old() uint:n\n",
          "other.qq": "import helper\niface I:old() uint\nf<T>(x T) uint:\n i I=&x\n i.old()\n"},
         "old() uint"),
        ({"helper.qq": "old() uint:1\n",
          "other.qq": "import helper\nf() uint:helper.old()\nbad(\n"}, "old"),
    ):
        case_files = {**extra, "main.qq": "main():_=0\n"}
        with _rename_workspace(qq, cache, case_files, expected_stderr=expected_stderr) as (root, c):
            helper = (root / "helper.qq").as_uri()
            assert not c.edit("Open", case_files["helper.qq"], v=5, uri=helper)
            reply = _rename(c, case_files["helper.qq"], needle, "renamed", uri=helper)
            assert reply.get("error", {}).get("code") == -32803, reply

    # Large unrelated file count in workspace.
    many = {"helper.qq": "old() uint:1\n", "main.qq": "main():_=0\n"}
    many.update({f"unrelated_{i}.qq": f"f{i}() uint:{i}\n" for i in range(260)})
    with _rename_workspace(qq, cache, many, expected_stderr=expected_stderr) as (root, c):
        helper = (root / "helper.qq").as_uri()
        assert not c.edit("Open", many["helper.qq"], v=7, uri=helper)
        reply = _rename(c, many["helper.qq"], "old", "renamed", uri=helper)
        changed = _apply_rename_plan(reply, {helper: many["helper.qq"]}, {helper: 7})
        assert changed[helper] == many["helper.qq"].replace("old", "renamed")

    # Structural interface roots across separate modules.
    structural = {
        "model.qq": "struct S:n uint\nS.old() uint:n\n",
        "protocol.qq": "iface I:old() uint\ncall_it(i I) uint:i.old()\n",
        "other.qq": "import model\nimport protocol as contract\nf() uint:\n s=model.S{1}\n contract.call_it(&s)\n",
        "main.qq": "main():_=0\n",
    }
    with _rename_workspace(qq, cache, structural, expected_stderr=expected_stderr) as (root, c):
        checked(root, "other.qq")
        model = (root / "model.qq").as_uri()
        assert not c.edit("Open", structural["model.qq"], v=5, uri=model)
        reply = _rename(c, structural["model.qq"], "old", "renamed", uri=model)
        assert reply.get("error", {}).get("code") == -32803, reply

    # Generic member/variant roots across peer modules.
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
        generic = {
            "helper.qq": helpers[kind],
            "model.qq": "struct A: old uint\nstruct B: old uint\n" if kind == "field" else "enum A: old,new\nenum B: old,new\n",
            "main.qq": f"import helper\nimport model\nmain():_={call_a}\n",
            "other.qq": f"import helper\nimport model\nother() {returns}{body}\n",
        }
        with _rename_workspace(qq, cache, generic, expected_stderr=expected_stderr) as (root, c):
            checked(root, "other.qq")
            for name, version in (("main.qq", 7), ("model.qq", 11)):
                assert not c.edit("Open", generic[name], v=version, uri=(root / name).as_uri())
            reply = _rename(c, generic["model.qq"], "old", "item", uri=(root / "model.qq").as_uri())
            assert reply.get("error", {}).get("code") == -32803, reply


def check_lsp_rename(qq, cwd, expected_stderr=b""):
    with _rename_client(qq, cwd / "cache", expected_stderr=expected_stderr) as c:
        _check_rename_local(c)
        _check_rename_rejections(c)
        _check_rename_imports(c, cwd)
    with _rename_client(qq, cwd / "cache", {}, expected_stderr) as c:
        source = "f(x uint) uint: x\n"
        assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
        answer = _rename(c, source, "x uint", "name")
        assert answer.get("error", {}).get("code") == -32601, answer
    _check_rename_workspaces(qq, cwd / "workspaces", expected_stderr)
    _check_path_dependency_rename(qq, cwd / "path-dep-cache", expected_stderr)
    _check_closed_workspace_references(qq, cwd / "references-workspace-cache", expected_stderr)
    print("LSP semantic rename checks passed", flush=True)
