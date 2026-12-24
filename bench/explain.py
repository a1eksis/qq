#!/usr/bin/env python3
"""Check offline diagnostic guidance against the registry and a real invalidated view."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, qqc, wd):
    registry = (ROOT / "STABILITY.md").read_text().split("## Diagnostic Code Permanence", 1)[1].split("\n## ", 1)[0]
    codes = set(re.findall(r"`(E[0-9]{3})`", registry))
    rows = re.findall(r"\b(E[0-9]{3}) [^|\n]+\|", (ROOT / "selfhost/src/explain.qq").read_text())
    assert sorted(rows) == sorted(codes), (rows, codes)
    env = dict(os.environ, QQ_STD=str(wd / "absent"), QQ_CACHE=str(wd / "cache"))

    def run(*args, status=0, exe=qq):
        p = subprocess.run([exe, *args], cwd=wd, capture_output=True, env=env, timeout=8)
        assert p.returncode == status and not p.stderr, (exe, args, p)
        return json.loads(p.stdout) if "--json" in args else p.stdout.decode()

    answers = {}
    for code in sorted(codes):
        ans = run("explain", code, "--json")
        assert ans["ok"] and ans["code"] == code and ans["msg"] and ans["action"], ans
        assert ans["level"] == ("warning" if code == "E131" else "error"), ans
        answers[code] = ans

    assert "filter" in answers["E119"]["action"] and "outer loop" in answers["E119"]["action"]
    # Discovery must stay off even when the current directory looks like a project.
    (wd / "qq.toml").write_text('entry="absent.qq"\n')
    for exe in filter(None, (qq, qqc)):
        for code in ("E119", "E130"):
            ans = answers[code]
            assert run("explain", "--json", code, exe=exe) == ans
            assert run("explain", code, exe=exe) == f"{code} {ans['msg']}. {ans['action']}\n"
        for args in ((), ("130",), ("E13",), ("E1300",), ("E13x",), ("E130", "E112"), ("--bad", "E130")):
            bad = run("explain", *args, "--json", status=2, exe=exe)
            assert not bad["ok"] and bad["errors"][0]["code"] == "E001", bad
        bad = run("explain", "E999", "--json", status=1, exe=exe)
        assert not bad["ok"] and bad["query"] == "E999" and bad["err"], bad
    (wd / "qq.toml").unlink()

    env["QQ_STD"] = str(ROOT / "std")
    src = wd / "p.qq"
    body = "f() uses alloc:\n b=str.buf_new()\n s=b.as_str()\n"
    for exe in filter(None, (qq, qqc)):
        for decl in ('extern "add" add(x uint,y uint=1+2,z=4) uint', 'iface Ops:\n step(x uint=1) uint'):
            src.write_text(decl + "\n")
            errors = run("check", "--json", src.name, status=1, exe=exe)["errors"]
            positions = [(i, j) for i, line in enumerate(decl.splitlines(), 1) for j, ch in enumerate(line, 1) if ch == "="]
            assert [(e["line"], e["col"]) for e in errors] == positions, errors
            assert all(e["code"] == "E014" and "default" in e["msg"] for e in errors), errors
        preview = ("check", "--fix", "--dry-run", "--json", src.name)
        # A malformed pattern needs a token, never a block repair. Keep all
        # parser diagnostics out of the generic semantic fallback.
        for code, line, col, text in (
            ("E011", 1, 16, "import std/str:\n"),
            ("E011", 1, 8, "struct : n int\n"),
            ("E012", 1, 1, "true\n"),
            ("E013", 1, 6, "test { assert(true) }\n"),
            ("E014", 1, 3, "f(123) uint: 0\n"),
            ("E015", 1, 10, "f(x uint[]) uint: 0\n"),
            ("E019", 2, 2, "iface I:\n f() !bad\n"),
            ("E011", 3, 3, "f(x int):\n match x:\n  if: return\n"),
            ("E011", 3, 7, "f(x int):\n match x:\n  1..-: return\n"),
        ):
            src.write_text(text)
            result = run(*preview, status=1, exe=exe)
            err, = result["errors"]
            assert (err["code"], err["line"], err["col"]) == (code, line, col), result
            assert not result.get("edits"), result
        assert "0..10" in answers["E011"]["action"]
        src.write_text("f(x int) int:\n match x:\n  -5..=5: return 0\n  _: return 1\n")
        assert run(*preview, exe=exe)["ok"]
        src.write_text("f():\n tmp byte[4] = {}\n _=tmp\ng() uint[2]: {1,2}\n")
        result = run(*preview, status=1, exe=exe)
        zero, values = result["errors"]
        assert zero["code"] == values["code"] == "E116" and not result.get("edits"), result
        assert "buf byte[4]" in zero["msg"] and "'[...]'" in values["msg"] and "zeroed" not in values["msg"], result
        src.write_text("f() uint: { return 7 }\n")
        result = run(*preview, status=1, exe=exe)
        assert result["errors"][0]["code"] == "E017" and "--dry-run" in answers["E017"]["action"], result
        assert result["edits"] == [{"file": src.name, "p": [8, 9], "s": ""}], result
        src.write_text("struct R: n uint\nf() R: {n=7}\n")
        result = run(*preview, exe=exe)
        assert result["ok"] and not result.get("edits"), result
        src.write_text("f():\n {\n  g=1\n  assert(g==1)\n }\n _={g=1}\n")
        result = run(*preview, status=1, exe=exe)
        scope, value = result["errors"][0], result["errors"][-1]
        assert (scope["code"], scope["line"], scope["col"]) == ("E116", 2, 2) and "if true {" in scope["msg"], result
        assert (value["code"], value["line"]) == ("E116", 6) and "if true {" not in value["msg"] and not result.get("edits"), result
        src.write_text("f() uint: a=1; a+2\ng() uint: b=1; b+3\n")
        result = run(*preview, status=1, exe=exe)
        assert [(e["code"], e["line"]) for e in result["errors"]] == [("E017", 1), ("E017", 2)], result
        assert not result.get("edits"), result
        for decl in ("f(x=1,y uint): _=y", "f(x uint,y uint=x): _=y"):
            src.write_text(decl + "\n")
            err, = run("check", "--json", src.name, status=1, exe=exe)["errors"]
            assert err["code"] == "E108" and "default" in answers["E108"]["action"], err
        # Reusing the outer tag must not suggest binding it as a string.
        nested = "op() !bad: fail bad\nf():\n _=op() !bad { _=op() !bad {} }\n"
        src.write_text(nested)
        result = run(*preview, status=1, exe=exe)
        err = result["errors"][0]
        assert err["code"] == "E108" and "!bad: { ... }" in err["msg"] and not result.get("edits"), result
        src.write_text(nested.replace("!bad {}", "!bad: {}"))
        assert run(*preview, exe=exe)["ok"]
        nested = "op() !a|b: fail a\nlog() {}\nf() !a:\n op() !a|b { op() !a|b { log() fail a } }\n"
        src.write_text(nested)
        result = run(*preview, status=1, exe=exe)
        err, = result["errors"]
        assert err["code"] == "E010" and "!a|b: { ... }" in err["msg"] and not result.get("edits"), result
        src.write_text(nested.replace("log() fail a", "log(fail a)"))
        err = run(*preview, status=1, exe=exe)["errors"][0]
        assert err["code"] == "E010" and "nested handler" not in err["msg"], err
        src.write_text(nested.replace("!a|b { log", "!a|b: { log"))
        assert run(*preview, exe=exe)["ok"]
        # The T12 void handler needs one actionable nested-brace diagnostic.
        nested = (
            "import std/net\n"
            "_noop() !net uses net:\n fail net\n"
            "_run(x uint) uint!limit uses net:\n"
            " if x == 0:\n  fail limit\n"
            " _ = _noop() !net:\n  0\n x\n"
            "main() int uses net:\n"
            " r = _run(1) !limit {\n"
            "  _ = _noop() !net {}\n"
            "  0\n }\n int(r)\n"
        )
        src.write_text(nested)
        result = run(*preview, status=1, exe=exe)
        err, = result["errors"]
        assert err["code"] == "E010" and "nested braced error handlers" in err["msg"] and not result.get("edits"), result
        src.write_text(nested.replace("_noop() !net {}", "_noop() !net: {}"))
        assert run(*preview, exe=exe)["ok"]
        src.write_text(body + ' b.push("x")\n _=s.len\n')
        err, = run("check", "--json", src.name, status=1, exe=exe)["errors"]
        assert err["code"] == "E130" and err["mutation"]["line"] == 4, err
        assert err["binding"]["line"] == 3, err
        for field in ("mutation", "binding"):
            assert field in answers[err["code"]]["action"]
        src.write_text(body + ' _=s.len\n b.push("x")\n')
        assert run("check", "--json", src.name, exe=exe)["ok"]
        # Checked indexing moves owners. A slice element can be borrowed in place.
        src.write_text("f(xs const []str.Buf, i uint): _=xs.at(i)\n")
        result = run(*preview, status=1, exe=exe)
        err, = result["errors"]
        assert err["code"] == "E109" and "&xs[i]" in err["msg"] and not result.get("edits"), result
        src.write_text("f(xs const []str.Buf, i uint):\n if i<xs.len:\n  p=&xs[i]\n  _=p.as_str()\n")
        assert run(*preview, exe=exe)["ok"]
    print(f"{len(codes)} diagnostic explanations passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.qqc and args.qqc.resolve(), Path(tmp))
