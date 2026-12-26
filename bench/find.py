#!/usr/bin/env python3
"""Exercise lexical std discovery, public visibility and seed forwarding."""
import argparse
import json
import os
import subprocess
import tempfile
from functools import partial
from pathlib import Path

from query_session import same, session
from seed_fixture import seed_copy

ROOT = Path(__file__).resolve().parents[1]


def check_words(exe, wd):
    sdk = wd / "words"
    sdk.mkdir()
    (sdk / "packet.qq").write_text("""/// Read a raw stream.
raw() uint: 0
/// Read a packet stream.
read() uint: 1
struct Buf: n uint
send(src str, dst *Buf) uint: src.len
destination() uint: 0
other(outcome str) str: outcome
""")
    (sdk / "packet_io.qq").write_text("/// Stream 雪 with packet_io.write.\nwrite(out *uint) uint: *out\n")

    with session(exe, wd, std=sdk) as query:
        def names(terms):
            return [r["name"] for r in same(query, "find " + terms)["out"]]

        assert names("packet stream") == ["read", "write", "raw"]
        assert names("std/packet_io.qq write") == names("STD/packet_io.write") == ["write"]
        assert names("iO 雪") == ["write"]
        assert names("destination") == ["destination", "send", "write"]
        assert names("SOURCE destination buffer") == ["send"]
        assert names("destination missing") == []


def check_contracts(run, qqc, qq=None, expected_stderr=b""):
    specs = {
        "outside": ("x uint", "uint", "!(0 < x < 4)", "x"),
        "selected": ("x uint", "uint", "yes((x in (1, 2, 3)))", "x"),
        "coalesced": ("x ?uint", "uint", "(x ?? 4) < 5", "x ?? 4"),
        "prefix": ("xs []uint", "uint", "xs[..].len == xs.len", "xs.len"),
        "address": ("x uint", "uint", "*&x == x", "x"),
        "explicit": ("x uint", "uint", "same<uint>(x) == x", "x"),
        "aggregate": ("x uint", "uint", "Wrap{n=x}.n == x", "x"),
        "array": ("x uint", "uint", "[x, 2][0] == x", "x"),
        "checked": ("xs []uint, i uint", "uint", "(xs?[i] ?? 0) == 0", "0"),
        "tried": ("", "?bool", "(getopt()?)[0] == 'a'", "true"),
        "tried_twice": ("", "?bool", "((getslice()?)?)[0] == 'a'", "true"),
        "tried_checked": ("", "?bool", "((getopt()?)?[0] ?? 'x') == 'a'", "true"),
    }
    support = ("struct Wrap: n uint\nsame<T>(v T) T: v\nyes(v bool) bool: v\n"
               'getopt() ?str: "abc"\ngetslice() ? ?str: "abc"\n'
               'trusted(x uint) uint req x==3 ens ret==x: trust { x }\n')
    main = """main():
 assert(outside(5)==5)
 assert(selected(2)==2)
 assert(coalesced(none)==4)
 xs=[1,2,3]
 assert(prefix(xs)==3)
 assert(address(3)==3)
 assert(explicit(3)==3)
 assert(aggregate(3)==3)
 assert(array(3)==3)
 assert(checked(xs,9)==0)
 assert(tried() ?? false)
 assert(tried_twice() ?? false)
 assert(tried_checked() ?? false)
"""
    source = support + "".join(f"{name}({ps}) {ty} req {req}"
                               + (" ens !(0 < ret < 4)" if name == "outside" else "") + f": {body}\n"
                               for name, (ps, ty, req, body) in specs.items()) + main
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "contracts.qq"
        path.write_text(source)
        for flags in ((), ("--layout",)):
            mod, = run("sigs", "--no-deps", *flags, "--json", path)["modules"]
            for fn in mod["fns"]:
                if fn["name"] in specs:
                    assert fn["req"] == [specs[fn["name"]][2]], fn
                if fn["name"] == "outside":
                    assert fn["ens"] == ["!(0 < ret < 4)"], fn
        texts = [run("sigs", "--no-deps", *flags, path).splitlines()[1:]
                 for flags in ((), ("--layout",))]
        texts.append([s[5:-1] for s in run("doc", "--no-deps", path).splitlines()
                      if s.startswith("### `")])
        for signatures in texts:
            assert "trusted(x) uint req x == 3 ens ret == x [trust]" in signatures, signatures
            bodies = []
            for sig in signatures:
                name = sig.partition("(")[0]
                if name in specs:
                    assert " req " + specs[name][2] in sig, sig
                    bodies.append(sig + ": " + specs[name][3] + "\n")
            assert len(bodies) == len(specs), signatures
            path.write_text(support + "".join(bodies) + main)
            assert run("run", "-t", "interp", path) == ""
            if qqc:
                assert run("run", "-t", "interp", path, exe=qqc) == ""
            path.write_text(source)
        if qq:
            edits = (source, source.replace("0 < x < 4", "0 < x < 6"),
                     source.replace("1, 2, 3", "2, 3, 4"), source + "broken(\n", source)
            with session(qq, path.parent, path, expected_stderr=expected_stderr) as query:
                for text in edits:
                    saved = path.stat()
                    path.write_text(text)
                    os.utime(path, ns=(saved.st_atime_ns, saved.st_mtime_ns))
                    if text.endswith("broken(\n"):
                        bad = same(query, "c", "safety", "cost")
                        assert not bad["ok"] and query("s") == bad
                    else:
                        same(query, "s", "c", "s", "safety", "s", "cost", "s")


def check_guide(run, qq, forward, wd, std):
    # The guide keeps the SDK's generic spellings, defaults, inferred results and error sets.
    rows = run("guide", "std", "std/net.qq", "vec", "net", std=std, exe=forward).splitlines()
    assert [r.split()[0] for r in rows] == ["std/net", "std/vec"]
    assert "TcpListener.port() uint!net uses net" in rows[0] and "Vec<T>.at_mut(i uint) ?*T" in rows[1]
    sdk = wd / "guide"
    sdk.mkdir()
    (sdk / "other.qq").write_text("struct Pair: a,b uint\npair(a,b uint) Pair: Pair{=a =b}\n")
    math = sdk / "math.qq"
    src = """import std/other
min_u(a,b uint): other.pair(a,b)
max_u(a uint,b uint=1) uint!: if a>b: fail flipped else: b
checked_add_u64(a,b uint) ?uint: a+b
checked_mul_i64(a,b int) ?int: a*b
"""
    math.write_text(src)
    line = run("guide", "std", "math", std=sdk)
    assert "min_u(a, b uint) other.Pair" in line and "max_u(a, b uint = 1) uint!flipped" in line, line
    math.write_text(src.replace("max_u(", "pkg max_u("))
    p = subprocess.run([qq, "guide", "std", "math"], cwd=wd, env=dict(os.environ, QQ_STD=str(sdk)),
                       capture_output=True, text=True, timeout=8)
    assert p.returncode == 1 and not p.stdout and "math.max_u" in p.stderr, p


def check(qq, qqc, wd):
    def run(*args, std=wd, status=0, exe=qq):
        p = subprocess.run([exe, *args], cwd=wd, env=dict(os.environ, QQ_STD=str(std)),
                           capture_output=True, text=True, timeout=8)
        assert p.returncode == status and not p.stderr, (args, p)
        return json.loads(p.stdout) if "--json" in args else p.stdout

    # Of the commands here, only long-form sigs has an independent seed implementation.
    def listings(*commands):
        for cmd in commands:
            yield cmd, partial(run, *cmd)
            if qqc and cmd[0] == "sigs":
                yield cmd, partial(run, *cmd, exe=qqc)

    forward = seed_copy(wd, qqc, forward_to=qq) if qqc else qq
    check_contracts(run, qqc, qq)
    check_words(forward, wd)  # Forwarded serve and fresh find must agree.
    # Reverse creation order, plus private names, private receivers and test bodies.
    for name in ("z", "a"):
        (wd / f"{name}.qq").write_text(r"""struct Box: _pad byte, size uint
Box.pack_more(x str) uint: x.len
/// Encode chunks
/// into a borrowed view.
Box.pack(x str) uint: x.len
Box.label(upper bool=false, n uint=0, s str="雪 \"item\"\n") str: s
pick<T>(x T, n uint=2+3, sep byte='\xff') T: x
offset(n int=-(-3)) int: n
select<T>(cb Fn(T) T uses io, mem T, other T) T: mem
marker(s str="`a` ``b``") str: s
struct _Internal: n uint
_Internal.hidden() uint: 0
_hidden() uint: 0
struct Pair<T>: _cache T, val T
Pair<T>.read() T: val
struct _Inner<T>: n T
_Inner<T>.get() T: n
tracked(cb Fn() uint uses div) uint: 0
extern bridge(use: int, left, right byte, with uint) int
batches(left, right: [3][]byte) uint: left.len + right.len
test "hidden": assert(true)
pkg const HIDDEN = 7
pkg struct Hidden<T>: item T
Hidden<T>.peek() T: item
pkg Box.hidden() uint: HIDDEN
""")
    rows = run("find", "Box.pack", "--json")
    assert [(r["mod"], r["name"]) for r in rows] == [
        ("a", "Box.pack"), ("z", "Box.pack"), ("a", "Box.pack_more"), ("z", "Box.pack_more")]
    assert rows[:2] == run("find", "--json", "cHUnk borrowed", "str")
    assert [rows[0]] == run("find", "a.BOX.pack", "view", "--json")
    assert rows[0]["line"] == 5 and rows[0]["sig"] == "Box.pack(x str) uint", rows[0]
    label = r'"雪 \"item\"\n"'
    bridge = "extern bridge(use: int, left, right byte, with) int"
    hidden = {"_hidden", "Box.hidden", "Hidden.peek"}
    for cmd, show in listings(("std", "a"), ("std", "a", "--all"), ("s", "a.qq"),
                              ("sigs", "a.qq"), ("sigs", "--layout", "a.qq")):
        text = show()
        show_all = cmd[0] == "s" or "--all" in cmd
        if show_all:
            assert "pkg const HIDDEN" in text and "pkg struct Hidden<T>" in text and "pkg Box.hidden()" in text, text
        assert "select<T>(cb Fn(T) T uses io, mem T, other T) T" in text
        assert bridge in text and "batches(left, right: [3][]byte) uint" in text, text
        fns = show("--json")["modules"][0]["fns"]
        defaults = {f["name"]: [p.get("default") for p in f.get("params", ())] for f in fns}
        assert defaults.keys() & hidden == (hidden if show_all else set()), fns
        assert defaults["Box.label"] == ["false", "0", label], defaults
        assert defaults["pick"] == [None, "2 + 3", r"'\xff'"], defaults
        assert defaults["offset"] == ["-(-3)"], defaults
        assert defaults["Box.pack"] == [None]
    sig = run("find", "a.Box.label", "--json")[0]["sig"]
    assert label in sig
    doc = run("doc", "--no-deps", "a.qq").splitlines()
    assert f"### `{sig}`" in doc, doc
    assert f"### `{bridge}`" in doc, doc
    assert '### ```marker(s str = "`a` ``b``") str```' in doc and '### `Box.pack(x str) uint`' in doc, doc
    assert run("find", "hidden", "--json") == run("find", "pack", "absent", "--json") == []
    for _, show in listings(("s", "--pub"), ("sigs", "--pub"), ("map", "--lines")):
        for flags in ((), ("--json",)):
            listing = str(show(*flags, "a.qq"))
            assert "Box.pack" in listing and "hidden" not in listing.lower(), listing
    assert "hidden" not in "\n".join(doc).lower()
    for args in ((), ("  ",), ("--all",), ("--unknown",)):
        assert run("find", *args, "--json", status=2, exe=forward)["errors"][0]["code"] == "E001"

    # --pub hides private fields and receivers without changing public offsets.
    for _, show in listings(("sigs", "--layout", "--no-deps", "a.qq")):
        assert "_pad" in show()
        text = show("--pub")
        assert "tracked(cb Fn() uint uses div) uint" in text, text
        assert "size@8" in text and "Box.pack(" in text and "Pair<T>.read" in text, text
        assert not any(s in text.lower() for s in ("_pad", "_cache", "hidden", "_inner")), text
        mod = show("--pub", "--json")["modules"][0]
        assert "Box.pack" in str(mod) and "hidden" not in str(mod).lower(), mod
        assert all(not f["name"].startswith("_") for f in mod["fns"]), mod
        assert [[f["name"] for f in s["fields"]] for s in mod["structs"]] == [["size"], ["val"]], mod
        assert mod["structs"][0]["fields"][0]["offset"] == 8

    std = ROOT / "std"
    real = run("find", "Buf.push", "--json", std=std)
    assert 1 <= len(real) <= 20 and real[0]["name"] == "Buf.push"
    assert [f"std/{r['mod']}.qq:{r['line']} {r['sig']}" for r in real] == run("find", "Buf.push", std=std).splitlines()
    sigs = run("std", "str", std=std).splitlines()
    assert all(any(line.startswith(f"{r['sig']}:{r['line']}") for line in sigs) for r in real if r["mod"] == "str"), sigs
    assert sigs[1].startswith("/// String inspection"), sigs[:3]
    assert any("parse_i64(s str) int!badint:" in line and "/// Parses a signed decimal" in line for line in sigs), sigs
    assert any("struct Buf {len, cap}:" in line and "ptr" not in line for line in sigs), sigs

    # Variadic `qq std <m1> <m2> ...` (text + JSON, dedup, clean public view, --all, errors).
    multi_txt = run("std", "http", "json", "par", std=std)
    assert "# dir: " in multi_txt and "\nhttp.qq\n" in multi_txt and "\njson.qq\n" in multi_txt and "\npar.qq\n" in multi_txt, multi_txt[:400]
    assert "struct SharedLock<T>:" in multi_txt and "ArcLockBox" not in multi_txt and "AddArg" not in multi_txt and "FibArg" not in multi_txt
    assert "RState" not in multi_txt and "/// RFC 9112 HTTP/1.1" in multi_txt and "/// Structured & data-parallel" in multi_txt
    par_all = run("std", "par", "--all", std=std)
    assert "ArcLockBox" in par_all and "AddArg" in par_all
    multi_json = run("std", "std/json.qq", "par", "json", "--json", std=std)
    assert [m["name"] for m in multi_json["modules"]] == ["json", "par"], multi_json
    assert "doc" in multi_json["modules"][0] and "doc" in multi_json["modules"][1]
    par_structs = {s["name"]: s for s in multi_json["modules"][1]["structs"]}
    assert "SharedLock" in par_structs and par_structs["SharedLock"].get("opaque") is True and "fields" not in par_structs["SharedLock"]
    assert not (par_structs.keys() & {"ArcBox", "ArcLockBox", "AddArg", "FibArg", "VoidJob"})
    for bad_mod, want_rc in (("../etc/passwd", 2), ("no_such_module_xyz", 1)):
        p = subprocess.run([qq, "std", "json", bad_mod], cwd=wd,
                           env=dict(os.environ, QQ_STD=str(std)), capture_output=True, text=True, timeout=8)
        assert p.returncode == want_rc and p.stderr, (bad_mod, p)

    check_guide(run, qq, forward, wd, std)

    # Variadic multi-query `qq find` (quoted phrases, comma-separated, distinct bare symbols, backwards-compat AND).
    pair_json = run("find", "read line", "parse u64", "--json", std=std)
    assert [g["query"] for g in pair_json] == ["read line", "parse u64"], pair_json
    assert any(h["name"] == "Reader.read_line_into" for h in pair_json[0]["hits"]), pair_json
    assert any(h["name"] == "parse_u64" for h in pair_json[1]["hits"]), pair_json
    pair_txt = run("find", "read line", "parse u64", std=std)
    assert "== read line ==\n" in pair_txt and "\n== parse u64 ==\n" in pair_txt, pair_txt
    bare_json = run("find", "shared_lock", "reader_file", "parse_u64", "--json", std=std)
    assert [g["query"] for g in bare_json] == ["shared_lock", "reader_file", "parse_u64"], bare_json
    assert bare_json[0]["hits"][0]["name"] == "shared_lock"
    assert bare_json[1]["hits"][0]["name"] == "reader_file"
    assert any(h["name"] == "parse_u64" for h in bare_json[2]["hits"])
    comma_json = run("find", "Buf.push,json.obj_get,SharedLock", "--json", std=std)
    assert [g["query"] for g in comma_json] == ["Buf.push", "json.obj_get", "SharedLock"], comma_json
    assert comma_json[0]["hits"][0]["name"] == "Buf.push"
    assert comma_json[1]["hits"][0]["name"] == "obj_get"
    assert comma_json[2]["hits"][0]["name"] == "SharedLock"
    # Backwards-compatible multi-word AND query stays flat JSON array `[...]`.
    rf_bare = run("find", "read", "file", "--json", std=std)
    assert isinstance(rf_bare, list) and ("fs", "read_all") in [(r["mod"], r["name"]) for r in rf_bare[:2]], rf_bare
    vec = run("find", "vec.Vec.push", "--json", std=std)
    assert vec[0]["name"] == "Vec.push"
    qualified = run("find", "std/vec.Vec.push,std/os.argc,std/os.now_ns", "--json", std=std)
    assert [g["query"] for g in qualified] == ["std/vec.Vec.push", "std/os.argc", "std/os.now_ns"]
    assert qualified[0]["hits"] == vec
    assert [g["hits"][0]["sig"] for g in qualified[1:]] == ["argc() uint uses io", "now_ns() uint uses io"]
    moved = run("find", "vec take ownership", "--json", std=std)
    assert [r["name"] for r in moved[:2]] == ["Vec.pop", "Vec.swap_remove"], moved
    decimals = run("find", "parse decimal without allocation", "--json", std=std)
    assert decimals and (decimals[0]["mod"], decimals[0]["name"]) == ("decimal", "parse")
    assert {"parse_u64", "parse_i64"} <= {r["name"] for r in decimals if r["mod"] == "str"}
    parts = run("find", "borrowed substring", "--json", std=std)
    assert [(r["mod"], r["name"]) for r in parts[:2]] == [("str", "split_once"), ("str", "rsplit_once")]
    rf = run("find", "read file", "--json", std=std)
    assert ("fs", "read_all") in [(r["mod"], r["name"]) for r in rf[:2]], rf
    assert any("parse_u64(s str) uint!badint" in r["sig"] for r in decimals if r["mod"] == "str")
    exact = run("find", "allocation-free decimal parsing", "--json", std=std)
    assert any((r["mod"], r["name"]) == ("decimal", "parse") for r in exact)
    for query, mod, name in (("log.info", "log", "info"),
                             ("stream compressed file", "gzip_enc", "encoder"),
                             ("string view", "str", "Buf.as_str"),
                             ("decimal to string", "decimal", "Decimal.to_str"),
                             ("buffer append decimal", "decimal", "Decimal.write_into"),
                             ("gzip streaming", "gzip_enc", "encoder"),
                             ("format float without allocation", "str_float", "fixed"),
                             ("streaming compressed files", "gzip_enc", "encoder"),
                             ("parsing decimals without allocation", "decimal", "parse"),
                             ("vec borrow element", "vec", "Vec.at"),
                             ("spawn typed thread", "par", "go"),
                             ("spawn thread no result", "par", "go_void"),
                             ("shared read only value", "par", "shared"),
                             ("shared mutation lock", "par", "shared_lock"),
                             ("allocation-free chunks", "iter", "chunks"),
                             ("borrowed windows", "iter", "windows"),
                             ("cookie order", "cookies", "Reader.next"),
                             ("cookie without allocation", "cookies", "get")):
        hits = run("find", query, "--json", std=std)
        assert hits and (hits[0]["mod"], hits[0]["name"]) == (mod, name), (query, hits)
    before = run("std", "--json")
    assert [r["name"] for r in before] == ["a", "z"]
    assert run("std").splitlines() == [r["name"] for r in before]
    assert run("std", "--all", "--lines").splitlines() == [r["name"] for r in before]
    # Discover the whole SDK even when project roots are missing or broken.
    root = wd / "app"
    root.mkdir()
    entry = root / "main.qq"
    with session(qq, wd, "app/main.qq", std=wd) as query:
        assert same(query, "find Box.pack")["out"] == rows
        pair, = same(query, "find a.Pair.read")["out"]
        assert (pair["name"], pair["sig"]) == ("Pair.read", "Pair<T>.read() T")
        assert not query("c")["ok"]
        entry.write_text("main(): assert(true)\n")
        assert same(query, "find hidden", "c", "find chunk borrowed str", "impact main", "find Box.pack")["out"] == rows
        for line in ("find", "find --all", "find Box.pack --json"):
            assert query(line) == {"ok": False, "err": "expected find TERMS..."}
        # Make the same-size edit run with parallel SDK verification on multicore hosts.
        for i in range(30):
            (wd / f"aux{i}.qq").write_text("/// [cold]\nvalue() uint: 1\n")
        assert len(same(query, "find [CoLd")["out"]) == 20
        cold = run("find", "[CoLd").splitlines()
        assert len(cold) == 21 and cold[-1] == "... (+10 more of 30, use --all or narrow query)" and len(run("find", "--all", "[CoLd").splitlines()) == len(run("find", "--all", "[CoLd", "--json")) == 30, cold[-2:]
        assert same(query, "find {cold")["out"] == []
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
        extra.unlink()
        extra.symlink_to(path)
        assert same(query, "find slices")["out"] == [rows[0]]
        extra.unlink()
        extra.write_text("oops(\n")
        assert not same(query, "find pack")["ok"]
        extra.unlink()
        assert same(query, "find slices", "find pack")["out"] == rows
        entry.write_text("oops(\n")
        bad = same(query, "c")
        assert not bad["ok"] and same(query, "refs oops") == bad
        assert same(query, "find Box.pack")["out"] == rows
    for cmd in ("sym", "context", "x"):
        assert run(cmd, "oops", "--json", "app/main.qq", status=1, exe=forward) == bad
    # Parse-only signatures survive an undeclared effect. Checked reports share one diagnostic.
    entry.write_text("show(n=3): print_u(n)\n")
    fn, = run("s", "--json", entry, std=std)["modules"][0]["fns"]
    assert fn["params"][0]["default"] == "3"
    for cmd in ("sym", "context", "x", "refs"):
        run(cmd, "show", "--json", entry, std=std)
    for _, show in listings(("sigs",), ("s", "--layout"), ("map",), ("m",), ("verify",), ("v", "--timings")):
        err = show("--json", entry, std=std, status=1)
        assert not err["ok"] and err["errors"][0]["code"] == "E105", err
    for cmd in ("map", "verify"):
        assert run(cmd, "--unknown", "--json", status=2)["errors"][0]["code"] == "E001"
    # Keep each requested file once, including SDK roots, and exclude imported helpers.
    (root / "support.qq").write_text("answer() uint: 7\n")
    entry.write_text("import support\nmain(): assert(support.answer()==7)\n")
    paths = ("app/main.qq", "./app/main.qq", entry, std / "bufio.qq", std / "bytes.qq")
    for _, show in listings(("sigs",), ("sigs", "--layout")):
        mods = show("--no-deps", "--json", *paths, std=std)["modules"]
        assert sorted(m["name"] for m in mods) == ["bufio", "bytes", "main"]
    with session(forward, wd, *paths, std=std) as query:
        assert same(query, "c", "s", "s")["out"] == run("s", paths[0], *paths[-2:], std=std)
    sdk = root / "std"
    sdk.symlink_to(wd, target_is_directory=True)
    with session(qq, wd, std=sdk) as query:
        assert same(query, "find pack")["out"] == rows
        sdk.unlink()
        sdk.symlink_to(std, target_is_directory=True)
        assert same(query, "find Buf.push")["out"] == real
        assert same(query, "find stream compressed file", "find borrowed substring",
                    "find parse decimal without allocation")["out"] == decimals
        for terms, mod, name in (("format uint without allocation", "str", "fmt_u64"),
                                 ("split lines", "str", "lines_each"),
                                 ("csv read row borrow", "csv", "Reader.next_row"),
                                 ("read file into buffer", "fs", "read_into")):
            hits = same(query, "find " + terms)["out"]
            assert hits and (hits[0]["mod"], hits[0]["name"]) == (mod, name), (terms, hits)
    marked = root / "a`b`c.qq"
    marked.write_text("answer() uint: 7\n")
    assert run("doc", "--no-deps", marked, std=std).splitlines()[0] == r"# a\`b\`c"

    # A bare [] can end a field group early or start an anonymous enum payload.
    payload = wd / "payload.qq"
    source = ("struct Chunks: use: []byte, with: []byte\n"
              "enum Msg: One(data: []byte), Pair(a: []uint, b: []uint), End\n"
              "struct Groups: a, b: [3][]byte, c: []byte[3], fixed byte[3]\n"
              "enum Generic<T>: One(data: []T), Many(xs: [2][3][]T), End\n")
    payload.write_text(source)
    for _, show in listings(("sigs",)):
        expected = show("--layout", "--json", payload)
        for flags in ((), ("--no-deps",)):
            _, *rows = show(*flags, payload).splitlines()
            assert "struct Chunks {use, with: []byte}" in rows, rows
            assert "struct Groups {a, b: [3][]byte, c: []byte[3], fixed byte[3]}" in rows, rows
            assert any("Many(xs: [2][3][]T)" in r for r in rows), rows
            payload.write_text("\n".join(rows) + "\n")
            assert show("--layout", "--json", payload) == expected, rows
            payload.write_text(source)

    api = wd / "api.qq"
    api.write_text("iface Task:\n run(use: [3][]byte, with uint) bool uses io\n reset()\n"
                   "iface Empty {}\niface _Hidden: read() uint\n")
    for cmd, show in listings(("sigs",), ("sigs", "--layout"), ("s", "--pub"), ("s", "--layout")):
        task, empty = show("--json", api)["modules"][0]["ifaces"]
        assert task["name"] == "Task" and empty["name"] == "Empty" and "methods" not in empty
        call, reset = task["methods"]
        assert call["name"] == "run" and call["ret"] == "bool" and reset["name"] == "reset"
        assert call["params"] == [{"name": "use", "ty": "[3][]byte"}, {"name": "with", "ty": "uint"}]
        assert call.get("uses", call.get("effects")) == ["io"]
        if cmd[0] == "s":
            assert [x["line"] for x in (task, call, reset, empty)] == [1, 2, 3, 4]
    assert run("s", "--json", api)["modules"][0]["ifaces"][-1]["name"] == "_Hidden"

    # Fallible find hits expose resolved errs while infallible hits omit errs.
    png_hits = run("find", "png.decode", "--json", std=std)
    png_want = ["badpng", "badsize", "crc", "deflate", "oom"]
    assert png_hits and png_hits[0]["name"] == "decode" and png_hits[0]["errs"] == png_want, png_hits
    assert all("errs" not in r for r in real), real
    png_mod = run("std", "png", "--json", std=std)["modules"][0]["fns"]
    assert {f["name"]: f.get("errs") for f in png_mod}["decode"] == png_want, png_mod
    assert "errs" not in {f["name"]: f for f in png_mod}["Image.as_bytes"], png_mod
    err_sdk = wd / "err_sdk"
    err_sdk.mkdir()
    (err_sdk / "errs.qq").write_text(
        "type BaseErr = zeta | alpha | alpha\n"
        "type NetErr = BaseErr | net | timeout\n"
        "type FastErr = NetErr - timeout\n"
        "type CycleA = CycleB | c1\n"
        "type CycleB = CycleA | c2\n"
        "plain(x uint) uint: x\n"
        "fast(x uint) uint!FastErr: x\n"
        "trimmed(x uint) uint!FastErr|io-alpha: x\n"
        "wild(x uint)!: fail boom\n"
        "cyclic(x uint) uint!CycleA: x\n"
        "gen_fast<T>(x T) T!FastErr: x\n"
    )
    want_errs = {
        "plain": None,
        "fast": ["alpha", "net", "zeta"],
        "trimmed": ["io", "net", "zeta"],
        "wild": ["*"],
        "cyclic": ["CycleA"],
        "gen_fast": ["alpha", "net", "zeta"],
    }
    for cmd in (("std", "errs", "--json"), ("s", "--json", err_sdk / "errs.qq")):
        got = {f["name"]: f.get("errs") for f in run(*cmd, std=err_sdk)["modules"][0]["fns"]}
        assert got == want_errs, (cmd, got)
    with session(qq, wd, std=err_sdk) as query:
        for fn_name, exp in want_errs.items():
            hit = same(query, f"find errs.{fn_name}")["out"][0]
            assert hit["name"] == fn_name and hit.get("errs") == exp, (fn_name, hit)
            assert ("errs" in hit) == (exp is not None), (fn_name, hit)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.qq.resolve(), args.qqc and args.qqc.resolve(), Path(tmp))
    for exe in filter(None, (args.qq, args.qqc)):
        print(f"{exe}: find passed")
