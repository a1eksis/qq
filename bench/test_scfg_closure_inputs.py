#!/usr/bin/env python3
"""Check the borrow relationships visible inside a closure body."""
import argparse
from pathlib import Path
import tempfile

from cases import Case, build_cases
from safety_cfg_cutover import invoke
from safety_cfg_parity import ROOT, compare, run


HEADER = """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
Owner.close(): n=0
call_it(cb Fn()): cb()
run(flag bool) uint:
 o=Owner{7}
 q=Owner{8}
 r=Owner{9}
 s=o.view()
"""


def cases():
    owner = """struct Path: n uint
Path.close(): _=n
struct Entry: path Path
Entry.close(): path.close()
f(visit Fn(Entry) bool,n uint) bool:
"""
    for name, body in (("move_temp", " visit(Entry{Path{n}})"), ("move_named", " e=Entry{Path{n}}\n visit(e)")):
        yield Case(name, "temporal", "check", "pass", owner + body + "\n"), []
    for name, setup, body in (
        ("direct", "", "o.mutate(); *@s"),
        ("reversed", "", "x=*s; o.mutate(); x"),
        ("joined", "p=&q; if flag { p=&o }", "p.mutate(); *@s"),
        ("disjoint", "p=&q; if flag { p=&r }", "p.mutate(); *s"),
        ("rebound", "p=&o; p=&q", "p.mutate(); *s"),
        ("copy", "p=&o; t=p", "t.mutate(); *@s"),
        ("indirect", "p=&o; pp=&p", "(*pp).mutate(); *@s"),
        ("nested", "", "d=|| { o.mutate(); *@s }; d()"),
        ("callback", "p=&o", "call_it(|| { p.mutate() }); *@s"),
        ("writer", "d=|| { o.mutate() }", "d(); *@s"),
        ("copy_writer", "d=|| { o.mutate() }; e=d", "e(); *@s"),
        ("forward_writer", "d=|| { o.mutate() }", "call_it(d); *@s"),
        ("nested_writer", "d=|| { o.mutate() }", "e=|| { d(); *@s }; e()"),
        ("chained_writer", "d=|| { o.mutate() }; e=|| { d() }", "e(); *@s"),
        ("other_writer", "d=|| { q.mutate() }", "d(); *s"),
        ("reader_before_writer", "d=|| { o.mutate() }", "x=*s; d(); x"),
        ("uncalled_writer", "d=|| { o.mutate() }", "_=d; *s"),
        ("captured_reader", "d=|| *s", "o.mutate(); @d()"),
        ("reader_first", "d=|| *s", "x=d(); o.mutate(); x"),
        ("only_one_arm", "", "if flag { o.mutate() }; *@s"),
        ("early_exit", "", "if flag { o.mutate(); return 0 }; *s"),
    ):
        text = HEADER + (f" {setup}\n" if setup else "") + " c=|| { " + body + " }\n c()\n"
        site = [(i, line.index("@") + 1) for i, line in enumerate(text.splitlines(), 1) if "@" in line]
        yield Case(name, "temporal", "check", "err:E130" if site else "pass", text.replace("@", "")), site
    # Returned closures retain their sites across branch results and forwarding.
    for name, sites, text in (
        ("return_local_capture", [(3, 2)], """f() Fn() uint:
 x=1
 || x
"""),
        ("return_nested_scalar", [(2, 10), (2, 15)], """f(x uint) uint:
 cb=|| { || { || x } }
 _=cb
 0
"""),
        ("return_inline_if", [(1, 49), (1, 60)], """f(x, y uint, choose bool) Fn() uint: if choose: || x else: || y
"""),
        ("return_match", [(1, 61), (1, 76)], """f(x, y uint, choose bool) Fn() uint: match choose { true => || x, false => || y }
"""),
        ("return_catch", [(5, 25)], """get(cb Fn() uint, choose bool) Fn() uint !oops:
 if choose: fail oops
 cb
f(x uint, cb Fn() uint, choose bool) Fn() uint:
 get(cb,choose) !oops { || x }
"""),
        ("return_trust", [(1, 30)], """f(x uint) Fn() uint: trust { || x }
"""),
        ("return_forwarded_local", [(4, 2)], """forward(cb Fn() uint) Fn() uint: cb
f(x uint) Fn() uint:
 cb=|| x
 forward(cb)
"""),
        ("return_if_forwarded", [], """f(cb Fn() uint, choose bool) Fn() uint: if choose: cb else: || 7
"""),
        ("return_rebound", [], """f(x uint) Fn() uint:
 cb=|| x
 cb=|| 7
 cb
"""),
    ):
        yield Case(name, "temporal", "check", "err:E122" if sites else "pass", text), sites
    # Whole-record moves must preserve the same loans in either field order.
    for fields in ("k uint, s *uint", "s *uint, k uint"):
        for owner in ("o", "q"):
            for nested in (True, False):
                start = HEADER.split("call_it(")[0] + f"""struct Sink: {fields}
Sink.close(): k=0
run() uint:
 o=Owner{{7}}
 q=Owner{{8}}
 v=o.view()
 h=Sink{{s=v}}
"""
                body = f"{owner}.mutate(); *h.s"
                text = start + (" c=|| { " + body + " }\n c()\n" if nested else " " + body + "\n")
                name = f"layout_{fields[0]}_{owner}_{'inner' if nested else 'outer'}"
                site = [(12, 22 if nested else 15)] if owner == "o" else []
                yield Case(name, "temporal", "check", "err:E130" if site else "pass", text), site
    selected = {
        "arena_closure_reset_reuse_e130": (5, 45),
        "closure_buf_view_grow_e130": (5, 60),
        "closure_pair_buf_view_e130": (6, 54),
        "closure_pair_arena_view_e130": (6, 23),
        "closure_ptr_pair_buf_view_e130": (7, 54),
        "closure_cap_owner_and_ptr_e130": (6, 61),
        "closure_captures_closure_e130": (7, 52),
        "w143_clos_wide_capture_arena_e130_err": (69, 426),
    }
    for case in build_cases():
        if case.name in selected:
            yield case, [selected.pop(case.name)]
    assert not selected, selected


def check(binaries, folder, case, expected):
    (folder / "main.qq").write_text(case.code)
    reports, direct = [], []
    code = case.expected.removeprefix("err:")
    for compiler in binaries:
        # Ordinary safety does not see through a separately captured writer.
        ordinary_pass = not expected or case.name.endswith("writer")
        report, _ = run(compiler, "main.qq", ordinary_pass, cwd=folder)
        reports.append(report)
        rows, marker, _ = invoke(compiler, case, "main.qq", folder, ROOT, (), 120, require_solver_work=True)
        assert marker["frontend_ok"] and marker["complete"], (case.name, marker)
        local = [r for r in rows if r["file"] == "main.qq"]
        assert [(r["code"], r["line"], r["col"]) for r in local] == [
            (code, line, col) for line, col in expected
        ], (case.name, compiler, local)
        assert [(r["code"], r["primary"]["line"], r["primary"]["col"]) for r in report["findings"]] == [
            (code, line, col) for line, col in expected
        ], (case.name, compiler, report["findings"])
        if code == "E130":
            for row in local:
                assert row["binding"]["line"] < row["line"] and row["mutation"]["line"] == row["line"], row
        direct.append((local, marker))
    compare(*reports)
    assert direct[0] == direct[1], (case.name, direct)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    assert not binaries[0].samefile(binaries[1])
    selected = [(case, site) for case, site in cases() if args.filter in case.name]
    assert selected
    with tempfile.TemporaryDirectory(prefix="closure_inputs_") as folder:
        for case, site in selected:
            check(binaries, Path(folder), case, site)
    print(f"Closure input loans passed for {len(selected)} paired cases")


if __name__ == "__main__":
    main()
