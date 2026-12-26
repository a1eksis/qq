#!/usr/bin/env python3
"""Check helper close paths, branch joins and cleanup reads in both Safety CFG solvers."""
import argparse
from pathlib import Path
import tempfile

from cases import Case, build_cases
from safety_cfg_cutover import GateError
from test_scfg_invocation_loans import inspect, variant


def issue(line, message, mutation=None, binding=None):
    return ("E130" if binding else "E123", (line, 2), (binding, 2) if binding else None,
            (mutation or line, 2), message)


def conditional(line, name):
    return issue(line, f"helper may leave '{name}' only conditionally closed")


def closed(line, name):
    return issue(line, f"use of closed/freed variable '{name}'", line - 1)


def relay(line):
    return [closed(line, "s")]


def twice(line):
    return [conditional(line, "v"),
            issue(line + 1, "double-close of already-closed 'v'", line)]


def wide_closes():
    # Slot 63 is the first overflow argument. Check it against both neighbors.
    for padding, name, body, conditional_owner in (
        (61, "boundary", "x.close()\n if b: y.close()", "y"),
        (62, "both_arms", "if b: x.close()\n else: x.close()", None),
        (62, "one_arm", "if b: x.close()", "x"),
        (62, "early_exit", "if b: return\n x.close()", "x"),
        (62, "closed_exit", "x.close()\n if b: return\n y.close()", "y"),
        (255, "partial", "if b { x.close(); y.close() }\n else: x.close()", "y"),
        (255, "swapped", "x.close()", None),
    ):
        names = ",".join(f"p{i}" for i in range(padding))
        params = names + " uint,x,y *D,b bool"
        zeros = "0," * padding
        program = "struct D: n uint\nD.close(): _=0\n"
        call = "end"
        if name == "swapped":
            call = "relay"
            program += f"relay({params}): end({zeros}y,x,b)\n"
        program += f"end({params}):\n {body}\n"
        program += f"f(b bool) uint:\n x=D{{}}\n y=D{{}}\n {call}({zeros}&x,&y,b)\n"
        line = program.count("\n")
        expected = [conditional(line, conditional_owner)] if conditional_owner else []
        if name == "swapped":
            program += " y.n\n"
            expected.append(closed(line + 1, "y"))
        else:
            program += " 0\n"
        yield Case("wide_" + name, "ownership", "check", "err:E123" if expected else "pass", program), expected


def samples():
    yield from wide_closes()
    prefix = "ownership_callback_"
    fixtures = {c.name[len(prefix):]: c for c in build_cases() if c.name.startswith(prefix)}
    yield fixtures["identity_append"], []
    yield fixtures["identity_finish"], [conditional(14, "b"), closed(15, "b")]
    for kind in ("field", "pointer"):
        case = fixtures["relay_" + kind]
        yield case, relay(11)
        yield variant(case, kind + "_append", [("relay(s,finish)", "relay(s,append)")]), []
        yield variant(case, kind + "_other", [
            ("State: buf ", "State: buf,other "), (" s.buf.len", " s.other.len"),
        ]), []
        yield variant(case, kind + "_local", [
            ("relay(s,finish)", "cb=append\n relay(s,cb)"),
        ]), []
        yield variant(case, kind + "_rebound", [
            ("relay(s,finish)", "cb=append\n cb=finish\n relay(s,cb)"),
        ], "err:E123"), relay(13)

    maybe = fixtures["cleanup_maybe"]
    yield maybe, [conditional(13, "b")]
    yield fixtures["cleanup_always"], []
    yield variant(maybe, "both_arms", [(" if done: d(p)", " if done: d(p)\n else: d(p)")]), []
    yield variant(maybe, "early_exit", [
        (" if done: d(p)", " if done: return\n d(p)"),
    ], "err:E123"), [conditional(14, "b")]

    wrap = fixtures["wrap_double"]
    yield wrap, twice(9)
    yield variant(wrap, "forwarded_wrapper", [
        ("f() uses alloc:", "pass(w W) uses alloc: kill(w)\nf() uses alloc:"),
        (" kill(w)\n v.close()", " pass(w)\n v.close()"),
    ], "err:E123"), twice(10)
    watch = fixtures["wrap_cleanup"]
    yield watch, [conditional(11, "v"), issue(9, "cleanup of 'g' invalidated by mutation of 'v'", 11, 9)]
    yield variant(watch, "cleanup_ignores_pointer", [
        ("Watch.close(): _=p.len", "Watch.close(): _=42"),
    ], "err:E123"), [conditional(11, "v")]
    yield variant(watch, "cleanup_reads_other", [
        (" g=Watch{&v}", " u=vec.new<uint>()\n g=Watch{&u}"),
    ], "err:E123"), [conditional(12, "v")]

    payload = Case("catch_binding_shadow", "ownership", "check", "pass", """struct Owner: n uint
Owner.close(): n=0
fresh() uint!bad(Owner): fail bad(Owner{n=1})
dispose(staged *Owner):
 _=fresh() catch { bad(staged): { staged.close(); 0 } }
read() uint:
 owner=Owner{n=7}
 dispose(&owner)
 owner.n
""")
    yield payload, []
    shadowed = "bad(staged): { staged.close()"
    yield variant(payload, "catch_binding_renamed", [(shadowed, "bad(payload): { payload.close()")]), []
    yield variant(payload, "catch_binding_formal", [
        (shadowed, "bad(payload): { (*staged).close()"),
    ], "err:E123"), [closed(9, "owner")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    pair = args.stage0.resolve(), args.selfhost.resolve()
    if pair[0].samefile(pair[1]):
        parser.error("Stage 0 and selfhost must be distinct executables")
    failures = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_callback_closes_") as folder:
        for case, expected in samples():
            total += 1
            (Path(folder) / case.src_rel).write_text(case.code, encoding="utf-8")
            try:
                reports = [inspect(binary, folder, case) for binary in pair]
                for binary, (sites, local, _) in zip(pair, reports):
                    actual = [(*site, row["msg"]) for site, row in zip(sites, local)]
                    if actual != expected:
                        raise GateError(f"{binary.name} {actual} expected {expected}")
                if reports[0][1] != reports[1][1]:
                    raise GateError("paired diagnostic mismatch")
            except GateError as error:
                print("FAIL", case.name, error)
                failures += 1
    print(f"Callback closes passed {total - failures}/{total} paired cases")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
