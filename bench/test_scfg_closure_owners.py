#!/usr/bin/env python3
"""Check captured owner effects at the invocation and the first stale read."""
import argparse
from collections import Counter
from pathlib import Path
import tempfile

from cases import Case
from safety_cfg_cutover import invoke
from safety_cfg_parity import ROOT


OWNER = """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
Owner.close(): n=0
call_it(cb Fn()): cb()
forward(cb Fn()): call_it(cb)
ignore(cb Fn()): _=cb
run(flag bool) uint uses alloc:
 o=Owner{7}
 v=o.view()
"""


def cases():
    def owner(name, body, call=None):
        source = OWNER + "".join(f" {s}\n" for s in body.splitlines()) + " *v\n"
        return name, source, call

    yield owner("mutation_then_close", "c=|| { o.mutate() }\nc()\nd=|| { o.close() }\nd()", "c()")
    yield owner("close_only", "d=|| { o.close() }\nd()", "d()")
    yield owner("captured_close_without_call", "d=|| { o.close() }\n_=d")
    yield owner("copy", "c=|| { o.mutate() }\nt=c\nt()", "t()")
    yield owner("twice", "c=|| { o.mutate() }\nc()\nc()", "c()")
    yield owner("forwarded", "forward(|| { o.mutate() })", "forward(")
    yield owner("ignore", "ignore(|| { o.mutate() })")
    yield owner("unused", "c=|| { o.mutate() }\n_=c")
    yield owner("read_only", "c=|| { _=o.n }\nc()")
    yield owner("other", "q=Owner{1}\nc=|| { q.mutate() }\nc()")
    yield owner("joined", "q=Owner{1}\np=&q\nif flag: p=&o\nc=|| { p.mutate() }\nc()", "c()")
    yield owner("disjoint_join", "q=Owner{1}\nr=Owner{2}\np=&q\nif flag: p=&r\nc=|| { p.mutate() }\nc()")
    yield owner("different_bindings", "q=Owner{1}\nx=&q\np=&o\nc=|| { x.mutate(); _=p.n }\nc()")
    for name, body, invoked in (
        ("direct", "d=|| { o.mutate() }; d()", True),
        ("unused", "d=|| { o.mutate() }; _=d", False),
        ("read", "d=|| { _=o.n }; d()", False),
        ("address", "p=&o; d=|| { p.mutate() }; d()", True),
        ("copy", "d=|| { o.mutate() }; e=d; e()", True),
        ("forward", "forward(|| { o.mutate() })", True),
        ("ignored", "ignore(|| { o.mutate() })", False),
        ("recapture", "d=|| { o.mutate() }; e=|| { d() }; e()", True),
        ("rebound", "d=|| { o.mutate() }; d=|| { q.mutate() }; d()", False),
        ("branch", "d=|| { q.mutate() }; if flag { d=|| { o.mutate() } }; d()", True),
        ("choice", "d=if flag: || { o.mutate() } else: || { q.mutate() }; d()", True),
        ("separate", "d=|| { q.mutate() }; e=|| { o.mutate() }; d(); _=e", False),
        ("close", "d=|| { o.close() }; d()", True),
    ):
        pre = "q=Owner{1}\n" if "q." in body else ""
        yield owner("nested_" + name, pre + "c=|| { " + body + " }\nc()", "c()" if invoked else None)
    for name, body, invoked in (
        ("direct", "d()", True),
        ("copy", "e=d; e()", True),
        ("indirect", "forward(d)", True),
        ("unused", "_=d", False),
        ("ignored", "ignore(d)", False),
        ("chained", "e=|| { d() }; e()", True),
    ):
        yield owner("writer_" + name, "d=|| { o.mutate() }\nc=|| { " + body + " }\nc()", "c()" if invoked else None)
    for name, action, call in (("invoke", "d()", "c()"), ("unused", "_=d", None)):
        yield "receiver_" + name, OWNER.split("run(")[0] + f"""Owner.run() uint:
 v=self.view()
 c=|| {{ d=|| {{ self.mutate() }}; {action} }}
 c()
 *v
""", call
    # The environment and visible parameters precede the hidden capture slots.
    for args, count in ((0, 66), (61, 5)):
        params = ", ".join(f"x{i} uint" for i in range(args))
        passed = ", ".join("1" for _ in range(args))
        decls = "".join(f" o{i}=Owner{{7}}\n" for i in range(count))
        reads = "".join(f"_=o{i}.n; " for i in range(count))
        for index in (count - 2, count - 1):
            yield f"wide_{args}_{index}", OWNER.split(" o=Owner")[0] + decls + f""" v=o{index}.view()
 c=|{params}| {{ {reads}o{count - 1}.mutate() }}
 c({passed})
 *v
""", "c(" if index == count - 1 else None
    prefix = """struct Inner: left, right *Owner
struct Outer: q, other *Inner
grow(p *Owner): p.mutate()
""" + OWNER.replace(" v=o.view()\n", "")
    for name, setup, body, action, stale in (
        ("double", "p=&o\npp=&p", "grow(*pp)", "c()", True),
        ("triple", "p=&o\npp=&p\nppp=&pp", "grow(**ppp)", "c()", True),
        ("move", "p=&o\npp=&p", "grow(*pp)", "c()", True),
        ("callback", "p=&o\npp=&p", "grow(*pp)", "forward(c)", True),
        ("ignored", "p=&o\npp=&p", "grow(*pp)", "ignore(c)", False),
        ("unrelated", "p=&q\npp=&p", "grow(*pp)", "c()", False),
        ("switch", "p=&q\npp=&p", "grow(*pp)", "p=&o\nc()", True),
        ("replace", "p=&o\npp=&p", "grow(*pp)", "p=&q\nc()", False),
        ("branch", "p=&q\npp=&p", "grow(*pp)", "if flag: p=&o\nc()", True),
    ):
        intro = "move " if name == "move" else ""
        lines = ["q=Owner{1}", *setup.splitlines(), f"c={intro}|| {{ {body} }}", "v=o.view()", *action.splitlines(), "*v"]
        yield "pointer_chain_" + name, prefix + "".join(f" {line}\n" for line in lines), lines[-2] if stale else None
    for name, body, stale in (
        ("selected", "out.q.left.mutate()", True),
        ("move", "out.q.left.mutate()", True),
        ("move_other", "out.q.right.mutate()", False),
        ("nested", "d=|| { out.q.left.mutate() }; d()", True),
        ("nested_other", "d=|| { out.q.right.mutate() }; d()", False),
        ("sibling", "out.q.right.mutate()", False),
        ("other", "out.other.left.mutate()", False),
        ("mixed", "_=out.q.left.n; out.q.right.mutate()", False),
        ("joined", "if flag { out.other.left.mutate() } else { out.q.left.mutate() }", True),
        ("arg", "grow(out.q.left)", True),
        ("arg_other", "grow(out.q.right)", False),
        ("scalar", "out.q.left.n++", True),
        ("scalar_other", "out.q.right.n++", False),
    ):
        intro = "move " if name.startswith("move") else ""
        yield "pointer_fields_" + name, prefix + f""" q=Owner{{1}}
 inn=Inner{{&o, &q}}
 r=Owner{{2}}
 t=Owner{{3}}
 other=Inner{{&r, &t}}
 out=Outer{{&inn, &other}}
 c={intro}|| {{ {body} }}
 v=o.view()
 c()
 *v
""", "c()" if stale else None
    for name, recv in (("owner", "o"), ("address", "(&o)"), ("pointer", "p"), ("deref", "(*p)")):
        pre = "p=&o\n" if "p" in recv else ""
        body = "|| { " + recv + ".mutate() }"
        yield owner(name, pre + "c=" + body + "\nc()", "c()")
        yield owner("pass_" + name, pre + "call_it(" + body + ")", "call_it(")
        if pre:
            yield owner("move_" + name, pre + "c=move " + body + "\nc()", "c()")
            yield owner("unused_move_" + name, pre + "c=move " + body + "\n_=c")
    for module, fresh, getter, write in (
        ("str", 'str.buf_from("first")', "b.as_str()", "b.reserve(256)"),
        ("vec", "vec.zeros<uint>(2)", "b.as_slice()", "b.push(3)"),
    ):
        yield module, f"""import std/{module}
run() uint uses alloc:
 b={fresh}
 v={getter}
 c=|| {{ {write} }}
 c()
 v.len
""", "c()"
    for name, setup, write in (("double", "p=&b\n pp=&p", "grow(*pp)"),
                               ("fields", "inn=Inner{&b}\n out=Outer{&inn}", 'out.q.p.push("extra")')):
        yield "buffer_pointer_" + name, f"""import std/str
struct Inner: p *str.Buf
struct Outer: q *Inner
grow(p *str.Buf) uses alloc: p.push("long enough for another allocation")
run() uint uses alloc:
 use b=str.buf_from("first")
 {setup}
 c=|| {{ {write} }}
 v=b.as_str()
 c()
 v[0] as uint
""", "c()"
    yield "buffer_callback", """import std/str
call_it(cb Fn() uses alloc) uses alloc: cb()
run() uint uses alloc:
 b=str.buf_from("first")
 v=b.as_str()
 call_it(|| { b.push("long enough for another allocation") })
 v.len
""", "call_it("


def expected(source, call):
    body = source.splitlines()
    start = next(i for i, line in enumerate(body) if line.startswith(("run(", "Owner.run(")))

    def at(text):
        return next((i + 1, line.index(text) + 1) for i, line in enumerate(body) if i > start and text in line)

    rows = []
    if call:
        binding = next(line.split("=", 1)[1] for line in body if line.startswith(" v="))
        rows.append(("E130", (len(body), body[-1].index("v") + 1), at(binding), at(call)))
    # Replacing a borrowed pointer invalidates the closure using that slot.
    for i, line in enumerate(body):
        if line.endswith(("p=&o", "p=&q")) and " pp=&p" in body[:i]:
            rows.append(("E130", at("c()"), at("&p"), (i + 1, line.index("p=") + 1)))
    if "o.close()" in source:
        rows.append(("E123", at("o.close()"), None, None))
    if "move ||" in source:
        pos = at("move ||")
        rows.append(("E122", pos, pos, pos))
    return Counter(rows)


def check(binaries, folder, name, source, call):
    def pos(d):
        return (d["line"], d["col"]) if d else None

    (folder / "main.qq").write_text(source)
    want = expected(source, call)
    case = Case(name, "temporal", "check", "err:" + next(iter(want))[0] if want else "pass", source)
    results = []
    for binary in binaries:
        rows, marker, rc = invoke(binary, case, "main.qq", folder, ROOT, (), 120, require_solver_work=True)
        local = Counter((d["code"], pos(d), pos(d.get("binding")), pos(d.get("mutation")))
                        for d in rows if d["file"] == "main.qq")
        assert marker["frontend_ok"] and marker["complete"] and rc == int(bool(want)), (name, binary, marker)
        assert local == want, (name, binary, local, want)
        if not source.startswith("import "):
            assert len(rows) == sum(want.values()), (name, binary, rows)
        # Imported diagnostics cannot satisfy the local expectation. Compare them across stages too.
        results.append((marker, Counter((d["file"], d["code"], d["msg"], pos(d), pos(d.get("binding")),
                                         pos(d.get("mutation"))) for d in rows)))
    assert results[0] == results[1], (name, results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    selected = [case for case in cases() if args.filter in case[0]]
    if not selected:
        parser.error("no matching cases")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_owner_", dir=ROOT / "target") as folder:
        for case in selected:
            check(binaries, Path(folder), *case)
    print(f"Captured owner effects passed for {len(selected)} paired cases")


if __name__ == "__main__":
    main()
