#!/usr/bin/env python3
"""Check that dead projections leave the solver while live aliases survive control flow."""
import argparse
from pathlib import Path
import tempfile

from safety_cfg_cutover import Case, GateError, ROOT, invoke, signature


def cases():
    # Each branch produces 31 field loans and one aggregate loan. Keeping them
    # past their last use would exhaust the 4096 edge budget on the next join.
    fields = ",".join(f"f{i} str" for i in range(31))
    values = ",".join(["s"] * 31)
    body = f" if q {{ r=Row{{{values}}}; n+=r.f0.len }}\n" * 130
    wide = f"struct Row: {fields}\nf(s str,q bool) uint:\n n=0\n"
    yield "dead_fields", wide + body + " n\n", []
    yield "late_read", wide + " a=[1,2]; v=a[..]\n" + body + " a=[3,4]\n n+v[0]\n", [("E130", 136, 4)]

    # A pointer initialises a field of the literal. The literal itself can
    # expire after the last use of the record on that branch.
    pointers = ",".join(f"f{i} const *uint" for i in range(30))
    values = ",".join(["s"] * 30)
    head = f"struct Row: tag uint,{pointers}\nf(s const *uint,q bool) uint:\n n=0\n"
    body = f" if q {{ r=Row{{1,{values}}}; n+=r.tag }}\n" * 140
    yield "dead_pointer_fields", head + body + " n\n", []
    body = body.replace("n+=r.tag", "p=r.f0; n+=*p")
    yield "copied_pointer_fields", head + body + " n\n", []

    # A literal checks its operands after they have all been evaluated.
    for shape, declarations, operand, init in (
        ("slice", "", "s", "a[..]"),
        ("record", "struct Inner: data []uint\n", "s.data", "Inner{a[..]}"),
        ("nested", "struct Inner: data []uint\nstruct Wrapped: item Inner\n", "s.item.data", "Wrapped{Inner{a[..]}}"),
    ):
        header = declarations + "struct Row: left []uint, flag bool, right []uint\nf(a,b []uint,c bool) bool:\n"
        for flow, guard in (
            ("plain", "c"), ("and", "c && b.len>0"), ("or", "c || b.len>0"),
            ("if", "if c: true else: b.len>0"),
        ):
            for right in ("a", "b"):
                source = header + f" s={init}\n r=Row{{{operand},{guard},{right}}}\n r.flag\n"
                sites = [("E132", 4 + declarations.count("\n"), 4)] if right == "a" else []
                yield f"literal_{shape}_{flow}_{right}", source, sites

    # The fallback creates a control-flow edge after the call and before the store.
    for field in ("rows", "other"):
        yield "coalesce_" + field, f"""import std/vec
struct Pair: rows,other Vec<uint>
update(s Pair) uses alloc:
 p=&s.{field}
 s.rows[0]=p.pop() ?? 0
""", [("E132", 5, 2)] if field == "rows" else []

    head = """struct Box: n uint
Box.close(): n=0
Box.view() *uint: &n
read(p *uint) uint: *p
f(q bool) uint:
 a=Box{1}; b=Box{2}
 v=a.view()
"""
    for name, tail, sites in (
        ("rebind", "if q: a.close()\n v=b.view()\n read(v)", []),
        ("loop", "while q { _=read(v); a.close() }\n b.n", [("E130", 8, 19), ("E123", 8, 23)]),
        ("write", "if q: a.close()\n *v=5\n b.n", [("E130", 9, 3)]),
        ("capture", "g=|| read(v)\n if q: a.close()\n g()", [("E130", 10, 2)]),
        ("cleanup", "defer { _=read(v) }\n if q: a.close()\n b.n", [("E130", 8, 17)]),
        ("argument", "if q: a.close()\n read(if q: v else: b.view())", [("E130", 9, 13)]),
    ):
        yield name, head + " " + tail + "\n", sites
    slot = "import std/mem\n" + head.replace("f(q bool) uint:", "f(q bool) uint uses mem:")
    yield "slot", slot + " slot=mem.uninit<*uint>()\n if q: a.close()\n slot.write(v)\n 0\n", [("E130", 11, 13)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if binaries[0].samefile(binaries[1]):
        parser.error("Stage 0 and selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    passed = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_live_", dir=ROOT / "target") as folder:
        for name, source, expected in cases():
            total += 1
            case = Case(name, "temporal", "check", "err:" + expected[0][0] if expected else "pass", source)
            (Path(folder) / case.src_rel).write_text(source)
            reports = []
            try:
                for binary in binaries:
                    rows, _, _ = invoke(binary, case, case.src_rel, folder, ROOT, (), 30, require_solver_work=True)
                    sites = [(r["code"], r["line"], r["col"]) for r in rows]
                    if sites != expected or any(r["file"] != case.src_rel for r in rows):
                        raise GateError(f"{binary} emitted {rows}, expected {expected}")
                    reports.append(signature(rows, Path(folder)))
                if reports[0] != reports[1]:
                    raise GateError("paired diagnostics differ")
                passed += 1
            except GateError as error:
                print("FAIL", name, error)
    print(f"Last use passed {passed}/{total} paired cases")
    return int(passed != total)


if __name__ == "__main__":
    raise SystemExit(main())
