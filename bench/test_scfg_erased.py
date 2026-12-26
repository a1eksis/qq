#!/usr/bin/env python3
"""Check the concrete invocation and cleanup behind every OwnedFn conversion."""
import argparse
from collections import Counter
from pathlib import Path
import tempfile

from cases import Case
from cases.owned_fn import CASES as MATRIX
from safety_cfg_cutover import invoke
from safety_cfg_parity import ROOT, compare, run

SAVED = "mut saved ?*uint=none\n"
MARK = SAVED + "struct Mark: n uint\nMark.close() uses state: saved=&n\n"
FACTORY = "make() (OwnedFn() uses state) uses alloc:\n"
BODY = " m=Mark{1}\n move || { _=m.n }\n"
MATRIX_SRC = {case.name: case.code for case in MATRIX}
INVOKE = "invocation"
CLEANUP = "cleanup"

# Expected findings identify the conversion site, even when two sites share an adapter.
CASES = (
    *((name, MATRIX_SRC["owned_fn_" + name], ((INVOKE, 3, 2),))
      for name in ("environment_result", "environment_output", "wide_output", "environment_callback")),
    ("environment_forwarded", MATRIX_SRC["owned_fn_environment_forwarded"], ((INVOKE, 4, 2),)),
    ("implicit_view", """make() (OwnedFn(Fn(str))) uses alloc:
 data byte[2]=[65,66]
 move |visit| { visit(data) }
other():
 read Fn(str)=|s| { _=s.len }
""", ((INVOKE, 3, 2),)),
    ("thin_reader", """read(p const *uint): _=*p
other():
 visit fn(const *uint)=read
make() (OwnedFn(fn(const *uint))) uses alloc:
 n=1
 move |visit| { visit(&n) }
""", ()),
    *((name, MATRIX_SRC["owned_fn_" + name], ()) for name in
      ("typed_values", "environment_local", "unpacked_result")),
    ("invoke_retention", MATRIX_SRC["owned_fn_invoke_retention"], ((INVOKE, 4, 2),)),
    ("cleanup_retention", MATRIX_SRC["owned_fn_cleanup_retention"], ((CLEANUP, 6, 2),)),
    *((name, MATRIX_SRC["owned_fn_" + name], ()) for name in
      ("separate_dispatch", "forward_live", "producer_failure_before_receiver", "wide_scalar", "caller_storage")),
    ("both_void_targets", MARK + FACTORY + " m=Mark{1}\n move || { saved=&m.n }\n",
     ((INVOKE, 6, 2), (CLEANUP, 6, 2))),
    ("forwarded", SAVED + "save(x *uint) uses state: saved=x\n"
     "forward(f OwnedFn() uses state) (OwnedFn() uses state): f\n" + FACTORY +
     " x=1\n forward(move || { save(&x) })\n", ((INVOKE, 6, 10),)),
    ("shared_adapter", SAVED + "make(b bool) (OwnedFn() uses state) uses alloc:\n"
     " x=1\n f=move || { saved=&x }\n if b: return f\n f\n", ((INVOKE, 5, 15), (INVOKE, 6, 2))),
    ("sibling_targets", MARK + FACTORY + BODY + "other() (OwnedFn() uses state) uses alloc:\n"
     " x=0\n move || { _=x }\n", ((CLEANUP, 6, 2),)),
    ("external_owned_fn", "wrap(f OwnedFn() uses state) (OwnedFn() uses alloc state) uses alloc:\n"
     " move || { f() }\n", ()),
    ("external_retention", "mut saved ?*OwnedFn() uses state=none\n"
     "wrap(f OwnedFn() uses state) (OwnedFn() uses alloc state) uses alloc:\n"
     " move || { f(); saved=&f }\n", ((INVOKE, 3, 2),)),
    ("external_cleanup", "struct Owner: f OwnedFn() uses state, n uint\nmut saved ?*OwnedFn() uses state=none\n"
     "Owner.close() uses alloc state { saved=&f; drop_val(&f) }\n"
     "wrap(f OwnedFn() uses state) (OwnedFn() uses alloc state) uses alloc:\n"
     " q=Owner{f,5}\n move || { q.f() }\n", ((CLEANUP, 6, 2),)),
    ("nested_targets", MARK + FACTORY + BODY +
     "safe() (OwnedFn() uses state) uses alloc:\n x=0\n move || { _=x }\n"
     "outer() (OwnedFn() uses alloc state) uses alloc:\n f=safe()\n x=0\n move || { f(); saved=&x }\n",
     ((CLEANUP, 6, 2), (INVOKE, 13, 2))),
    ("array_cleanup", MARK + "struct Wrap: items Mark[2]\n" + FACTORY +
     " w=Wrap{[Mark{1},Mark{2}]}\n move || { _=w.items[1].n }\n", ((CLEANUP, 7, 2),)),
    ("delegated_cleanup", MARK + "struct Wrap: m Mark\nWrap.close() uses state: m.close()\n" + FACTORY +
     " w=Wrap{Mark{1}}\n move || { _=w.m.n }\n", ((CLEANUP, 8, 2),)),
    ("drop_val_cleanup", MARK + "struct Wrap: m Mark\nWrap.close() uses state: drop_val(&m)\n" + FACTORY +
     " w=Wrap{Mark{1}}\n move || { _=w.m.n }\n", ((CLEANUP, 8, 2),)),
    ("global_drop", MARK + "mut stable=Mark{1}\nstruct Wrap: n uint\nWrap.close() uses state: drop_val(&stable)\n" +
     FACTORY + " w=Wrap{1}\n move || { _=w.n }\n", ()),
    ("explicit_cleanup", MARK + "struct Wrap: m Mark\nWrap.close() uses state: _=m.n\n" + FACTORY +
     " w=Wrap{Mark{1}}\n move || { _=w.m.n }\n", ()),
    ("external_storage", SAVED + "mut global=0\nstruct Mark: n uint\nMark.close() uses state: saved=&global\n"
     + FACTORY + BODY, ()),
    ("scalar_write", "mut count=0\nstruct Mark: n uint\nMark.close() uses state: count+=n\n" + FACTORY +
     " m=Mark{1}\n move || { count+=m.n }\n", ()),
)


def check_case(binaries, folder, name, source, phases):
    (folder / "main.qq").write_text(source)
    messages = {INVOKE: "OwnedFn invocation cannot store or return a reference to its environment",
                CLEANUP: "OwnedFn cleanup cannot store a reference to its environment in a global"}
    expected = Counter(("E122", messages[phase], "main.qq", line, col) for phase, line, col in phases)
    case = Case(name, "temporal", "check", "err:E122" if phases else "pass", source)
    reports = []
    markers = []
    for binary in binaries:
        report, _ = run(binary, "main.qq", not phases, cwd=folder)
        actual = Counter((d["code"], d["msg"], d["primary"]["file"], d["primary"]["line"],
                          d["primary"]["col"]) for d in report["findings"])
        assert actual == expected, (name, str(binary), actual, expected)
        assert all(d["fn_id"] == 0xffff_ffff for d in report["findings"]), (name, report)
        rows, marker, rc = invoke(binary, case, "main.qq", folder, ROOT, (), 120, require_solver_work=True)
        assert (rc == 0) == (not phases), (name, str(binary), rc, phases)
        direct = Counter((d["code"], d["msg"], d["file"], d["line"], d["col"]) for d in rows)
        assert direct == expected and marker["frontend_ok"], (name, str(binary), direct, expected, marker)
        markers.append(marker)
        reports.append(report)
    compare(*reports)
    assert markers[0] == markers[1], (name, markers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("-k", "--filter", default="")
    args = parser.parse_args()
    binaries = (args.stage0.resolve(), args.selfhost.resolve())
    selected = [case for case in CASES if args.filter in case[0]]
    if not selected:
        parser.error("no matching cases")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_erased_", dir=ROOT / "target") as tmp:
        for case in selected:
            check_case(binaries, Path(tmp), *case)
    print(f"OwnedFn conversion checks passed for {len(selected)} paired cases")


if __name__ == "__main__":
    main()
