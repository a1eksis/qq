#!/usr/bin/env python3
"""Paired behavioral checks for standalone initialization, const and frame validation.

Both compiler paths are required. This suite uses default check mode and makes
no claim about SCFG-only execution or complete safety-matrix coverage.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

if __package__:
    from .cases import Case, build_cases
    from .query_session import session
    from .safety_matrix import eval_check
else:
    from cases import Case, build_cases
    from query_session import session
    from safety_matrix import eval_check

ROOT = Path(__file__).resolve().parents[1]
DIAGNOSTIC = re.compile(r"^(.*\.qq):(\d+):(\d+): (error|warning)\[(E\d{3})\]: (.*)$", re.MULTILINE)


def diagnostics(output, directory):
    return sorted((file.removeprefix(str(directory) + os.sep), int(line), int(column), level, code, message)
                  for file, line, column, level, code, message in DIAGNOSTIC.findall(output))


def check_case(name, source, expected="pass", *, detail=(), count=1):
    return Case("validation_" + name, "validation", "check", expected, source + "\n",
                must_contain=detail, min_count=count, selfhost_strict=True)


def cases():
    names = {
        "t19_uninit_ptr", "t20_uninit_struct_ptr_field", "t21_uninit_opt_ptr_ok",
        "c3_uninit_fnptr_err", "c3_glob_uninit_ptr_err", "w06_tuple_nonnull_uninit_e133_err",
        "w34_clos_uninit_decl_e133_err", "w35_clos_uninit_struct_e133_err",
        "ownership_par_client_test_block_enforces_e133", "owned_fn_missing_initializer",
        "audit_map_entry_nonnull", "a5_c8_const_mut_err", "a5_c8_const_ro_ok",
        "c2_const_arr_mut_err", "w13_enum_method_const_recv_e114_err",
        "w15_drop_val_const_ptr_e114_err", "mutability_copy", "mutability_get_read",
        "mutability_get", "mutability_match_arm", "mutability_iface_arg_const",
        "mutability_iface_close_const", "mutability_iface_close_mut",
        "mutability_iface_arg_mut", "const_enum_raw_ptr_e114",
        "state_const_write_still_e114", "state_global_init_rejected",
        "e105_origin_nested_std_recv_method", "box_no_empty_e105",
        "c10_arr_over_1gib_err", "a3_c5_generic_pair_1gib_err", "a4_11_gen_fn_1gib_err",
    }
    found = [case for case in build_cases() if case.name in names]
    missing = names - {case.name for case in found}
    if missing:
        raise ValueError(f"missing shared validator cases {sorted(missing)}")
    result = [replace(case, check_flags=()) for case in found]

    for label, effect, body in (
        ("trust", "", " trust {\n  p *uint\n  _=p\n }"),
        ("mem", " uses mem", " p *uint\n _=p"),
    ):
        result.append(check_case("nonnull_local_" + label, "f()" + effect + ":\n" + body))
    result.extend([
        check_case("nonnull_generic_literal", "struct Link<T>: next *T\nf() Link<uint>: Link<uint>{}", "err:E133",
                   detail=("struct literal 'Link<uint>' omits non-null field 'next'",)),
        check_case("enum_size_limit", "enum Choice<T>:\n Empty\n Data(T)\nf(x Choice<byte[1073741824]>): _=x",
                   "err:E117", detail=("enum 'Choice' exceeds maximum size of 1 GiB",)),
        check_case("nonnull_global_optional", "mut G ?*uint"),
        check_case("nonnull_global_resource", "import std/sync\nmut G sync.Mutex", "err:E105",
                   detail=("global 'G' of type 'Mutex' needs an initialized resource handle",)),
        check_case("nonnull_uninit", "import std/mem\nf():\n p=mem.uninit<*uint>()\n _=&p"),
        check_case("nonnull_uninit_local", "import std/mem\nf():\n p mem.Uninit<*uint>\n _=p"),
        check_case("nonnull_uninit_literal", "import std/mem\nf():\n _=mem.Uninit<*uint>{}"),
        check_case("nonnull_struct_optional", "struct S: p ?*uint\nf():\n _=S{}"),
        check_case("nonnull_struct_explicit", "struct S: p *uint\nf():\n n=1\n _=S{p=&n}"),
    ])
    for label, effect, prefix in (("trust", "", "trust "), ("mem", " uses mem", "")):
        value = "trust { S{} }" if prefix else "S{}"
        result.append(check_case("nonnull_struct_" + label,
                                 "struct S: p *uint\nf()" + effect + ":\n _=" + value))
    for width, missing in ((64, None), (64, 63), (65, None), (65, 63), (65, 64)):
        fields = ", ".join(f"p{i} const *uint" for i in range(width))
        values = ", ".join(f"p{i}=n" for i in reversed(range(width)) if i != missing)
        label = "full" if missing is None else f"missing_{missing}"
        result.append(check_case(f"nonnull_struct_{width}_{label}",
                                 f"struct S: {fields}\nf(n const *uint):\n _=S{{{values}}}",
                                 "pass" if missing is None else "err:E133"))
    fields = ", ".join(f"p{i} const *uint" if i < 32 or i == 63 else f"p{i} uint" for i in range(64))
    values = ", ".join(f"p{i}=n" for i in range(32))
    result.append(check_case("nonnull_struct_64_low_half", f"struct S: {fields}\nf(n const *uint):\n _=S{{{values}}}",
                             "err:E133", detail=("omits non-null field 'p63'",)))
    for label, elem, effect, call in (
        ("optional", "?*uint", "", '_=m.entry("k")'),
        ("set", "*uint", "", 'n=1\n m.set("k",&n)'),
        ("trust", "*uint", "", 'trust { _=m.entry("k") }'),
        ("mem", "*uint", " mem", '_=m.entry("k")'),
    ):
        source = f"import std/map\nf() uses alloc{effect}:\n m=map.new<str,{elem}>()\n {call}"
        result.append(check_case("nonnull_map_" + label, source))

    for label, pointer, effect, body, expected in (
        ("const_write", "const *S", "", "*p=1", "err:E114"),
        ("const_read", "const *S", "", "_=*p", "pass"),
        ("mutable_write", "*S", "", "*p=1", "pass"),
        ("const_trust", "const *S", "", "trust { *p=1 }", "err:E114"),
        ("const_mem", "const *S", " uses mem", "*p=1", "err:E114"),
    ):
        result.append(check_case("with_" + label,
                                 f"struct S: p *uint\nf(s {pointer}){effect}:\n with s\n {body}", expected))
    for label, effect, body in (("trust", "", "trust { s.set() }"), ("mem", " uses mem", "s.set()")):
        result.append(check_case("const_receiver_" + label,
                                 f"struct S: x uint\nS.set(): x=1\nf(s const *S){effect}:\n {body}"))
    for label, effect, body, expected in (
        ("write", "", "pos=1", "err:E105"),
        ("read", "", "_=pos", "pass"),
        ("trust", "", "trust { pos=1 }", "pass"),
        ("mem", " uses mem", "pos=1", "pass"),
    ):
        result.append(check_case("with_std_effect_" + label,
                                 f"import std/json\nf(s str){effect}:\n p=json.parser(s)\n with &p\n {body}",
                                 expected))

    for label, qualifier, expected in (("readonly", "const *int", "pass"), ("mutable", "*int", "err:E114")):
        result.append(check_case("cast_return_" + label,
                                 f"struct S: p *int\nf(s const *S) {qualifier}:\n s.p as *int", expected))
        result.append(check_case("cast_local_" + label,
                                 f"struct S: p *int\nf(s const *S):\n p {qualifier}=s.p as *int\n _=p", expected))

    for label, qualifier, expected in (("readonly", "const *S", "pass"), ("mutable", "*S", "err:E114")):
        result.append(check_case("if_result_" + label,
                                 "struct S: x int\nstruct H: p *S\n"
                                 f"f(b bool,h const *H,q {qualifier}):\n with (if b: h.p else: q)\n _=x", expected))
    result.extend([
        check_case("nested_receiver_effect_origin", "import std/sync\nf(s *sync.SpinLock) uint uses sync:\n s.state.add(s.state.inc())", "err:E105",
                   detail=(":3:14: note: calling 'inc' on field 'state' of protected std struct",)),
        check_case("trust_result", "struct S: p *int\nf(s const *S) *int:\n trust { s.p }\n"
                   "g(s const *S):\n p=trust { s.p }\n _=p"),
        check_case("elif_diverging_condition", "f(b bool):\n if b: return\n"
                   " elif trust { return; false }: return\n else:\n  p *uint\n  _=p"),
        check_case("elif_prior_live_branch", "f(b bool):\n if b: _=0\n"
                   " elif if true { return; false } else { return; false }: return\n"
                   " else:\n  p *uint\n  _=p\n q *uint\n _=q", "err:E133"),
        replace(check_case("nonnull_global_mixed", "import std/fs\nstruct S: p *int, f fs.File\nmut G S", "err:E133"),
                must_not_contain_re=r"\bE105\b"),
    ])

    for label, operator, lhs, rhs, expected in (
        ("logical_and", "&&", "b", "false", "err:E133"),
        ("logical_or", "||", "b", "false", "err:E133"),
        ("bitwise_and", "&", "1", "2", "pass"),
        ("bitwise_or", "|", "1", "2", "pass"),
    ):
        result.append(check_case(label + "_diverging_rhs",
                                 f"f(b bool) ?uint:\n _={lhs} {operator} (if b {{return 0; {rhs}}} else {{return 0; {rhs}}})\n"
                                 " p *uint\n _=p\n 0", expected))

    result.extend([
        check_case("optional_present_nonnull", "f(q []?uint,b bool):\n q[0]??=if b {return} else {return; 1}\n"
                   " p *uint\n _=p", "err:E133"),
        check_case("optional_present_frame", "f(x ?uint,b bool):\n x??=if b {return} else {return; 1}\n"
                   " a byte[536870912]\n pad byte[536870913]\n _=a[0]+pad[0]", "err:E117"),
        check_case("optional_rhs_const", "struct S: p *uint\nf(x ?*uint,s const *S):\n x??=s.p", "err:E114"),
        check_case("optional_rhs_readonly", "struct S: p *uint\nf(x ?const *uint,s const *S):\n x??=s.p"),
        check_case("optional_target_exits", "f(q []?uint,b bool):\n q[if b {return} else {return; 0}]??=1\n"
                   " p *uint\n _=p"),
    ])

    for op, label in (("=", "assign"), ("+=", "compound"), ("??=", "optional")):
        header = f"f(q []{'?' if op == '??=' else ''}uint,b bool,c bool):\n"
        exits = "(if b {return} else {return; 0})"
        probe = "(if c {bad *uint; _=bad; 0} else {0})"
        result.append(check_case(label + "_index_first", header + f" q[{probe}]{op}{exits}", "err:E133"))
        result.append(check_case(label + "_index_exits", header + f" q[{exits}]{op}{probe}"))
    result.append(check_case("guard_exits_before_action",
                             "f(ok bool,c bool,n uint) uint:\n (if ok {return 0} else {return 1; true})"
                             " else return (if c {bad *uint; _=bad; 1} else {n})\n return 2"))

    for label, body, expected in (
        ("halt", "defer {#}; trap()", "pass"),
        ("live_return", "defer {#}; if b {return}; trap()", "err:E133"),
        ("early_return", "if b {return}; defer {#}; trap()", "pass"),
        ("guard", "defer {#}; b else return; trap()", "err:E133"),
        ("terminating_cleanup", "defer {#}; defer {trap()}; return", "pass"),
        ("after_terminating_cleanup", "defer {trap()}; defer {#}; return", "err:E133"),
        ("inner_break", "defer {#}; while b {break}; trap()", "pass"),
        ("filter_break", "while b {defer {#}; for i..n if (if c {break} else {true}) {trap()}; trap()}", "err:E133"),
        ("loop_jump", "while b {defer {#}; if c {continue} else {break}}", "err:E133"),
        ("forever", "while true {while true {break}}; #", "pass"),
        ("forever_break", "while true {b else break}; #", "err:E133"),
    ):
        result.append(check_case("defer_" + label,
                                 "f(b bool,c bool,n uint) uses panic { " + body.replace("#", "p *uint; _=p") + " }",
                                 expected))
    for label, body, expected in (
        ("try", "get(n)?", "err:E133"),
        ("catch_partial", "get(n) !bad: 1", "err:E133"),
        ("catch_full", "get(n) !bad|other: 1", "pass"),
    ):
        result.append(check_case("defer_exit_" + label,
                                 "get(n uint) uint!bad|other { if n==0: fail bad; if n==1: fail other; n }\n"
                                 "f(n uint) !bad|other uses panic { defer {p *uint; _=p}; _=" + body + "; trap() }",
                                 expected))

    for prop in ("size", "align", "has_close"):
        result.append(check_case("query_skips_base_" + prop,
                                 "f(b bool,n uint):\n _=(if b {p *uint; _=p; n} else {n})." + prop))
        result.append(check_case("query_retains_next_" + prop,
                                 "f(b bool,n uint):\n _=(if b {return} else {return; n})." + prop +
                                 "\n p *uint\n _=p", "err:E133"))
    result.append(check_case("folded_view_frame",
                             "struct Big: data byte[536870912]\nBig.close(): _=0\nBig.get() const *byte: &data[0]\n"
                             "Big.text() str: \"x\"\nf():\n pad byte[536870912]\n _=pad[0]\n"
                             " _=(*Big{}.get()).size\n _=(Big{}.text()==\"x\").has_close\n _=*Big{}.get()"))
    result.append(check_case("field_named_size",
                             "struct S: size uint\nf(b bool,s *S):\n _=(if b {p *uint; _=p; s} else {s}).size", "err:E133"))
    for label, body, expected in (
        ("if_write", "(if b {if c {p.item} else {d}} else {d}).n++", "err:E114"),
        ("match_method", "(if b {match c {true: p.item, false: d}} else {d}).bump()", "err:E114"),
        ("match_read", "_=(if b {match c {true: p.item, false: d}} else {d}).n", "pass"),
    ):
        result.append(check_case("const_tail_" + label,
                                 "struct Cell: n uint\nCell.bump(): n++\nstruct H: item *Cell\n"
                                 "f(b bool,c bool,p const *H,d *Cell):\n " + body, expected))
    for label, nested in (("if", "if b {p.cb} else {q}"), ("match", "match b {_=>p.cb}")):
        result.append(check_case("const_closure_nested_" + label,
                                 "struct W: cb Fn() uint\nf(p const *W,q Fn() uint,b bool):\n"
                                 f" v=if b {{{nested}}} else {{q}}\n _=v()", "err:E114",
                                 detail=("cannot use a closure from 'const' storage",)))
    result.append(check_case("const_closure_nested_controls",
                             "struct W: cb Fn() uint\nstruct N: cb fn() uint\n"
                             "mutable(p *W,q Fn() uint,b bool):\n"
                             " v=if b {match b {_=>p.cb}} else {q}\n _=v()\n"
                             "trusted(p const *W,q Fn() uint,b bool):\n"
                             " v=trust {if b {match b {_=>p.cb}} else {q}}\n _=v()\n"
                             "noncapturing(p const *N,q fn() uint,b bool):\n"
                             " v=if b {match b {_=>p.cb}} else {q}\n _=v()"))

    method_closure = "struct W: cb Fn() uint\nW.get() (Fn() uint): cb\n"
    result.extend([
        check_case("const_closure_method_discard", method_closure + "f(p const *W): _=p.get()"),
        check_case("const_closure_method_invoke", method_closure + "f(p const *W): _=p.get()()", "err:E114",
                   detail=("cannot use a closure from 'const' storage",)),
        check_case("const_closure_method_mutation", "struct W: cb Fn() uint, x uint\n"
                   "W.get() (Fn() uint):\n x=1\n cb\nf(p const *W): _=p.get()", "err:E114",
                   detail=("cannot call mutating method 'get' on 'const' receiver",)),
    ])

    half = 536870912
    for label, size, expected in (("at_limit", half, "pass"), ("over_limit", half + 1, "err:E117")):
        result.append(check_case("frame_" + label, f"f():\n a byte[{half}]\n b byte[{size}]\n _=&a\n _=&b",
                                 expected, detail=("local stack size exceeds 1 GiB",) if expected != "pass" else ()))
    large = "a byte[600000000]\n  b byte[600000000]\n  _=&a\n  _=&b"
    result.extend([
        check_case("frame_expression", "f():\n _=if true:\n  " + large + "\n  0\n else: 0", "err:E117",
                   detail=("local stack size exceeds 1 GiB",)),
        check_case("frame_defer", "f():\n defer:\n  " + large, "err:E117",
                   detail=("local stack size exceeds 1 GiB",)),
        check_case("frame_use", "struct Big: a byte[600000000]\nBig.close(): _=0\nf():\n use a=Big{}\n use b=Big{}",
                   "err:E117", detail=("local stack size exceeds 1 GiB",)),
        check_case("frame_unreachable_tail", "f():\n return\n a byte[600000000]\n b byte[600000000]\n _=&a\n _=&b"),
        check_case("frame_unreachable_expression", "f():\n _=if true { return } else { return }\n a byte[600000000]\n b byte[600000000]"),
    ])
    for label, body in (
        ("continue", "while true {continue}; #"),
        ("return", "while true {return}; #"),
        ("branch", "if b {while true {continue}} else {return}; #"),
        ("nested", "while true {while true {break}}; #"),
        ("cleanup", "defer {#}; while true {continue}"),
    ):
        for delta, expected in ((0, "pass"), (1, "err:E117")):
            locals_src = f"lo byte[{half}]; hi byte[{half+delta}]; _=lo[0]+hi[0]"
            result.append(check_case(f"frame_loop_{label}_{delta}",
                                     "f(b bool) { " + body.replace("#", locals_src) + " }", expected))
    owner = f"struct Big: data byte[{half}]\nBig.close(): _=0\n"
    owner += "Big.get() const *byte: &data[0]\nBig.get_mut() *byte: &data[0]\nBig.text() str: \"x\"\n"
    for label, size, expected in (("at_limit", half, "pass"), ("over_limit", half + 1, "err:E117")):
        for operation, body in (("read", "_=*Big{}.get()"), ("store", "*Big{}.get_mut()=0"),
                                ("getter_comparison", '_=Big{}.text()=="x"')):
            result.append(check_case(f"frame_scoped_{operation}_{label}",
                                     owner + f"f():\n pad byte[{size}]\n _=pad[0]\n {body}", expected))
    result.append(check_case("frame_scoped_without_locals",
                             owner.replace(str(half), "600000000") +
                             "f() bool: Big{}.text()==Big{}.text()", "err:E117"))
    generic_owner = ("mut CLOSED uint=0\nstruct Big<T>: data byte[536870912], n T\n"
                     "Big<T>.close() uses state: CLOSED+=1\nBig<T>.get() const *byte: &data[0]\n")
    for label, size, expected in (("at_limit", 536870904, "pass"), ("over_limit", 536870905, "err:E117")):
        result.append(check_case("frame_scoped_replay_" + label, generic_owner +
                                 f"f() byte uses state {{ pad byte[{size}]; _=pad[0]; *Big<uint>{{}}.get() }}", expected))
    for label, size, expected in (("at_limit", 1073741784, "pass"), ("over_limit", 1073741792, "err:E117")):
        result.append(check_case("frame_saved_left_" + label,
                                 "import std/str\nf(a str) bool uses alloc:\n"
                                 f" pad byte[{size}]\n _=pad[0]\n a==str.buf_from(\"x\")", expected))
    for label, size, expected in (("at_limit", 1073741752, "pass"), ("over_limit", 1073741760, "err:E117")):
        result.append(check_case("frame_two_owners_" + label,
                                 "import std/str\nf() bool uses alloc:\n"
                                 f" pad byte[{size}]\n _=pad[0]\n str.buf_from(\"a\")==str.buf_from(\"b\")", expected))
    if len({case.name for case in result}) != len(result):
        raise ValueError("duplicate validator case name")
    return result


def incremental_checks(binary, root):
    probes = (
        ("nonnull", "f(seed *uint):\n", " p *uint=seed\n _=p\n", " p *uint\n _=p\n", "E133"),
        ("const", "struct S: p *uint\nf(s const *S):\n",
         " p const *uint=s.p\n _=p\n", " p *uint=s.p\n _=p\n", "E114"),
        ("frame", "f():\n", " a byte[600000000]\n _=&a\n",
         " a byte[600000000]\n b byte[600000000]\n _=&a\n _=&b\n", "E117"),
        ("frame_scoped", "struct Big: data byte[536870912]\nBig.close(): _=0\n"
         "Big.get() const *byte: &data[0]\nf():\n",
         " pad byte[536870912]\n _=pad[0]\n _=*Big{}.get()\n",
         " pad byte[536870913]\n _=pad[0]\n _=*Big{}.get()\n", "E117"),
    )
    rows = []
    with tempfile.TemporaryDirectory(prefix="validation_incremental_", dir=root / "target") as temporary:
        for name, header, good, bad, expected in probes:
            directory = Path(temporary) / name
            directory.mkdir()
            source = directory / "main.qq"
            source.write_text(header + good)
            revisions = []
            try:
                with session(str(binary), directory, "main.qq", std=root / "std") as query:
                    for index, body in enumerate((good, bad, bad, good)):
                        source.write_text(header + body)
                        live = query("c")
                        cold = query("c", fresh=True)
                        codes = sorted(error.get("code") for error in live.get("errors", ())
                                       if error.get("level", "error") == "error")
                        want = [expected] if body == bad else []
                        ok = live == cold and live.get("ok") == (body == good) and codes == want
                        revisions.append(dict(revision=index, ok=ok, expected=want, result=live, cold=cold))
                ok = all(revision["ok"] for revision in revisions)
                rows.append(dict(case=name, ok=ok, revisions=revisions))
            except (AssertionError, OSError, subprocess.SubprocessError) as error:
                rows.append(dict(case=name, ok=False, revisions=revisions, error=str(error)))
            if not rows[-1]["ok"]:
                print(f"FAIL incremental validation {name}")
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", required=True, type=Path, help="Stage 0 compiler executable")
    parser.add_argument("--selfhost", required=True, type=Path, help="Selfhost compiler executable")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository supplying std and check working directory")
    parser.add_argument("-k", default="", help="case name substring")
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    binaries = [(name, path.resolve()) for name, path in (("stage0", args.qq), ("selfhost", args.selfhost))]
    for _, binary in binaries:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"compiler is not executable {binary}")
    if os.path.samefile(*(path for _, path in binaries)):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    selected = [case for case in cases() if args.k in case.name]
    if not selected:
        parser.error("case filter matched no tests")
    environment = os.environ.copy()
    environment["QQ_STD"] = str(root / "std")
    rows = []
    pairs = []
    target = root / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="validation_checks_", dir=target) as temporary:
        for case in selected:
            directory = Path(temporary) / case.name
            directory.mkdir()
            source = directory / case.src_rel
            source.write_text(case.code)
            for relative, content in case.extra_files:
                extra = directory / relative
                extra.parent.mkdir(parents=True, exist_ok=True)
                extra.write_text(content)
            for name, binary in binaries:
                try:
                    result = eval_check(str(binary), case, str(source), environment, str(root))
                    found = diagnostics(result.detail, directory)
                    if result.ok and case.expected.startswith("err:"):
                        count = sum(level == "error" and code == case.expected[4:]
                                    for _, _, _, level, code, _ in found)
                        if count != case.min_count:
                            result.ok = False
                            result.summary = f"expected exactly {case.min_count} diagnostics, received {count}"
                    row = dict(case=case.name, compiler=name, expected=case.expected,
                               ok=result.ok, summary=result.summary, detail=result.detail, diagnostics=found)
                except (OSError, subprocess.SubprocessError) as error:
                    row = dict(case=case.name, compiler=name, expected=case.expected,
                               ok=False, summary=type(error).__name__, detail=str(error), diagnostics=[])
                rows.append(row)
                if not row["ok"]:
                    print(f"FAIL {name} {case.name} {row['summary']}")
                    print(row["detail"])
            same = rows[-2]["diagnostics"] == rows[-1]["diagnostics"]
            pairs.append(dict(case=case.name, diagnostics_equal=same))
            if not same:
                print(f"FAIL diagnostic parity {case.name}")
    failed = sum(not row["ok"] for row in rows)
    mismatched = sum(not pair["diagnostics_equal"] for pair in pairs)
    incremental = incremental_checks(binaries[1][1], root) if not args.k else []
    incremental_failed = sum(not row["ok"] for row in incremental)
    report = dict(ok=failed == 0 and mismatched == 0 and incremental_failed == 0,
                  mode="default-check", complete=not args.k,
                  cases=len(selected), checks=len(rows), failed=failed,
                  parity_failures=mismatched, compilers={name: str(path) for name, path in binaries},
                  results=rows, pairs=pairs, incremental=incremental, incremental_failed=incremental_failed)
    if args.json_output:
        args.json_output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Validator checks {len(rows) - failed}/{len(rows)} passed across {len(selected)} paired cases")
    if incremental:
        print(f"Incremental validation {len(incremental) - incremental_failed}/{len(incremental)} passed")
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
