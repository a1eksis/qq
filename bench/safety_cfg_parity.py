#!/usr/bin/env python3
"""Compare Safety CFG structure and three-location diagnostics across both compilers."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
from cases import build_cases
from safety_cfg_issue41 import CASES as ISSUE41_CASES, check_spans

ROOT = Path(__file__).resolve().parents[1]
REPORT_KEYS = {
    "ok", "replay_ok", "digest", "groups", "fns_total", "fns_lowered", "fns_failed",
    "fns_solved", "fns_converged", "fns_widened", "blocks", "ops", "iterations",
    "elapsed_ms", "findings_count", "findings", "summaries_converged", "state_saturated", "findings_truncated",
    "globals_total", "globals_lowered", "globals_failed", "globals_solved",
    "globals_converged", "globals_widened",
}
FINDING_KEYS = {"code", "fn_id", "primary", "origin", "invalidation", "msg"}
CASES = {
    "declaration_only": ('''struct Item: n uint
''', True, ()),
    "named_swap_alias": ('''swap(a,b *int):
 t=*a
 *a=*b
 *b=t
f():
 x int=1
 swap(&x,&x)
''', False, ("E132",)),
    "named_swap_distinct": ('''swap(a,b *int):
 t=*a
 *a=*b
 *b=t
f():
 x int=1
 y int=2
 swap(&x,&y)
''', True, ()),
    "match_payload_shadow": ('''import std/str
enum E: A(str.Buf), N
f(e E) byte uses alloc mem:
 use x=str.repeat("a",1)
 match e { .A(x): x.close(), .N: {} }
 x.as_str()[0]
''', True, ()),
    "parameter_shadow_alias": ('''touch(a,b *uint) uses mem:
 *a+=1
 *b+=1
shadow(p *uint) uses mem:
 q=&p
 if true:
  value uint=0
  p *uint=&value
  touch(p,*q)
main() uses mem:
 value uint=0
 shadow(&value)
''', True, ()),
    "scalar_pointer_slot_replacement": ('''struct R: p *uint
clear(a,b **uint) uses mem:
 *a=0 as *uint
 *b=0 as *uint
f(r R[2]) uses mem:
 clear(&r[0].p,&r[1].p)
''', True, ()),
    "nested_pointer_slot_write": ('''struct R: p *uint
deep(a,b **uint) uses mem:
 *(*a)=1
 *(*b)=2
f(r R[2]) uses mem:
 deep(&r[0].p,&r[1].p)
''', True, ("E132",)),
    "tuple_parameter_invalidation": ('''f(x uint) uint:
 p=&x
 x,n=(2,3)
 *p
''', False, ("E130",)),
    "tuple_parameter_escape": ('''import std/str
f(x str) str uses alloc mem:
 b=str.repeat("a",1)
 x,n=(b.as_str(),0)
 x
''', False, ("E122",)),
    "formatting_call_operands": ('''consume(x str) uint: x.len
f() uint uses alloc:
 a=consume(f"first {1}")
 consume(f"next {2}")+a
''', True, ()),
    "formatting_temporary_roots": ('''import std/web
label(h uint) uses io alloc:
 e=web.by_id("v")
 web.set_text(e,f"{h}%")
 web.set_attr(e,f"data-{h}",f"{h}")
 web.set_style(e,"height",f"{h}px")
 web.fill_text(web.canvas_ctx(e,64,64),f"{h}",0.0,0.0,0)
''', True, ()),
    "fresh_loop_captures": ('''gate(keep Fn() bool) bool: keep()
f() uint:
 n=0
 j=1
 for i in [0,1,2] if gate(|| i>0 && j>0): n+=i
 n
''', True, ()),
    "invalidated_capture": ('''import std/str
gate(keep Fn() uint,n uint) uint: keep()
f() uint uses alloc mem:
 b=str.buf_from("a")
 gate(|| b.len, trust { b.close(); 0 })
''', False, ("E130", "E132")),
    "escaping_capture": ('''f() Fn() uint:
 x=1
 || x
''', False, ("E122",)),
    "deferred_shadow_bindings": ('''struct Item: n uint
Item.close(): n=0
f():
 a=Item{1}
 b=Item{2}
 p=&a
 defer p.close()
 p *Item=&b
 defer p.close()
''', True, ()),
    "tuple_component_swap": ('''import std/vec
main() uses alloc panic:
 a=vec.new<uint>(); a.push(1)
 b=vec.new<uint>(); b.push(2)
 x,n=(&a[0],a.len)
 p,q=(&a[0],&b[0])
 assert(*x==*p)
 p,q=(q,p)
 assert(*q==1)
 a.push(3)
 assert(n==1 && *p==2)
''', True, ()),
    "bound_tuple_components": ('''import std/vec
f() uint uses alloc:
 a=vec.new<uint>(); a.push(1)
 b=vec.new<uint>(); b.push(2)
 pair=(&a[0],a.len)
 p,n=pair
 x,y=(a.as_slice(),b.as_slice())
 a.push(3)
 n+y[0]
''', True, ()),
    "tuple_component_invalidation": ('''import std/vec
f() uint uses alloc:
 a=vec.new<uint>(); a.push(1)
 p,n=(&a[0],a.len)
 a.push(3)
 *p+n
''', False, ("E130",)),
    "structural_cleanup_shapes": ('''mut count uint=0
struct Leaf: n uint
Leaf.close() uses state: count+=n
struct Plain: first Leaf, second Leaf
packed struct Packed: prefix byte, value Leaf
enum Choice: Empty, One(Leaf), Pair(Leaf,Leaf), Count(uint)
struct Nested: first Plain, more Leaf[2]
f() uses state:
 p=Plain{Leaf{1},Leaf{2}}
 q=Packed{1,Leaf{3}}
 e=Choice.Pair(Leaf{4},Leaf{5})
 o ?Leaf=Leaf{6}
 a Leaf[2]=[Leaf{7},Leaf{8}]
 n=Nested{Plain{Leaf{9},Leaf{10}},[Leaf{11},Leaf{12}]}
 drop_val(&p)
 drop_val(&q)
 drop_val(&e)
 drop_val(&o)
 drop_val(&a)
 drop_val(&n)
''', True, ()),
    "structural_cleanup_global_alias": ('''mut count uint=0
struct Leaf: n uint
Leaf.close() uses state: count+=n
struct Wrapper: leaf Leaf
stamp(p *Wrapper) uint uses state:
 drop_val(p)
 0
sum(a *uint,b uint) uint: *a+b
main() uint uses state:
 x=Wrapper{Leaf{1}}
 sum(&count,stamp(&x))
''', False, ("E132",)),
    "borrowed_argument_scope": ('''import std/str
struct Counts: a,b uint
counts(a,b str) Counts: Counts{a.len,b.len}
pick() str!missing: fail missing
f(flag bool, opt ?str) uint uses alloc:
 a=counts(str.repeat("a",2).as_str(), opt ?? str.repeat("b",2).as_str())
 b=counts(str.repeat("c",2).as_str(), if flag { n=2; str.repeat("d",n).as_str() } else: "")
 c=counts(str.repeat("e",2).as_str(), pick() !_: str.repeat("f",2).as_str())
 a.a+b.b+c.b
''', True, ()),
    "named_branch_owner": ('''import std/str
width(s str) uint: s.len
f(flag bool) uint uses alloc:
 width(if flag { b=str.repeat("x",2); b.as_str() } else: "")
''', False, ("E130",)),
    "projected_owner": ('''import std/str
struct Wrap: inner str.Buf
struct Record: label str,items Wrap[1]
mk_wrap() Wrap uses alloc: Wrap{inner=str.buf_from("x")}
make(label str) Record uses alloc: Record{label [mk_wrap()]}
f(label str, flag bool) uint uses alloc:
 a = str.buf_from("x").as_str()
 b = mk_wrap().inner.as_str()
 c = [str.buf_from("x")][0].as_str()
 d = make(label).items[0].inner.as_str()
 e = (if flag: mk_wrap() else: mk_wrap()).inner.as_str()
 a.len+b.len+c.len+d.len+e.len
''', False, ("E122",) * 6),
    "projected_owner_scope": ('''import std/str
struct Wrap: inner str.Buf
struct Mixed: label str,p *Wrap,items []str.Buf,other str.Buf
mk_wrap() Wrap uses alloc: Wrap{str.buf_from("x")}
keep(w Wrap) Wrap: w
width(v str) uint: v.len
f(label str, p *Wrap, items []str.Buf) uint uses alloc:
 w=keep(mk_wrap())
 a=[mk_wrap()]
 s=w.inner.as_str()
 t=a[0].inner.as_str()
 u=Mixed{label p items str.buf_from("x")}.label
 v=Mixed{label p items str.buf_from("x")}.p.inner.as_str()
 r=Mixed{label p items str.buf_from("x")}.items[0].as_str()
 n=width(mk_wrap().inner.as_str())+width([str.buf_from("x")][0].as_str())
 s.len+t.len+u.len+v.len+r.len+n
''', True, ()),
    "branch_result_owner": ('''import std/str
f(flag bool) uint uses alloc:
 s=(if flag: str.repeat("a",1) else: str.repeat("b",2)).as_str()
 s.len
''', False, ("E122", "E122")),
    "constant_array_fallback": ('''const K byte[4]=[1,2,3,4]
pick(b const []byte) const []byte!missing: b
f(b const []byte, flag bool) const []byte:
 if flag: K else: pick(b) !_: K
''', True, ()),
    "branch_array_escape": ('''const K byte[4]=[1,2,3,4]
f(b const []byte, flag bool) const []byte:
 a byte[4]=[1,2,3,4]
 if flag:
  match flag { true: a, false: b }
 else: K
''', False, ("E122",)),
    "defer_after_early_exit": ('''import std/str
f(flag bool) str uses alloc:
 b=str.repeat("x",1)
 view=b.as_str()
 defer b.close()
 flag else return view
 view
''', False, ("E122", "E130", "E122", "E130")),
    "returned_owner_record": ('''import std/str
struct Packet: text str, raw str.Buf
pack(raw str.Buf) Packet:
 s=raw.as_str()
 p=trust { Packet{s raw} }
 q=p
 q
''', True, ()),
    "extracted_owner_field": ('''import std/str
struct Packet: text str, raw str.Buf
pack(raw str.Buf) str uses alloc:
 s=raw.as_str()
 p=trust { Packet{s raw} }
 q=p
 q.text
''', False, ("E122",)),
    "different_returned_owner": ('''import std/str
struct Packet: text str, raw str.Buf
pack(raw,other str.Buf) Packet uses alloc:
 s=raw.as_str()
 trust { Packet{s other} }
''', False, ("E130",)),
}
CASES.update(ISSUE41_CASES)
# Compare the code set as well as both compilers. A lost loan can otherwise
# cause two empty reports to agree.
CONTROL_FLOW_CASES = {
    "a3_c1_catch_const_arr_err": (),
    "m3b_index_siblings": (),
    "m3b_index_sibling_alias": ("E132",),
    "projection_temp_coalesce": ("E122", "E122"),
    "w127_iter_address": ("E122", "E130", "E122", "E130"),
    "wide_direct_forward_temporary_owner": ("E122",),
    "wide_direct_forward_coalesce_temporary_owner": ("E122",),
    "wide_direct_forward_catch_success_temporary_owner": ("E122",),
    "wide_direct_forward_catch_error_temporary_owner": ("E122",),
    "wide_direct_forward_named_order": (),
    "c8_builtin_memcpy_overlap": (),
    "c9_builtin_memcpy_nested_mutations": ("E132",) * 3,
    "copy_slice_overlap_same_root_e132": ("E132",),
}
MALFORMED_INPUTS = {
    "duplicate_named_defaults": '''f(a uint=1,b uint=2,c uint=3) uint: a+b+c
g() uint: f(a=1,a=2)
''',
    "invalid_named_side_effect": '''import std/vec
import std/str
take(a str,b uint=2) uint: a.len+b
f() uint uses alloc mem:
 b=vec.new<uint>()
 b.push(1)
 p=&b[0]
 _=take(z=trust { b.push(2); f"{2}" })
 *p
''',
}
RECOVERY_CASES = (
    "fstr_constructor_contract", "method_receiver_borrow", "named_required_all",
    "slice_copied_alias", "temp_branch_recv_err", "w90_default_param_missing_req_e111",
    "w91_default_param_named_e121", "with_cleanup_unproven",
)


def validate(report):
    assert set(report) == REPORT_KEYS, ("report keys", sorted(report))
    assert report["ok"] and report["replay_ok"], report
    assert report["summaries_converged"] and not report["state_saturated"] and not report["findings_truncated"], report
    assert report["fns_failed"] == 0, report
    assert report["globals_failed"] == 0, report
    assert report["globals_total"] == report["globals_lowered"] == report["globals_solved"], report
    assert report["globals_solved"] == report["globals_converged"] + report["globals_widened"], report
    assert report["fns_total"] == report["fns_lowered"] == report["fns_solved"], report
    assert report["fns_solved"] == report["fns_converged"] + report["fns_widened"], report
    assert report["findings_count"] == len(report["findings"]), report
    for group in report["groups"]:
        assert set(group) == {"name", "digest", "ops"}, group
    for finding in report["findings"]:
        assert set(finding) == FINDING_KEYS, finding
        for key in ("primary", "origin", "invalidation"):
            span = finding[key]
            assert set(span) == {"file", "line", "col"}, span
            assert isinstance(span["file"], str), span
            assert isinstance(span["line"], int) and isinstance(span["col"], int), span
            assert not span["file"].startswith(str(ROOT) + os.sep), span


def diagnostics(report):
    return Counter(json.dumps(row, sort_keys=True) for row in report["findings"])


def compare(stage0, selfhost):
    for report in (stage0, selfhost):
        validate(report)
    for key in sorted(REPORT_KEYS - {"elapsed_ms", "findings"}):
        assert stage0[key] == selfhost[key], (key, stage0[key], selfhost[key])
    left, right = diagnostics(stage0), diagnostics(selfhost)
    assert left == right, {
        "stage0_only": list((left - right).elements()),
        "selfhost_only": list((right - left).elements()),
    }


def run(binary, entry, expected_ok=True, *, cwd=ROOT, flags=(), clear_qq_std=False):
    environment = dict(os.environ, QQ_STD=str(ROOT / "std"))
    if clear_qq_std:
        environment.pop("QQ_STD", None)
    command = [str(binary), "check", "--json", *flags]
    started = time.perf_counter_ns()
    proc = subprocess.run([*command, "--safety-cfg-shadow", entry], cwd=cwd, env=environment,
                          capture_output=True, text=True, timeout=120)
    wall_ms = (time.perf_counter_ns() - started) / 1_000_000
    assert proc.returncode == int(not expected_ok), (str(binary), proc.returncode, proc.stdout, proc.stderr)
    data = json.loads(proc.stdout)
    assert data["ok"] == expected_ok and "safety_cfg_shadow" in data, data
    if not expected_ok:
        plain = subprocess.run([*command, entry], cwd=cwd, env=environment,
                               capture_output=True, text=True, timeout=120)
        without_shadow = {key: value for key, value in data.items() if key != "safety_cfg_shadow"}
        assert plain.returncode == proc.returncode and json.loads(plain.stdout) == without_shadow, (
            str(binary), "legacy diagnostic or exit status changed", plain.stdout, data)
    report = data["safety_cfg_shadow"]
    validate(report)
    return report, wall_ms


def check_cases(binaries):
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_parity_", dir=ROOT / "target") as folder:
        # The module name includes the first function in the span and branch digest.
        path = Path(folder) / "lsp.qq"
        entry = str(path.relative_to(ROOT))
        for name, (source, expected_ok, codes) in CASES.items():
            path.write_text(source)
            reports = [run(binary, entry, expected_ok)[0] for binary in binaries]
            try:
                compare(*reports)
            except AssertionError as error:
                raise AssertionError(name, *error.args) from error
            actual = Counter(row["code"] for row in reports[0]["findings"])
            assert actual == Counter(codes), (name, actual, codes)
            check_spans(name, reports[0]["findings"])
            if name == "projected_owner":
                rows = reports[0]["findings"]
                assert sorted(row["primary"]["line"] for row in rows) == list(range(7, 13)), rows
                for row in rows:
                    line = row["primary"]["line"]
                    if line < 12:
                        assert row["invalidation"] == row["primary"], row
                        assert (row["origin"]["line"], row["origin"]["col"]) == (line, 6), row
        for name, source in MALFORMED_INPUTS.items():
            path.write_text(source)
            # Recovery from a malformed call must preserve legacy errors and defined shadow output.
            reports = [run(binary, entry, False)[0] for binary in binaries]
            compare(*reports)
        names = (*RECOVERY_CASES, *CONTROL_FLOW_CASES)
        cases = {case.name: case for case in build_cases() if case.name in names}
        assert set(cases) == set(names)
        for name in names:
            case = cases[name]
            directory = Path(folder) / name
            for relative, source in (*case.extra_files, (case.src_rel, case.code)):
                path = directory / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source)
            reports = [run(binary, case.src_rel, case.expected == "pass", cwd=directory, flags=case.check_flags,
                           clear_qq_std=case.clear_qq_std)[0] for binary in binaries]
            try:
                compare(*reports)
                if name in CONTROL_FLOW_CASES:
                    actual = Counter(row["code"] for row in reports[0]["findings"])
                    assert actual == Counter(CONTROL_FLOW_CASES[name]), (actual, CONTROL_FLOW_CASES[name])
            except AssertionError as error:
                raise AssertionError(name, *error.args) from error


def measurements(binaries, args):
    if args.parallel:
        # The full Stage 0 check only reads the compiler sources. Overlap it
        # with the fixtures and selfhost check in CI, never a timing series.
        with ThreadPoolExecutor(max_workers=1) as pool:
            seed = pool.submit(run, binaries[0], args.entry)
            check_cases(binaries)
            host = run(binaries[1], args.entry)
            yield seed.result(), host
        return
    check_cases(binaries)
    for turn in range(args.warmups + args.rounds):
        pair = [None, None]
        for index in (range(2) if turn % 2 == 0 else reversed(range(2))):
            pair[index] = run(binaries[index], args.entry)
        yield pair


def main():
    entry = "selfhost/src/main.qq"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--entry", default=entry)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--warmups", type=int, default=0)
    parser.add_argument("--parallel", action="store_true", help="overlap checks for a single parity run")
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires Python assertions")
    if args.parallel and (args.rounds != 1 or args.warmups):
        parser.error("--parallel requires one round without warmups")
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if args.warmups < 0:
        parser.error("--warmups must be nonnegative")
    binaries = [args.stage0.resolve(), args.selfhost.resolve()]
    if os.path.samefile(*binaries):
        parser.error("need distinct Stage 0 and selfhost compilers")
    samples = [[], []]
    reference = None
    for turn, results in enumerate(measurements(binaries, args)):
        pair = [report for report, _ in results]
        compare(*pair)
        if turn >= args.warmups:
            for index, (report, elapsed) in enumerate(results):
                samples[index].append({"wall_ms": elapsed, "shadow_ms": report["elapsed_ms"]})
        if reference is not None:
            compare(reference, pair[0])
        reference = pair[0]
    if args.entry == entry and not reference["fns_solved"]:
        raise ValueError("no compiler functions solved")
    output = {"ok": True, "entry": args.entry, "cases": [*CASES, *CONTROL_FLOW_CASES],
              "rejected_inputs": [*MALFORMED_INPUTS, *RECOVERY_CASES], "warmups": args.warmups,
              **{key: reference[key] for key in ("fns_solved", "ops", "blocks", "iterations",
                                                 "fns_widened", "findings_count")}}
    if args.parallel:
        output["parallel"] = True
    for name, binary, rows in zip(("stage0", "selfhost"), binaries, samples):
        output[name] = {"binary": str(binary), "samples": rows,
                        **{key + "_median": statistics.median(row[key] for row in rows)
                           for key in ("wall_ms", "shadow_ms")}}
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
