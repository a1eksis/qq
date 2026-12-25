#!/usr/bin/env python3
"""Verify temporary receiver cleanup diagnostics across both SCFG implementations."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile

from cases import build_cases
from safety_cfg_cutover import check_report
from safety_cfg_parity import compare

ROOT = Path(__file__).resolve().parents[1]
MESSAGE = "bind the temporary receiver before calling a mutating method"
OWNER = "struct Own: n uint\nOwn.close(): _=0\n"
CASES = {
    "temporary_owned": (OWNER + "Own.next() Own { n=0; Own{} }\nf() Own: Own{}.next()\n", True),
    "bound_owned": (OWNER + "Own.next() Own { n=0; Own{} }\nf() Own { x=Own{}; x.next() }\n", False),
    "borrowed_owned": (OWNER + "Own.next() Own { n=0; Own{} }\nf(x *Own) Own: x.next()\n", False),
    "identity_owned": (OWNER + "Own.next() Own { n=0; Own{} }\nf() Own: (Own{} as Own).next()\n", True),
    "identity_branch": (OWNER + "Own.next() Own { n=0; Own{} }\n"
                        "f(b bool) Own: ((if b: Own{} else: Own{}) as Own).next()\n", True),
    "identity_try": (OWNER + "Own.next() Own { n=0; Own{} }\nmake() Own!x: Own{}\n"
                     "f() Own!x: (make()? as Own).next()\n", True),
    "identity_named": (OWNER + "Own.next() Own { n=0; Own{} }\nf() Own { x=Own{}; (x as Own).next() }\n", False),
    "identity_scalar": (OWNER + "Own.bump() uint { n++; n }\nf() uint: (Own{} as Own).bump()\n", False),
    "temporary_scalar": (OWNER + "Own.bump() uint { n++; n }\nf() uint: Own{}.bump()\n", False),
    "temporary_void": (OWNER + "Own.touch(): n=1\nf(): Own{}.touch()\n", False),
    "readonly_scalar": (OWNER + "Own.get() uint: n\nf() uint: Own{}.get()\n", False),
    "readonly_owned": (OWNER + "Own.fresh() Own: Own{}\nf() Own: Own{}.fresh()\n", False),
    "generic_owned": (OWNER + "Own.next<T>() Own { n=0; Own{} }\nf() Own: Own{}.next<uint>()\n", True),
    "temporary_close": (OWNER + "Own.end(): close()\nf(): Own{}.end()\n", True),
    "alias_close": (OWNER + "Own.end() { p=self; p.close() }\nf(): Own{}.end()\n", True),
    "bound_close": (OWNER + "Own.end(): close()\nf() { x=Own{}; x.end() }\n", False),
    "trusted": (OWNER + "Own.next() Own { n=0; Own{} }\nf() Own uses mem: trust { Own{}.next() }\n", False),
    "retained_store": (OWNER + "struct Target: p ?*uint\nOwn.send(dst *Target,p *uint): dst.p=p\n"
                       "f() { x uint=1; dst=Target{}; Own{}.send(&dst,&x) }\n", True),
    "temporary_buf_take": ('import std/str\nf() str.Buf uses alloc: str.buf_from("x").take()\n', True),
    "temporary_vec_take": ('import std/vec\nf() vec.Vec<uint> uses alloc: vec.from([1]).take()\n', True),
    "bound_buf_take": ('import std/str\nf() str.Buf uses alloc { b=str.buf_from("x"); b.take() }\n', False),
    "bound_vec_take": ('import std/vec\nf() vec.Vec<uint> uses alloc { v=vec.from([1]); v.take() }\n', False),
}
MATRIX_TERMS = ("temp_branch", "temp_recv", "receiver_format", "pending_receiver",
                "projected_owner", "projected_temp")


def check(binary, source, flags, environment, cutover=False):
    mode = "--safety-cfg-cutover" if cutover else "--safety-cfg-shadow"
    process = subprocess.run([str(binary), "check", "--json", mode, *flags,
                              str(source.relative_to(ROOT))], cwd=ROOT, env=environment,
                             capture_output=True, text=True, timeout=120)
    if process.returncode not in (0, 1):
        raise AssertionError((binary, process.returncode, process.stdout, process.stderr))
    data = json.loads(process.stdout)
    if cutover:
        check_report(data, process.returncode, require_solver_work=True)
        if not data["safety_cfg_cutover"]["frontend_ok"]:
            raise AssertionError(data)
    elif "safety_cfg_shadow" not in data:
        raise AssertionError(data)
    return data


def policy_sites(data, shadow=False, source=None):
    rows = data["safety_cfg_shadow"]["findings"] if shadow else data.get("errors", [])
    return Counter((row["primary"]["line"], row["primary"]["col"]) if shadow
                   else (row["line"], row["col"])
                   for row in rows if row["code"] == "E123" and row["msg"] == MESSAGE
                   and (source is None or Path(row["file"]).name == source.name))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args(argv)
    binaries = [(name, path.resolve()) for name, path in
                (("stage0", args.stage0), ("selfhost", args.selfhost))]
    for _, binary in binaries:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"compiler is not executable {binary}")
    if os.path.samefile(*(path for _, path in binaries)):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    environment = dict(os.environ, QQ_STD=str(ROOT / "std"))
    selected = [(name, source, (), reject) for name, (source, reject) in CASES.items()]
    selected.extend((case.name, case.code, case.check_flags, None) for case in build_cases()
                    if any(term in case.name for term in MATRIX_TERMS))
    rows = []
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_temp_receiver_", dir=target) as temporary:
        for name, content, flags, rejects in selected:
            source = Path(temporary) / (name + ".qq")
            source.write_text(content)
            results = {}
            cutover = {}
            issues = []
            for label, binary in binaries:
                try:
                    data = check(binary, source, flags, environment)
                    results[label] = data
                    expected, actual = policy_sites(data), policy_sites(data, True)
                    if actual != expected:
                        issues.append([label, "diagnostics", str(expected), str(actual)])
                    if rejects is not None:
                        if bool(expected) != rejects:
                            issues.append([label, "ordinary policy", bool(expected), rejects])
                        if not rejects and (not data["ok"] or data["safety_cfg_shadow"]["findings_count"]):
                            issues.append([label, "accepted control"])
                    # A lifetime in cutover mode cannot authorize a mutating receiver on its own.
                    if expected or name.startswith(("bound_", "borrowed_")):
                        cutover[label] = check(binary, source, flags, environment, cutover=True)
                        sites = policy_sites(cutover[label], source=source)
                        if sites != expected:
                            issues.append([label, "cutover diagnostics", str(expected), str(sites)])
                except (AssertionError, KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
                    issues.append([label, str(error)])
            if rejects is not None and len(results) == 2:
                try:
                    compare(*(data["safety_cfg_shadow"] for data in results.values()))
                    if any(data["safety_cfg_shadow"]["fns_widened"] for data in results.values()):
                        raise AssertionError("widened function")
                except AssertionError as error:
                    issues.append(["paired shadow", str(error)])
            rows.append(dict(case=name, ok=not issues, issues=issues, results=results, cutover=cutover))
            if issues:
                print(f"FAIL {name} {issues}")
    report = dict(ok=all(row["ok"] for row in rows), cases=len(rows), results=rows)
    if args.json_output:
        args.json_output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Temporary receiver checks {sum(row['ok'] for row in rows)}/{len(rows)} paired cases passed")
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
