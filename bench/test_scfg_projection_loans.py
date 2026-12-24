#!/usr/bin/env python3
"""Check retained pointer fields and explicit loans in both Safety CFG solvers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import ROOT, compare


def cases():
    for side in "ab":
        # A copied scalar pointer survives a pointee write. An explicit loan does not.
        for name, source in (("copy", "a"), ("borrow", "&*a")):
            for route, call in (("direct", "store"), ("branch", "if c: relay")):
                stale = name == "borrow" and side == "a"
                yield f"{route}_{name}_{side}", stale, f"""struct R: left,right *uint
store(p *R,a,b *uint): *p=R{{a,b}}
relay(p *R,a,b *uint): store(p,a,b)
f(p *R,a,b *uint,c bool) uint:
 {call}(p,{source},b)
 v=p.left
 *{side}=7
 *v
"""
        # A helper may return a pointer that lacks the direct address flag.
        yield f"rebound_{side}", side == "a", f"""struct R: left,right *uint
pass(p *R) *R: p
f(p *R,c bool,ext *uint) uint:
 a=1
 b=2
 r=R{{&a,ext}}
 if c: p=pass(&r)
 v=p.left
 {side}=7
 *v
"""
    # Matching the layout of a Buf does not make ptr a storage projection.
    for receiver in "bc":
        yield f"buffer_{receiver}", receiver == "b", f"""struct Buffer: ptr *byte, len,cap uint
Buffer.update(q *byte): ptr=q
f(b,c *Buffer,q *byte) byte:
 p=b.ptr
 {receiver}.update(q)
 *p
"""
    # A local owner can be the only source of the copied pointer's lifetime.
    for field in ("ptr", "data"):
        yield f"owner_{field}", True, f"""struct Owner: {field} *byte
Owner.close() uses alloc: trust {{ free({field}) }}
f() byte uses alloc:
 b=Owner{{trust {{ alloc(1) }}}}
 p=b.{field}
 b.close()
 *p
"""
    for field in ("left", "right"):
        # Copying the whole record preserves independent field paths.
        yield f"record_{field}", field == "left", f"""struct R: left []uint, right []uint
store(p,q *R): *p=*q
f(p,q *R) uint:
 store(p,q)
 v=p.left[..]
 q.{field}[0]=7
 v[0]
"""


def shadow(binary, path, stale):
    result = subprocess.run([binary, "check", "--json", "--safety-cfg-shadow", path],
                            cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                            timeout=30, text=True, capture_output=True)
    assert result.returncode in (0, 1), (binary, result.stderr)
    data = json.loads(result.stdout)
    assert data["ok"] == (result.returncode == 0)
    assert data["ok"] or (stale and {d["code"] for d in data["errors"]} == {"E130"}), data
    report = data["safety_cfg_shadow"]
    assert report["fns_solved"] and not report["fns_widened"], report
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    failures = total = 0
    with tempfile.TemporaryDirectory(prefix="scfg_loans_", dir=ROOT / "target") as directory:
        for name, stale, source in cases():
            total += 1
            path = Path(directory) / f"{name}.qq"
            path.write_text(source)
            try:
                reports = [shadow(binary, path.relative_to(ROOT), stale) for binary in binaries]
                compare(*reports)
                sites = [(f["code"], f["primary"]["line"], f["invalidation"]["line"])
                         for f in reports[0]["findings"]]
                line = len(source.splitlines())
                expected = [("E130", line, line - 1)] if stale else []
                assert sites == expected, (sites, expected)
            except AssertionError as error:
                print("FAIL", name, error)
                failures += 1
    print(f"Projection loans {total - failures}/{total} paired cases passed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
