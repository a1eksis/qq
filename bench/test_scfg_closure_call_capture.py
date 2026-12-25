#!/usr/bin/env python3
"""Check closure calls invalidate and close captured owners in both solvers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import compare

ROOT = Path(__file__).resolve().parents[1]


CASES = (
    ("mutate", [("E130", 9)], """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
f() uint:
 o=Owner{1}
 v=o.view()
 c=|| { o.mutate() }
 c()
 *v
"""),
    ("close", [("E123", 7), ("E130", 9)], """struct Owner: data uint[2]
Owner.view() *uint: &data[0]
Owner.close(): _=data[0]
f() uint:
 o=Owner{1}
 v=o.view()
 c=|| { o.close() }
 c()
 *v
"""),
    ("read", [], """struct Owner: n uint
Owner.view() *uint: &n
f() uint:
 o=Owner{1}
 v=o.view()
 c=|| { _=o.n }
 c()
 *v
"""),
    ("two_read_second", [], """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
f() uint:
 o=Owner{1}
 v=o.view()
 c1=|| { o.mutate() }
 c2=|| { _=o.n }
 c2()
 *v
"""),
    ("two_mutate_second", [("E130", 10)], """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
f() uint:
 o=Owner{1}
 v=o.view()
 c1=|| { _=o.n }
 c2=|| { o.mutate() }
 c2()
 *v
"""),
    ("captured_close_direct", [("E123", 5), ("E123", 7)], """struct Owner: n uint
Owner.close(): n=0
f() uint uses alloc:
 o=Owner{1}
 c=|| { o.close() }
 c()
 o.n
"""),
    ("zero_capture_isolation", [], """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
f() uint:
 o=Owner{1}
 v=o.view()
 c1=|| { o.mutate() }
 c2=|| { _=1 }
 _=c1
 c2()
 *v
"""),
    ("if_else_closure_merge", [("E130", 9)], """struct Owner: n uint
Owner.view() *uint: &n
Owner.mutate(): n+=1
f(flag bool) uint:
 o=Owner{1}
 v=o.view()
 c=if flag: || { o.mutate() } else: || { _=o.n }
 c()
 *v
"""),
)


def run(binary, source, path):
    path.write_text(source)
    proc = subprocess.run(
        [str(binary), "check", "--json", "--safety-cfg-shadow", str(path.relative_to(ROOT))],
        cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")), text=True,
        capture_output=True, timeout=30,
    )
    assert proc.returncode in (0, 1), (binary, proc.stderr)
    data = json.loads(proc.stdout)
    report = data.get("safety_cfg_shadow")
    assert report and report["ok"] and report["replay_ok"], (binary, data)
    assert not report["fns_widened"], (binary, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    total = 0
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as folder:
        for name, expected, source in CASES:
            path = Path(folder) / f"{name}.qq"
            reports = [run(binary, source, path) for binary in binaries]
            compare(*reports)
            sites = sorted((row["code"], row["primary"]["line"]) for row in reports[0]["findings"])
            assert sites == expected, (name, sites, expected)
            total += 1
    print(f"Closure call capture {total}/{len(CASES)} paired cases passed")


if __name__ == "__main__":
    main()
