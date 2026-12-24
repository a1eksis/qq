"""Check Stage 0 executable layout with test-only storage, startup code and interface dispatch."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DYNAMIC = """mut slots uint[4]
main() uint uses state io:
 idx=clock_ns()%4
 slots[idx]=12
 slots[0]+slots[1]+slots[2]+slots[3]
"""
TEST = """mut extra byte[80]
test "uses separate storage":
 extra[79]=42
 assert(extra[79]==42)
"""
DISPATCH = """mut head byte
mut base uint=triple(6)
mut tail byte
triple(x uint) uint: x*3
iface Calc:
 answer() uint
 add(v uint) uint
struct X: value uint
X.answer() uint: value
X.add(v uint) uint: value+v
apply(x Calc, v uint) uint: x.answer()+x.add(v)
main() uint uses state:
 head=4
 tail=3
 x=X{base}
 apply(&x, head as uint+tail as uint)
"""


def check(tool, work):
    source, output = work / "main.qq", work / "out.c"

    def invoke(*args, status=0):
        p = subprocess.run([tool, *args, source], cwd=work, capture_output=True, timeout=30,
                           env=dict(os.environ, QQ_STD=str(ROOT / "std"), TMPDIR=str(work)))
        assert p.returncode == status and not p.stderr, (args, p)
        return p.stdout

    for plain, extra, result in [
        (DYNAMIC, DYNAMIC + TEST, 12),
        (DISPATCH, DISPATCH.replace("mut base", "mut unused byte[89]\nmut base"), 43),
    ]:
        texts = []
        for code in (plain, extra):
            source.write_text(code, encoding="utf-8")
            invoke("build", "--release", "-t", "c11", "-o", output)
            texts.append(output.read_bytes())
        assert texts[0] == texts[1], "unused storage changed production C"
        for target in ("interp", "native"):
            invoke("run", "-t", target, status=result)
        if plain == DYNAMIC:
            assert b"1 passed" in invoke("test", "-t", "interp")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    with tempfile.TemporaryDirectory(prefix="qq-globals-") as tmp:
        check(parser.parse_args().qqc.resolve(), Path(tmp))
    print("Stage 0 executable storage and startup checks passed")
