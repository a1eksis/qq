#!/usr/bin/env python3
"""Check receiver and enclosing capture identity at closure creation."""
import argparse
from pathlib import Path
import tempfile

from safety_cfg_parity import ROOT, compare, run


def cases():
    # The member is reached through the implicit receiver, even without other captures.
    for target in ("self.data", "other"):
        yield "receiver", f'''import std/str
struct Box: data str.Buf
Box.f() uint uses alloc:
 other=str.buf_new()
 cb=|| self.data.len
 {target}.push("!")
 cb()
''', target != "other"
    # The enclosing closure first captures a different variable. The inner slot
    # number cannot identify the borrowed variable in the enclosing frame.
    for target in ("b", "a"):
        yield "nested", f'''import std/str
f() uint uses alloc:
 a=str.buf_new()
 b=str.buf_new()
 outer=|| {{
  _=a.len
  cb=|| b.len
  {target}.push("!")
  cb()
 }}
 outer()
''', target != "a"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    binaries = (args.stage0.resolve(), args.selfhost.resolve())
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_captures_", dir=ROOT / "target") as tmp:
        for name, source, stale in cases():
            (Path(tmp) / "main.qq").write_text(source)
            pair = [run(binary, "main.qq", not stale, cwd=tmp)[0] for binary in binaries]
            compare(*pair)
            actual = [(d["code"], d["origin"]["line"], d["invalidation"]["line"], d["primary"]["line"])
                      for d in pair[0]["findings"]]
            start = next(i for i, line in enumerate(source.splitlines(), 1) if "cb=||" in line)
            expected = [("E130", start, start + 1, start + 2)] if stale else []
            assert actual == expected, (name, stale, actual, expected)


if __name__ == "__main__":
    main()
