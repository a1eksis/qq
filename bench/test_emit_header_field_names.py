#!/usr/bin/env python3
"""Check C field names and module prefixes when source names collide."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from seed_fixture import seed_copy

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """\
import user/str as first
import user/std_str as second
import user/std_str_4 as occupied
import std/str as text
import user/std_str_5 as later
import more/user/std_str_5 as last
sdk_size(x const *text.Buf) uint: x.n
later_size(x const *later.Buf) uint: x.n
last_size(x const *last.Buf) uint: x.n
struct MacroFields: UINT64_MAX byte, value uint, UINT8_C uint
roundtrip(input MacroFields) MacroFields: input
"""


def check(qq: Path, source: Path, out: Path, root: Path, cc: str) -> None:
    env = dict(os.environ, QQ_STD=str(root / "sdk"))
    result = subprocess.run(
        [str(qq), "build", "-t", "staticlib", "--emit-header", "-o", str(out), str(source)],
        cwd=root, env=env, text=True, capture_output=True, timeout=60,
    )
    if result.returncode != 0:
        raise SystemExit(f"{qq.name} staticlib failed: {result.stdout}{result.stderr}")
    header = out.with_suffix(".h")
    if not header.exists():
        raise SystemExit(f"{qq.name} did not emit {header.name}")
    contents = header.read_text(encoding="utf-8")
    for field in ("UINT64_MAX", "UINT8_C"):
        if f"/* qq field {field} */" not in contents:
            raise SystemExit(f"{qq.name} header omitted source field {field}:\n{contents}")
    consumer = root / f"consume_{qq.name}.c"
    consumer.write_text(
        f'#include "{header.name}"\n'
        "int main(void) {\n"
        "    std_str_5_Buf a = {.n = 3};\n"
        "    user_std_str_5_Buf b = {.n = 7};\n"
        "    user_std_str_5_6_Buf c = {.n = 11};\n"
        "    if (sdk_size(&a) != 3 || later_size(&b) != 7 || last_size(&c) != 11) return 2;\n"
        "    MacroFields input = {.qqf_0 = 3, .value = 7, .qqf_2 = 11};\n"
        "    MacroFields output = roundtrip(input);\n"
        "    return output.qqf_0 == 3 && output.value == 7 && output.qqf_2 == 11 ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    executable = root / f"run_{qq.name}"
    linked = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Werror", str(consumer), str(out), "-lm", "-o", str(executable)],
        cwd=root, text=True, capture_output=True, timeout=30,
    )
    if linked.returncode != 0:
        raise SystemExit(f"{cc} rejected {qq.name} header and static library: {linked.stderr}")
    result = subprocess.run([str(executable)], cwd=root, capture_output=True, timeout=30)
    if result.returncode != 0:
        raise SystemExit(f"{cc} staticlib field round-trip returned {result.returncode}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", action="append", default=[])
    args = parser.parse_args()
    compilers = args.cc or [tool for tool in ("gcc", "clang") if shutil.which(tool)]
    if not compilers:
        raise SystemExit("no C compiler found")
    with tempfile.TemporaryDirectory(prefix="qq-header-fields-") as folder:
        root = Path(folder)
        # The SDK loads fourth, after its first numbered prefix is taken.
        # Two later modules then request the SDK's chosen prefix.
        for mod in ("user/str", "user/std_str", "user/std_str_4", "sdk/str", "user/std_str_5", "more/user/std_str_5"):
            file = root / f"{mod}.qq"
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("struct Buf: n uint\n", encoding="utf-8")
        source = root / "header_fields.qq"
        source.write_text(SOURCE, encoding="utf-8")
        qq = args.qq.resolve()
        paired_qqc = seed_copy(root, args.qqc.resolve(), forward_to=qq)
        for tool in compilers:
            for executable in (qq, paired_qqc):
                out = root / f"{executable.name}_{tool}.a"
                check(executable, source, out, root, tool)
            print("PASS", tool, "Selfhost and paired Stage 0 generated C header fields")


if __name__ == "__main__":
    main()
