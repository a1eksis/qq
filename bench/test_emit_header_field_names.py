#!/usr/bin/env python3
"""Check C and C++ headers when source field and type names collide."""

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
struct Item: value int
struct Pair:
 Item Item
 rest Item[2]
struct Ref:
 Item const *Item
 other const *Item
struct Text:
 qq_str str
 other str
struct ByteView:
 qq_slice_u8 bytes
 qq_bytes bytes
struct ptr: value int
slice_value(s const []ptr) int: s[0].value
make_pair(a, b, c int) Pair: Pair{Item=Item{value=a}, rest=[Item{value=b}, Item{value=c}]}
pair_values(a Pair) int: a.Item.value + 10*a.rest[0].value + 100*a.rest[1].value
ref_values(a const *Ref) int uses mem: a.Item.value + 10*a.other.value
text_values(a Text) int: a.qq_str.len as int + 10*a.other.len as int
byte_values(a ByteView) int: a.qq_slice_u8.len as int + 10*a.qq_bytes.len as int
"""

LEGACY_TYPES = """\
#ifndef QQ_STR_DEFINED
#define QQ_STR_DEFINED
typedef struct {
    const uint8_t *ptr;
    uint64_t len;
} qq_str;
#endif

#ifndef QQ_SLICE_u8_DEFINED
#define QQ_SLICE_u8_DEFINED
typedef struct {
    uint8_t *ptr;
    uint64_t len;
} qq_slice_u8;
typedef qq_slice_u8 qq_bytes;
#endif
"""

CONSUMER = """\
#ifdef QQ_ABI_TYPE
#error ABI type helper leaked into the consumer
#endif
int main(void) {
    std_str_5_Buf a = {3};
    user_std_str_5_Buf b = {7};
    user_std_str_5_6_Buf c = {11};
    if (sdk_size(&a) != 3 || later_size(&b) != 7 || last_size(&c) != 11) return 1;
    MacroFields input = {3, 7, 11};
    MacroFields output = roundtrip(input);
    if (output.qqf_0 != 3 || output.value != 7 || output.qqf_2 != 11) return 2;
    Pair pair = make_pair(3, 7, 11);
    if (pair.Item.value != 3 || pair.rest[1].value != 11 || pair_values(pair) != 1173) return 3;
    Ref ref = {&pair.Item, &pair.rest[0]};
    if (ref.Item->value != 3 || ref_values(&ref) != 73) return 4;
    uint8_t data[3] = {'a', 'b', 'c'};
    Text text = {{data, 3}, {data, 2}};
    ByteView view = {{data, 3}, {data, 2}};
    if (text.qq_str.len != 3 || text_values(text) != 23) return 5;
    if (view.qq_slice_u8.len != 3 || view.qq_bytes.len != 2 || byte_values(view) != 23) return 6;
    ptr element = {29};
    qq_cslice_ptr slice = {&element, 1};
    return slice.ptr->value != 29 || slice_value(slice) != 29;
}
"""


def check(qq: Path, source: Path, out: Path, root: Path, compilers: list[tuple[str, str]]) -> None:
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
    for compiler, standard in compilers:
        cpp = standard == "c++11"
        consumer = out.with_suffix(".cpp" if cpp else ".c")
        executable = out.with_suffix(".test")
        includes = [("file scope", f'#include "{header.name}"\n')]
        if cpp:
            (root / "previous_types.h").write_text(LEGACY_TYPES, encoding="utf-8")
            includes.append((
                "within a namespace",
                '#include <stddef.h>\n#include <stdint.h>\nnamespace bindings {\n'
                f'#include "previous_types.h"\n#include "{header.name}"\n'
                '}\nusing namespace bindings;\n',
            ))
        for scope, preamble in includes:
            consumer.write_text(preamble + CONSUMER, encoding="utf-8")
            linked = subprocess.run(
                [compiler, f"-std={standard}", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
                 str(consumer), str(out), "-lm", "-o", str(executable)],
                cwd=root, text=True, capture_output=True, timeout=30,
            )
            if linked.returncode != 0:
                raise SystemExit(f"{compiler} rejected {qq.name} header {scope}: {linked.stderr}")
            result = subprocess.run([str(executable)], cwd=root, capture_output=True, timeout=30)
            if result.returncode != 0:
                raise SystemExit(f"{compiler} field round-trip {scope} returned {result.returncode}")
            print("PASS", qq.name, compiler, standard, "generated header fields", scope)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", action="append", default=[])
    parser.add_argument("--cxx", action="append", default=[])
    args = parser.parse_args()
    cc = args.cc or [tool for tool in ("gcc", "clang") if shutil.which(tool)]
    cxx = args.cxx or [tool for tool in ("g++", "clang++") if shutil.which(tool)]
    if not cc:
        raise SystemExit("no C compiler found")
    compilers = [(tool, "c11") for tool in cc] + [(tool, "c++11") for tool in cxx]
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
        for route, executable in (("selfhost", qq), ("stage0_dispatch", paired_qqc)):
            check(executable, source, root / f"{route}.a", root, compilers)


if __name__ == "__main__":
    main()
