#!/usr/bin/env python3
"""Check recursive C ABI safety for extern declarations in both compilers."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from seed_fixture import seed_copy

ROOT = Path(__file__).resolve().parents[1]
GOOD = (
    ("scalars", "extern \"c_scalars\" f(flag bool, n i32, x f64, p const *byte) uint\n"),
    ("callback", "extern \"c_callback\" f(cb fn(uint) uint) fn(uint) uint\n"),
    ("pod", "struct Point: x f64, y f64, tag byte[4]\nstruct Node: value uint, next *Node\nenum Kind: A, B\nextern \"c_pod\" f(p *Node, points []Point, k Kind) uint\n"),
    ("private_pod", "struct _Private: value uint\nextern \"c_private\" f(x _Private) uint\n"),
    ("link_chars", 'extern "foo_1.bar" f() i32 uses io\nextern "_foo$2" g() i32 uses io\n'),
    ("implicit_link", "extern implicit_sym() uint\n"),
)
BAD = (
    ("optional", "extern \"c_optional\" f(x ?uint) uint\n"),
    ("vector", "import std/vec\nextern \"c_vec\" f(x vec.Vec<uint>) uint\n"),
    ("closure", "extern \"c_closure\" f(x Fn(uint) uint) uint\n"),
    ("owned_fn", "extern \"c_owned_fn\" f(x OwnedFn(uint) uint) uint\n"),
    ("interface", "iface Read: get() uint\nextern \"c_iface\" f(x Read) uint\n"),
    ("payload_enum", "enum Message: Empty, Value(uint)\nextern \"c_message\" f(x Message) uint\n"),
    ("tuple", "extern \"c_tuple\" f(x (uint,uint)) uint\n"),
    ("generic_record", "struct Box<T>: value T\nextern \"c_box\" f(x Box<uint>) uint\n"),
    ("empty_record", "struct Empty:\nextern \"c_empty\" f(x Empty) uint\n"),
    ("close_record", "struct Resource: id uint\nResource.close() uses mem: id=0\nextern \"c_resource\" f(x Resource) uint\n"),
    ("top_array", "extern \"c_array\" f(x byte[4]) uint\n"),
    ("pointer_array", "extern \"c_ptr_array\" f(x *byte[4]) uint\n"),
    ("nested_vec", "import std/vec\nstruct Bag: items vec.Vec<uint>\nextern \"c_bag\" f(x *Bag) uint\n"),
    ("callback_optional", "extern \"c_bad_callback\" f(cb fn(?uint) uint) uint\n"),
    ("optional_return", "extern \"c_optional_return\" f() ?uint\n"),
    ("closure_return", "extern \"c_closure_return\" f() Fn(uint) uint\n"),
    ("owned_fn_return", "extern \"c_owned_fn_return\" f() OwnedFn(uint) uint\n"),
    ("multiple_unsafe_positions", "import std/vec\nextern \"c_multi\" f(a ?uint, b vec.Vec<uint>) ?uint\n"),
    ("empty_link_name", "extern \"\" f() uint\n"),
    ("numeric_prefix", 'extern "123abc" f() uint\n'),
    ("immediate_prefix", 'extern "$foo" f() uint\n'),
    ("local_label", 'extern ".Lfoo" f() uint\n'),
    ("bare_at", 'extern "@" f() uint\n'),
    ("version_suffix", 'extern "foo@GLIBC_2.2.5" f() uint\n'),
    ("internal_at", 'extern "foo_1.$@bar" f() uint\n'),
    ("asm_inject_link_name", "extern \"printf\\n.globl bad\\n#\" f() uint\n"),
    ("space_link_name", "extern \"bad name\" f() uint\n"),
    ("semicolon_link_name", "extern \"a;b\" f() uint\n"),
    ("quote_link_name", "extern \"a\\\"b\" f() uint\n"),
    ("nul_link_name", "extern \"a\\0b\" f() uint\n"),
    ("non_ascii_link_name", "extern \"caf\\xc3\\xa9\" f() uint\n"),
)
UNRESOLVED = (
    ("nested_record_error", "struct Broken: value MissingType\nextern \"c_broken\" f(x Broken) uint\n", ["E102"]),
    ("nested_callback_error", "extern \"c_broken_callback\" f(cb fn(MissingType) uint) uint\n", ["E102"]),
    ("generic_arg_error", "struct Box<T>: id uint\nextern f(a Box<MissingType>, b ?uint) Box<MissingType>\nextern good(k uint) *byte\nextern bad() (uint,uint)\n", ["E102", "E102", "E116", "E116"]),
)
# Exercise AArch64 homogeneous floating aggregates in by-value calls and callbacks.
ABI_ROUNDTRIP = """\
struct Packet: id i64, weight f64, salt i64
struct Triplet: a byte, b byte, c byte
struct NestedPacket: head byte, payload Triplet, count i64
struct Hfa3: x f64, y f64, z f64
struct Hfa4: x f64, y f64, z f64, w f64
extern "qqffi_packet" transform(p Packet) Packet uses io
extern "qqffi_callback_packet" callback_packet(cb fn(Packet) Packet, p Packet) Packet uses io
extern "qqffi_nested" transform_nested(p NestedPacket) NestedPacket uses io
extern "qqffi_callback_nested" callback_nested(cb fn(NestedPacket) NestedPacket, p NestedPacket) NestedPacket uses io
extern "qqffi_hfa3" transform_hfa(p Hfa3) Hfa3 uses io
extern "qqffi_callback_hfa3" callback_hfa(cb fn(Hfa3) Hfa3, p Hfa3) Hfa3 uses io
extern "qqffi_hfa4" transform_hfa4(p Hfa4) Hfa4 uses io
callback(p Packet) Packet: Packet{id=p.id+100, weight=p.weight*2, salt=p.salt-3}
nested_callback(p NestedPacket) NestedPacket: NestedPacket{head=p.head+1, payload=Triplet{a=p.payload.a+1, b=p.payload.b+2, c=p.payload.c+3}, count=p.count-4}
hfa_callback(p Hfa3) Hfa3: Hfa3{x=p.x*2, y=p.y-0.25, z=p.z+0.5}
main() i32 uses io mem:
 p = transform(Packet{id=4, weight=2.5, salt=8})
 if p.id != 13: return 1
 if p.weight != 4.5: return 2
 if p.salt != 19: return 3
 q = callback_packet(callback, Packet{id=5, weight=1.5, salt=7})
 if q.id != 106: return 4
 if q.weight != 4.0: return 5
 if q.salt != 6: return 6
 r = transform_nested(NestedPacket{head=3, payload=Triplet{a=5, b=7, c=11}, count=101})
 if r.head != 5: return 7
 if r.payload.a != 9: return 8
 if r.payload.b != 13: return 9
 if r.payload.c != 19: return 10
 if r.count != 114: return 11
 s = callback_nested(nested_callback, NestedPacket{head=4, payload=Triplet{a=10, b=20, c=30}, count=200})
 if s.head != 8: return 12
 if s.payload.a != 16: return 13
 if s.payload.b != 29: return 14
 if s.payload.c != 42: return 15
 if s.count != 207: return 16
 u = transform_hfa(Hfa3{x=2.0, y=3.5, z=-4.0})
 if u.x != 3.25 || u.y != 3.0 || u.z != -3.25: return 17
 v = callback_hfa(hfa_callback, Hfa3{x=1.5, y=2.25, z=-3.25})
 if v.x != 19.0: return 18
 if v.y != 18.0: return 19
 if v.z != 29.25: return 20
 w = transform_hfa4(Hfa4{x=1.0, y=-2.0, z=4.5, w=8.0})
 if w.x != 2.0 || w.y != 0.0 || w.z != 7.5 || w.w != 11.0: return 21
 0
"""
ABI_C = """\
#include <stddef.h>
#include <stdint.h>
struct Packet { int64_t id; double weight; int64_t salt; };
struct Triplet { uint8_t a; uint8_t b; uint8_t c; };
struct NestedPacket { uint8_t head; struct Triplet payload; int64_t count; };
struct Hfa3 { double x; double y; double z; };
struct Hfa4 { double x; double y; double z; double w; };
_Static_assert(sizeof(struct Triplet) == 3, "three-byte nested payload");
_Static_assert(offsetof(struct NestedPacket, payload) == 1, "nested payload offset");
_Static_assert(offsetof(struct NestedPacket, count) == 8, "aligned integer offset");
_Static_assert(sizeof(struct NestedPacket) == 16, "nested aggregate size");
_Static_assert(sizeof(struct Hfa3) == 24, "three-double homogeneous aggregate size");
_Static_assert(sizeof(struct Hfa4) == 32, "four-double homogeneous aggregate size");
struct Packet qqffi_packet(struct Packet p) {
 p.id += 9;
 p.weight += 2.0;
 p.salt += 11;
 return p;
}
struct Packet qqffi_callback_packet(struct Packet (*callback)(struct Packet), struct Packet p) {
 p.id += 1;
 p.weight += 0.5;
 p.salt += 2;
 return callback(p);
}
struct NestedPacket qqffi_nested(struct NestedPacket p) {
 p.head += 2;
 p.payload.a += 4;
 p.payload.b += 6;
 p.payload.c += 8;
 p.count += 13;
 return p;
}
struct NestedPacket qqffi_callback_nested(struct NestedPacket (*callback)(struct NestedPacket), struct NestedPacket p) {
 p.head += 3;
 p.payload.a += 5;
 p.payload.b += 7;
 p.payload.c += 9;
 p.count += 11;
 return callback(p);
}
struct Hfa3 qqffi_hfa3(struct Hfa3 p) {
 p.x += 1.25;
 p.y -= 0.5;
 p.z += 0.75;
 return p;
}
struct Hfa3 qqffi_callback_hfa3(struct Hfa3 (*callback)(struct Hfa3), struct Hfa3 p) {
 p.x += 8.0;
 p.y += 16.0;
 p.z += 32.0;
 return callback(p);
}
struct Hfa4 qqffi_hfa4(struct Hfa4 p) {
 p.x += 1.0;
 p.y += 2.0;
 p.z += 3.0;
 p.w += 3.0;
 return p;
}
"""


def run(exe: Path, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    return subprocess.run([str(exe), *args], cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)


def check(exe: Path, path: Path, ok: bool):
    result = run(exe, ["check", "--json", str(path)])
    report = json.loads(result.stdout)
    errors = report.get("errors", [])
    if result.returncode != (0 if ok else 1) or report.get("ok") is not ok or (ok and errors):
        raise SystemExit(f"{exe.name} {path.name} expected ok={ok}, got rc={result.returncode}: {report}")
    return errors


def check_symbols(output: Path) -> None:
    for cc in ("gcc", "clang"):
        if not shutil.which(cc):
            continue
        obj = output.with_suffix(f".{cc}.o")
        subprocess.run([cc, "-std=c11", "-O2", "-c", output, "-o", obj], check=True, timeout=30)
        if sys.platform == "linux":
            # Building an object also succeeds if the emitter drops the calls.
            symbols = subprocess.check_output(["nm", "-u", obj], text=True, timeout=30)
            refs = {line.split()[-1] for line in symbols.splitlines() if line.strip()}
            missing = {"foo_1.bar", "_foo$2"} - refs
            if missing:
                raise SystemExit(f"{obj.name} missing extern references: {sorted(missing)}")


def check_abi_roundtrip(exe: Path, stage: str, directory: Path) -> list[str]:
    source = directory / f"abi_roundtrip-{stage}.qq"
    source.write_text(ABI_ROUNDTRIP, encoding="utf-8")
    output = directory / f"abi_roundtrip-{stage}.c"
    built = run(exe, ["build", "-t", "c11", "-o", str(output), str(source)])
    if built.returncode != 0 or not output.exists():
        raise SystemExit(f"{exe.name} failed to emit C ABI round-trip: rc={built.returncode}\n{built.stdout}{built.stderr}")
    support = directory / f"abi_support-{stage}.c"
    support.write_text(ABI_C, encoding="utf-8")

    host_tools = [tool for tool in ("gcc", "clang") if shutil.which(tool)]
    targets = []
    for compiler in host_tools:
        binary = directory / f"abi_roundtrip-{stage}-{compiler}"
        subprocess.run([compiler, "-std=c11", "-O2", "-fno-lto", str(output), str(support), "-o", binary], check=True, timeout=60)
        result = subprocess.run([binary], capture_output=True, timeout=30)
        if result.returncode != 0:
            raise SystemExit(f"{exe.name} C ABI round-trip failed on {compiler}: rc={result.returncode}")
        targets.append(compiler)

    cross = shutil.which("aarch64-linux-gnu-gcc")
    runner = shutil.which("qemu-aarch64")
    if cross and runner:
        binary = directory / f"abi_roundtrip-{stage}-aarch64"
        subprocess.run([cross, "-std=c11", "-O2", "-fno-lto", "-static", str(output), str(support), "-o", binary], check=True, timeout=60)
        result = subprocess.run([runner, str(binary)], capture_output=True, timeout=30)
        if result.returncode != 0:
            raise SystemExit(f"{exe.name} C ABI round-trip failed on AArch64: rc={result.returncode}")
        targets.append("aarch64-linux")
    return targets


def check_c_header_std_typedefs(exe: Path, directory: Path) -> None:
    directory.mkdir()
    (directory / "uint8.qq").write_text("struct t: value int\n", encoding="utf-8")
    (directory / "INT64.qq").write_text("struct MAX: value int\n", encoding="utf-8")
    (directory / "dynamic.qq").write_text("struct cast: value int\n", encoding="utf-8")
    source = directory / "library.qq"
    source.write_text(
        "import uint8\nimport INT64\nimport dynamic\n"
        "struct max_align_t: value int\n"
        "struct int_least16_t: value int\n"
        "struct uint_fast32_t: value int\n"
        "struct rsize_t: value int\n"
        "struct uintmax_t: value int\n"
        "struct max_align_t_view: value int\n"
        "read_records(a: max_align_t, b: int_least16_t, c: uint_fast32_t, d: rsize_t, "
        "e: uintmax_t, f: uint8.t, g: INT64.MAX, h: dynamic.cast, i: max_align_t_view) int:\n"
        " a.value + 10*b.value + 100*c.value + 1000*d.value + 10000*e.value + 100000*f.value "
        "+ 1000000*g.value + 10000000*h.value + 100000000*i.value\n"
        "intmax_t() int: 7\n"
        "echo_record(box: max_align_t) -> max_align_t: box\n",
        encoding="utf-8",
    )
    library = directory / "librecords.a"
    built = run(exe, ["build", "-t", "staticlib", "--emit-header", "-o", str(library), str(source)])
    assert built.returncode == 0, (exe, built.stdout, built.stderr)
    header = library.with_suffix(".h").read_text(encoding="utf-8")
    signature = re.search(r"\bextern int64_t read_records\(([^)]+)\);", header)
    assert signature, header
    names = [param.split()[0] for param in signature[1].split(", ")]
    assert len(set(names)) == len(names) == 9 and names[-1] == "max_align_t_view", header
    assert " intmax_t(" not in header, header
    bindings = "\n".join(f"    {name} v{i} = {{ {i + 1} }};" for i, name in enumerate(names))
    arguments = ", ".join(f"v{i}" for i in range(len(names)))
    consumer = (
        '#include "librecords.h"\nint main(void) {\n'
        f"{bindings}\n"
        f"    return read_records({arguments}) != 987654321 || echo_record(v0).value != 1;\n"
        "}\n"
    )
    for compiler, std, suffix in (("gcc", "c11", ".c"), ("clang", "c11", ".c"), ("clang++", "c++11", ".cpp")):
        if not shutil.which(compiler):
            continue
        path = directory / ("consumer" + suffix)
        path.write_text(consumer, encoding="utf-8")
        binary = directory / ("consumer-" + compiler)
        subprocess.run([compiler, f"-std={std}", "-Wall", "-Wextra", "-Werror",
                        path, library, "-lm", "-o", binary], check=True, timeout=60)
        subprocess.run([binary], check=True, timeout=30)
    reserved = ("max_align_t", "int_least16_t", "uint_fast32_t", "rsize_t", "uintmax_t", "uint8_t",
                "INT64_MAX", "dynamic_cast")
    assert set(names).isdisjoint(reserved), header


def check_c_header_names(exe: Path, directory: Path) -> None:
    directory.mkdir()
    (directory / "shapes.qq").write_text("struct Point: x int\n", encoding="utf-8")
    source = directory / "names.qq"
    source.write_text(
        "import shapes\n"
        "struct Point: x int\n"
        "struct qqp_0: y int\n"
        "struct shapes_Point_3: x int\n"
        "measure(Point int, qqp_0 int, p Point, extra: qqp_0) int: Point + qqp_0 + p.x + extra.y\n"
        "make_point(Point int) Point: Point{x=Point}\n"
        "add_len(qq_slice_u8 int, data []byte) int: qq_slice_u8 + (data.len as int)\n"
        "shapes_Point() int: 7\n"
        "imported_x(p shapes.Point) int: p.x\n"
        "stable_x(p: shapes_Point_3) int: p.x\n",
        encoding="utf-8",
    )
    library = directory / "libnames.a"
    built = run(exe, ["build", "-t", "staticlib", "--emit-header", "-o", str(library), str(source)])
    assert built.returncode == 0, (exe, built.stdout, built.stderr)
    header = library.with_suffix(".h").read_text(encoding="utf-8")
    record = re.search(r"\bimported_x\((shapes_Point_\w+) p\);", header)
    assert record and record[1] != "shapes_Point_3", header
    consumer = """#include "libnames.h"
int main(void) {
    Point p = { 7 };
    qqp_0 extra = { 3 };
    IMPORTED_POINT imported = { 19 };
    shapes_Point_3 stable = { 23 };
    uint8_t data[] = { 1, 2 };
    qq_slice_u8 span = { data, 2 };
    return measure(5, 11, p, extra) != 26 || make_point(13).x != 13 || add_len(17, span) != 19 ||
           imported_x(imported) != 19 || stable_x(stable) != 23 || shapes_Point() != 7;
}
""".replace("IMPORTED_POINT", record[1])
    for compiler, std, suffix in (("gcc", "c11", ".c"), ("clang", "c11", ".c"), ("clang++", "c++11", ".cpp")):
        if not shutil.which(compiler):
            continue
        path = directory / ("consumer" + suffix)
        path.write_text(consumer, encoding="utf-8")
        binary = directory / ("consumer-" + compiler)
        subprocess.run([compiler, f"-std={std}", "-Wall", "-Wextra", "-Werror",
                        path, library, "-lm", "-o", binary], check=True, timeout=60)
        subprocess.run([binary], check=True, timeout=30)


def check_dll_def_name(exe: Path, directory: Path) -> list[str]:
    directory.mkdir()
    source = directory / "library.qq"
    source.write_text(
        "increment(value int) int: value + 1\n"
        "LIBRARY(value int) int: increment(value) + 1\n",
        encoding="utf-8",
    )
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    objdump = shutil.which("x86_64-w64-mingw32-objdump")
    readobj = shutil.which("llvm-readobj")
    import_tools = [
        (tool, flags)
        for tool, flags in (("x86_64-w64-mingw32-dlltool", ()), ("llvm-dlltool", ("-m", "i386:x86-64")))
        if shutil.which(tool)
    ]
    can_link = cc and (objdump or readobj) and import_tools
    inspect = [objdump, "-p"] if objdump else [readobj, "--coff-imports"]
    for stem, quote in (
        ("arithmetic_tools", False),
        ("arithmetic tools", True),
        ("arithmetic.2", True),
        ("arithmetic.LIBRARY", True),
    ):
        link = quote and can_link
        dll = stem + ".dll"
        output = directory / (dll if link else stem + ".c")
        built = run(exe, ["build", "-t", "dll", "--emit-header", "--emit-def", "-o", str(output), str(source)])
        assert built.returncode == 0 and output.is_file(), (exe, built.stdout, built.stderr)
        definition = output.with_suffix(".def").read_text(encoding="utf-8")
        library = f'"{dll}"' if quote else dll
        assert definition == f'LIBRARY {library}\nEXPORTS\n    increment\n    "LIBRARY"\n', definition
        if not link:
            continue
        consumer = output.with_suffix(".c")
        consumer.write_text(
            f'#include "{stem}.h"\nint main(void) {{ return increment(4) != 5 || LIBRARY(4) != 6; }}\n',
            encoding="utf-8",
        )
        import_line = ("DLL Name: " if objdump else "Name: ") + dll
        for tool, flags in import_tools:
            archive = directory / f"{stem}-{tool}.a"
            binary = directory / f"{stem}-{tool}.exe"
            subprocess.run([tool, *flags, "-d", output.with_suffix(".def"), "-l", archive], check=True, timeout=30)
            subprocess.run([cc, "-std=c11", consumer, archive, "-o", binary], check=True, timeout=30)
            imports = subprocess.check_output([*inspect, binary], text=True, timeout=30, env=dict(os.environ, LC_ALL="C"))
            assert import_line in [line.strip() for line in imports.splitlines()], imports
    return [tool for tool, _ in import_tools] if can_link else ["DEF"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--only", choices=("both", "stage0", "selfhost"), default="both")
    args = parser.parse_args()
    compilers = (("stage0", args.qqc.resolve()), ("selfhost", args.qq.resolve()))
    if args.only != "both":
        compilers = tuple(item for item in compilers if item[0] == args.only)
    with tempfile.TemporaryDirectory(prefix="qq-extern-ffi-") as temp:
        directory = Path(temp)
        paired_bad: dict[str, list[tuple[tuple[str, int, int, str], ...]]] = {}
        paired_unresolved: dict[str, list[tuple[tuple[str, int, int, str], ...]]] = {}
        abi_targets = []
        for stage, exe in compilers:
            for name, source in GOOD:
                path = directory / f"{name}.qq"
                # An unused declaration never reaches the assembler.
                entry = "main() i32 uses io mem: f()+g()" if name == "link_chars" else "main(): _=0"
                path.write_text(source + entry + "\n", encoding="utf-8")
                check(exe, path, True)
                output = directory / f"{name}-{stage}.c"
                built = run(exe, ["build", "-t", "c11", "-o", str(output), str(path)])
                if built.returncode != 0 or not output.exists():
                    raise SystemExit(f"{exe.name} failed to emit safe extern {name}: rc={built.returncode}\n{built.stdout}{built.stderr}")
                if name == "link_chars":
                    check_symbols(output)

            for name, source in BAD:
                path = directory / f"{name}.qq"
                path.write_text(source + "main(): _=0\n", encoding="utf-8")
                errors = check(exe, path, False)
                codes = [e["code"] for e in errors]
                expected = 3 if name == "multiple_unsafe_positions" else 1
                if codes != ["E116"] * expected:
                    raise SystemExit(f"{exe.name} {name} expected {expected} E116 diagnostics, got {codes}")
                paired_bad.setdefault(name, []).append(tuple(
                    (e["code"], e["line"], e["col"], e["msg"]) for e in errors
                ))
                output = directory / f"{name}-{stage}.c"
                built = run(exe, ["build", "-t", "c11", "-o", str(output), str(path)])
                if built.returncode != 1 or output.exists() or "E116" not in built.stdout + built.stderr:
                    raise SystemExit(f"{exe.name} emitted C for unsafe extern {name}: rc={built.returncode}")
            for name, source, want in UNRESOLVED:
                path = directory / f"{name}.qq"
                path.write_text(source + "main(): _=0\n", encoding="utf-8")
                errors = check(exe, path, False)
                codes = [e["code"] for e in errors]
                if codes != want:
                    raise SystemExit(f"{exe.name} {name} expected {want}, got {codes}")
                paired_unresolved.setdefault(name, []).append(tuple(
                    (e["code"], e["line"], e["col"], e["msg"]) for e in errors
                ))
            abi_targets.extend(f"{stage}/{target}" for target in check_abi_roundtrip(exe, stage, directory))
        if len(compilers) == 2:
            for name, results in paired_bad.items():
                if results[0] != results[1]:
                    raise SystemExit(f"Stage0 and Selfhost diagnostics differ for {name}: {results}")
            for name, results in paired_unresolved.items():
                if results[0] != results[1]:
                    raise SystemExit(f"Stage0 and Selfhost diagnostics differ for {name}: {results}")

        if os.name != "nt" and args.only != "stage0":
            paths = [("selfhost", args.qq.resolve())]
            if args.only == "both":
                forwarding = seed_copy(directory / "forwarding", args.qqc.resolve(), forward_to=args.qq.resolve())
                paths.append(("stage0-dispatch", forwarding))
            for route, compiler in paths:
                check_c_header_names(compiler, directory / f"header-{route}")
                check_c_header_std_typedefs(compiler, directory / f"typedef-{route}")
                tools = check_dll_def_name(compiler, directory / f"dll-{route}")
                print(f"PASS {route} DLL basename with {', '.join(tools)}")

        runtime = ", ".join(abi_targets) if abi_targets else "no C ABI runtime toolchain"
        print(f"PASS extern FFI checks across {', '.join(name for name, _ in compilers)}, {len(GOOD)} safe, {len(BAD)} rejected, {len(UNRESOLVED)} no-cascade, ABI runtime {runtime}")


if __name__ == "__main__":
    main()
