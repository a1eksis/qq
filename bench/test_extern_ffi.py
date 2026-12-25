#!/usr/bin/env python3
"""Check recursive C ABI safety for extern declarations in both compilers."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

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
        if len(compilers) == 2:
            for name, results in paired_bad.items():
                if results[0] != results[1]:
                    raise SystemExit(f"Stage0 and Selfhost diagnostics differ for {name}: {results}")
            for name, results in paired_unresolved.items():
                if results[0] != results[1]:
                    raise SystemExit(f"Stage0 and Selfhost diagnostics differ for {name}: {results}")

        print(f"PASS extern FFI checks across {', '.join(name for name, _ in compilers)}, {len(GOOD)} safe, {len(BAD)} rejected, {len(UNRESOLVED)} no-cascade")


if __name__ == "__main__":
    main()
