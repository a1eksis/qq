#!/usr/bin/env python3
"""Check that generated headers share identical records and reject conflicting ones."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHARED_CALLS = """\
int main(void) {
    readings_Reading reading = {7};
    return sizeof(reading) != sizeof(int64_t)
        || read_first(reading) != 18 || read_second(reading) != 21;
}
"""
CONFLICT_CONTROL = """\
int main(void) {
    readings_Reading reading = {3.25};
    return sizeof(reading) != sizeof(int64_t) || read_conflict(reading) != 3.25;
}
"""


def compilers(names: tuple[str, ...]) -> list[str]:
    found = {}
    for name in names:
        if path := shutil.which(name):
            found.setdefault(Path(path).resolve(), path)
    return list(found.values())


def run(args, cwd: Path, settings: dict[str, str], *, reject: bool = False) -> None:
    result = subprocess.run(args, cwd=cwd, env=settings, text=True, capture_output=True, timeout=45)
    ok = result.returncode == 0
    if reject:
        ok = result.returncode > 0 and "redefinition" in result.stderr and "readings_Reading" in result.stderr
    if not ok:
        expected = "a compile error" if reject else "success"
        raise SystemExit(
            f"Expected {expected} from {subprocess.list2cmdline(map(os.fspath, args))}\n"
            f"Exit {result.returncode}\n{result.stdout}{result.stderr}"
        )


def build_library(qq: Path, root: Path, settings: dict[str, str], name: str, field: str, api: str) -> Path:
    directory = root / name
    directory.mkdir()
    (directory / "readings.qq").write_text(f"struct Reading: value {field}\n", encoding="utf-8")
    (directory / "api.qq").write_text(f"import readings\n{api}\n", encoding="utf-8")
    archive = directory / f"lib{name}.a"
    run([qq, "build", "-t", "staticlib", "--emit-header", "-o", archive, "api.qq"], directory, settings)
    return archive


def consumers(root: Path, settings: dict[str, str], archives: list[Path], tool: str, standard: str) -> None:
    first, second, conflict = archives
    suffix = ".cpp" if standard == "c++11" else ".c"
    flags = [tool, f"-std={standard}", "-pedantic-errors", "-Wall", "-Wextra", "-Werror"]

    def check(name, libraries, body="", reject=False):
        source = root / (name + suffix)
        headers = "".join(f'#include "{lib.with_suffix(".h").relative_to(root).as_posix()}"\n' for lib in libraries)
        source.write_text(headers + body, encoding="utf-8")
        if reject:
            run([*flags, "-fsyntax-only", source], root, settings, reject=True)
        else:
            binary = root / (name + ".exe")
            run([*flags, source, *libraries, "-o", binary], root, settings)
            run([binary], root, settings)

    # The conflicting header is valid and carries its own same-sized ABI.
    check("conflict_only", (conflict,), CONFLICT_CONTROL)
    check("conflict_after", (first, conflict), reject=True)
    check("conflict_before", (conflict, first), reject=True)
    check("first_then_second", (first, second), SHARED_CALLS)
    check("second_then_first", (second, first), SHARED_CALLS)
    print(f"PASS {tool} {standard} shared record composition and conflict checks")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / ("qq.exe" if os.name == "nt" else "qq"))
    parser.add_argument("--require-compilers", action="store_true",
                        help="require Clang and a C++ compiler")
    args = parser.parse_args()
    cc = compilers(("clang", "gcc", "cc"))
    cxx = compilers(("clang++", "g++", "c++"))
    if not shutil.which("clang"):
        if args.require_compilers:
            parser.error("Clang is required to build the libraries")
        print("SKIP generated header composition requires Clang to build the libraries")
        return
    if not cxx:
        if args.require_compilers:
            parser.error("a C++ compiler is required for the C++11 consumer")
        print("SKIP C++11 consumer because no C++ compiler is available")
    settings = dict(os.environ)
    settings.setdefault("QQ_STD", str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-header-composition-") as temp:
        root = Path(temp).resolve()
        settings.update(LC_ALL="C", QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                        QQ_CACHE_DIR=str(root / "checks"))
        qq = args.qq.resolve(strict=True)
        archives = [
            build_library(qq, root, settings, "first", "int", "read_first(x readings.Reading) int: x.value + 11"),
            build_library(qq, root, settings, "second", "int", "read_second(x readings.Reading) int: x.value * 3"),
            build_library(qq, root, settings, "conflict", "f64", "read_conflict(x readings.Reading) f64: x.value"),
        ]
        for standard, readers in (("c11", cc), ("c++11", cxx)):
            for tool in readers:
                consumers(root, settings, archives, tool, standard)


if __name__ == "__main__":
    main()
