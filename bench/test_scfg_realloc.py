#!/usr/bin/env python3
"""Check storage replacement and the lifetime of the previous allocation."""
import argparse
from pathlib import Path
import tempfile

if __package__:
    from .safety_cfg_cutover import Case, Entry, ROOT, run_entry
else:
    from safety_cfg_cutover import Case, Entry, ROOT, run_entry


def cases():
    # Isolate the checked storage types from unrelated diagnostics in the full SDK.
    header = """struct Buf: ptr *byte, len,cap uint
Buf.touch() uint uses alloc { ptr=trust { alloc(9) }; 9 }
Buf.grow(n uint) uses alloc:
 ptr=trust { realloc(ptr,SIZE) }
"""
    buf = header.replace("SIZE", "n")
    vec = """struct Vec<T>: ptr *T, len,cap uint
Vec<T>.grow(n uint) uses alloc:
 ptr=trust { realloc(ptr as *byte,n*T.size) as *T }
"""

    def fixture(name, module, code, signature, diagnostic="", site="", sdk=True):
        path = ("std/" if sdk else "") + module
        expected = "err:" + diagnostic if diagnostic else "pass"
        return Case(name, "storage", "check", expected, f"import {path}\n{signature}\n",
                    extra_files=((path + ".qq", code),), must_contain=(site,) if site else ())

    grow = "f(b *str.Buf) uses alloc: b.grow(2)"
    yield fixture("buf", "str", buf, grow)
    yield fixture("vec", "vec", vec, "f(a *vec.Vec<uint>) uses alloc: a.grow(2)")
    yield fixture("lookalike", "str", buf, grow, "E132", "str.qq:4:2:", sdk=False)
    # A nested size computation may replace the slot before the outer assignment.
    for name, size in (("binary", "n+touch()"), ("loop", "trust { for i..touch(): _=i\n n }"),
                       ("deep", "touch()" + "+1" * 17)):
        yield fixture(name, "str", header.replace("SIZE", size), grow, "E132", "str.qq:4:2:")
    yield fixture("return", "str", buf, "f(a *str.Buf) str uses mem: trust { a.ptr[..a.len] as str }")
    for side in "ab":
        for name, take, read in (("alias", "r=&a; v=r.ptr", "*v as uint"),
                                 ("slice", "v=trust { a.ptr[..1] as str }", "v.len")):
            source = f"""f(a,b str.Buf,q *byte) uint uses alloc mem:
 a.ptr=q
 {take}
 {side}.grow(2)
 {read}"""
            stale = side == "a"
            site = "main.qq:6:3:" if name == "alias" else "main.qq:6:2:"
            yield fixture(name + "_" + side, "str", buf, source,
                          "E130" if stale else "", site if stale else "")

    # Saving a handle to the allocation is different from borrowing its pointer slot.
    for name, take, reset, read, stale in (
        ("detached", "p", "trust { p=0 as *Item }", "saved.n", False),
        ("explicit", "self.p", "trust { self.p=0 as *Item }", "saved.n", False),
        ("slot", "&p", "trust { p=0 as *Item }", "(*saved).n", True),
        ("replaced", "p", "p=next", "saved.n", True),
        ("later_write", "p", "trust { p=0 as *Item }\n p=next", "saved.n", True),
    ):
        code = f"""struct Item: n uint
struct Owner: p *Item, len uint
Owner.take(next *Item) uint:
 saved={take}
 size=len
 {reset}
 {read}+size
"""
        yield Case(name, "storage", "check", "err:E130" if stale else "pass", code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = {"stage0": args.stage0.resolve(), "selfhost": args.selfhost.resolve()}
    if binaries["stage0"].samefile(binaries["selfhost"]):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    total = passed = 0
    with tempfile.TemporaryDirectory(prefix="scfg_realloc_", dir=ROOT / "target") as folder:
        for case in cases():
            total += 1
            entry = Entry("matrix", case)
            root = Path(folder) / entry.group / case.name
            report = run_entry(entry, binaries, root, Path(folder), 30)
            counts = {} if case.expected == "pass" else {case.expected.split(":")[1]: 1}
            if report["ok"] and all(item["diagnostics"] == counts for item in report["compilers"].values()):
                passed += 1
            else:
                print("FAIL", case.name, report)
    print(f"Storage replacement passed {passed}/{total} paired cases")
    return int(passed != total)


if __name__ == "__main__":
    raise SystemExit(main())
