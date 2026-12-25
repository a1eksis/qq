#!/usr/bin/env python3
"""Verify method getters returning stored mutable pointer fields keep transitive write tracking."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CASES = (
    Case(
        "generic_box_ptr_getter_stale",
        """import std/str
import std/io

struct Box<T>:
    val T

Box<T>.get() T: self.val

main() uses alloc io:
    b = str.buf_new()
    defer b.close()
    b.push("hello")
    s = b.as_str()
    bx = Box<*str.Buf>{ val = &b }
    p = bx.get()
    for i..200: p.push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "concrete_box_buf_getter_stale",
        """import std/str
import std/io

struct BoxBuf:
    val *str.Buf

BoxBuf.get() *str.Buf: self.val

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    bx = BoxBuf{ val = &b }
    p = bx.get()
    for i..200: p.push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "optional_ptr_getter_stale",
        """import std/str
import std/io

struct Holder:
    b *str.Buf
    x int

Holder.get_opt() ?*str.Buf: self.b

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    h = Holder{ b = &b, x = 1 }
    if p = h.get_opt():
        for i..200: p.push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "double_ptr_getter_stale",
        """import std/str
import std/io

struct DoubleBox:
    pp **str.Buf

DoubleBox.get() **str.Buf: self.pp

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    pb = &b
    bx = DoubleBox{ pp = &pb }
    pp = bx.get()
    for i..200: (*pp).push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130",),
    ),
    Case(
        "vec_u64_ptr_getter_stale",
        """import std/vec
import std/io

struct VecBox:
    v *vec.Vec<uint>
    tag str

VecBox.get() *vec.Vec<uint>: self.v

main() uses alloc io:
    use v = vec.new<uint>()
    v.push(42)
    sl = v.as_slice()
    bx = VecBox{ v = &v, tag = "ok" }
    p = bx.get()
    for i..200: p.push(i)
    io.println(f"{sl[0]}")
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "chained_ptr_getter_stale",
        """import std/str
import std/io

struct Inner:
    b *str.Buf

struct Outer:
    inner *Inner

Outer.get() *str.Buf: self.inner.b

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    inn = Inner{ b = &b }
    out = Outer{ inner = &inn }
    p = out.get()
    for i..200: p.push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "std_box_ptr_getter_stale",
        """import std/str
import std/box
import std/io

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    use bx = box.new(&b)
    s = b.as_str()
    p = bx.get()
    for i..200: p.push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130", "E130"),
        old_passed=True,
    ),
    Case(
        "ptr_getter_aliasing_conflict",
        """import std/str
import std/io

struct Holder:
    b *str.Buf

Holder.get() *str.Buf: self.b

mutate(x *str.Buf, y str) uses alloc:
    x.push(y)

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    h = Holder{ b = &b }
    p = h.get()
    mutate(p, s)
    io.println(b.as_str())
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "ptr_getter_dangling_view_store",
        """import std/str
import std/vec
import std/io

struct Holder:
    v *vec.Vec<str>

Holder.get() *vec.Vec<str>: self.v

main() uses alloc io:
    use v = vec.new<str>()
    h = Holder{ v = &v }
    p = h.get()
    if true:
        use tmp = str.buf_from("dangling")
        p.push(tmp.as_str())
    io.println(v[0])
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "slice_str_getter_dangling_store",
        """import std/str
import std/io

struct SliceHolder:
    sl []str

SliceHolder.get() []str: self.sl

main() uses alloc io:
    arr str[1] = ["ok"]
    h = SliceHolder{ sl = arr[..] }
    p = h.get()
    if true:
        use tmp = str.buf_from("dangling")
        p[0] = tmp.as_str()
    io.println(arr[0])
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "enum_ptr_getter_stale",
        """import std/str
import std/io

enum Slot:
    Empty
    Buf(*str.Buf)

struct Box:
    slot Slot

Box.get() ?*str.Buf:
    match self.slot:
        .Buf(p): p
        .Empty: none

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    bx = Box{ slot = Slot.Buf(&b) }
    if p = bx.get():
        for i..200: p.push("gggggggggggggggggggg")
    io.println(s)
""",
        ("E130",),
        old_passed=True,
    ),
    # Positive controls
    Case(
        "ok_owner_inline_mut_field_with_str_sibling",
        """import std/str
import std/io

struct Owner:
    x int
    label str

Owner.mut_field() *int: &self.x

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    o = Owner{ x = 1, label = b.as_str() }
    p = o.mut_field()
    *p = 2
    io.println(f"{s}:{o.x}")
""",
        (),
    ),
    Case(
        "ok_container_inline_buf_with_str_sibling",
        """import std/str
import std/io

struct Container:
    b str.Buf
    label str

Container.buf_mut() *str.Buf: &self.b

main() uses alloc io:
    ext = str.buf_from("external")
    defer ext.close()
    s = ext.as_str()
    use c = Container{ b = str.buf_from("own"), label = ext.as_str() }
    p = c.buf_mut()
    p.push("_ok")
    io.println(f"{s}:{c.b.as_str()}")
""",
        (),
    ),
    Case(
        "ok_vec_and_map_getters",
        """import std/str
import std/vec
import std/map
import std/io

struct Row:
    n uint
    label str

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    use v = vec.new<Row>()
    v.push(Row{ n = 1, label = b.as_str() })
    use m = map.new<str, Row>()
    m.set(b.as_str(), Row{ n = 2, label = b.as_str() })
    s = b.as_str()
    vp = &v[0]
    vp.n = 10
    if mp = m.get_mut("hello"):
        mp.n = 20
    io.println(f"{s}:{v[0].n}")
""",
        (),
    ),
    Case(
        "ok_const_ptr_getter_readonly",
        """import std/str
import std/io

struct Holder:
    b const *str.Buf
    x int

Holder.get_const() const *str.Buf: self.b

main() uses alloc io:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    h = Holder{ b = &b, x = 1 }
    p = h.get_const()
    io.println(f"{s}:{p.as_str()}")
""",
        (),
    ),
)

RUNTIME_POSITIVE = """import std/str
import std/vec
import std/map

struct Owner:
    x int
    label str

Owner.mut_field() *int: &self.x

struct Container:
    b str.Buf
    label str

Container.buf_mut() *str.Buf: &self.b

struct Holder:
    b const *str.Buf

Holder.get_const() const *str.Buf: self.b

struct Row:
    n uint
    label str

struct Box<T>:
    val T

Box<T>.get() T: self.val

main() uses alloc:
    b = str.buf_from("hello")
    defer b.close()
    s = b.as_str()
    o = Owner{ x = 1, label = b.as_str() }
    px = o.mut_field()
    *px = 42
    assert(o.x == 42 && s == "hello")

    use c = Container{ b = str.buf_from("own"), label = b.as_str() }
    pb = c.buf_mut()
    pb.push("_more")
    assert(c.b.as_str() == "own_more" && s == "hello")

    h = Holder{ b = &b }
    pc = h.get_const()
    assert(pc.as_str() == "hello" && s == "hello")

    use v = vec.new<Row>()
    v.push(Row{ n = 1, label = b.as_str() })
    use m = map.new<str, Row>()
    m.set(b.as_str(), Row{ n = 2, label = b.as_str() })
    vp = &v[0]
    vp.n = 11
    if mp = m.get_mut("hello"):
        mp.n = 22
    assert(v[0].n == 11 && s == "hello")
    if mr = m.get_ref("hello"):
        assert(mr.n == 22)

    b2 = str.buf_from("mut")
    defer b2.close()
    bx = Box<*str.Buf>{ val = &b2 }
    p2 = bx.get()
    p2.push("_ok")
    assert(b2.as_str() == "mut_ok")
"""


def run_check(compiler: Path, std_dir: Path, path: Path) -> tuple[int, list[str]]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report = json.loads(res.stdout)
    codes = [diag["code"] for diag in report.get("errors", [])]
    return res.returncode, codes


def verify_interp_strict(compiler: Path, std_dir: Path, src: Path, tag: str) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "run", "-t", "interp", "--strict-borrows", str(src)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, (tag, res.returncode, res.stdout, res.stderr)


def verify_runtime_sanitizers(compiler: Path, std_dir: Path, work: Path, tag: str, run_interp: bool) -> None:
    src = work / f"runtime_positive_{tag}.qq"
    src.write_text(RUNTIME_POSITIVE, encoding="utf-8")
    if run_interp:
        verify_interp_strict(compiler, std_dir, src, f"interp_{tag}")
    clang = shutil.which("clang")
    if not clang:
        return
    c_file = work / f"runtime_positive_{tag}.c"
    exe = work / f"runtime_positive_{tag}.asan"
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    subprocess.run(
        [str(compiler), "build", "-t", "c11", str(src), "-o", str(c_file)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    subprocess.run(
        [
            clang,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            str(c_file),
            "-lm",
            "-lpthread",
            "-o",
            str(exe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    asan_env = dict(
        os.environ,
        ASAN_OPTIONS="detect_stack_use_after_return=1:detect_leaks=1",
    )
    res = subprocess.run(
        [str(exe)],
        env=asan_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, (tag, res.returncode, res.stdout, res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    parser.add_argument("--old-stage0", type=Path, default=None)
    parser.add_argument("--old-selfhost", type=Path, default=None)
    parser.add_argument("--old-std", type=Path, default=None)
    args = parser.parse_args()

    stage0 = args.stage0.resolve()
    selfhost = args.selfhost.resolve()
    std_dir = args.std.resolve()

    with tempfile.TemporaryDirectory(prefix="qq-method-ptr-getter-") as tmp:
        work = Path(tmp)
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes = run_check(stage0, std_dir, path)
            sh_rc, sh_codes = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 / Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes)} selfhost={(sh_rc, sh_codes)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {s0_codes}, want {case.codes}"
            )
            if case.old_passed and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0, f"Expected old stage0 to accept {case.name}"
            if case.old_passed and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, _ = run_check(args.old_selfhost.resolve(), old_std, path)
                assert old_sh_rc == 0, f"Expected old selfhost to accept {case.name}"
            print(f"PASS {case.name}")

        verify_runtime_sanitizers(stage0, std_dir, work, "s0", run_interp=False)
        verify_runtime_sanitizers(selfhost, std_dir, work, "sh", run_interp=(selfhost != stage0))
        print("PASS runtime_interp_strict_and_asan_ubsan_lsan")

    print(json.dumps({"ok": True, "cases": len(CASES), "runtime_sanitizers": True}))


if __name__ == "__main__":
    main()
