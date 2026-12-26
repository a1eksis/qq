"""Check scoped test effects, real host files and production code generation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/qq/test_effect_guards.qq"
IMPORT = "import std/mock\n"
HELPER = """_guard() uses alloc sync state:
 use g=mock.fs_guard()
"""
CONTROL = """import std/time
import std/fs
main() uint!open|read|write|badtime uses io alloc sync:
 t=time.now()
 stamp=time.unix_ms()?
 data=fs.read_all("in")?
 fs.write_all("out",data.as_str())?
 if data.len==0: time.sleep_us(1)
 t.elapsed().as_ns()+stamp
"""
PROBES = IMPORT + HELPER + """import std/fs
test "existing SDK calls use the active thread":
 assert(fs.exists("host-sentinel"))
 if true:
  use g=mock.fs_guard()
  exists=fs.exists
  assert(!exists("host-sentinel"))
  fs.write_all("host-sentinel","")?
  assert(exists("host-sentinel"))
  empty=fs.read_all("host-sentinel")?
  assert(empty.len==0)
  assert(sys_fs_at(-1,0,"","")!=0)
  assert(sys_read_dir(".",999999)==none)
  fs.make_dir("virtual")?
  listing=fs.list_dir(".")?
  assert(listing.len()==2 && listing.name(1)=="virtual")
 assert(!fs.exists("virtual"))
 contents=fs.read_all("host-sentinel")?
 assert(contents.as_str()=="unchanged")

test "private helpers and function values":
 f=_guard
 f()
 assert(fs.exists("host-sentinel"))
 clock=mock.clock_guard
 use c=clock(123,42)
 assert(sys_unix_ms()==123 && clock_ns()==42)
"""
THREAD = IMPORT + """import std/sync
import std/fs
_worker(n uint) uses io state sync alloc:
 assert(sys_unix_ms()!=n as int)
 assert(fs.exists("host-sentinel"))
 use c=mock.clock_guard(222)
 use g=mock.fs_guard()
 assert(sys_unix_ms()==222)
 assert(!fs.exists("parent"))

test "guards stay on the creating thread":
 use c=mock.clock_guard(111)
 use g=mock.fs_guard()
 fs.write_all("parent","one")?
 t=sync.spawn(_worker,111)?
 assert(t.join()==0)
 assert(sys_unix_ms()==111 && fs.exists("parent"))
"""
DENIED = [
    ('make(): move || { use c=mock.clock_guard(1) }\ntest "run": make()()\n', 2, 25),
    ("main() uses alloc sync state:\n use g=mock.fs_guard()\n", 3, 8),
    ("main() uses alloc sync state:\n f=mock.fs_guard\n _=f\n", 3, 4),
    # Both helpers call the same guard. Keep the first call site in the diagnostic.
    (HELPER + HELPER.replace("_guard()", "_next()", 1) +
     "main() uses alloc sync state:\n _guard()\n _next()\n", 3, 8),
    (HELPER.replace("_guard()", "exported()", 1) + "main() uint: 0\n", 3, 8),
    ('run<T>(x T) uses alloc sync state:\n use g=mock.clock_guard(7)\ntest "x": run<uint>(1)\n', 3, 8),
    ("register() uses alloc sync state:\n callback=mock.clock_guard\n _=callback\n", 3, 11),
]


def check(tool, base, seed, home):
    work = home / "work"
    temp = home / "tmp"
    work.mkdir()
    temp.mkdir()
    source = work / "probe.qq"
    sentinel = work / "host-sentinel"
    sentinel.write_bytes(b"unchanged")
    original = sentinel.stat()
    settings = dict(HOME=str(home), PATH=os.environ.get("PATH", os.defpath), TMPDIR=str(temp), QQ_STD=str(ROOT / "std"),
                    QQ_NO_CACHE="1", QQ_CACHE=str(home / "pkg"))

    def run(*args, code=0, binary=tool):
        p = subprocess.run([binary, *args], cwd=work, env=settings, capture_output=True,
                           text=True, timeout=60)
        assert p.returncode == code and not p.stderr, (binary, args, p)
        st = sentinel.stat()
        assert (st.st_ino, st.st_mtime_ns, sentinel.read_bytes()) == (
            original.st_ino, original.st_mtime_ns, b"unchanged"), args
        assert set(work.iterdir()) == {source, sentinel}, (args, list(work.iterdir()))
        return p.stdout

    for body, line, col in DENIED:
        source.write_text(IMPORT + body, encoding="utf-8")
        row = json.loads(run("check", "--json", source, code=1))
        error, = row["errors"]
        assert not row["ok"] and error["code"] == "E105" and "mock guards" in error["msg"], row
        assert (error["line"], error["col"]) == (line, col), row

    def cases(file, n, *flags):
        row = json.loads(run("test", "--json", *flags, file))
        assert row["total"] == row["passed"] == n and row["failed"] == 0, (flags, row)
        assert len(row["cases"]) == n and all(c["ok"] for c in row["cases"]), row

    # An application can have a peer with the same name as an SDK adapter.
    local = home / "names"
    local.mkdir()
    (local / "_mock_hooks.qq").write_text("value() uint: 7\n")
    use = local / "test.qq"
    use.write_text("""import _mock_hooks as local
import std/mock as timers
test "clock":
 use c=timers.clock_guard(12,19)
 assert(sys_unix_ms()==12 && clock_ns()==19 && local.value()==7)
""")
    cases(use, 1, "-t", "interp")

    for flags in ((), ("--release",)):
        source.write_text(PROBES, encoding="utf-8")
        for target in ("interp", "native"):
            cases(source, 2, "-t", target, *flags)
            cases(SOURCE, 8, "-t", target, *flags)
        source.write_text(THREAD, encoding="utf-8")
        cases(source, 1, "-t", "native", *flags)
    if not seed:
        cases(source, 1, "-t", "interp", "--strict-borrows")
        cases(SOURCE, 8, "-t", "interp", "--strict-borrows")
        cases(SOURCE, 8, "--diff")
        # Atomic staging draws real random names. Compare events on deterministic work instead.
        cases(SOURCE, 1, "--trace", "-k", "nested fs")
        cases(SOURCE, 1, "--trace", "-k", "virtual sleeps")
        cases(SOURCE, 1, "--trace", "-t", "wasm32", "-k", "open descriptors")
    source.write_text(IMPORT + HELPER + 'test "isolated": _guard()\n' + CONTROL, encoding="utf-8")
    for target in ("c11",) if seed else ("c11", "x86_64-linux"):
        def build(binary):
            out = home / "compiled"
            out.unlink(missing_ok=True)
            run("build", "-t", target, "--release", "-o", out, source, binary=binary)
            return out.read_bytes()

        current = build(tool)
        assert current and b"_Thread_local char key" not in current, target
        if base:
            assert current == build(base), (tool, target)
    print(f"PASS {tool.name} diagnostics, guards, threads and production output")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    p.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    p.add_argument("--base-qq", type=Path)
    p.add_argument("--base-qqc", type=Path)
    args = p.parse_args()
    for tool, base, seed in [(args.qq, args.base_qq, False), (args.qqc, args.base_qqc, True)]:
        with tempfile.TemporaryDirectory(prefix="qq-effects-") as tmp:
            check(tool.resolve(), base.resolve() if base else None, seed, Path(tmp))


if __name__ == "__main__":
    main()
