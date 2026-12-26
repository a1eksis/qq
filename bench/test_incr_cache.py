#!/usr/bin/env python3
"""Exercise check markers and native driver reuse without timing or filesystem atime assumptions."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'name="suite"\nentry="src/main.qq"\nsrc="src"\n'
LEAF = 'value() uint: 17\n'
MODES = """struct H: n uint, text str
H.close(): n=0
unreachable() uses io: puts("no")
main() uint:
 x byte[2048]
 _=H{1,"q"}.text
 x[0] as uint
"""


def edit(path, old, new):
    """Replace equally long text without advancing the timestamp."""
    stamp = path.stat()
    text = path.read_text(encoding="utf-8")
    assert old in text and len(old) == len(new)
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))


class Suite:
    def __init__(self, exe, root):
        self.exe, self.root = exe, root
        self.cache = root / "cache"
        self.settings = dict(HOME=str(root), TMPDIR=str(root), QQ_STD=str(ROOT / "std"),
                             PATH=os.environ.get("PATH", os.defpath), QQ_CACHE_DIR=str(self.cache))

    def put(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run(self, *args, code=0, **settings):
        p = subprocess.run([self.exe, *args], cwd=self.root, capture_output=True, timeout=45,
                           env={**self.settings, **settings})
        assert p.returncode == code, p
        return p.stdout, p.stderr

    def same(self, command, *args, code=0, marker=b""):
        first = self.run(command, *args, code=code)
        assert marker in b"".join(first), (args, first)
        assert self.run(command, *args, code=code) == first, args
        assert self.run(command, "--no-cache", *args, code=code) == first, args
        return first

    def markers(self):
        def reports():
            for mode, count in (("shadow", "fns_solved"), ("cutover", "fns_checked")):
                out, _ = self.run("check", "--json", f"--safety-cfg-{mode}")
                row = json.loads(out)
                assert row["ok"] and row[f"safety_cfg_{mode}"][count] > 0, row

        reports()
        assert not self.cache.exists()
        plain = self.run("check", "--no-cache")
        assert self.run("check", QQ_NO_CACHE="1") == plain and not self.cache.exists()
        assert self.run("check", QQ_CACHE_DIR="cache") == plain and not self.cache.exists()
        absent = self.root / "absent"
        assert self.run("check", QQ_CACHE_DIR=str(absent / ".." / "cache")) == plain
        assert not absent.exists() and not self.cache.exists()
        target = self.root / "private"
        target.mkdir(mode=0o700)
        self.cache.symlink_to(target, target_is_directory=True)
        assert self.run("check") == plain and not list(target.iterdir())
        self.cache.unlink()
        self.cache.mkdir()
        self.cache.chmod(0o755)
        for suffix in ("", "/", "///", "/./"):
            assert self.run("check", QQ_CACHE_DIR=str(self.cache)+suffix) == plain
            assert not list(self.cache.iterdir()), suffix
        self.cache.chmod(0o700)
        assert self.run("check") == plain
        slot, = self.cache.rglob("*.ok")
        key = slot.read_bytes()
        assert key and slot.stat().st_mode & 0o777 == 0o600
        os.utime(slot, ns=(0, 0))
        assert self.run("check") == plain and slot.stat().st_mtime_ns == 0
        # A clean ordinary check cannot stand in for a fresh safety report.
        reports()
        assert list(self.cache.rglob("*.ok")) == [slot]
        assert slot.read_bytes() == key and slot.stat().st_mtime_ns == 0
        slot.write_bytes(b"bad")
        assert self.run("check", "--no-cache") == plain and slot.read_bytes() == b"bad"
        assert self.run("check") == plain and slot.read_bytes() == key
        sentry = self.put("sentry", "untouched")
        slot.unlink()
        slot.symlink_to(sentry)
        assert self.run("check") == plain and sentry.read_bytes() == b"untouched"

    def checks(self):
        self.put("qq.toml", MANIFEST)
        self.put("src/main.qq", "main() uint: bridge.value()\n")
        self.put("src/bridge.qq", "value() uint: leaf.value()\n")
        leaf = self.put("leaf.qq", LEAF)
        self.markers()
        query = ("check", "--json")
        clean = self.same(*query, marker=b'"ok":true')
        edit(leaf, "17", '""')
        self.same(*query, code=1, marker=b"E116")
        self.same("check", code=1, marker=b"E116")
        leaf.write_bytes(b"\xff")
        self.same(*query, code=1, marker=b"leaf.qq")
        self.put("leaf.qq", LEAF)
        assert self.same(*query) == clean
        # A closer sibling wins even when every previously loaded file is unchanged.
        shadow = self.put("src/leaf.qq", 'value() uint: ""\n')
        self.same(*query, code=1, marker=b"E116")
        shadow.unlink()
        assert self.same(*query) == clean
        self.same(*query, "missing.qq", code=1, marker=b"missing.qq")
        self.same(*query, "--bad-flag", code=2, marker=b"--bad-flag")
        self.same("test", "--bad-flag", code=2, marker=b"--bad-flag")

        # Reordering two roots with the same name changes which declaration resolves.
        self.put("src/which.qq", "main() uint: unit.value()\n")
        self.put("left/unit.qq", LEAF)
        self.put("right/unit.qq", 'value() str: ""\n')
        roots = ("left/unit.qq", "right/unit.qq")
        self.same(*query, "src/which.qq", *roots)
        self.same(*query, "src/which.qq", *reversed(roots), code=1, marker=b"E116")
        self.put("modes.qq", MODES)
        self.same(*query, "modes.qq")
        self.same(*query, "--warn-leaks", "modes.qq", marker=b"E131")
        self.same(*query, "--dead", "modes.qq", marker=b"unreachable")
        self.same(*query, "--freestanding", "modes.qq", code=1, marker=b"E135")
        self.same(*query, "--stack-limit", "4096", "modes.qq")
        self.same(*query, "--stack-limit", "1024", "modes.qq", code=1, marker=b"E136")
        self.same(*query, "modes.qq")
        # A preview cannot fix the file. Repeated publication must still edit it.
        repair = "main(): print_u(1)\n"
        for _ in range(2):
            path = self.put("repair.qq", repair)
            self.run(*query, "--fix", "--dry-run", path.name, code=1)
            assert path.read_text(encoding="utf-8") == repair
            self.run(*query, "--fix", "--atomic", path.name)
            assert path.read_text(encoding="utf-8") == "main() uses io: print_u(1)\n"

    def package(self, host):
        # Inferred memory effects run after a cache lookup. The key must include grants.
        from test_pkg_unsafe_policy import Project
        p = Project(self.root / "locked", host, self.exe)
        dep = p.package("calc", "value() uint: 7\n_read(p *uint) uint: p[0]\n")
        (dep / "NOTICE").write_text("original")
        p.doc.write_text('[deps]\ncalc="1.0.0"\n[allow-unsafe]\ncalc=["mem"]\n')
        (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
        p.run("sync")
        def check(*fail):
            return p.run("check", fail=fail, tool=self.exe)
        cold = check()
        slot, = Path(p.config["QQ_CACHE_DIR"]).rglob("*.ok")
        os.utime(slot, ns=(0, 0))
        assert check() == cold and slot.stat().st_mtime_ns == 0
        edit(p.doc, 'calc=["mem"]', 'xalc=["mem"]')
        check("E105", "mem", "[allow-unsafe]")
        edit(p.doc, 'xalc=["mem"]', 'calc=["mem"]')
        notice = next((p.cache / "sha256").iterdir()) / "NOTICE"
        edit(notice, "original", "modified")
        check("integrity")
        edit(notice, "modified", "original")
        assert check() == cold

    def native(self, selfhost):
        # Count actual links, native process launches and qq test bodies separately.
        clang = shutil.which("clang")
        assert clang, "clang is required for native driver coverage"
        self.put("start.c", """#include <stdio.h>
__attribute__((constructor)) static void start(void) {
    FILE *out = fopen("starts", "a");
    if (out) { fputc('x', out); fclose(out); }
}
""")
        subprocess.run([clang, "-c", "start.c", "-o", "start.o"], cwd=self.root, check=True, timeout=30)
        wrapper = self.put("toolchain/bin/clang", f"""#!/bin/sh
printf x >> links
exec {shlex.quote(clang)} "$@" -x none start.o
# wrapper 1
""")
        wrapper.chmod(0o700)
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "clang").symlink_to(wrapper)
        self.settings["PATH"] = os.pathsep.join([str(tools), self.settings["PATH"]])
        self.put("live.qq", 'test "live --no-cache": assert(events.sample()?)\n')
        helper = self.put("events.qq", """sample() bool!open|write uses io:
 fs.append_all("runs","x")?
 !fs.is_file("trigger") && 17==17
""")
        args = ("test", "-t", "native", "--json", "live.qq")
        counters = [self.put(name, "") for name in ("links", "starts", "runs")]

        def invoke(*flags, link=False, fail=False, **settings):
            before = [f.stat().st_size for f in counters]
            out, err = self.run(*args, *flags, code=int(fail), **settings)
            report = json.loads(out)
            assert (report["passed"], report["failed"]) == (int(not fail), int(fail)), (out, err)
            change = [f.stat().st_size - start for f, start in zip(counters, before)]
            assert change == [int(link), 1, 1], (self.exe, flags, change)
            return out, err

        cold = invoke(link=True)
        assert invoke() == cold
        slot, = self.cache.rglob("*.bin")
        assert slot.stat().st_mode & 0o777 == 0o600
        # Clang discovers default configs beside its resolved binary, even through a symlink.
        triple = subprocess.check_output([clang, "-dumpmachine"], text=True, timeout=30).strip()
        self.put("toolchain/bin/editor.cfg", "")
        for name in ("clang.cfg", f"{triple}.cfg", f"{triple}-clang.cfg"):
            config = self.put(f"toolchain/bin/{name}", "")
            assert invoke(link=True) == cold
            config.unlink()
        config = self.put(".config/clang/clang.cfg", "")
        assert invoke(link=True) == cold
        config.unlink()
        assert invoke() == cold
        trigger = self.put("trigger", "")
        failure = invoke(fail=True)
        assert invoke(fail=True) == failure
        trigger.unlink()
        assert invoke() == cold
        assert invoke("--no-cache", link=True) == cold
        assert invoke(QQ_NO_CACHE="1", link=True) == cold
        # Even empty native overrides can change behavior. Do not reuse a prior success.
        assert invoke(LD_RUN_PATH="", link=True) == cold
        assert invoke(COMPILER_PATH=str(wrapper.parent), link=True) == cold
        # A cached test driver must not hide a request for Clang's invocation trace.
        trace = self.root / "clang-options.log"
        for _ in range(2):
            invoke(link=True, CC_PRINT_OPTIONS="1", CC_PRINT_OPTIONS_FILE=str(trace))
            assert trace.stat().st_size > 0, trace
            trace.unlink()
        assert invoke() == cold
        assert invoke("-k", "--no-cache") == cold
        damaged = bytearray(slot.read_bytes())
        damaged[-1] ^= 1
        slot.write_bytes(damaged)
        assert invoke(link=True) == cold
        edit(helper, "17==17", "17==18")
        invoke(link=True, fail=True)
        invoke(fail=True)
        edit(wrapper, "wrapper 1", "wrapper 2")
        invoke(link=True, fail=True)
        invoke(fail=True)
        invoke(link=True, fail=True, CPATH=str(self.root))
        if selfhost:
            self.link_inputs(clang)

    def link_inputs(self, clang):
        # Changing an archive leaves the generated test driver source unchanged.
        ar = shutil.which("llvm-ar") or shutil.which("ar")
        assert ar, "ar is required for the custom link input"
        self.put("linked.qq", 'extern "probe" probe() uint uses io\ntest "linked": assert(probe()==1)\n')
        args = ("test", "--json", "-t", "native", "-L", str(self.root), "-lprobe", "linked.qq")
        for value in (1, 2):
            self.put("probe.c", f"#include <stdint.h>\nuint64_t probe(void) {{return {value};}}\n")
            for cmd in ([clang, "-c", "probe.c"], [ar, "rcs", "libprobe.a", "probe.o"]):
                subprocess.run(cmd, cwd=self.root, check=True, timeout=30)
            out, _ = self.run(*args, code=value-1)
            assert json.loads(out)["failed"] == value-1, out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    for exe in (args.qqc, args.qq):
        with tempfile.TemporaryDirectory(prefix="qq_incr_") as td:
            suite = Suite(exe.resolve(), Path(td).resolve())
            suite.checks()
            suite.package(args.qq.resolve())
            suite.native(exe == args.qq)
            print(f"PASS {exe.name} check markers, native driver reuse and fresh test execution")


if __name__ == "__main__":
    main()
