#!/usr/bin/env python3
"""Verify complete host-effect discovery across stdlib modules, constructors, types and methods."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(qq: Path, source: str, allow: str = "pure", check_first: bool = False, effect: str = ""):
    with tempfile.TemporaryDirectory(prefix="qq-pkg-audit-complete-") as td:
        root = Path(td)
        app = root / "app"
        pkg = root / "fixture"
        app.mkdir()
        pkg.mkdir()
        # The explicit grant must pass before --allow-effects can test the summary.
        doc = 'name="app"\n[deps]\nfixture={path="../fixture"}\n'
        caps = [cap for cap in effect.split() if cap in ("mem", "trust")]
        if caps:
            doc += f"[allow-unsafe]\nfixture={json.dumps(caps)}\n"
        (app / "qq.toml").write_text(doc)
        (pkg / "qq.toml").write_text('name="fixture"\nversion="1.0.0"\n')
        lib = pkg / "lib.qq"
        lib.write_text(source)
        env = dict(
            os.environ,
            QQ_HOME=str(root / "home"),
            QQ_CACHE=str(root / "cache"),
            QQ_STD=str((ROOT / "std").resolve()),
        )
        if check_first:
            chk = subprocess.run([qq, "check", str(lib)], env=env, text=True, capture_output=True, timeout=30)
            assert chk.returncode == 0, (source, chk.stdout, chk.stderr)
        args = [qq, "add", "fixture=path:../fixture", "--allow-effects", allow, "--json"]
        result = subprocess.run(args, cwd=app, env=env, text=True, capture_output=True, timeout=30)
        assert not result.stderr, (args, result.stderr)
        return result.returncode, json.loads(result.stdout)


def _denied(
    old: Path | None,
    new: Path,
    source: str,
    effect: str,
    old_missed: bool = True,
    compile_check: bool = True,
):
    if old is not None and old_missed:
        old_rc, old_data = _run(old, source)
        assert old_rc == 0 and old_data["pkgs"][0]["uses"] == "pure", (source, old_rc, old_data)
    new_rc, new_data = _run(new, source, check_first=compile_check, effect=effect)
    assert new_rc == 1 and new_data["err"] == "fixture effect_denied:" + effect, (source, new_rc, new_data)


def _pure(old: Path | None, new: Path, source: str, compile_check: bool = True):
    bins = (old, new) if old is not None else (new,)
    for idx, qq in enumerate(bins):
        rc, data = _run(qq, source, check_first=(compile_check and idx == len(bins) - 1))
        assert rc == 0 and data["pkgs"][0]["uses"] == "pure", (qq, source, rc, data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--old", type=Path, default=None)
    args = parser.parse_args()
    old = args.old.resolve() if args.old is not None else None
    new = args.qq.resolve()

    # 1. Previously missing host-effectful stdlib modules (metal, testing, web ABI, internal fs/sync/window modules).
    _denied(old, new, 'import std/metal\ntest "metal": _ = metal.available()\n', "io state")
    _denied(old, new, 'import std/metal\ntest "metal_lit":\n m = metal.MetalCtx{}\n m.close()\n', "io state")
    _denied(old, new, 'import std/testing\ntest "t": testing.ok(true, "ok")\n', "io")
    _denied(old, new, 'import std/testing: eq_u\ntest "t": eq_u(1, 1, "eq")\n', "io")
    _denied(old, new, 'import std/testing.*\ntest "t": contains("ab", "a", "c")\n', "io")
    _denied(old, new, 'import std/webgl_abi\ntest "gl": _ = webgl_abi.open(0, 0, 0)\n', "io mem")
    _denied(old, new, 'import std/webaudio_abi\ntest "au": webaudio_abi.context_release(0)\n', "io mem")
    _denied(old, new, 'import std/fs_at\ntest "fsat": _ = fs_at.supported()\n', "io", compile_check=False)
    _denied(old, new, 'import std/fs_ops\ntest "fsops": _ = fs_ops.ok_path("a")\n', "io", compile_check=False)
    _denied(old, new, 'import std/fs_walk\ntest "fswalk": _ = fs_walk.walk_each_impl\n', "io", compile_check=False)
    _denied(old, new, 'import std/window_macos\ntest "wmac": _ = window_macos.available()\n', "io state", compile_check=False)
    _denied(old, new, 'import std/sync_pool\ntest "spool": _ = sync_pool.run\n', "mem sync", compile_check=False)

    # 2. Previously missing raw-pointer (mem) top-level functions in mixed modules.
    _denied(old, new, 'import std/bytes\ntest "b":\n a byte[8]\n _ = bytes.r_u64_le(a.ptr, 0)\n', "mem")
    _denied(old, new, 'import std/bytes\ntest "b":\n a byte[8]\n bytes.w_u64_le(a.ptr, 0, 1)\n', "mem")
    _denied(old, new, 'import std/bytes: r_u16_be\ntest "b":\n a byte[2]\n _ = r_u16_be(a.ptr, 0)\n', "mem")
    _denied(old, new, 'import std/cell\ntest "c": _ = cell.sync_cell(1 as uint)\n', "mem")
    _denied(old, new, 'import std/cell\ntest "c":\n c = cell.SyncCell<uint>{}\n _ = c.as_ptr()\n', "mem")
    _denied(old, new, 'import std/cell\ntest "c":\n c cell.SyncCell<uint>\n _ = c.as_const_ptr()\n', "mem")
    _denied(old, new, 'import std/crypto\ntest "cr":\n a byte[4]\n out byte[32]\n crypto.sha256(a.ptr, 0, out.ptr)\n', "mem")
    _denied(old, new, 'import std/crypto\ntest "cr":\n a byte[8]\n crypto.ct_zero(a.ptr, 8)\n', "mem")
    _denied(old, new, 'import std/crypto\ntest "cr":\n a byte[8]\n b byte[8]\n _ = crypto.ct_eq(a.ptr, b.ptr, 8)\n', "mem")
    _denied(old, new, 'import std/sort\ntest "s":\n a uint[2] = [2, 1]\n sort.sort_u64(a.ptr, 2)\n', "mem")
    _denied(old, new, 'import std/sort\ntest "s":\n a uint[2] = [1, 2]\n _ = sort.binary_search_u64(a.ptr, 2, 1)\n', "mem")

    # 3. Host-effectful methods and constructors on mixed modules.
    _denied(old, new, 'import std/bufio\ntest "io":\n r = bufio.reader_stdin()\n _ = r.peek_byte() !_: none\n', "io")
    _denied(old, new, 'import std/bufio\ntest "io":\n w = bufio.writer_stdout()\n w.flush() !_: {}\n', "io")
    _denied(old, new, 'import std/bufio\ntest "io":\n r = bufio.Reader{}\n _ = r.read_byte() !_: none\n', "io")
    _denied(old, new, 'import std/bufio\ntest "io":\n r = bufio.reader_str("a\\n")\n _ = r.read_line() !_: none\n', "io")
    _denied(old, new, 'import std/mock\ntest "io":\n f = mock.live_fs()\n _ = f.exists("/tmp")\n', "io")
    _denied(old, new, 'import std/mock\ntest "io":\n f = mock.LiveFs{}\n _ = f.exists("/tmp")\n', "io")
    _denied(old, new, 'import std/mock\ntest "clk":\n c = mock.live_clock()\n _ = c.now()\n', "io sync")
    _denied(old, new, 'import std/mock\ntest "clk":\n c mock.LiveClock\n _ = c.now()\n', "io sync")
    _denied(old, new, 'import std/str\ntest "mem":\n sb = str.buf_new()\n b byte[4]\n sb.push_hex_bytes(b.ptr, 0)\n', "mem")
    _denied(old, new, 'import std/rand\ntest "mem":\n rng = rand.rng(1)\n a uint[2]\n rng.shuffle_u64(a.ptr, 2)\n', "mem")
    _denied(old, new, 'import std/crypto\ntest "mem":\n h = crypto.sha256_init()\n b byte[32]\n h.update(b.ptr, 0)\n', "mem")
    _denied(old, new, 'import std/crypto\ntest "mem":\n h = crypto.sha256_init()\n b byte[32]\n h.finish(b.ptr)\n', "mem")
    _denied(old, new, 'import std/time\ntest "io":\n t = time.Instant{ns=0}\n _ = t.elapsed()\n', "io")
    _denied(old, new, 'import std/tls13\nimport std/str\ntest "io":\n ch = tls13.client_new("example.com", tls13.GROUP_X25519)\n _ = ch.start() !_: str.buf_new()\n', "io")
    _denied(old, new, 'import std/tls13\nimport std/str\ntest "io":\n sh = tls13.server_new()\n _ = sh.accept("") !_: str.buf_new()\n', "io")
    _denied(old, new, 'import std/uuid\ntest "io":\n clk = uuid.v7_clock()\n _ = clk.next() !_: uuid.nil()\n', "io")
    _denied(old, new, 'import std/uuid\ntest "io":\n clk = uuid.v7_clock()\n _ = clk.next_at(1) !_: uuid.nil()\n', "io")
    _denied(old, new, 'import std/context\ntest "sync":\n bg = context.background()\n bg.cancel()\n', "sync")
    _denied(old, new, 'import std/context\ntest "io":\n bg = context.background()\n _ = bg.remaining()\n', "io")
    _denied(old, new, 'import std/context\ntest "iosync":\n bg = context.background()\n _ = bg.done()\n', "io sync")
    _denied(old, new, 'import std/http\ntest "http":\n c = http.Conn{}\n _ = c.poll_read(0)\n', "io net")
    _denied(old, new, 'import std/http\ntest "http":\n s = http.Server{}\n _ = s.poll_accept(0)\n', "io net")
    _denied(old, new, 'import std/h2\ntest "h2":\n c = h2.H2Conn{}\n c.close()\n', "io net")

    # 4. Direct struct literal, zero-init, and wrapper-struct bypasses on host types.
    _denied(old, new, 'import std/fs\ntest "fs":\n f = fs.File{fd=1, open=true}\n _ = f.write("x") !_: 0\n', "io")
    _denied(old, new, 'import std/fs: File\ntest "fs":\n f File\n f.fd = 1\n f.open = true\n _ = f.write("x") !_: 0\n', "io")
    _denied(old, new, 'import std/fs\nstruct W: f fs.File\ntest "fs":\n w = W{}\n w.f.fd = 1\n w.f.open = true\n _ = w.f.write("x") !_: 0\n', "io")
    _denied(old, new, 'import std/mock\nstruct W: f mock.LiveFs\ntest "mock":\n w = W{}\n _ = w.f.exists("/tmp")\n', "io")
    _denied(old, new, 'import std/net\ntest "net":\n s = net.TcpStream{fd=3, open=true}\n s.close()\n', "net")

    # 5. Parameter default expression using newly classified APIs (parser-level audit, like bench/test_pkg_audit.py).
    _denied(old, new, 'import std/metal\nprobe(ok bool = metal.available()) bool: ok\n', "io state", compile_check=False)
    _denied(old, new, 'import std/time\nprobe(d time.Dur = time.Instant{ns=0}.elapsed()) time.Dur: d\n', "io", compile_check=False)

    # The grant filter and the lock summary see the same lexical binding.
    for expr in ("*p", "p[0]", "p[..1].len"):
        _denied(None, new, f"_read(p *uint) uint: {expr}\n", "mem")
    _denied(None, new, "_read(p *uint) uint!bad(uint): fail bad(trust { *p })\n", "mem trust")
    _denied(None, new, "_read(n uint) uint!bad(uint):\n n>0 else fail bad(sys_hash_seed())\n n\n", "io")
    _pure(None, new, "import std/mem as self\nstruct Row: n int\nRow.cmp(a,b,n uint) int: self.n\n"
                     "Row.read() int:\n f=|| self.cmp(0,0,0)\n f()\n")
    _pure(None, new, "struct Op: n uint\nOp.load(x uint) uint: n+x\nOp.apply() uint: load(3)\n")
    _pure(None, new, "import std/time\nstruct Meter: n uint\nMeter.elapsed() uint: n\n_read(x *Meter) uint: x.elapsed()\n")
    _denied(None, new, "struct Read: p *uint\n_read(use r Read) uint: p[0]\n", "mem")
    _pure(None, new, "import std/mem\n_f(load Fn(uint) uint) uint: load(mem.align(7,1))\n")
    _pure(None, new, "_read(a [1]uint,b []uint,v *Vec<uint>) uint: a[0]+b[0]+v[0]+b[..1].len\n")

    # 6. Pure counterparts in every mixed module MUST stay strictly pure!
    _pure(old, new, 'import std/bytes\ntest "pure":\n a byte[8]\n _ = bytes.read_u64_le(a[..], 0)\n bytes.write_u64_le(a[..], 0, 7)\n')
    _pure(old, new, 'import std/cell\ntest "pure":\n c = cell.new(5 as uint)\n c.set(9)\n _ = c.get()\n')
    _pure(old, new, 'import std/crypto\ntest "pure":\n _ = crypto.sha256_bytes("abc")\n _ = crypto.ct_eq_str("a", "a")\n')
    _pure(old, new, 'import std/sort\ntest "pure":\n a uint[2] = [2, 1]\n sort.slice_u64(a[..])\n')
    _pure(old, new, 'import std/str\ntest "pure":\n sb = str.buf_new()\n sb.push("ok")\n _ = sb.as_str()\n')
    _pure(old, new, 'import std/rand\ntest "pure":\n r = rand.rng(7)\n _ = r.next()\n a uint[2] = [1, 2]\n r.shuffle(a[..])\n')
    _pure(old, new, 'import std/testing\n_cb(b []byte): _ = b.len\ntest "pure": testing.fuzz_bytes(1, 2, 4, _cb)\n')
    _pure(old, new, 'import std/bufio\ntest "pure":\n r = bufio.reader_str("hi")\n _ = r.buffered()\n _ = r.eof()\n')
    _pure(old, new, 'import std/mock\ntest "pure":\n m = mock.mem_fs()\n _ = m.file_count()\n c = mock.clock()\n c.advance_ms(5)\n')
    _pure(old, new, 'import std/http\nimport std/str\ntest "pure":\n b = str.buf_new()\n _ = http.parse_req_buf(b, 64) !_: http.Req{}\n _ = http.status_text(200)\n')
    _pure(old, new, 'import std/h2\ntest "pure":\n cfg = h2.default_config()\n _ = h2.fingerprint(&cfg)\n _ = h2.preface()\n')
    _pure(old, new, 'import std/tls13\ntest "pure":\n tr = tls13.transcript_new()\n tr.update("abc")\n _ = tls13.ee_ok("")\n')
    _pure(old, new, 'import std/uuid\ntest "pure":\n _ = uuid.parse("00000000-0000-0000-0000-000000000000")\n _ = uuid.v5_str(uuid.ns_dns(), "example.com")\n')
    _pure(old, new, 'import std/context\nimport std/time\ntest "pure":\n bg = context.background()\n dl = context.with_deadline(&bg, time.Instant{ns=9})\n _ = dl.deadline()\n')
    _pure(old, new, 'import std/time\ntest "pure":\n a = time.Instant{ns=1}\n b = time.Instant{ns=5}\n _ = b.since(a)\n')

    # Local functions take precedence over builtins and wildcard imports.
    _pure(None, new, 'cpu_count() uint: 7\ntest "local": assert(cpu_count()==7)\n')
    local_time = "import std/time.*\nunix_ms() uint: 7\n"
    _pure(None, new, local_time + 'test "local": assert(unix_ms()==7)\n')
    _denied(None, new, local_time + 'test "host": _=time.unix_ms()?\n', "io")

    print("PASS package audit completeness across stdlib modules, constructors, types and methods")


if __name__ == "__main__":
    main()
