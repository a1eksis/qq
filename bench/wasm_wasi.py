#!/usr/bin/env python3
"""Run standalone WASI Preview1 commands and check their runtime contracts."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

if __package__:
    from .torture_output import compiler_env
else:
    from torture_output import compiler_env

ROOT = Path(__file__).resolve().parents[1]


def run(command, **kwargs):
    if "env" not in kwargs:
        kwargs["env"] = compiler_env()
    return subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60, **kwargs)


def leb(data, pos):
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
        shift += 7


def name(data, pos):
    size, pos = leb(data, pos)
    return data[pos:pos + size].decode(), pos + size


def imports(data):
    assert data[:8] == b"\0asm\1\0\0\0"
    pos = 8
    result = set()
    while pos < len(data):
        section = data[pos]
        size, start = leb(data, pos + 1)
        pos = start + size
        if section != 2:
            continue
        count, cursor = leb(data, start)
        for _ in range(count):
            namespace, cursor = name(data, cursor)
            symbol, cursor = name(data, cursor)
            assert data[cursor] == 0, "only function imports are expected"
            _, cursor = leb(data, cursor + 1)
            assert namespace == "wasi_snapshot_preview1", (namespace, symbol)
            result.add(symbol)
        assert cursor == pos
    return result


def build(qq, root, stem, source, release, exports=()):
    path = root / f"{stem}.qq"
    path.write_text(source)
    output = path.with_suffix(".wasm")
    receipt = path.with_suffix(".json")
    command = [str(qq), "build", "-t", "wasm32-wasi", "--verify-output",
               "--receipt", str(receipt), "-o", str(output), str(path)]
    if release:
        command.append("--release")
    for export in exports:
        command += ["--export", export]
    result = run(command)
    assert result.returncode == 0, (stem, result.stderr.decode())
    data = output.read_bytes()
    metadata = json.loads(receipt.read_text())
    assert metadata["target"] == "wasm32-wasi"
    assert metadata["backend_verified"] is True
    assert metadata["artifact_sha256"] == hashlib.sha256(data).hexdigest()
    assert metadata["artifact_bytes"] == len(data)
    imports(data)
    return output, command


def execute(wasmtime, wasm, arguments=(), environment=(), input=b"", status=0,
            stdout=None, stderr=b"", stdin=None, directory=None):
    command = [wasmtime, "run"]
    if directory is not None:
        command.append(f"--dir={directory}::/")
    for value in environment:
        command += ["--env", value]
    command += [str(wasm), *arguments]
    options = {"stdin": stdin} if stdin is not None else {"input": input}
    result = run(command, **options)
    assert result.returncode == status, (wasm.name, result.returncode, result.stderr)
    if stdout is not None:
        assert result.stdout == stdout, (wasm.name, result.stdout, stdout)
    assert result.stderr == stderr, (wasm.name, result.stderr, stderr)
    return result.stdout


def check_line_write(qq, wasmtime, root, release, node):
    short = "s" * 60 + "雪"
    long = "l" * 61 + "雪"
    wasm, _ = build(qq, root, "lines", f'''
main() uses io:
 puts("{short}")
 puts("{long}")
 puts("")
 eputs("stderr α")
 eputs("")
''', release)
    stdout = f"{short}\n{long}\n\n".encode()
    stderr = "stderr α\n\n".encode()
    if wasmtime is not None:
        execute(wasmtime, wasm, stdout=stdout, stderr=stderr)
    if not node:
        return
    source = r'''
const assert = require('node:assert/strict')
const {readFileSync} = require('node:fs')
const mod = new WebAssembly.Module(readFileSync(process.argv[1]))
const expected = process.argv.slice(2).map(s => Buffer.from(s, 'hex'))

function simulate({limit = Infinity, error, stop = Infinity} = {}) {
  let inst
  let progress = 0
  const chunks = [[], []]
  const sizes = [[], []]
  const wasi_snapshot_preview1 = {
    fd_write(fd, iov, count, out) {
      assert(fd === 1 || fd === 2)
      assert.equal(count, 1)
      const view = new DataView(inst.exports.memory.buffer)
      const ptr = view.getUint32(iov, true)
      const size = view.getUint32(iov + 4, true)
      sizes[fd - 1].push(size)
      if (error === 'errno' || progress === stop) return 29
      if (error === 'stall') return 0
      if (error === 'overshoot') {
        view.setUint32(out, size + 1, true)
        return 0
      }
      const n = Math.min(size, limit, stop - progress)
      chunks[fd - 1].push(Buffer.from(new Uint8Array(view.buffer, ptr, n)))
      view.setUint32(out, n, true)
      progress += n
      return 0
    },
    proc_exit(code) { assert.fail('unexpected exit ' + code) }
  }
  inst = new WebAssembly.Instance(mod, {wasi_snapshot_preview1})
  const start = () => inst.exports.main()
  if (error || stop !== Infinity) assert.throws(start, WebAssembly.RuntimeError)
  else start()
  return {bytes: chunks.map(parts => Buffer.concat(parts)), sizes}
}

const normal = simulate()
assert.deepEqual(normal.bytes, expected)
assert.deepEqual(normal.sizes, [[64, 64, 1, 1], [10, 1]], "WASI line write sizes")
for (const limit of [1, 7, 63, 64]) {
  assert.deepEqual(simulate({limit}).bytes, expected)
}
for (const error of ['errno', 'stall', 'overshoot']) {
  assert.deepEqual(simulate({error}).bytes, [Buffer.alloc(0), Buffer.alloc(0)])
}
assert.deepEqual(simulate({limit: 7, stop: 8}).bytes, [
  expected[0].subarray(0, 8), Buffer.alloc(0)
])
'''
    result = run([node, "-e", source, str(wasm), stdout.hex(), stderr.hex()])
    assert result.returncode == 0, result.stderr.decode()



def check_seek_bounds(qq, root, release):
    node = shutil.which("node")
    if not node:
        return
    source = "seek_probe(fd uint, delta int, origin int) int uses io: seek_fd(fd,delta,origin)\nmain() {}\n"
    wasm, _ = build(qq, root, "seek_probe", source, release, exports=("seek_probe",))
    script = ROOT / "bench/wasm_wasi_seek.cjs"
    result = run([node, str(script), str(wasm)])
    assert result.returncode == 0, (result.stdout, result.stderr)

def check(qq, wasmtime, root, release, node):
    plain, command = build(qq, root, "empty", "main() {}\n", release)
    assert imports(plain.read_bytes()) == {"proc_exit"}
    execute(wasmtime, plain, stdout=b"")
    original = plain.read_bytes()
    repeated = run(command)
    assert repeated.returncode == 0 and plain.read_bytes() == original

    hello, _ = build(qq, root, "hello", '''
main() uses io:
 puts("hello 雪")
 puts("")
 print_u(0)
 print_u(0xffff_ffff_ffff_ffff)
 print_i(-9223372036854775808)
 print_i(9223372036854775807)
 eputs("stderr")
''', release)
    assert imports(hello.read_bytes()) == {"fd_write", "proc_exit"}
    execute(wasmtime, hello, stdout="hello 雪\n\n0\n18446744073709551615\n-9223372036854775808\n9223372036854775807\n".encode(), stderr=b"stderr\n")
    check_line_write(qq, wasmtime, root, release, node)
    check_seek_bounds(qq, root, release)

    args, _ = build(qq, root, "args", '''
import std/os
main() uses io:
 print_u(os.argc())
 for i in 1..os.argc(): puts(os.argv(i))
 assert(os.argv(os.argc())==""&&os.arg_at(os.argc())==none)
 assert(os.arg_at(0xffff_ffff_ffff_ffff)==none)
 for key in ["QQ_WASI_VALUE","QQ_WASI_EMPTY","QQ_WASI_MISSING","QQ_WASI","QQ_WASI_VALUE_LONG","","QQ_WASI_VALUE=x","QQ\\0_WASI"]:
  if value=os.env(key):
   puts("present")
   puts(value)
  else: puts("absent")
''', release)
    execute(wasmtime, args, ("alpha", "", "雪"),
            ("QQ_WASI_VALUE=value 雪", "QQ_WASI_EMPTY="),
            stdout="4\nalpha\n\n雪\npresent\nvalue 雪\npresent\n\nabsent\nabsent\nabsent\nabsent\nabsent\nabsent\n".encode())

    # Copying 384 bytes per read would exceed the guest's 8 MiB memory limit.
    repeat, _ = build(qq, root, "repeat", '''
import std/os
main() uses io:
 first=os.env("QQ_WASI_REPEAT") ?? ""
 assert(first.len==384)
 for _..32768: assert((os.env("QQ_WASI_REPEAT") ?? "")==first)
''', release)
    result = run([wasmtime, "run", "-W", "max-memory-size=8388608",
                  "--env", "QQ_WASI_REPEAT=" + "雪" * 128, str(repeat)])
    assert result.returncode == 0 and not result.stdout and not result.stderr, result

    echo, _ = build(qq, root, "echo", '''
import std/io
main() uses io mem:
 data byte[257]
 assert(read_fd(0,data.ptr,0)==0)
 while true:
  n=read_fd(0,data.ptr,data.len)
  assert(n>=0)
  if n==0: break
  assert(io.write_all_fd(1,data[..n as uint] as str))
 assert(read_fd(0,data.ptr,0)==0)
 assert(read_fd(0xffff_ffff,data.ptr,1)==-1)
 assert(write_fd(0xffff_ffff,data.ptr,1)==-1)
 assert(close_fd(0xffff_ffff)==-1)
 assert(file_size(1)==-1)
''', release)
    data = bytes(range(256)) * 13 + "雪\0\n".encode()
    execute(wasmtime, echo, input=data, stdout=data)

    size, _ = build(qq, root, "size", '''
main() uses io:
 print_i(file_size(0))
''', release)
    input_file = root / "input.bin"
    input_file.write_bytes(data)
    # Wasmtime exposes stdin as a stream, including when its host input is a file.
    with input_file.open("rb") as source:
        execute(wasmtime, size, stdin=source, stdout=b"-1\n")
    execute(wasmtime, size, input=data, stdout=b"-1\n")

    files, _ = build(qq, root, "files", '''
import std/fs
main() int uses io:
 if open_fd("sample.bin", 6, 0) >= 0 || open_fd("sample.bin", 0x1_0000_0000, 0) >= 0: return 27
 rw = fs.open_rw("sample.bin") !_ { return 1 }
 rw.sync() !_ { return 2 }
 rw.sync_data() !_ { return 3 }
 pos = rw.seek(1, fs.SEEK_SET) !_ { return 4 }
 if pos != 1: return 5
 buf byte[3]
 n = rw.pread(buf[..], 1) !_ { return 6 }
 if n != 3 || (buf[..] as str) != "bcd": return 7
 n = rw.pwrite("X", 2) !_ { return 8 }
 if n != 1: return 9
 after = rw.seek(0, fs.SEEK_CUR) !_ { return 10 }
 if after != pos: return 11
 for origin in [fs.SEEK_CUR,fs.SEEK_END]:
  for offset in [0x7fff_ffff_ffff_ffff,-9223372036854775808]:
   pos = rw.seek(2, fs.SEEK_SET) !_ { return 36 }
   rejected = false
   _ = rw.seek(offset, origin) !io { rejected = true; 0 }
   if !rejected: return 37
   after = rw.seek(0, fs.SEEK_CUR) !_ { return 38 }
   if after != pos: return 39
   n = rw.read_into(buf[..1]) !_ { return 40 }
   if n != 1 || buf[0] != 'X': return 41
 pos = rw.seek(1, fs.SEEK_CUR) !_ { return 42 }
 after = rw.seek(-2, fs.SEEK_END) !_ { return 43 }
 if pos != 4 || after != 4: return 44
 meta = rw.stat() !_ { return 12 }
 path_meta = fs.stat("sample.bin") !_ { return 13 }
 if meta.size != 6 || path_meta.size != 6: return 14
 if meta.mode != 0o100000 || path_meta.mode != meta.mode: return 28
 if meta.mtime <= 0 || path_meta.mtime != meta.mtime: return 29
 rw.close()
 ro = fs.open("sample.bin") !_ { return 15 }
 denied = false
 _ = ro.pwrite("!", 0) !write { denied = true; 0 }
 if !denied: return 16
 ro.close()
 tr = fs.create("truncate.bin") !_ { return 17 }
 tr.write_all("stale") !_ { return 18 }
 tr.truncate(2) !_ { return 31 }
 pos = tr.seek(0, fs.SEEK_CUR) !_ { return 32 }
 short_size = tr.size() !_ { return 33 }
 if pos != 5 || short_size != 2: return 34
 tr.close()
 tr = fs.create("truncate.bin") !_ { return 19 }
 tr_size = tr.size() !_ { return 20 }
 if tr_size != 0: return 21
 tr.close()
 af = fs.open_append("append.bin") !_ { return 22 }
 af.write_all("a") !_ { return 23 }
 denied = false
 _ = af.pwrite("!", 0) !write { denied = true; 0 }
 if !denied: return 24
 denied = false
 af.truncate(0) !_ { return 35 }
 af.close()
 ex = fs.create_excl("exclusive.bin") !_ { return 25 }
 ex.write_all("x") !_ { return 26 }
 ex.close()
 if open_fd("exclusive.bin", 4, 0) >= 0: return 30
 puts("WASI_FILE_OK")
 0
''', release)
    directory = root / "data"
    directory.mkdir()
    (directory / "sample.bin").write_bytes(b"abcdef")
    (directory / "append.bin").write_bytes(b"old")
    execute(wasmtime, files, directory=directory, stdout=b"WASI_FILE_OK\n")
    assert (directory / "sample.bin").read_bytes() == b"abXdef"
    assert (directory / "truncate.bin").stat().st_size == 0
    assert (directory / "append.bin").read_bytes() == b""
    assert (directory / "exclusive.bin").read_bytes() == b"x"

    clocks, _ = build(qq, root, "clocks", '''
main() uses io mem:
 before=clock_ns(); after=clock_ns()
 assert(after>=before)
 print_i(sys_unix_ms())
 print_i(sys_clock_ms(false))
 assert(sys_clock_ms(true)==(0x8000_0000_0000_0000 as int))
 data byte[34]
 data[0]=17; data[33]=29
 assert(sys_random(&data[1],32)==0)
 assert(data[0]==17&&data[33]==29)
 assert(sys_random(&data[1],0)==0)
''', release)
    before = int(time.time() * 1000)
    legacy, signed = map(int, execute(wasmtime, clocks).split())
    assert before <= legacy <= signed <= int(time.time() * 1000)

    for stem, source, status, error in (
        ("status", "main() int: 257\n", 1, b""),
        ("exit", "main() uses io: exit(258)\n", 2, b""),
        ("assert", "main(): assert(false)\n", 1, b"qq trap 0x00000001\n"),
        ("fallible-first", "main()!oops|bad: fail oops\n", 1, b"qq error: oops\n"),
        ("fallible-last", "main()!oops|bad: fail bad\n", 1, b"qq error: bad\n"),
        ("init", "mut _value int=40+2\nmain() int uses state: _value\n", 42, b""),
    ):
        wasm, _ = build(qq, root, stem, source, release)
        execute(wasmtime, wasm, status=status, stdout=b"", stderr=error)

    api, _ = build(qq, root, "exports", "twice(x uint) uint: x*2\nbyte_id(x u8) u8: x\nmain() {}\n",
                   release, exports=("twice", "byte_id"))
    manifest = json.loads(api.with_suffix(".abi.json").read_text())
    assert [item["name"] for item in manifest["exports"]] == ["twice", "byte_id"]
    execute(wasmtime, api, stdout=b"")
    for function, argument in (("twice", "21"), ("byte_id", "298")):
        result = run([wasmtime, "run", "--invoke", function, str(api), argument])
        # Some Wasmtime versions warn that value-bearing invocation is experimental.
        assert result.returncode == 0 and result.stdout == b"42\n", result

    for stem, source, diagnostic in (
        ("float", "main() uses io: print_f(1.5)\n", "print_f64"),
        ("exists", 'main() uses io: _=file_exists("missing")\n', "file_exists"),
        ("pid", "main() uses io: _=sys_getpid()\n", "get_pid"),
        ("sleep", "main() uses sync: sleep_ns(1)\n", "wasm32-wasi"),
        ("host", 'extern "host_ping" ping() word uses io\nmain() uses io: trust { _=ping() }\n', "external host functions"),
    ):
        path = root / f"unsupported_{stem}.qq"
        path.write_text(source)
        output = path.with_suffix(".wasm")
        command = [str(qq), "build", "-t", "wasm32-wasi", "-o", str(output), str(path)]
        if release:
            command.append("--release")
        result = run(command)
        assert result.returncode == 1 and diagnostic.encode() in result.stderr, (stem, result.stderr)
        assert not output.exists()
    for operation in ("run", "test"):
        result = run([str(qq), operation, "-t", "wasm32-wasi", str(root / "empty.qq")])
        assert result.returncode == 2 and b"unsupported target" in result.stderr, result
    print("WASI", "release" if release else "dev", "runtime, capabilities, receipts and reproducibility passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--wasmtime", default=shutil.which("wasmtime"))
    parser.add_argument("--line-writes", action="store_true",
                        help="check short and partial WASI writes with Node")
    args = parser.parse_args()
    node = shutil.which("node")
    if args.line_writes and not node:
        parser.error("node is required for --line-writes")
    if not args.line_writes and not args.wasmtime:
        parser.error("wasmtime is required")
    local = ROOT / ".local"
    local.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wasm_wasi_", dir=local) as temporary:
        root = Path(temporary)
        for release in (False, True):
            profile = root / ("release" if release else "dev")
            profile.mkdir()
            if args.line_writes:
                check_line_write(args.qq.resolve(), None, profile, release, node)
                check_seek_bounds(args.qq.resolve(), profile, release)
            else:
                check(args.qq.resolve(), args.wasmtime, profile, release, node)
    if args.line_writes:
        print("WASI dev and release Node line writes and seek ranges passed")


if __name__ == "__main__":
    main()
