#!/usr/bin/env python3
from __future__ import annotations
"""Self-contained multi-architecture execution smoke suite for `qq`.

Auto-detects local emulators inside `.local/emu/` (gitignored, zero system installs):
  - `.local/emu/bin/blink`       : Blink 1.1.0 (`x86_64-linux` ELF64 JIT)
  - `.local/emu/venv/bin/python` : Unicorn 2.x (`aarch64-linux`, `x86_64-windows`,
                                   `aarch64-windows`, `aarch64-raw`, `x86_64-raw`,
                                   `riscv64`/`riscv32`)
  - `.local/emu/bin/qq-linux-vm` : Apple Silicon `Virtualization.framework` 2-vCPU
                                   Linux 7.3 SMP + Rosetta 2 micro-VM (real kernel
                                   `clone`/`futex` threads for `aarch64-linux` & `x86_64-linux`)

Usage:
  python3 bench/emu_smoke.py [--compiler ./bin/qq] [--ui-crc 0x4ca56efd]
  python3 bench/emu_smoke.py --run-pe path/to/app.exe   # runs x86_64 OR aarch64 PE32+
  python3 bench/emu_smoke.py --run-elf-arm64 path/to/bin
"""
import argparse
import os
import shlex
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
EMU_DIR = ROOT / ".local" / "emu"
BLINK_BIN = EMU_DIR / "bin" / "blink"
VM_BIN = EMU_DIR / "bin" / "qq-linux-vm"
VENV_PY = EMU_DIR / "venv" / "bin" / "python"

# Transparently re-exec into the self-contained `.local/emu/venv` if unicorn is missing.
try:
    import unicorn  # type: ignore
    HAS_UNICORN = True
except ImportError:
    if __name__ == "__main__" and VENV_PY.exists() and Path(sys.prefix).resolve() != (EMU_DIR / "venv").resolve():
        os.execv(str(VENV_PY), [str(VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])
    HAS_UNICORN = False

if HAS_UNICORN:
    from unicorn import (  # type: ignore
        UC_ARCH_ARM64,
        UC_ARCH_RISCV,
        UC_ARCH_X86,
        UC_HOOK_CODE,
        UC_HOOK_INTR,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MODE_ARM,
        UC_MODE_64,
        UC_MODE_RISCV32,
        UC_MODE_RISCV64,
        UC_PROT_ALL,
        UC_QUERY_TIMEOUT,
        Uc,
        UcError,
    )
    from unicorn import arm64_const as a64c  # type: ignore
    from unicorn import riscv_const as rvc  # type: ignore
    from unicorn import x86_const as x86c  # type: ignore


SMOKE_FULL_QQ = r'''
import std/crypto
import std/http
import std/mem
import std/png
import std/str
import std/vec
import std/ws

mut trace=0
struct Owner: n uint
Owner.close() uses state: trace=10*trace+n
struct Pair: a,b Owner
struct Big32: x,y,z,w uint
move_big32(src,dst *mem.Uninit<Big32>) uses mem: dst.write(src.take())

main() uses alloc io mem state:
 // RV64 LUI sign-extends bit 31. Its result differs from the zero-extended word.
 high = [0xffffffff80000000, 0x80000000]
 assert((high[0] ^ high[1]) == 0xffffffff00000000)

 // Inlined direct-store (`Uninit.write`) must allocate full >16B argument slot.
 u0=mem.init(Big32{1 2 3 4}); u1=mem.uninit<Big32>()
 trust { move_big32(&u0,&u1); bv=u1.take(); assert(bv.x==1&&bv.y==2&&bv.z==3&&bv.w==4) }

 // Replacement must close and update the projected field, even at a nonzero offset.
 if true { p=Pair{Owner{1} Owner{2}}; p.b=Owner{4} }
 assert(trace==241)

 // Header is a 32-byte payload implicitly returned as ?Header.
 raw=str.buf_new()
 raw.push("GET / HTTP/1.1\r\nHost: 127.0.0.1:54512\r\nConnection: close\r\n\r\n")
 rq=http.parse_req_buf(raw,0) !_: assert(false)
 assert((rq.header("Host") ?? "")=="127.0.0.1:54512"&&(rq.header("Connection") ?? "")=="close")

 use v = vec.new<uint>()
 for i..64: v.push(i * i + 3)
 sum = 0
 for x in v: sum += x
 assert(sum == 85536)

 // SHA-256("abc") -> ba7816bf8f01cfea...
 use sh = crypto.sha256_hex_buf("abc")
 assert(sh.as_str() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

 // IEEE 802.3 CRC-32("123456789") -> 0xcbf43926
 s = "123456789"
 c word = 0xffffffff
 for i..s.len: c = crc32_u8(c, s[i])
 crc = c ^ 0xffffffff
 assert(crc == 0xcbf43926)

 // PNG lossless RGBA encode + decode round-trip (4x3)
 px byte[48]
 for i..48: px[i] = ((i * 37 + 11) & 0xff) as byte
 enc = str.buf_new()
 png.encode_rgba(4, 3, px[..], &enc) !_: assert(false)
 img = png.decode(enc[..]) !_: assert(false)
 assert(img.w == 4 && img.h == 3 && img.px.len == 48)
 for i..48: assert(img.px[i] == px[i])

 // WebSocket RFC 6455 accept key + masked frame round-trip
 acc = str.buf_new()
 ws.accept_key("dGhlIHNhbXBsZSBub25jZQ==", &acc)
 assert(acc.as_str() == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
 wire = str.buf_new()
 mask byte[4] = [0x37, 0xfa, 0x21, 0x3d]
 msg = str.buf_new(); msg.push("hello-emu")
 ws.encode_frame(true, ws.OP_TEXT, msg[..], true, mask, &wire)
 fr, used = ws.decode_frame(wire[..]) !_: assert(false)
 assert(used == wire.len && fr.fin && fr.opcode == ws.OP_TEXT)
 assert(fr.payload.as_str() == "hello-emu")

 // Entropy, monotonic clock and Unix milliseconds (2000 to 2100).
 rnd byte[16]
 assert(sys_random(&rnd[0], 16) == 0)
 t0 = clock_ns()
 assert(t0 > 0)
 assert(946684800000 <= sys_unix_ms() < 4102444800000)

 puts("EMU_FULL_OK")
'''

TRAP_QQ = r'''
main() uint uses io div:
 n = os.argc()
 if n == 2:
  a = [1, 2]
  return a[n]
 if n == 3: return 50 / (n - 3)
 assert(false)
 0
'''

BARE_X64_QQ = r'''
mut g_acc uint = 7

mix(n uint) uint uses state:
 s = g_acc
 for i..n: s = (s * 31 + i + 1) ^ (s >> 3)
 g_acc = s
 s

main() uint uses state:
 a = mix(16)
 b = mix(8)
 a ^ b
'''

PAR_LINUX_QQ = r'''
import std/par
import std/str
import std/sync

struct _VmSyncCtx:
 mu sync.Mutex
 cv sync.Cond
 wg sync.WaitGroup
 bar sync.Barrier
 ready bool
 stage uint
 sum uint

_vm_sync_worker(raw uint) uses mem sync panic:
 c = raw as *_VmSyncCtx
 c.mu.lock()
 while !c.ready: c.cv.wait(&c.mu)
 c.stage += 1
 if c.stage == 2: c.cv.signal()
 c.mu.unlock()
 c.bar.wait()
 for i..40:
  c.mu.lock()
  c.sum += i + 1
  c.mu.unlock()
 c.wg.done()

struct _VmBufProd: ch *sync.Chan<str.Buf>, base, cnt uint
struct _VmBufCons: ch *sync.Chan<str.Buf>, total *sync.Atomic

_vm_buf_prod(raw uint) uses alloc mem sync panic:
 a = raw as *_VmBufProd
 for i..a.cnt:
  b = str.buf_new()
  b.push("m-")
  b.push_u64(a.base + i)
  for _..12: b.push("0123456789abcdef")
  assert(a.ch.send(b))

_vm_buf_cons(raw uint) uses alloc mem sync panic:
 a = raw as *_VmBufCons
 n = 0
 while a.ch.recv() as b:
  assert(b.len > 192)
  n += 1
 _ = a.total.add(n)

struct _VmAddJob: lk par.SharedLock<uint>, n uint
_vm_add(j _VmAddJob) uses alloc sync panic:
 for _..j.n:
  g = j.lk.lock()
  g.set(g.get() + 1)

struct _VmRpc: x uint, reply par.OneShot<uint>
_vm_rpc(r _VmRpc) uses alloc sync panic { _ = r.reply.send(r.x * 3 + 1) }

_sq(x uint) uint: x * x + 1

main() uses alloc io mem sync panic:
 assert(cpu_count() >= 1)
 sleep_ns(1_000_000)
 ctx = _VmSyncCtx{mu=sync.mutex() cv=sync.cond() wg=sync.waitgroup() bar=sync.barrier(3) ready=false stage=0 sum=0}
 ctx.wg.add(2)
 t0 = sync.spawn(_vm_sync_worker, (&ctx) as uint) !_: assert(false)
 t1 = sync.spawn(_vm_sync_worker, (&ctx) as uint) !_: assert(false)
 ctx.mu.lock()
 ctx.ready = true
 ctx.cv.broadcast()
 while ctx.stage < 2: ctx.cv.wait(&ctx.mu)
 ctx.mu.unlock()
 ctx.bar.wait()
 ctx.wg.wait()
 assert(t0.join() == 0 && t1.join() == 0 && ctx.sum == 1640)

 ch = sync.chan<str.Buf>(4)
 got = sync.atomic(0)
 p0 = _VmBufProd{ch=&ch base=0 cnt=24}
 p1 = _VmBufProd{ch=&ch base=100 cnt=24}
 ca = _VmBufCons{ch=&ch total=&got}
 if true:
  tc0 = sync.spawn(_vm_buf_cons, (&ca) as uint) !_: assert(false)
  tc1 = sync.spawn(_vm_buf_cons, (&ca) as uint) !_: assert(false)
  defer: ch.shutdown()
  tp0 = sync.spawn(_vm_buf_prod, (&p0) as uint) !_: assert(false)
  tp1 = sync.spawn(_vm_buf_prod, (&p1) as uint) !_: assert(false)
 assert(got.load() == 48)

 f = par.go(|x uint| x * x, 12) !_: assert(false)
 assert(f.join() == 144)
 sl = par.shared_lock<uint>(0)
 if true:
  sc = par.scope()
  for _..2: sc.go(_vm_add, _VmAddJob{lk=sl.clone() n=80}) !_: assert(false)
  sc.wait()
 assert(sl.get() == 160 && sl.strong_count() == 1)
 sh = par.shared<uint>(42)
 if true { sh2 = sh.clone(); assert(sh2.get() == 42 && sh.strong_count() == 2) }
 assert(sh.strong_count() == 1)
 os = par.oneshot<uint>()
 rt = par.go_void(_vm_rpc, _VmRpc{x=14 reply=os.clone()}) !_: assert(false)
 assert((os.recv() ?? 0) == 43 && rt.join() == 0)

 pool = sync.pool_new(2) !_: assert(false)
 a uint[64]
 out uint[64]
 for i..64: a[i] = i + 1
 src const []uint = a[..]
 par.map<uint, uint>(&pool, src, out[..], _sq)
 s = 0
 for i..64: s += out[i]
 assert(s == 89504)
 puts("VM_PAR_THREADS_OK")
'''

WIN_SYNC_QQ = r'''
import std/sync

struct _WinSyncCtx:
 mu sync.Mutex
 cv sync.Cond
 wg sync.WaitGroup
 bar sync.Barrier
 ready bool
 stage uint
 sum uint

_win_worker(raw uint) uses mem sync panic:
 c = raw as *_WinSyncCtx
 c.mu.lock()
 while !c.ready: c.cv.wait(&c.mu)
 c.stage += 1
 if c.stage == 2: c.cv.signal()
 c.mu.unlock()
 c.bar.wait()
 for i..40:
  c.mu.lock()
  c.sum += i + 1
  c.mu.unlock()
 c.wg.done()

_win_chan_prod(raw uint) uses mem sync panic:
 ch = raw as *sync.Chan<uint>
 for i..32: assert(ch.send(i + 1))
 ch.shutdown()

main() uses alloc io mem sync panic:
 assert(cpu_count() >= 1)
 ctx = _WinSyncCtx{mu=sync.mutex() cv=sync.cond() wg=sync.waitgroup() bar=sync.barrier(3) ready=false stage=0 sum=0}
 ctx.wg.add(2)
 t0 = sync.spawn(_win_worker, (&ctx) as uint) !_: assert(false)
 t1 = sync.spawn(_win_worker, (&ctx) as uint) !_: assert(false)
 ctx.mu.lock()
 ctx.ready = true
 ctx.cv.broadcast()
 while ctx.stage < 2: ctx.cv.wait(&ctx.mu)
 ctx.mu.unlock()
 ctx.bar.wait()
 ctx.wg.wait()
 assert(t0.join() == 0)
 assert(t1.join() == 0)
 assert(ctx.sum == 1640)
 ch = sync.chan<uint>(2)
 tp = sync.spawn(_win_chan_prod, (&ch) as uint) !_: assert(false)
 tot = 0
 while ch.recv() as v: tot += v
 assert(tp.join() == 0)
 assert(tot == 528)
 puts("WIN64_SYNC_OK")
'''


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def align_down(v: int, a: int) -> int:
    return v & ~(a - 1)


def build_target(qq: str, target: str, src: Path, out: Path, extra: list[str] | None = None) -> None:
    cmd = [qq, "build", "-t", target, "-o", str(out)]
    if extra:
        cmd.extend(extra)
    cmd.append(str(src))
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"build failed ({target} {src.name}):\n{r.stdout}{r.stderr}")


def run_blink(binary: Path, args: list[str] | None = None) -> tuple[int, bytes, bytes]:
    r = subprocess.run([str(BLINK_BIN), str(binary), *(args or [])], capture_output=True, timeout=60)
    return r.returncode, r.stdout, r.stderr


def check_builtin_diagnostics(qq: str, tmp: Path) -> None:
    src, out = tmp / "unsupported.qq", tmp / "unsupported"
    src.write_text("main() uses alloc sync mem:\n h=mutex_new()\n mutex_free(h)\n")
    for target in ("riscv32-raw", "riscv64-raw"):
        result = subprocess.run([qq, "build", "-t", target, "-o", str(out), str(src)],
                                cwd=ROOT, capture_output=True, text=True, timeout=20)
        expected = f"{src.name}:2:4: {target}: unsupported builtin mutex_new"
        assert result.returncode == 1 and expected in result.stderr, (target, result)
        assert not out.exists()


def check_linux_env(binary: Path, run: Callable) -> None:
    rc, out, err = run(
        binary, argv=[b"/mnt/" + binary.name.encode(), b"QQ_PROBE=argv"], env=(b"QQ_PROBE_EMPTY=", b"QQ_PROBE=a=b"),
    )
    assert rc == 0 and b"ARM_ENV_OK" in out, f"{binary.name} failed: {rc} {out!r} {err!r}"


def check_cpu_count(qq: str, target: str, run: Callable, tmp: Path) -> None:
    src, binary = tmp / "cpu.qq", tmp / ("cpu_" + target)
    if not src.exists():
        src.write_text("main() uses io: print_u(cpu_count())\n")
    build_target(qq, target, src, binary)
    mask = struct.pack("<QQ", 3, 1 << 63)
    assert run(binary, affinity=mask) == (0, b"3\n", b"")
    assert run(binary) == (0, b"1\n", b"")


def check_fd_retry(qq: str, target: str, run: Callable, tmp: Path) -> None:
    # asm-generic syscall numbers. Force one EINTR before each short transfer.
    src, binary = tmp / "fd.qq", tmp / ("fd_" + target)
    src.write_text('''
main() int uses io mem net:
 b byte[7]
 if trust { read_fd(0,&b[0],7) }!=2: return 1
 if trust { write_fd(1,"hello".ptr,5) }!=3: return 2
 if trust { read_fd(0,&b[0],1) }!=0: return 3
 if trust { write_fd(1,"no".ptr,2) }!=-1: return 4
 if close_fd(0)!=-1: return 5
 if tcp_accept(3)!=4: return 6
 0
''')
    build_target(qq, target, src, binary)
    # syscall, descriptor, transfer size, result
    plan = [
        (63, 0, 7, -4), (63, 0, 7, 2), (64, 1, 5, -4), (64, 1, 5, 3),
        (63, 0, 1, 0), (64, 1, 2, -11), (57, 0, 0, -4),
        (242, 3, 0, -4), (242, 3, 0, 4),  # accept4 must retry on the same listener
        (208, 4, 0, 0),  # TCP_NODELAY on the accepted socket
    ]
    pointers = {}

    def step(nr: int, fd: int, ptr: int, count: int) -> int:
        assert plan, (target, "unexpected retry", nr)
        want, descriptor, size, result = plan.pop(0)
        assert (nr, fd) == (want, descriptor), (target, nr, fd, want, descriptor)
        if nr == 208:
            assert (ptr, count) == (6, 1)  # IPPROTO_TCP, TCP_NODELAY
        if size:
            assert ptr and count == size and pointers.setdefault((nr, size), ptr) == ptr, (target, nr, count, ptr)
        return result & 0xffff_ffff_ffff_ffff

    status, _, _ = run(binary, fd_step=step)
    assert status == 0 and not plan, (target, status, plan)


def _protect_guard(uc: Uc, allocs: dict[int, int], base: int, size: int, prot: int) -> int:
    # The thread runtime protects the bottom of a fresh stack mapping.
    if prot != 0 or not size or size % 4096 or size >= allocs.get(base, 0):
        raise RuntimeError(f"unexpected mprotect({base:#x}, {size}, {prot})")
    uc.mem_protect(base, size, prot)
    return 0


def _map_linux64(
    mu: Uc, binary: Path, machine: str, argv: list[bytes], env: tuple[bytes, ...], auxv: tuple[int, ...] = (),
) -> tuple[int, int, Callable[[int, int], None]]:
    data = binary.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise RuntimeError("not little-endian ELF64")
    expected = {"EM_AARCH64": 183, "EM_RISCV": 243}[machine]
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != expected:
        raise RuntimeError(f"expected {machine} ({expected}), got {e_machine}")
    e_entry, e_phoff = struct.unpack_from("<QQ", data, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)

    mapped_pages: set[int] = set()

    def map_range(start: int, size: int) -> None:
        lo = align_down(start, 0x1000)
        hi = align_up(start + max(size, 1), 0x1000)
        cur = lo
        while cur < hi:
            if cur not in mapped_pages:
                run_start = cur
                while cur < hi and cur not in mapped_pages:
                    mapped_pages.add(cur)
                    cur += 0x1000
                mu.mem_map(run_start, cur - run_start, UC_PROT_ALL)
            else:
                cur += 0x1000

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type != 1:
            continue
        map_range(p_vaddr, p_memsz)
        if p_filesz > 0:
            mu.mem_write(p_vaddr, data[p_offset : p_offset + p_filesz])

    stack_base = 0x7000_0000
    stack_size = 2 * 1024 * 1024
    map_range(stack_base, stack_size)
    sp = stack_base + stack_size - 0x1000

    argc = len(argv)
    ptrs: list[int] = []
    str_pos = sp + 0x400
    for a in (*argv, *env):
        mu.mem_write(str_pos, a + b"\x00")
        ptrs.append(str_pos)
        str_pos += len(a) + 1

    # Linux ELF64 entry stack: argc, argv, NULL, envp, NULL, auxiliary vector, AT_NULL.
    words = [argc, *ptrs[:argc], 0, *ptrs[argc:], 0, *auxv, 0, 0]
    sp = align_down(sp, 16)
    for idx, w in enumerate(words):
        mu.mem_write(sp + idx * 8, struct.pack("<Q", w))
    return e_entry, sp, map_range


def _boot_ns() -> int:
    # Linux CLOCK_MONOTONIC stops during suspend. Darwin's includes it.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if sys.platform == "darwin":
        return time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    if sys.platform == "win32":
        import ctypes
        ticks = ctypes.windll.kernel32.GetTickCount64
        ticks.restype = ctypes.c_uint64
        return ticks() * 1_000_000
    raise OSError(22, "boot time unavailable")


def _clock_gettime(uc: Uc, clock: int, tp: int) -> int:
    try:
        if clock == 0:
            ns = time.time_ns()
        elif clock == 1:
            ns = time.monotonic_ns()
        elif clock == 7:
            ns = _boot_ns()
        else:
            return -22  # EINVAL
    except OSError as exc:
        return -(exc.errno or 22)
    uc.mem_write(tp, struct.pack("<qq", *divmod(ns, 1_000_000_000)))
    return 0


def run_elf_arm64(
    binary: Path, hwcap: int = 0, argv: list[bytes] | None = None, *,
    env: tuple[bytes, ...] = (), fd_step: Callable | None = None,
    affinity: bytes | None = None,
) -> tuple[int, bytes, bytes]:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    e_entry, sp, map_range = _map_linux64(mu, binary, "EM_AARCH64", argv or [b"qq_emu"], env, (16, hwcap))  # AT_HWCAP
    mu.reg_write(a64c.UC_ARM64_REG_SP, sp)

    heap_cur = 0x2000_0000
    allocs: dict[int, int] = {}
    stdout = bytearray()
    stderr = bytearray()
    state = {"exit": None, "err": None}

    def alloc_region(sz: int) -> int:
        nonlocal heap_cur
        asz = align_up(max(sz, 0x1000), 0x1000)
        addr = heap_cur
        heap_cur += asz + 0x1000  # 4 KiB guard gap
        map_range(addr, asz)
        allocs[addr] = asz
        return addr

    def hook_intr(uc: Uc, intno: int, _user: object) -> None:
        if intno == 7:  # brk #0
            state["err"] = f"arm64 brk at {uc.reg_read(a64c.UC_ARM64_REG_PC):#x}"
            uc.emu_stop()
            return
        nr = uc.reg_read(a64c.UC_ARM64_REG_X8)
        x0 = uc.reg_read(a64c.UC_ARM64_REG_X0)
        x1 = uc.reg_read(a64c.UC_ARM64_REG_X1)
        x2 = uc.reg_read(a64c.UC_ARM64_REG_X2)
        if fd_step and nr in (57, 63, 64, 208, 242):
            if nr == 242:
                assert uc.reg_read(a64c.UC_ARM64_REG_X3) == 1 << 19  # O_CLOEXEC
            uc.reg_write(a64c.UC_ARM64_REG_X0, fd_step(nr, x0, x1, x2))
            return
        if nr == 64:  # write(fd, buf, count)
            chunk = bytes(uc.mem_read(x1, x2))
            if x0 == 1:
                stdout.extend(chunk)
            elif x0 == 2:
                stderr.extend(chunk)
            uc.reg_write(a64c.UC_ARM64_REG_X0, x2)
        elif nr == 134:  # rt_sigaction(SIGPIPE, SIG_IGN)
            assert (x0, uc.reg_read(a64c.UC_ARM64_REG_X3)) == (13, 8)
            if x2:
                assert x2 % 16 == 0
                uc.mem_write(x2, bytes(32))  # inherited SIG_DFL for child processes
            assert uc.mem_read(x1, 32) == struct.pack("<4Q", 1, 0, 0, 0)
            uc.reg_write(a64c.UC_ARM64_REG_X0, 0)
        elif nr in (93, 94):  # exit / exit_group
            state["exit"] = x0 & 0xFF
            uc.emu_stop()
        elif nr == 222:  # mmap(addr, len, prot, flags, fd, off)
            uc.reg_write(a64c.UC_ARM64_REG_X0, alloc_region(x1))
        elif nr == 226:  # mprotect(addr, len, PROT_NONE)
            uc.reg_write(a64c.UC_ARM64_REG_X0, _protect_guard(uc, allocs, x0, x1, x2))
        elif nr == 215:  # munmap(addr, len)
            allocs.pop(x0, None)
            uc.reg_write(a64c.UC_ARM64_REG_X0, 0)
        elif nr == 216:  # mremap(old_addr, old_sz, new_sz, flags)
            new_addr = alloc_region(x2)
            copy_n = min(x1, x2)
            if copy_n > 0:
                uc.mem_write(new_addr, bytes(uc.mem_read(x0, copy_n)))
            allocs.pop(x0, None)
            uc.reg_write(a64c.UC_ARM64_REG_X0, new_addr)
        elif nr == 98:  # futex (single-threaded Unicorn fast path)
            op = x1 & 0xFFFF_FFFF
            if op in (1, 129):  # FUTEX_WAKE / FUTEX_WAKE_PRIVATE
                uc.reg_write(a64c.UC_ARM64_REG_X0, 0)
            elif op in (0, 128):  # FUTEX_WAIT / FUTEX_WAIT_PRIVATE
                cur = struct.unpack("<I", bytes(uc.mem_read(x0, 4)))[0]
                if cur != (x2 & 0xFFFF_FFFF):
                    uc.reg_write(a64c.UC_ARM64_REG_X0, (-11) & 0xFFFF_FFFF_FFFF_FFFF)
                else:
                    state["err"] = f"arm64 single-thread futex_wait deadlock at {x0:#x}"
                    uc.emu_stop()
            else:
                state["err"] = f"unhandled arm64 futex op {op}"
                uc.emu_stop()
        elif nr == 101:  # nanosleep
            uc.reg_write(a64c.UC_ARM64_REG_X0, 0)
        elif nr == 113:  # clock_gettime(clk_id, tp)
            uc.reg_write(a64c.UC_ARM64_REG_X0, _clock_gettime(uc, x0, x1))
        elif nr == 123:  # sched_getaffinity(pid, cpusetsize, mask)
            assert x0 == 0 and x2 % 8 == 0
            if affinity is None or len(affinity) > x1:
                uc.reg_write(a64c.UC_ARM64_REG_X0, (-22) & 0xFFFF_FFFF_FFFF_FFFF)
            else:
                assert len(affinity) % 8 == 0
                uc.mem_write(x2, affinity)
                uc.reg_write(a64c.UC_ARM64_REG_X0, len(affinity))
        elif nr == 278:  # getrandom(buf, len, flags)
            uc.mem_write(x0, os.urandom(x1))
            uc.reg_write(a64c.UC_ARM64_REG_X0, x1)
        else:
            state["err"] = f"unhandled arm64 Linux syscall {nr}"
            uc.emu_stop()

    mu.hook_add(UC_HOOK_INTR, hook_intr)
    try:
        mu.emu_start(e_entry, 0, timeout=30_000_000)
    except UcError as e:
        pc = mu.reg_read(a64c.UC_ARM64_REG_PC)
        raise RuntimeError(f"arm64-linux UcError at pc={pc:#x}: {e}") from e
    if state["err"]:
        raise RuntimeError(state["err"])
    if state["exit"] is None:
        raise RuntimeError("arm64-linux binary exited without exit_group")
    return int(state["exit"]), bytes(stdout), bytes(stderr)


def _read_cstr(mu: Uc, addr: int, max_len: int = 256) -> str:
    raw = bytes(mu.mem_read(addr, max_len))
    nul = raw.find(b"\x00")
    return (raw[:nul] if nul >= 0 else raw).decode("ascii", errors="replace")


def _pe_imports(binary: Path) -> dict[str, list[str]]:
    data = binary.read_bytes()
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    _machine, nsect = struct.unpack_from("<HH", data, pe_off + 4)
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    imp_rva, imp_sz = struct.unpack_from("<II", data, opt_off + 112 + 8)
    sects = [struct.unpack_from("<IIII", data, opt_off + opt_sz + i * 40 + 8) for i in range(nsect)]

    def rva_to_off(rva: int) -> int:
        for vsz, vrva, rsz, roff in sects:
            if vrva <= rva < vrva + max(vsz, rsz):
                return roff + (rva - vrva)
        raise RuntimeError(f"PE RVA {rva:#x} unmapped")

    def cstr(off: int) -> str:
        end = data.find(b"\x00", off)
        return data[off:end].decode("ascii", errors="replace")

    out: dict[str, list[str]] = {}
    if not imp_rva or not imp_sz:
        return out
    off = rva_to_off(imp_rva)
    while True:
        ilt_rva, _ts, _fc, name_rva, iat_rva = struct.unpack_from("<IIIII", data, off)
        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
            break
        dll = cstr(rva_to_off(name_rva)).lower()
        toff = rva_to_off(ilt_rva or iat_rva)
        fns: list[str] = []
        while True:
            ent = struct.unpack_from("<Q", data, toff)[0]
            if ent == 0:
                break
            fns.append(cstr(rva_to_off(ent & 0x7FFF_FFFF) + 2))
            toff += 8
        out[dll] = fns
        off += 20
    return out


def run_pe64(binary: Path) -> tuple[int, bytes, bytes]:
    """Execute either `x86_64-windows` (`0x8664`) or `aarch64-windows` (`0xAA64`) PE32+."""
    data = binary.read_bytes()
    if data[:2] != b"MZ":
        raise RuntimeError("not a PE executable (missing MZ)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise RuntimeError("missing PE signature")
    machine, nsect = struct.unpack_from("<HH", data, pe_off + 4)
    if machine not in (0x8664, 0xAA64):
        raise RuntimeError(f"unsupported PE32+ machine {machine:#x} (expected 0x8664 or 0xaa64)")
    is_arm64 = machine == 0xAA64
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise RuntimeError(f"expected PE32+ (0x20b), got {magic:#x}")
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    imp_rva, imp_sz = struct.unpack_from("<II", data, opt_off + 112 + 8)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM) if is_arm64 else Uc(UC_ARCH_X86, UC_MODE_64)
    img_map_sz = align_up(size_of_image, 0x1000)
    mu.mem_map(image_base, img_map_sz, UC_PROT_ALL)
    mu.mem_write(image_base, data[:size_of_headers])

    sect_off = opt_off + opt_sz
    for i in range(nsect):
        so = sect_off + i * 40
        _vsz, vrva, rsz, roff = struct.unpack_from("<IIII", data, so + 8)
        if rsz > 0 and roff > 0:
            mu.mem_write(image_base + vrva, data[roff : roff + rsz])

    # Patch IAT entries to stub addresses containing `ret` (`0xd65f03c0` ARM64 / `0xc3` x86_64).
    stub_base = 0x7000_0000
    mu.mem_map(stub_base, 0x10000, UC_PROT_ALL)
    ret_insn = struct.pack("<I", 0xD65F03C0) if is_arm64 else b"\xc3"
    stubs: dict[int, tuple[str, str]] = {}
    next_stub = stub_base
    if imp_rva and imp_sz:
        desc = image_base + imp_rva
        while True:
            ilt_rva, _ts, _fc, name_rva, iat_rva = struct.unpack("<IIIII", bytes(mu.mem_read(desc, 20)))
            if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                break
            dll = _read_cstr(mu, image_base + name_rva).lower()
            src_rva = ilt_rva or iat_rva
            slot = 0
            while True:
                ent = struct.unpack("<Q", bytes(mu.mem_read(image_base + src_rva + slot * 8, 8)))[0]
                if ent == 0:
                    break
                fn = _read_cstr(mu, image_base + ent + 2)
                mu.mem_write(next_stub, ret_insn)
                mu.mem_write(image_base + iat_rva + slot * 8, struct.pack("<Q", next_stub))
                stubs[next_stub] = (dll, fn)
                next_stub += 16
                slot += 1
            desc += 20

    stack_base = 0x6000_0000
    stack_size = 2 * 1024 * 1024
    mu.mem_map(stack_base, stack_size, UC_PROT_ALL)
    sentinel = stub_base + 0xF000
    thread_exit_sentinel = stub_base + 0xF010
    nop_insn = struct.pack("<I", 0xD503201F) if is_arm64 else b"\x90"
    mu.mem_write(sentinel, nop_insn)
    mu.mem_write(thread_exit_sentinel, nop_insn)
    if is_arm64:
        mu.reg_write(a64c.UC_ARM64_REG_SP, stack_base + stack_size - 0x1000)
        mu.reg_write(a64c.UC_ARM64_REG_LR, sentinel)
        mu.reg_write(a64c.UC_ARM64_REG_PC, image_base + entry_rva)
    else:
        rsp = stack_base + stack_size - 0x1008  # RSP % 16 == 8 at Win64 entry
        mu.mem_write(rsp, struct.pack("<Q", sentinel))
        mu.reg_write(x86c.UC_X86_REG_RSP, rsp)
        mu.reg_write(x86c.UC_X86_REG_RIP, image_base + entry_rva)

    base_ctx = mu.context_save()
    pc_reg = a64c.UC_ARM64_REG_PC if is_arm64 else x86c.UC_X86_REG_RIP
    worker_canaries = () if is_arm64 else (
        (x86c.UC_X86_REG_RBX, 0xCAFE_BEEF_0000_0001),
        (x86c.UC_X86_REG_RBP, 0xCAFE_BEEF_0000_0002),
        (x86c.UC_X86_REG_RDI, 0xDEAD_BEEF_0000_0003),
        (x86c.UC_X86_REG_RSI, 0xCAFE_BEEF_0000_0004),
        (x86c.UC_X86_REG_R12, 0xCAFE_BEEF_0000_0005),
        (x86c.UC_X86_REG_R13, 0xCAFE_BEEF_0000_0006),
        (x86c.UC_X86_REG_R14, 0xCAFE_BEEF_0000_0007),
        (x86c.UC_X86_REG_R15, 0xCAFE_BEEF_0000_0008),
    )

    heap_cur = 0x2000_0000
    allocs: dict[int, int] = {}
    stdout = bytearray()
    stderr = bytearray()
    state: dict[str, object] = {"exit": None, "err": None}

    main_h = 0x4000
    threads: dict[int, dict[str, object]] = {
        main_h: {"state": "ready", "ctx": base_ctx, "init": None, "joiners": [], "closed": False}
    }
    ready_q: list[int] = [main_h]
    cur = {"h": main_h, "yielded": False, "next_tid": 1, "next_stack": 0x6100_0000}
    lock_owner: dict[int, int] = {}
    lock_waiters: dict[int, list[int]] = {}
    cond_waiters: dict[int, list[tuple[int, int]]] = {}

    def heap_alloc(sz: int, zero: bool = False) -> int:
        nonlocal heap_cur
        asz = align_up(max(sz, 16), 0x1000)
        addr = heap_cur
        heap_cur += asz + 0x1000
        mu.mem_map(addr, asz, UC_PROT_ALL)
        if zero:
            mu.mem_write(addr, b"\x00" * asz)
        allocs[addr] = sz
        return addr

    def get_args(uc: Uc) -> tuple[int, int, int, int]:
        if is_arm64:
            return (
                uc.reg_read(a64c.UC_ARM64_REG_X0),
                uc.reg_read(a64c.UC_ARM64_REG_X1),
                uc.reg_read(a64c.UC_ARM64_REG_X2),
                uc.reg_read(a64c.UC_ARM64_REG_X3),
            )
        return (
            uc.reg_read(x86c.UC_X86_REG_RCX),
            uc.reg_read(x86c.UC_X86_REG_RDX),
            uc.reg_read(x86c.UC_X86_REG_R8),
            uc.reg_read(x86c.UC_X86_REG_R9),
        )

    def set_ret(uc: Uc, v: int) -> None:
        uc.reg_write(a64c.UC_ARM64_REG_X0 if is_arm64 else x86c.UC_X86_REG_RAX, v)

    def emulate_ret(uc: Uc, v: int) -> None:
        set_ret(uc, v)
        if is_arm64:
            uc.reg_write(a64c.UC_ARM64_REG_PC, uc.reg_read(a64c.UC_ARM64_REG_LR))
        else:
            rsp_now = uc.reg_read(x86c.UC_X86_REG_RSP)
            ret_ip = struct.unpack("<Q", bytes(uc.mem_read(rsp_now, 8)))[0]
            uc.reg_write(x86c.UC_X86_REG_RSP, rsp_now + 8)
            uc.reg_write(x86c.UC_X86_REG_RIP, ret_ip)

    def release_srw(uc: Uc, lock_addr: int, owner_h: int) -> bool:
        if lock_owner.get(lock_addr) != owner_h:
            state["err"] = f"SRWLock {lock_addr:#x} released by non-owner {owner_h:#x} (owner={lock_owner.get(lock_addr)})"
            uc.emu_stop()
            return False
        waiters = lock_waiters.get(lock_addr)
        if waiters:
            nxt = waiters.pop(0)
            lock_owner[lock_addr] = nxt
            uc.mem_write(lock_addr, struct.pack("<Q", nxt))
            threads[nxt]["state"] = "ready"
            ready_q.append(nxt)
        else:
            lock_owner.pop(lock_addr, None)
            uc.mem_write(lock_addr, struct.pack("<Q", 0))
        return True

    def wake_cond_waiter(uc: Uc, wh: int, m_addr: int) -> None:
        if m_addr not in lock_owner:
            lock_owner[m_addr] = wh
            uc.mem_write(m_addr, struct.pack("<Q", wh))
            threads[wh]["state"] = "ready"
            ready_q.append(wh)
        else:
            lock_waiters.setdefault(m_addr, []).append(wh)
            threads[wh]["state"] = "blocked_lock"

    def hook_code(uc: Uc, addr: int, _size: int, _user: object) -> None:
        ch = int(cur["h"])
        if addr == sentinel:
            r0 = uc.reg_read(a64c.UC_ARM64_REG_X0 if is_arm64 else x86c.UC_X86_REG_RAX)
            state["exit"] = r0 & 0xFFFFFFFF
            uc.emu_stop()
            return
        if addr == thread_exit_sentinel:
            if ch == main_h:
                state["err"] = "main thread jumped to worker thread_exit_sentinel"
                uc.emu_stop()
                return
            if not is_arm64:
                eax = uc.reg_read(x86c.UC_X86_REG_RAX) & 0xFFFFFFFF
                if eax != 0:
                    state["err"] = f"Win64 thread trampoline returned non-zero DWORD {eax:#x}"
                    uc.emu_stop()
                    return
                for reg, want in worker_canaries:
                    got = uc.reg_read(reg)
                    if got != want:
                        state["err"] = f"Win64 thread clobbered non-volatile reg {reg}: got={got:#x} want={want:#x}"
                        uc.emu_stop()
                        return
            threads[ch]["state"] = "exited"
            joiners = threads[ch]["joiners"]
            assert isinstance(joiners, list)
            for jh in joiners:
                threads[jh]["state"] = "ready"
                ready_q.append(jh)
            joiners.clear()
            cur["yielded"] = True
            uc.emu_stop()
            return
        info = stubs.get(addr)
        if info is None:
            return
        _dll, fn = info
        if not is_arm64:
            rsp_now = uc.reg_read(x86c.UC_X86_REG_RSP)
            if (rsp_now & 15) != 8:
                state["err"] = f"Win64 ABI violation calling {_dll}!{fn}: RSP={rsp_now:#x} (RSP%16={rsp_now & 15})"
                uc.emu_stop()
                return
        a0, a1, a2, a3 = get_args(uc)
        if fn == "GetStdHandle":
            h = a0 & 0xFFFFFFFF
            set_ret(uc, 1 if h == 0xFFFFFFF5 else (2 if h == 0xFFFFFFF4 else 0))
        elif fn == "WriteFile":
            chunk = bytes(uc.mem_read(a1, a2))
            if a0 == 1:
                stdout.extend(chunk)
            elif a0 == 2:
                stderr.extend(chunk)
            if a3 != 0:
                uc.mem_write(a3, struct.pack("<I", a2))
            set_ret(uc, 1)
        elif fn == "ExitProcess":
            state["exit"] = a0 & 0xFFFFFFFF
            uc.emu_stop()
        elif fn == "GetProcessHeap":
            set_ret(uc, 0x1111)
        elif fn == "HeapAlloc":
            set_ret(uc, heap_alloc(a2, (a1 & 8) != 0))
        elif fn == "HeapReAlloc":
            new_addr = heap_alloc(a3, (a1 & 8) != 0)
            old_sz = allocs.get(a2, 0)
            copy_n = min(old_sz, a3)
            if copy_n > 0:
                uc.mem_write(new_addr, bytes(uc.mem_read(a2, copy_n)))
            allocs.pop(a2, None)
            set_ret(uc, new_addr)
        elif fn == "HeapFree":
            allocs.pop(a2, None)
            set_ret(uc, 1)
        elif fn == "QueryPerformanceFrequency":
            uc.mem_write(a0, struct.pack("<Q", 1_000_000_000))
            set_ret(uc, 1)
        elif fn == "QueryPerformanceCounter":
            uc.mem_write(a0, struct.pack("<Q", time.monotonic_ns()))
            set_ret(uc, 1)
        elif fn == "GetTickCount64":
            set_ret(uc, _boot_ns() // 1_000_000)
        elif fn == "GetSystemTimeAsFileTime":
            uc.mem_write(a0, struct.pack("<Q", time.time_ns() // 100 + 116_444_736_000_000_000))
        elif fn == "BCryptGenRandom":
            uc.mem_write(a1, os.urandom(a2))
            set_ret(uc, 0)
        elif fn == "GetCurrentProcessId":
            set_ret(uc, 1234)
        elif fn == "GetActiveProcessorCount":
            set_ret(uc, 4)
        elif fn == "GetSystemInfo":
            uc.mem_write(a0, b"\x00" * 48)
            uc.mem_write(a0 + 32, struct.pack("<I", 4))
            set_ret(uc, 0)
        elif fn == "CreateThread":
            if is_arm64 or a2 == 0:
                set_ret(uc, 0)
                return
            rsp_now = uc.reg_read(x86c.UC_X86_REG_RSP)
            flags = struct.unpack("<Q", bytes(uc.mem_read(rsp_now + 0x28, 8)))[0] & 0xFFFFFFFF
            lp_tid = struct.unpack("<Q", bytes(uc.mem_read(rsp_now + 0x30, 8)))[0]
            if flags != 0:
                state["err"] = f"CreateThread unexpected dwCreationFlags={flags:#x}"
                uc.emu_stop()
                return
            tid = int(cur["next_tid"])
            cur["next_tid"] = tid + 1
            wh = main_h + tid
            tstack_sz = 0x40000
            tstack = int(cur["next_stack"])
            cur["next_stack"] = tstack + 0x10_0000
            uc.mem_map(tstack, tstack_sz, UC_PROT_ALL)
            t_rsp = tstack + tstack_sz - 0x1008  # Win64 RSP % 16 == 8 on entry
            uc.mem_write(t_rsp, struct.pack("<Q", thread_exit_sentinel))
            if lp_tid != 0:
                uc.mem_write(lp_tid, struct.pack("<I", tid))
            threads[wh] = {"state": "ready", "ctx": None, "init": (a2, t_rsp, a3), "joiners": [], "closed": False}
            ready_q.append(wh)
            emulate_ret(uc, wh)
            cur["yielded"] = True
            uc.emu_stop()
        elif fn == "WaitForSingleObject":
            th = threads.get(a0)
            if th is None or th["closed"]:
                set_ret(uc, 0xFFFFFFFF)
                return
            if th["state"] == "exited":
                set_ret(uc, 0)
                return
            joiners = th["joiners"]
            assert isinstance(joiners, list)
            joiners.append(ch)
            threads[ch]["state"] = "blocked_join"
            emulate_ret(uc, 0)
            cur["yielded"] = True
            uc.emu_stop()
        elif fn == "CloseHandle":
            th = threads.get(a0)
            if th is not None:
                if th["closed"]:
                    state["err"] = f"double CloseHandle on thread handle {a0:#x}"
                    uc.emu_stop()
                    return
                th["closed"] = True
            set_ret(uc, 1)
        elif fn == "AcquireSRWLockExclusive":
            if a0 == 0:
                state["err"] = "AcquireSRWLockExclusive(NULL)"
                uc.emu_stop()
                return
            owner = lock_owner.get(a0)
            if owner is None:
                lock_owner[a0] = ch
                uc.mem_write(a0, struct.pack("<Q", ch))
            elif owner == ch:
                state["err"] = f"AcquireSRWLockExclusive recursive deadlock on {a0:#x}"
                uc.emu_stop()
                return
            else:
                lock_waiters.setdefault(a0, []).append(ch)
                threads[ch]["state"] = "blocked_lock"
                emulate_ret(uc, 0)
                cur["yielded"] = True
                uc.emu_stop()
        elif fn == "ReleaseSRWLockExclusive":
            release_srw(uc, a0, ch)
        elif fn == "SleepConditionVariableSRW":
            if a0 == 0 or a1 == 0 or (a3 & 0xFFFFFFFF) != 0:
                state["err"] = f"SleepConditionVariableSRW bad args cv={a0:#x} mu={a1:#x} flags={a3:#x}"
                uc.emu_stop()
                return
            if not release_srw(uc, a1, ch):
                return
            cond_waiters.setdefault(a0, []).append((ch, a1))
            threads[ch]["state"] = "blocked_cond"
            emulate_ret(uc, 1)
            cur["yielded"] = True
            uc.emu_stop()
        elif fn == "WakeConditionVariable":
            ws = cond_waiters.get(a0)
            if ws:
                wh, m_addr = ws.pop(0)
                wake_cond_waiter(uc, wh, m_addr)
        elif fn == "WakeAllConditionVariable":
            ws = cond_waiters.get(a0)
            while ws:
                wh, m_addr = ws.pop(0)
                wake_cond_waiter(uc, wh, m_addr)
        elif fn == "Sleep":
            if ready_q:
                emulate_ret(uc, 0)
                cur["yielded"] = True
                uc.emu_stop()
            else:
                set_ret(uc, 0)
        elif fn == "GetCommandLineW":
            cmd_addr = heap_alloc(32)
            uc.mem_write(cmd_addr, "qq_emu.exe\x00".encode("utf-16-le"))
            set_ret(uc, cmd_addr)
        elif fn == "GetEnvironmentStringsW":
            env_addr = heap_alloc(16, zero=True)
            set_ret(uc, env_addr)
        elif fn == "FreeEnvironmentStringsW":
            set_ret(uc, 1)
        else:
            state["err"] = f"unhandled Win64 import {_dll}!{fn}"
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=stub_base, end=stub_base + 0xFFFF)
    deadline = time.monotonic() + 30.0
    try:
        while state["exit"] is None and state["err"] is None:
            if time.monotonic() > deadline:
                raise RuntimeError("win64-pe emulation timed out (30s)")
            if not ready_q:
                st_desc = ", ".join(f"{h:#x}:{t['state']}" for h, t in threads.items())
                raise RuntimeError(f"win64-pe deadlock (no ready threads): {st_desc}")
            ch = ready_q.pop(0)
            cur["h"] = ch
            cur["yielded"] = False
            th = threads[ch]
            if th["ctx"] is None:
                mu.context_restore(base_ctx)
                init_t = th["init"]
                assert isinstance(init_t, tuple)
                start_ip, start_sp, param = init_t
                mu.reg_write(x86c.UC_X86_REG_RIP, start_ip)
                mu.reg_write(x86c.UC_X86_REG_RSP, start_sp)
                mu.reg_write(x86c.UC_X86_REG_RCX, param)
                for vreg in (x86c.UC_X86_REG_RAX, x86c.UC_X86_REG_RDX, x86c.UC_X86_REG_R8, x86c.UC_X86_REG_R9, x86c.UC_X86_REG_R10, x86c.UC_X86_REG_R11):
                    mu.reg_write(vreg, 0)
                for reg, val in worker_canaries:
                    mu.reg_write(reg, val)
            else:
                mu.context_restore(th["ctx"])
            other_live = any(h != ch and t["state"] != "exited" for h, t in threads.items())
            pc = mu.reg_read(pc_reg)
            mu.emu_start(pc, 0, timeout=30_000_000, count=5000 if other_live else 0)
            th["ctx"] = mu.context_save()
            if state["exit"] is None and state["err"] is None and th["state"] == "ready":
                ready_q.append(ch)
    except UcError as e:
        raise RuntimeError(f"win64-pe UcError at pc={mu.reg_read(pc_reg):#x}: {e}") from e
    if state["err"]:
        raise RuntimeError(str(state["err"]))
    if state["exit"] is None:
        raise RuntimeError("win64-pe binary exited without ExitProcess")
    return int(state["exit"]), bytes(stdout), bytes(stderr)


def run_raw_arm64_kernel(binary: Path) -> bytes:
    img = binary.read_bytes()
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    code_sz = align_up(max(len(img), 0x10000), 0x1000)
    mu.mem_map(0x0, code_sz, UC_PROT_ALL)
    mu.mem_write(0x0, img)

    stack_base = 0x0100_0000
    mu.mem_map(stack_base, 0x10000, UC_PROT_ALL)
    mu.reg_write(a64c.UC_ARM64_REG_SP, stack_base + 0xF000)

    sentinel = 0x0200_0000
    mu.mem_map(sentinel, 0x1000, UC_PROT_ALL)
    mu.reg_write(a64c.UC_ARM64_REG_LR, sentinel)

    uart_base = 0x0900_0000
    mu.mem_map(uart_base, 0x1000, UC_PROT_ALL)
    uart_tx = bytearray()

    def on_mmio_write(_uc: Uc, _access: int, address: int, _size: int, value: int, _user: object) -> None:
        if address == uart_base:
            uart_tx.append(value & 0xFF)

    def on_code(uc: Uc, address: int, _size: int, _user: object) -> None:
        if address == sentinel:
            uc.emu_stop()
            return
        insn = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
        if insn in (0xD503207F, 0xD4200000):  # wfi / brk #0
            uc.emu_stop()

    mu.hook_add(UC_HOOK_MEM_WRITE, on_mmio_write, begin=uart_base, end=uart_base + 0xFFF)
    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(0x0, sentinel, timeout=5_000_000)
    return bytes(uart_tx)


def run_raw_x64(binary: Path) -> int:
    img = binary.read_bytes()
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    base = 0x10000
    mu.mem_map(base, align_up(max(len(img), 0x10000), 0x1000), UC_PROT_ALL)
    mu.mem_write(base, img)

    stack_base = 0x0100_0000
    mu.mem_map(stack_base, 0x10000, UC_PROT_ALL)
    sentinel = 0x0200_0000
    mu.mem_map(sentinel, 0x1000, UC_PROT_ALL)
    rsp = stack_base + 0xF000
    mu.mem_write(rsp, struct.pack("<Q", sentinel))
    mu.reg_write(x86c.UC_X86_REG_RSP, rsp)
    mu.emu_start(base, sentinel, timeout=5_000_000)
    return int(mu.reg_read(x86c.UC_X86_REG_RAX))


def probe_riscv() -> tuple[int, int]:
    # addi x10, x0, 21; addi x11, x0, 21; add x10, x10, x11
    code = struct.pack("<III", 0x01500513, 0x01500593, 0x00B50533)
    res: list[int] = []
    for mode in (UC_MODE_RISCV64, UC_MODE_RISCV32):
        mu = Uc(UC_ARCH_RISCV, mode)
        mu.mem_map(0x1000, 0x1000, UC_PROT_ALL)
        mu.mem_write(0x1000, code)
        mu.emu_start(0x1000, 0x1000 + len(code))
        res.append(int(mu.reg_read(rvc.UC_RISCV_REG_X10)))
    return res[0], res[1]


def check_linux_traps(binary: Path, run: Callable) -> None:
    for argc, code in enumerate((0x01, 0x05, 0x10), 1):
        result = run(binary, argv=[b"qq_emu"] * argc)
        assert result == (1, b"", f"qq trap 0x{code:02x}\n".encode()), (binary, argc, result)


def check_rv64_trap_retry(binary: Path) -> None:
    size = len(b"qq trap 0x01\n")
    writes = []

    def step(nr: int, fd: int, ptr: int, count: int) -> int:
        assert (nr, fd) == (64, 2)
        writes.append((ptr, count))
        return (-4, 3, size - 3)[len(writes) - 1] & 0xffff_ffff_ffff_ffff

    # Retry EINTR at the same address, then resume after the three bytes written.
    assert run_elf_rv64(binary, fd_step=step) == (1, b"", b"")
    start = writes[0][0]
    assert writes == [(start, size), (start, size), (start + 3, size - 3)]


def check_rv64_paths(qq: str, tmp: Path) -> None:
    src, binary = tmp / "paths.qq", tmp / "paths_rv64"
    src.write_text(r'''
main() int uses io alloc:
 p = sys_realpath("link/../f") else return 1
 assert(p == "/d/f")
 fd = open_fd(p, 0, 0)
 assert(fd == 13 && close_fd(fd) == 0)
 trust { free(p.ptr as *byte) }
 d = sys_read_dir("/d") else return 2
 assert(d.len==26&&d[0]==1&&d[1..4]==".a\0"&&d[4]==1&&d[5..10]=="file\0"&&d[10]==2&&d[11..15]=="dir\0"&&d[15]==3&&d[16..21]=="link\0"&&d[21]==0&&d[22..26]=="unk\0")
 trust { free(d.ptr as *byte) }
 0
''')
    build_target(qq, "riscv64-linux", src, binary, ["--verify-output"])
    for proc in (True, False):
        entries = ((b".", 8), (b"..", 4), (b".a", 8), (b"file", 8), (b"dir", 4), (b"link", 10), (b"unk", 0))
        records = b"".join(struct.pack("<QqHB5s", i, i, 24, kind, name) for i, (name, kind) in enumerate(entries, 1))
        batches = [-4, records[:72], records[72:], 0]
        closes = []

        def step(uc: Uc, nr: int, a0: int, a1: int, a2: int) -> int:
            if nr == 57:
                closes.append(a0)
                return 0
            if nr == 61:
                assert a0 == 13 and a1 % 8 == 0 and a2 >= 512
                batch = batches.pop(0)
                if isinstance(batch, int):
                    return batch
                uc.mem_write(a1, batch)
                return len(batch)
            if nr == 17:
                uc.mem_write(a0, b"/\0")
                return 2
            assert a0 == (1 << 64) - 100  # AT_FDCWD
            path = bytes(uc.mem_read(a1, 20)).split(b"\0")[0]
            if nr == 56:
                assert (path, a2) in ((b"link/../f", 0x280000), (b"/d/f", 0x80000), (b"/d", 0x90000))
                return 13
            assert nr == 78 and uc.reg_read(rvc.UC_RISCV_REG_A3) == 4096
            if path == b"/proc/self/fd/13" and not proc:
                return -2
            target = {b"/proc/self/fd/13": b"/d/f", b"/link": b"d/sub"}.get(path)
            if not target:
                return -22
            uc.mem_write(a2, target)
            return len(target)

        assert run_elf_rv64(binary, fs_step=step) == (0, b"", b"")
        assert closes == [13, 13, 13] and not batches


def run_elf_rv64(
    binary: Path, argv: list[bytes] | None = None, *, env: tuple[bytes, ...] = (),
    fd_step: Callable | None = None, fs_step: Callable | None = None,
    affinity: bytes | None = None, slice_insns: int = 1500, aligned_reads: bool = False,
) -> tuple[int, bytes, bytes]:
    mu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV64)
    if aligned_reads:
        def check_load(_uc: Uc, _access: int, address: int, size: int, _value: int, _user: object) -> None:
            assert address % size == 0, f"{binary.name}: misaligned {size}-byte read at {address:#x}"
        mu.hook_add(UC_HOOK_MEM_READ, check_load)
    # Enable RV64F/D hardware FPU (MSTATUS.FS = Dirty = 0x6000), matching Linux kernel startup.
    mu.reg_write(rvc.UC_RISCV_REG_MSTATUS, mu.reg_read(rvc.UC_RISCV_REG_MSTATUS) | 0x6000)
    e_entry, sp, map_range = _map_linux64(mu, binary, "EM_RISCV", argv or [b"qq_rv64"], env)
    mu.reg_write(rvc.UC_RISCV_REG_SP, sp)
    mu.reg_write(rvc.UC_RISCV_REG_PC, e_entry)
    main_ctx = mu.context_save()

    heap_cur = 0x2000_0000
    allocs: dict[int, int] = {}
    stdout = bytearray()
    stderr = bytearray()
    state: dict[str, object] = {"exit": None, "err": None}

    threads: dict[int, dict[str, object]] = {1: {"state": "ready", "ctx": main_ctx, "clear_tid": 0}}
    ready_q: list[int] = [1]
    futex_q: dict[tuple[int, bool], list[int]] = {}
    cur = {"tid": 1, "next_tid": 2}

    def alloc_region(sz: int) -> int:
        nonlocal heap_cur
        asz = align_up(max(sz, 0x1000), 0x1000)
        addr = heap_cur
        heap_cur += asz + 0x1000
        map_range(addr, asz)
        allocs[addr] = asz
        return addr

    def wake_futex(uaddr: int, private: bool, count: int) -> int:
        q = futex_q.get((uaddr, private))
        if not q:
            return 0
        woken = 0
        while q and woken < count:
            wtid = q.pop(0)
            if threads[wtid]["state"] == "futex_wait":
                threads[wtid]["state"] = "ready"
                ready_q.append(wtid)
                woken += 1
        return woken

    def hook_intr(uc: Uc, intno: int, _user: object) -> None:
        tid = int(cur["tid"])
        pc = uc.reg_read(rvc.UC_RISCV_REG_PC)
        if intno != 8:  # 8 = ECALL from U-mode
            state["err"] = f"riscv64 trap intno={intno} at pc={pc:#x}"
            uc.emu_stop()
            return
        nr = uc.reg_read(rvc.UC_RISCV_REG_A7)
        a0 = uc.reg_read(rvc.UC_RISCV_REG_A0)
        a1 = uc.reg_read(rvc.UC_RISCV_REG_A1)
        a2 = uc.reg_read(rvc.UC_RISCV_REG_A2)
        a4 = uc.reg_read(rvc.UC_RISCV_REG_A4)
        if fs_step and nr in (17, 56, 57, 61, 78):
            uc.reg_write(rvc.UC_RISCV_REG_A0, fs_step(uc, nr, a0, a1, a2))
            return
        if fd_step and nr in (57, 63, 64, 208, 242):
            if nr == 242:
                assert uc.reg_read(rvc.UC_RISCV_REG_A3) == 1 << 19  # O_CLOEXEC
            uc.reg_write(rvc.UC_RISCV_REG_A0, fd_step(nr, a0, a1, a2))
            return
        if nr == 64:  # write
            chunk = bytes(uc.mem_read(a1, a2))
            if a0 == 1:
                stdout.extend(chunk)
            elif a0 == 2:
                stderr.extend(chunk)
            uc.reg_write(rvc.UC_RISCV_REG_A0, a2)
        elif nr == 134:  # rt_sigaction(SIGPIPE, SIG_IGN)
            assert (a0, uc.reg_read(rvc.UC_RISCV_REG_A3)) == (13, 8)
            if a2:
                assert a2 % 16 == 0
                uc.mem_write(a2, bytes(24))  # inherited SIG_DFL for child processes
            assert uc.mem_read(a1, 24) == struct.pack("<3Q", 1, 0, 0)
            uc.reg_write(rvc.UC_RISCV_REG_A0, 0)
        elif nr == 94:  # exit_group
            state["exit"] = a0 & 0xFF
            uc.emu_stop()
        elif nr == 93:  # exit (thread exit + CLONE_CHILD_CLEARTID futex wake)
            ct = int(threads[tid]["clear_tid"])
            if ct != 0:
                uc.mem_write(ct, struct.pack("<I", 0))
                wake_futex(ct, False, 1)
            threads[tid]["state"] = "exited"
            if all(t["state"] == "exited" for t in threads.values()):
                state["exit"] = a0 & 0xFF
            uc.emu_stop()
        elif nr == 220:  # clone(flags, stack, ptid, tls, ctid) [RISC-V CLONE_BACKWARDS]
            if (a1 & 15) != 0:
                state["err"] = f"riscv64 clone stack {a1:#x} not 16B aligned"
                uc.emu_stop()
                return
            ctid = int(cur["next_tid"])
            cur["next_tid"] = ctid + 1
            if (a0 & 0x00100000) and a2:  # CLONE_PARENT_SETTID
                uc.mem_write(a2, struct.pack("<I", ctid))
            if (a0 & 0x01000000) and a4:  # CLONE_CHILD_SETTID
                uc.mem_write(a4, struct.pack("<I", ctid))
            clear_tid = a4 if (a0 & 0x00200000) else 0  # CLONE_CHILD_CLEARTID
            saved_sp = uc.reg_read(rvc.UC_RISCV_REG_SP)
            uc.reg_write(rvc.UC_RISCV_REG_A0, 0)
            uc.reg_write(rvc.UC_RISCV_REG_SP, a1)
            child_ctx = uc.context_save()
            uc.reg_write(rvc.UC_RISCV_REG_SP, saved_sp)
            uc.reg_write(rvc.UC_RISCV_REG_A0, ctid)
            threads[ctid] = {"state": "ready", "ctx": child_ctx, "clear_tid": clear_tid, "pc_next": pc}
            ready_q.append(ctid)
            threads[tid]["pc_next"] = pc
            uc.emu_stop()
        elif nr == 98:  # futex(uaddr, op, val, timeout, uaddr2, val3)
            op, val = a1 & 0xFFFF_FFFF, a2 & 0xFFFF_FFFF
            if op in (0, 128):  # FUTEX_WAIT / FUTEX_WAIT_PRIVATE
                priv = op == 128
                if struct.unpack("<I", bytes(uc.mem_read(a0, 4)))[0] != val:
                    uc.reg_write(rvc.UC_RISCV_REG_A0, (-11) & 0xFFFF_FFFF_FFFF_FFFF)
                else:
                    uc.reg_write(rvc.UC_RISCV_REG_A0, 0)
                    threads[tid]["state"] = "futex_wait"
                    threads[tid]["pc_next"] = pc
                    futex_q.setdefault((a0, priv), []).append(tid)
                    uc.emu_stop()
            elif op in (1, 129):  # FUTEX_WAKE / FUTEX_WAKE_PRIVATE
                uc.reg_write(rvc.UC_RISCV_REG_A0, wake_futex(a0, op == 129, val))
            else:
                state["err"] = f"unhandled riscv64 futex op {op}"
                uc.emu_stop()
        elif nr == 101:  # nanosleep
            uc.reg_write(rvc.UC_RISCV_REG_A0, 0)
        elif nr == 222:  # mmap
            uc.reg_write(rvc.UC_RISCV_REG_A0, alloc_region(a1))
        elif nr == 226:  # mprotect(addr, len, PROT_NONE)
            uc.reg_write(rvc.UC_RISCV_REG_A0, _protect_guard(uc, allocs, a0, a1, a2))
        elif nr == 215:  # munmap
            allocs.pop(a0, None)
            uc.reg_write(rvc.UC_RISCV_REG_A0, 0)
        elif nr == 216:  # mremap
            new_addr = alloc_region(a2)
            copy_n = min(a1, a2)
            if copy_n > 0:
                uc.mem_write(new_addr, bytes(uc.mem_read(a0, copy_n)))
            allocs.pop(a0, None)
            uc.reg_write(rvc.UC_RISCV_REG_A0, new_addr)
        elif nr == 113:  # clock_gettime
            uc.reg_write(rvc.UC_RISCV_REG_A0, _clock_gettime(uc, a0, a1))
        elif nr == 123:  # sched_getaffinity
            assert a0 == 0 and a2 % 8 == 0
            if affinity is None or len(affinity) > a1:
                uc.reg_write(rvc.UC_RISCV_REG_A0, (-22) & 0xFFFF_FFFF_FFFF_FFFF)
            else:
                assert len(affinity) % 8 == 0
                uc.mem_write(a2, affinity)
                uc.reg_write(rvc.UC_RISCV_REG_A0, len(affinity))
        elif nr == 278:  # getrandom
            uc.mem_write(a0, os.urandom(a1))
            uc.reg_write(rvc.UC_RISCV_REG_A0, a1)
        else:
            state["err"] = f"unhandled riscv64 Linux syscall {nr}"
            uc.emu_stop()

    mu.hook_add(UC_HOOK_INTR, hook_intr)
    deadline = time.monotonic() + 30.0
    try:
        while state["exit"] is None and state["err"] is None:
            if time.monotonic() > deadline:
                raise RuntimeError("riscv64-linux timed out")
            if not ready_q:
                raise RuntimeError("riscv64-linux deadlock: no runnable threads")
            tid = ready_q.pop(0)
            cur["tid"] = tid
            th = threads[tid]
            mu.context_restore(th["ctx"])
            if "pc_next" in th:
                mu.reg_write(rvc.UC_RISCV_REG_PC, int(th.pop("pc_next")))
            other_live = any(t != tid and info["state"] != "exited" for t, info in threads.items())
            pc = mu.reg_read(rvc.UC_RISCV_REG_PC)
            mu.emu_start(pc, 0, timeout=30_000_000, count=slice_insns if other_live else 0)
            th["ctx"] = mu.context_save()
            if state["exit"] is None and state["err"] is None and th["state"] == "ready":
                ready_q.append(tid)
    except UcError as e:
        pc = mu.reg_read(rvc.UC_RISCV_REG_PC)
        raise RuntimeError(f"riscv64-linux UcError at pc={pc:#x}: {e}") from e
    if state["err"]:
        raise RuntimeError(state["err"])
    if state["exit"] is None:
        raise RuntimeError("riscv64-linux binary exited without exit_group")
    return int(state["exit"]), bytes(stdout), bytes(stderr)


def run_raw_rv64_kernel(binary: Path, *, require_return: bool = False, aligned_reads: bool = False) -> bytes:
    img = binary.read_bytes()
    mu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV64)
    base = 0x8000_0000
    mu.mem_map(base, align_up(max(len(img), 0x10000), 0x1000), UC_PROT_ALL)
    mu.mem_write(base, img)

    stack_base = 0x8100_0000
    mu.mem_map(stack_base, 0x10000, UC_PROT_ALL)
    mu.reg_write(rvc.UC_RISCV_REG_SP, stack_base + 0xF000)

    sentinel = 0x8200_0000
    mu.mem_map(sentinel, 0x1000, UC_PROT_ALL)
    mu.reg_write(rvc.UC_RISCV_REG_RA, sentinel)

    uart_base = 0x1000_0000
    mu.mem_map(uart_base, 0x1000, UC_PROT_ALL)
    # NS16550A LSR (+5) bit 5 (THRE) | bit 6 (TEMT) = 0x60 (TX ready)
    mu.mem_write(uart_base + 5, b"\x60")
    uart_tx = bytearray()

    def on_mmio_write(_uc: Uc, _access: int, address: int, _size: int, value: int, _user: object) -> None:
        if address == uart_base:
            uart_tx.append(value & 0xFF)

    def on_code(uc: Uc, address: int, _size: int, _user: object) -> None:
        if address == sentinel:
            uc.emu_stop()
            return
        insn = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
        if insn in (0x10500073, 0x00100073):  # wfi / ebreak
            uc.emu_stop()

    if aligned_reads:
        # Unicorn permits unaligned reads that may trap on a raw RV64 target.
        def check_load(_uc: Uc, _access: int, address: int, size: int, _value: int, _user: object) -> None:
            assert address % size == 0, f"{binary.name}: misaligned {size}-byte read at {address:#x}"
        mu.hook_add(UC_HOOK_MEM_READ, check_load)
    mu.hook_add(UC_HOOK_MEM_WRITE, on_mmio_write, begin=uart_base, end=uart_base + 0xFFF)
    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(base, sentinel, timeout=5_000_000)
    if require_return and mu.reg_read(rvc.UC_RISCV_REG_PC) != sentinel:
        raise AssertionError(f"{binary.name}: kernel stopped before returning")
    return bytes(uart_tx)


def check_rv64_str_eq(qq: str, tmp: Path) -> None:
    src = tmp / "str_eq.qq"
    src.write_text("""
main():
 a byte[32]; b byte[32]
 for i..8:
  for j..8:
   for n in [0,1,7,8,9,15,16,17,23,24]:
    assert((a[i..i+n] as str)==(b[j..j+n] as str))
    if n>0:
     b[j+n-1]=1
     assert((a[i..i+n] as str)!=(b[j..j+n] as str))
     b[j+n-1]=0
""")
    raw = tmp / "rv64_str_eq.raw"
    build_target(qq, "riscv64-raw", src, raw, ["--freestanding", "--stack-limit", "4096", "--release"])
    run_raw_rv64_kernel(raw, require_return=True, aligned_reads=True)
    linux = tmp / "rv64_str_eq.elf"
    build_target(qq, "riscv64-linux", src, linux, ["--release"])
    rc, out, err = run_elf_rv64(linux, aligned_reads=True)
    assert (rc, out, err) == (0, b"", b""), (rc, out, err)


def run_raw_rv32_kernel(binary: Path) -> tuple[bytes, int]:
    img = binary.read_bytes()
    mu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    base = 0x8000_0000
    mu.mem_map(base, align_up(max(len(img), 0x10000), 0x1000), UC_PROT_ALL)
    mu.mem_write(base, img)

    stack_base = 0x8100_0000
    mu.mem_map(stack_base, 0x10000, UC_PROT_ALL)
    mu.reg_write(rvc.UC_RISCV_REG_SP, stack_base + 0xF000)

    sentinel = 0x8200_0000
    mu.mem_map(sentinel, 0x1000, UC_PROT_ALL)
    mu.reg_write(rvc.UC_RISCV_REG_RA, sentinel)

    uart_base = 0x1000_0000
    mu.mem_map(uart_base, 0x1000, UC_PROT_ALL)
    mu.mem_write(uart_base + 5, b"\x60")
    uart_tx = bytearray()

    def on_mmio_write(_uc: Uc, _access: int, address: int, _size: int, value: int, _user: object) -> None:
        if address == uart_base:
            uart_tx.append(value & 0xFF)

    image_end = base + len(img)
    checked: set[int] = set()
    stop_op = None
    stop_ops = {0x10500073: "wfi", 0x00100073: "ebreak"}

    def on_image_write(_uc: Uc, _access: int, address: int, size: int, _value: int, _user: object) -> None:
        # Each cached check covers four bytes, including when the PC is only two-byte aligned.
        checked.difference_update(range(address - 3, address + size))

    def on_code(uc: Uc, address: int, _size: int, _user: object) -> None:
        nonlocal stop_op
        if address in checked:
            return
        if address == sentinel:
            uc.emu_stop()
            return
        insn = struct.unpack("<I", uc.mem_read(address, 4))[0]
        stop_op = stop_ops.get(insn)
        if stop_op is not None:
            uc.emu_stop()
        elif base <= address <= image_end - 4:
            checked.add(address)

    mu.hook_add(UC_HOOK_MEM_WRITE, on_mmio_write, begin=uart_base, end=uart_base + 0xFFF)
    if len(img) >= 4:
        mu.hook_add(UC_HOOK_MEM_WRITE, on_image_write, begin=base, end=image_end - 1)
    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(base, sentinel, timeout=5_000_000)
    pc = mu.reg_read(rvc.UC_RISCV_REG_PC)
    if pc != sentinel:
        reason = stop_op or ("five-second Unicorn timeout" if mu.query(UC_QUERY_TIMEOUT) else "Unicorn stopped")
        raise AssertionError(f"{binary.name}: kernel stopped before returning at {pc:#x}: {reason}")
    return bytes(uart_tx), int(mu.reg_read(rvc.UC_RISCV_REG_A0)) & 0xFFFFFFFF


def check_wide_unpack(qq: str, target: str, tmp: Path) -> None:
    if __package__:
        from .cases.replacement import CASES
    else:
        from cases.replacement import CASES
    src, binary = tmp / "wide.qq", tmp / ("wide_" + target)
    src.write_text(next(c.code for c in CASES if c.name == "tuple_unpack_wide_cleanup"))
    flags = ["--freestanding", "--stack-limit", "4096"] if target.endswith("-raw") else None
    build_target(qq, target, src, binary, flags)
    if target == "riscv32-raw":
        run_raw_rv32_kernel(binary)
    elif target == "riscv64-raw":
        run_raw_rv64_kernel(binary, require_return=True)  # Unlike the UART sample, this must return.
    else:
        result = run_elf_rv64(binary)
        assert result == (0, b"", b""), (target, "wide unpack", result)


def run_linux_vm(share_dir: Path, timeout_sec: int = 25) -> tuple[int, str]:
    r = subprocess.run([str(VM_BIN), str(share_dir), str(timeout_sec)], capture_output=True)
    out = r.stdout.decode("utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"qq-linux-vm failed rc={r.returncode}: {r.stderr.decode('utf-8', errors='replace')}")
    exit_code = 1
    for line in out.splitlines():
        if line.strip().startswith("__QQ_VM_EXIT__="):
            exit_code = int(line.strip().split("=", 1)[1])
    return exit_code, out


def main() -> int:
    ap = argparse.ArgumentParser(description="Self-contained multi-arch execution smoke suite")
    ap.add_argument("--compiler", default=str(ROOT / "bin" / "qq"))
    ap.add_argument("--ui-crc", default="0x4ca56efd")
    ap.add_argument("--run-pe", help="Run a single x86_64 or aarch64 PE32+ executable in Unicorn")
    ap.add_argument("--run-elf-arm64", help="Run a single aarch64-linux ELF64 in Unicorn")
    args = ap.parse_args()

    if args.run_pe:
        if not HAS_UNICORN:
            print("Unicorn venv missing (.local/emu/venv)", file=sys.stderr)
            return 2
        rc, out, err = run_pe64(Path(args.run_pe))
        sys.stdout.buffer.write(out)
        sys.stderr.buffer.write(err)
        return rc

    if args.run_elf_arm64:
        if not HAS_UNICORN:
            print("Unicorn venv missing (.local/emu/venv)", file=sys.stderr)
            return 2
        rc, out, err = run_elf_arm64(Path(args.run_elf_arm64), hwcap=(1 << 7) | (1 << 6))
        sys.stdout.buffer.write(out)
        sys.stderr.buffer.write(err)
        return rc

    qq = args.compiler
    ui_demo = ROOT / "examples" / "ui_demo.qq"
    kernel_a64 = ROOT / "examples" / "kernel_a64.qq"
    results: list[tuple[str, str, float]] = []

    with tempfile.TemporaryDirectory(prefix="qq_emu_") as td:
        tmp = Path(td)
        check_builtin_diagnostics(qq, tmp)
        smoke_src = tmp / "smoke_full.qq"
        trap_src = tmp / "trap_check.qq"
        bare_x64_src = tmp / "bare_x64.qq"
        par_src = tmp / "par_linux.qq"
        smoke_src.write_text(SMOKE_FULL_QQ)
        trap_src.write_text(TRAP_QQ)
        bare_x64_src.write_text(BARE_X64_QQ)
        par_src.write_text(PAR_LINUX_QQ)

        b_ui_x64 = tmp / "ui_x64_linux"
        b_ui_a64 = tmp / "ui_a64_linux"

        b_env_a64 = tmp / "env_a64_linux"
        if HAS_UNICORN or VM_BIN.exists():
            from x64_runtime import RUNTIME, RUNTIME_STDOUT, RUNTIME_STDERR, runtime_files

            env_src = tmp / "env_linux.qq"
            env_src.write_text(RUNTIME)
            build_target(qq, "aarch64-linux", env_src, b_env_a64)

        # 1. x86_64-linux via self-contained Blink 1.1.0
        if BLINK_BIN.exists():
            t0 = time.perf_counter()
            b_smoke = tmp / "smoke_x64_linux"
            b_trap = tmp / "trap_x64_linux"
            build_target(qq, "x86_64-linux", smoke_src, b_smoke)
            build_target(qq, "x86_64-linux", trap_src, b_trap)
            build_target(qq, "x86_64-linux", ui_demo, b_ui_x64)
            rc, out, err = run_blink(b_smoke)
            assert rc == 0 and b"EMU_FULL_OK" in out, f"x86_64-linux smoke failed: rc={rc} out={out!r} err={err!r}"
            check_linux_traps(b_trap, lambda path, argv: run_blink(path, argv[1:]))
            rc_u, out_u, err_u = run_blink(b_ui_x64)
            assert rc_u == 0 and args.ui_crc.encode() in out_u, f"x86_64-linux ui_demo failed: rc={rc_u} out={out_u!r} err={err_u!r}"
            results.append(("x86_64-linux (Blink)", f"PASS (full+trap+ui {args.ui_crc})", (time.perf_counter() - t0) * 1e3))
        else:
            results.append(("x86_64-linux (Blink)", "SKIP (.local/emu/bin/blink missing)", 0.0))

        if not HAS_UNICORN:
            results.append(("Unicorn targets", "SKIP (.local/emu/venv missing)", 0.0))
        else:
            # 2. aarch64-linux via Unicorn ARM64 (both HWCAP=0 scalar & HWCAP=CRC+SHA2!)
            t0 = time.perf_counter()
            b_a64_smoke = tmp / "smoke_a64_linux"
            b_a64_trap = tmp / "trap_a64_linux"
            build_target(qq, "aarch64-linux", smoke_src, b_a64_smoke)
            build_target(qq, "aarch64-linux", trap_src, b_a64_trap)
            build_target(qq, "aarch64-linux", ui_demo, b_ui_a64)
            check_fd_retry(qq, "aarch64-linux", run_elf_arm64, tmp)
            check_linux_env(b_env_a64, run_elf_arm64)
            check_cpu_count(qq, "aarch64-linux", run_elf_arm64, tmp)
            for hwcap_name, hwcap in (("scalar", 0), ("crc+sha2", (1 << 7) | (1 << 6))):
                rc, out, err = run_elf_arm64(b_a64_smoke, hwcap=hwcap)
                assert rc == 0 and b"EMU_FULL_OK" in out, f"aarch64-linux ({hwcap_name}) failed: rc={rc} out={out!r} err={err!r}"
            check_linux_traps(b_a64_trap, run_elf_arm64)
            rc_u, out_u, err_u = run_elf_arm64(b_ui_a64, hwcap=(1 << 7) | (1 << 6))
            assert rc_u == 0 and args.ui_crc.encode() in out_u, f"aarch64-linux ui_demo failed: rc={rc_u} out={out_u!r} err={err_u!r}"
            results.append(("aarch64-linux (Unicorn)", f"PASS (scalar+hwcap+trap+ui {args.ui_crc})", (time.perf_counter() - t0) * 1e3))

            # 3. x86_64-windows PE32+ via Unicorn Win64 loader (also ready for 0xAA64 aarch64-windows!)
            t0 = time.perf_counter()
            b_win_smoke = tmp / "smoke_x64_win.exe"
            b_win_trap = tmp / "trap_x64_win.exe"
            b_win_ui = tmp / "ui_x64_win.exe"
            win_trap_src = tmp / "trap_win.qq"
            win_trap_src.write_text("main() uses io: assert(false)\n")
            win_sync_src = tmp / "win_sync.qq"
            win_sync_src.write_text(WIN_SYNC_QQ)
            b_win_sync = tmp / "sync_x64_win.exe"
            build_target(qq, "x86_64-windows", smoke_src, b_win_smoke)
            build_target(qq, "x86_64-windows", win_trap_src, b_win_trap)
            build_target(qq, "x86_64-windows", ui_demo, b_win_ui)
            build_target(qq, "x86_64-windows", win_sync_src, b_win_sync)
            smoke_k32 = set(_pe_imports(b_win_smoke).get("kernel32.dll", []))
            assert not (smoke_k32 & {"CreateThread", "AcquireSRWLockExclusive", "SleepConditionVariableSRW"}), (
                f"x86_64-windows smoke unexpectedly imported sync APIs: {sorted(smoke_k32)}"
            )
            sync_k32 = set(_pe_imports(b_win_sync).get("kernel32.dll", []))
            want_sync = {
                "CreateThread", "WaitForSingleObject", "CloseHandle",
                "AcquireSRWLockExclusive", "ReleaseSRWLockExclusive",
                "SleepConditionVariableSRW", "WakeConditionVariable", "WakeAllConditionVariable",
                "GetActiveProcessorCount", "GetProcessHeap", "HeapAlloc", "HeapFree",
            }
            assert want_sync <= sync_k32, f"x86_64-windows sync missing kernel32 imports: {sorted(want_sync - sync_k32)}"
            rc, out, err = run_pe64(b_win_smoke)
            assert rc == 0 and b"EMU_FULL_OK" in out, f"x86_64-windows smoke failed: rc={rc} out={out!r} err={err!r}"
            rc_t, _, err_t = run_pe64(b_win_trap)
            assert rc_t == 1 and b"qq trap 0x01" in err_t, f"x86_64-windows trap failed: rc={rc_t} err={err_t!r}"
            rc_u, out_u, err_u = run_pe64(b_win_ui)
            assert rc_u == 0 and args.ui_crc.encode() in out_u, f"x86_64-windows ui_demo failed: rc={rc_u} out={out_u!r} err={err_u!r}"
            rc_s, out_s, err_s = run_pe64(b_win_sync)
            assert rc_s == 0 and b"WIN64_SYNC_OK" in out_s, f"x86_64-windows sync failed: rc={rc_s} out={out_s!r} err={err_s!r}"
            results.append(("x86_64-windows (Unicorn)", f"PASS (full+trap+sync+ui {args.ui_crc})", (time.perf_counter() - t0) * 1e3))

            # 4. aarch64-raw bare-metal PL011 UART kernel
            t0 = time.perf_counter()
            b_kern = tmp / "kernel_a64.bin"
            build_target(qq, "aarch64-raw", kernel_a64, b_kern, ["--freestanding", "--stack-limit", "4096"])
            uart = run_raw_arm64_kernel(b_kern)
            assert uart == b"qq-os: hello PL011\r\n", f"aarch64-raw UART mismatch: {uart!r}"
            results.append(("aarch64-raw (Unicorn)", f"PASS (PL011 UART: {uart.decode().strip()!r})", (time.perf_counter() - t0) * 1e3))

            # 5. x86_64-raw bare-metal freestanding image
            t0 = time.perf_counter()
            b_raw_x64 = tmp / "bare_x64.bin"
            build_target(qq, "x86_64-raw", bare_x64_src, b_raw_x64, ["--freestanding"])
            m = (1 << 64) - 1
            s = 7
            for i in range(16):
                s = ((s * 31 + i + 1) & m) ^ (s >> 3)
            a_exp = s
            for i in range(8):
                s = ((s * 31 + i + 1) & m) ^ (s >> 3)
            want = a_exp ^ s
            got = run_raw_x64(b_raw_x64)
            assert got == want, f"x86_64-raw mismatch: got={got:#x} want={want:#x}"
            results.append(("x86_64-raw (Unicorn)", f"PASS (rax={got:#x})", (time.perf_counter() - t0) * 1e3))

            # 6. RISC-V Linux ELF64 and RV64/RV32 raw UART kernels
            t0 = time.perf_counter()
            r64, r32 = probe_riscv()
            assert r64 == 42 and r32 == 42, f"riscv probe failed: {r64}, {r32}"
            kernel_rv64 = ROOT / "examples" / "kernel_rv64.qq"
            b_rv_trap = tmp / "trap_rv64"
            build_target(qq, "riscv64-linux", trap_src, b_rv_trap)
            b_rv_smoke = tmp / "smoke_rv64_linux"
            b_rv_ui = tmp / "ui_rv64_linux"
            build_target(qq, "riscv64-linux", smoke_src, b_rv_smoke)
            build_target(qq, "riscv64-linux", ui_demo, b_rv_ui)
            check_fd_retry(qq, "riscv64-linux", run_elf_rv64, tmp)
            check_rv64_paths(qq, tmp)
            b_env_rv64 = tmp / "env_rv64_linux"
            build_target(qq, "riscv64-linux", env_src, b_env_rv64)
            check_linux_env(b_env_rv64, run_elf_rv64)
            check_cpu_count(qq, "riscv64-linux", run_elf_rv64, tmp)
            check_wide_unpack(qq, "riscv64-linux", tmp)
            b_rv_par = tmp / "par_rv64_linux"
            b_rv_par_rel = tmp / "par_rv64_linux_rel"
            build_target(qq, "riscv64-linux", par_src, b_rv_par)
            build_target(qq, "riscv64-linux", par_src, b_rv_par_rel, ["--release"])
            rc, out, err = run_elf_rv64(b_rv_smoke)
            assert rc == 0 and b"EMU_FULL_OK" in out, f"riscv64-linux smoke failed: rc={rc} out={out!r} err={err!r}"
            check_linux_traps(b_rv_trap, run_elf_rv64)
            check_rv64_trap_retry(b_rv_trap)
            rc_u, out_u, err_u = run_elf_rv64(b_rv_ui)
            assert rc_u == 0 and args.ui_crc.encode() in out_u, f"riscv64-linux ui_demo failed: rc={rc_u} out={out_u!r} err={err_u!r}"
            for pb in (b_rv_par, b_rv_par_rel):
                rc_p, out_p, err_p = run_elf_rv64(pb)
                assert rc_p == 0 and b"VM_PAR_THREADS_OK" in out_p, f"riscv64-linux {pb.name} failed: rc={rc_p} out={out_p!r} err={err_p!r}"
            results.append(("riscv64-linux (Unicorn)", f"PASS (full+trap+mt+ui {args.ui_crc})", (time.perf_counter() - t0) * 1e3))
            t1 = time.perf_counter()
            b_rv_kern = tmp / "kernel_rv64.bin"
            kernel_flags = ["--freestanding", "--stack-limit", "4096"]
            build_target(qq, "riscv64-raw", kernel_rv64, b_rv_kern, kernel_flags)
            uart_rv = run_raw_rv64_kernel(b_rv_kern)
            assert uart_rv == b"qq-os: hello NS16550A rv64\r\n", f"riscv64-raw UART mismatch: {uart_rv!r}"
            check_wide_unpack(qq, "riscv64-raw", tmp)
            check_rv64_str_eq(qq, tmp)
            results.append(("riscv64-raw (Unicorn)", f"PASS (NS16550A UART: {uart_rv.decode().strip()!r})", (time.perf_counter() - t1) * 1e3))
            kernel_rv32 = ROOT / "examples" / "kernel_rv32.qq"
            b_rv32_kern = tmp / "kernel_rv32.bin"
            build_target(qq, "riscv32-raw", kernel_rv32, b_rv32_kern, kernel_flags)
            t2 = time.perf_counter()
            uart32, rv32_a0 = run_raw_rv32_kernel(b_rv32_kern)
            assert uart32 == b"qq-os: hello NS16550A rv32\r\ncrc=0xcbf43926\r\n" and rv32_a0 == 0x51513200, (
                f"riscv32-raw mismatch: uart={uart32!r} a0={rv32_a0:#x}"
            )
            check_wide_unpack(qq, "riscv32-raw", tmp)
            results.append(("riscv32-raw (Unicorn)", f"PASS ({b_rv32_kern.stat().st_size} B, a0={rv32_a0:#x})", (time.perf_counter() - t2) * 1e3))

        # 7. Real Linux 7.3 SMP micro-VM (native aarch64-linux + Rosetta 2 x86_64-linux + clone/futex threads!)
        if VM_BIN.exists():
            t0 = time.perf_counter()
            if not b_ui_a64.exists():
                build_target(qq, "aarch64-linux", ui_demo, b_ui_a64)
            if not b_ui_x64.exists():
                build_target(qq, "x86_64-linux", ui_demo, b_ui_x64)
            b_par_a64 = tmp / "par_a64_linux"
            b_par_a64_rel = tmp / "par_a64_linux_rel"
            b_par_x64 = tmp / "par_x64_linux"
            build_target(qq, "aarch64-linux", par_src, b_par_a64)
            build_target(qq, "aarch64-linux", par_src, b_par_a64_rel, ["--release"])
            build_target(qq, "x86_64-linux", par_src, b_par_x64)
            # The runtime probe re-execs itself. Capture stdout separately from the VM console.
            paths = ["/mnt/" + str(p.relative_to(tmp)) for p in runtime_files(tmp)]
            cmd = shlex.join(["/mnt/env_a64_linux", *paths])
            (tmp / "run.sh").write_text(
                "#!/bin/sh\nset -e\n"
                "unset QQ_PROB\n"
                "QQ_PROBE_EMPTY= QQ_PROBE=a=b /mnt/env_a64_linux QQ_PROBE=argv\n"
                f"proc=$(QQ_X64_TEST='a=b c' TMPDIR={shlex.quote(paths[0])} {cmd})\n"
                'echo "VM_PROC[$proc]"\n'
                "/mnt/ui_a64_linux\n"
                "/mnt/par_a64_linux\n"
                "/mnt/par_a64_linux_rel\n"
                "/rosetta/rosetta /mnt/ui_x64_linux\n"
                "/rosetta/rosetta /mnt/par_x64_linux\n"
                "echo VM_SMP_ALL_OK\n"
            )
            ec, out = run_linux_vm(tmp)
            out = out.replace("\r\n", "\n")
            assert "ARM_ENV_OK" in out, f"Linux micro-VM env failed: {out!r}"
            assert RUNTIME_STDERR in out and f"VM_PROC[{RUNTIME_STDOUT}]" in out, f"Linux micro-VM exec failed: {out!r}"
            assert ec == 0 and out.count(args.ui_crc) >= 2 and out.count("VM_PAR_THREADS_OK") == 3 and "VM_SMP_ALL_OK" in out, (
                f"Linux micro-VM failed: ec={ec} out={out!r}"
            )
            results.append(("Linux 7.3 SMP VM (VZ+Ros)", f"PASS (a64+x64+a64-mt+x64-mt {args.ui_crc})", (time.perf_counter() - t0) * 1e3))
        else:
            results.append(("Linux 7.3 SMP VM (VZ+Ros)", "SKIP (.local/emu/bin/qq-linux-vm missing)", 0.0))

    for name, status, ms in results:
        print(f"  {name:<26} {status} ({ms:.0f} ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
