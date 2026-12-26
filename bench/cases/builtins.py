"""Checked calls only. No runtime or host capabilities are needed."""
from . import ALL_RT_INTERP_PROFILES, Case


def _check(name, calls, code="", **options):
    params = "p *uint, cp const *uint, b *byte, cb const *byte, u uint, i int"
    src = "".join(
        f"f{n}({params}) uses io alloc mem net sync panic mmio:\n {call}\n return\n"
        for n, call in enumerate(calls)
    )
    return Case("builtin_" + name, "cap", "check", "err:" + code if code else "pass", src,
                min_count=len(calls), selfhost_strict=True, **options)


CASES = [
    Case("builtin_unix_ms_effect", "cap", "check", "err:E105", "f() int: sys_unix_ms()\n",
         must_contain=("io",), selfhost_strict=True),
    Case("builtin_unix_ms_freestanding", "cap", "check", "err:E135", "f() int uses io: sys_unix_ms()\n",
         check_flags=("--freestanding",), selfhost_strict=True),
    _check("arity", (
        "sizeof()", "alignof(uint,0)", "uint()", "load()", "store(p)", "memzero(b)",
        "memcpy(b,cb)", "alloc()", "puts()", 'eputs("s",1)', "print_u()", "print_i(i,0)",
        "print_f()", "write_fd(i,cb)", "read_fd(i,b)", 'open_fd("x",0)', "close_fd()",
        "file_size(i,0)", "file_exists()", "arg()", "run_proc(p)", 'getenv("x",0)',
        "exit()", "assert(true,0)", "trap(0)", "align_up(u)",
    ), "E111", must_contain=("'store' expects 2 argument(s), got 1", "'trap' expects 0 argument(s), got 1")),
    _check("arity_runtime", (
        "free()", "realloc(b)", "args_len(0)", "remove_file()", "mkdir()", "chmod_exec()",
        "clock_ns(1)", "sys_unix_ms(1)", "sys_clock_ms()", "sys_path_kind()", "sys_read_dir()", "sys_rename()", "sys_rmdir()",
        "sys_realpath()", "sys_getpid(1)", "atomic_load()", "atomic_store(p)", "atomic_add()",
        "atomic_sub()", "atomic_xchg()", "atomic_cas(p,u)", "thread_spawn(u)", "thread_join()",
        "sleep_ns()", "cpu_count(0)", "mutex_new(0)", "mutex_free()", "mutex_lock()",
        "mutex_unlock()", "cond_new(0)", "cond_free()", "cond_wait()", "cond_signal()",
        "cond_broadcast()", "tcp_listen()", "tcp_connect()", "tcp_local_port()", "tcp_accept()",
        "fd_set_nonblock()", "poll_fds()", "crc32_u8()", "crc32_u32()", "crc32_u64()",
        "popcnt()", "clz()", "ctz()", "bswap32()", "bswap64()", "sys_random()", "asm_u32()",
        'tcp_connect("x",1,false,i,i)',
        "sha256_block()", "drop_val()", "umulh()",
    ), "E111"),
    _check("types", (
        "puts(1)", 'print_u("x")', "print_f(true)", "assert(1)", "alloc(false)",
        'align_up(u,"x")', "getenv(true)", "sys_read_dir(1)", 'open_fd("x",0,true)',
        "arg(false)", "atomic_store(p,true)", 'popcnt("x")', "sleep_ns(true)",
        'tcp_connect("x",1,i)', 'tcp_connect("x",1,false,true)',
        'tcp_connect("x",false)', "fd_set_nonblock(i,1)", "thread_spawn(false,u)",
    ), "E116", must_contain=("argument 1 of 'puts' expects 'str', got 'uint'",
                            "argument 4 of 'tcp_connect' expects 'int', got 'bool'")),
    Case("builtin_call_origin", "cap", "check", "err:E116",
         """shadow(puts fn(uint)): puts(false)
nested(n uint) uint: align_up(n,align_up(false,n))
extra() uses io: print_u(false,missing)
""", min_count=3, allow_extra=("E111", "E108"), selfhost_strict=True,
         must_contain=("argument 1 of 'puts' expects 'uint', got 'bool'",
                       "argument 1 of 'align_up' expects 'uint', got 'bool'",
                       "argument 1 of 'print_u' expects 'uint', got 'bool'",
                       "undefined identifier 'missing'"),
         must_not_contain_re=r"argument 1 of 'puts' expects (?!'uint')|argument 2 of 'align_up'"),
    Case("builtin_asm_u32_constant_types", "cap", "check", "pass",
         """const N=17
const B byte=8
const W word=0xd503201f
f() uses mmio:
 asm_u32(N)
 asm_u32(B)
 asm_u32(W)
g<T>() uses mmio: asm_u32(sizeof(T) as word)
h<T>() uses mmio: asm_u32(T.size as word)
i() uses mmio:
 g<byte>()
 h<uint>()
""", selfhost_strict=True),
    Case("builtin_asm_u32_narrowing_constant", "cap", "check", "err:E116",
         """const SMALL uint=17
const BIG uint=4294967296
f() uses mmio:
 asm_u32(SMALL)
 asm_u32(BIG)
""", min_count=2, selfhost_strict=True,
         must_contain=("expects 'word', got 'uint'", "outside 0..4294967295")),
    Case("builtin_asm_u32_dynamic_integer", "cap", "check", "err:E124",
         """f(n uint) uses mmio:
 asm_u32(n)
 asm_u32(n+1)
""", min_count=2, selfhost_strict=True,
         must_not_contain_re=r"type mismatch: expected 'word'|expects 'word', got 'uint'"),
    Case("builtin_asm_u32_const_scope", "cap", "check", "err:E124",
         """umulh(x,y uint) uint: x+y
const K word=17
f(K word) uses mmio:
 g=|| { asm_u32(K) }
 g()
h() uses mmio: asm_u32(umulh(1,2) as word)
""", min_count=2, selfhost_strict=True),
    _check("pointers", (
        "load(u)", "store(u,u)", "store(p,false)", "memzero(u,1)", "memzero(b,true)",
        "memcpy(b,u,1)", "memcpy(b,cb,false)", "atomic_load(u)", "free(u)",
        "realloc(b,false)", "close_fd(false)", "read_fd(i,u,1)", "write_fd(i,cb,false)",
        "run_proc(u,p,1)", "drop_val(u)",
    ), "E116", must_contain=("memcpy source expects a pointer, got 'uint'", "'load' expects a pointer, got 'uint'",
                            "argument 2 of 'store' expects 'uint', got 'bool'",
                            "argument 3 of 'write_fd' expects 'uint', got 'bool'")),
    _check("readonly", (
        "store(cp,u)", "memzero(cb,0)", "memcpy(cb,b,0)", "free(cb)", "realloc(cb,1)",
    ), "E114"),
    _check("extra", ('puts("x",absent)', "args_len(absent)", "uint(u,absent)"), "E111",
           allow_extra=("E108",), must_contain=("undefined identifier 'absent'",)),
    _check("valid", (
        "sizeof(uint)", "uint(1)", "load(cp)", "store(p,u)", "memcpy(b,cb,1)",
        "read_fd(i,b,1)", "write_fd(i,cb,1)", "assert(true)", "atomic_store(p,u)",
        'tcp_connect("x",u)', 'tcp_connect("x",u,true)', 'tcp_connect("x",u,false,i)',
        "thread_spawn(u,u)", "fd_set_nonblock(i,true)", "align_up(u,8)",
    )),
    Case("builtin_ct_zero_val_nonpod_trap", "spatial", "run", "trap:0x01",
         """import std/crypto
main():
 s = "secret"
 crypto.ct_zero_val(&s)
""", profiles=ALL_RT_INTERP_PROFILES),
]
