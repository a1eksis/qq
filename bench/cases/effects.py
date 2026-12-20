from . import Case

CASES = [
    Case(
        "m01_null_ptr_cast", "cap", "check", "err:E105",
        """f():
 _ = 0 as *int
""",
        must_contain=("mem",),
    ),
    Case(
        "m02_int_ptr_cast", "cap", "check", "err:E105",
        """f():
 _ = 42 as *int
""",
        must_contain=("mem",),
    ),
    Case(
        "m03_ptr_type_pun", "cap", "check", "err:E105",
        """f():
 b byte = 0
 _ = &b as *uint
""",
        must_contain=("mem",),
    ),
    Case(
        "m04_const_cast_away", "cap", "check", "err:E105",
        """f(cp const *int):
 _ = cp as *int
""",
        must_contain=("mem",),
    ),
    Case(
        "m05_raw_ptr_index", "cap", "check", "err:E105",
        """f(p *int) int:
 p[0]
""",
        must_contain=("mem",),
    ),
    Case(
        "m06_ptr_arith", "cap", "check", "err:E105",
        """f(p *int):
 _ = p + 1
""",
        must_contain=("mem",),
    ),
    Case(
        "m07_slice_ptr_field", "cap", "check", "err:E105",
        """f(s []byte):
 _ = s.ptr
""",
        must_contain=("mem",),
    ),
    Case(
        "m08_vec_ptr_field", "cap", "check", "err:E105",
        """import std/vec
f(v vec.Vec<uint>):
 _ = v.ptr
""",
        must_contain=("mem",),
    ),
    Case(
        "m09_raw_alloc", "cap", "check", "err:E105",
        """f() uses alloc:
 _ = alloc(8)
""",
        must_contain=("mem",),
    ),
    Case(
        "m11_trust_masks_mem_not_io", "cap", "check", "err:E105",
        """f():
 trust:
  _ = 0 as *int
  puts("x")
""",
        must_contain=("io",),
        must_not_contain_re=r"E105[^\n]*\bmem\b",
    ),
    Case(
        "m12_freestanding_rejects_alloc", "cap", "check", "err:E135",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.push(1)
""",
        check_flags=("--freestanding",),
        selfhost_strict=True,
    ),
    Case(
        "c13_nonptr_to_ptr_err", "cap", "check", "err:E105",
        """g(x uint): _ = x
f1(): _ = true as *byte
f2(): _ = 1.0 as *byte
f3():
 p = g
 _ = p as *byte
f4():
 p = g
 _ = p as fn(str)
""",
        must_contain=("mem",),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "c15_foreign_struct_lit_err", "cap", "check", "err:E105",
        """import std/str
import std/vec
f1():
 b = 0 as byte
 _ = str.Buf{ptr=&b len=100 cap=100}
f2():
 x = 0
 _ = vec.Vec<uint>{ptr=&x len=10 cap=10}
f3():
 _ = str.Buf{len=5}
""",
        must_contain=("mem",),
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "c9_fnval_pure_err", "cap", "check", "err:E105",
        """say() uses io: puts("hi")
f(): _ = say
""",
        must_contain=("io",),
        selfhost_strict=True,
    ),
    Case(
        "c9_glob_init_eff_err", "cap", "check", "err:E105",
        """mut G = alloc(8)
""",
        selfhost_strict=True,
    ),
    Case(
        "c9_glob_init_fs_err", "cap", "check", "err:E135",
        """mut G = alloc(8)
""",
        check_flags=("--freestanding",),
        allow_extra=("E105",),
        selfhost_strict=True,
    ),
    Case(
        "c9_extern_fs_err", "cap", "check", "err:E135",
        """extern cf()
f() uses mem: cf()
""",
        check_flags=("--freestanding",),
        selfhost_strict=True,
    ),
    Case(
        "c9_sys_builtins_mem_err", "cap", "check", "err:E105",
        """w(x uint): _ = x
f1(p const *byte) uses io: _ = write_fd(1, p, 0)
f2(p *byte) uses io: _ = read_fd(0, p, 0)
f3() uses alloc sync: _ = mutex_new()
f4() uses sync: _ = thread_spawn(w, 0)
""",
        must_contain=("mem",),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "sha_no_mem_err", "cap", "check", "err:E105",
        """f() { st word[8]; b byte[64]; sha256_block(&st[0], &b[0]) }
""",
        must_contain=("mem",),
        selfhost_strict=True,
    ),
    Case(
        "a3_c2_cast_mem_err", "cap", "check", "err:E105",
        """const K byte[4] = [1, 2, 3, 4]
struct S: x uint
f1(): _ = "hello" as bytes
f2(): _ = bytes("hello")
f3(): _ = K as bytes
f4():
 a byte[1] = [1]
 _ = a as []uint
f5():
 a uint[1] = [1]
 _ = a as []*uint
f6(): _ = 0xdeadbeef as ?*uint
f7(): _ = 0 as S
f8(): _ = 0 as bytes
""",
        must_contain=("mem",),
        min_count=8,
        selfhost_strict=True,
    ),
    Case(
        "a3_c3_std_invar_err", "cap", "check", "err:E105",
        """import std/vec
import std/str
import std/sync
struct W: buf str.Buf
f1(v *vec.Vec<uint>): v.len = 100
f2(v *vec.Vec<uint>): v.cap = 100
f3(w *W): w.buf.len = 8
f4() uses alloc sync: _ = sync.Mutex{h=0x41414141}
""",
        must_contain=("mem",),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "a3_m3_cpu_count_io_err", "cap", "check", "err:E105",
        """f() uint: cpu_count()
""",
        must_contain=("io",),
        selfhost_strict=True,
    ),
    Case(
        "a3_m3_cpu_count_fs_err", "cap", "check", "err:E135",
        """f() uint uses io: cpu_count()
""",
        check_flags=("--freestanding",),
        selfhost_strict=True,
    ),
    Case(
        "a4_06_int_to_enum_err", "cap", "check", "err:E105",
        """enum C: r, g
f(): _ = 99 as C
""",
        must_contain=("mem",),
        selfhost_strict=True,
    ),
    Case(
        "a4_07_std_opaque_extra_err", "cap", "check", "err:E105",
        """import std/sync
import std/net
import std/http
import std/str
f1() uses alloc sync: _ = sync.WaitGroup{count=99}
f2() uses io: _ = net.TcpStream{fd=2}
m(r *http.Req): r.raw = str.Buf{}
""",
        allow_extra=("E123",),
        must_contain=("mem", "E123", "definitely live destination"),
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a4_08_std_no_empty_err", "cap", "check", "err:E105",
        """import std/sync
import std/net
f1() uses alloc sync: _ = sync.Mutex{}
f2() uses alloc sync:
 m sync.Mutex
 _ = m
f3() uses alloc sync: _ = sync.Cond{}
f4() uses sync: _ = sync.Thread{}
f5() uses io: _ = net.TcpStream{}
f6() uses io:
 s net.TcpStream
 _ = s
""",
        must_contain=("mem",),
        min_count=6,
        selfhost_strict=True,
    ),
    Case(
        "a5_c1_regex_lit_err", "cap", "check", "err:E105",
        "import std/regex\nimport std/vec\nf() uses alloc: _ = regex.Regex{ops=vec.new<uint>()}\n",
        allow_extra=("E116",),
        selfhost_strict=True,
    ),
    Case(
        "a5_c1_regex_mut_err", "cap", "check", "err:E105",
        "import std/regex\nf(r *regex.Regex): r.ops.len = 9\n",
        allow_extra=("E116",),
        selfhost_strict=True,
    ),
    Case(
        "a5_c2_resp_hdr_push_err", "cap", "check", "err:E105",
        "import std/http\nf(r *http.Resp) uses alloc: r.raw.push(\"x\")\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c2_wg_mu_lock_err", "cap", "check", "err:E105",
        "import std/sync\nf(wg *sync.WaitGroup) uses sync: wg.mu.lock()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c4_wrap_empty_err", "cap", "check", "err:E105",
        "import std/net\nstruct W: ln net.TcpListener\nf(): _ = W{}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c4_wrap_partial_err", "cap", "check", "err:E105",
        "import std/net\nstruct W: x uint, ln net.TcpListener\nf(): _ = W{x=1}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c4_wrap_arr_err", "cap", "check", "err:E105",
        "import std/sync\nstruct W: ms sync.Mutex[2]\nf(): _ = W{}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c4_global_uninit_err", "cap", "check", "err:E105",
        "import std/sync\nmut g sync.Mutex\nf(): _ = 0\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_sha256_lit_err", "cap", "check", "err:E105",
        "import std/crypto\nf(s *crypto.Sha256): s.blen = 99\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_json_parser_err", "cap", "check", "err:E105",
        "import std/json\nf(): _ = json.Parser{src=\"a\" pos=99}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_fs_file_empty_err", "cap", "check", "err:E105",
        "import std/fs\nf() uses io: _ = fs.File{}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_fs_file_lit_err", "cap", "check", "err:E105",
        "import std/fs\nf() uses io: _ = fs.File{fd=3}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_http_server_empty_err", "cap", "check", "err:E105",
        "import std/http\nf() uses io: _ = http.Server{}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_sync_barrier_empty_err", "cap", "check", "err:E105",
        "import std/sync\nf() uses alloc sync: _ = sync.Barrier{}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_sync_once_mut_err", "cap", "check", "err:E105",
        "import std/sync\nf(o *sync.Once): o.state = sync.atomic(1)\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_h2conn_empty_err", "cap", "check", "err:E105",
        "import std/h2\nf() uses alloc io: _ = h2.H2Conn{}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_h2conn_uninit_err", "cap", "check", "err:E105",
        "import std/h2\nf(): c h2.H2Conn\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_h3_packed_addr_err", "cap", "check", "err:E105",
        "packed struct P: a byte, b uint\nf(p *P): _ = &p.b\n",
        selfhost_strict=True,
    ),
    Case(
        "p09_par_sync_async_no_empty_err", "cap", "check", "err:E105",
        """import std/par
import std/sync
import std/async
f1() uses alloc sync: _ = par.Locked<uint>{}
f2() uses alloc sync: _ = sync.RwLock{}
f3() uses alloc sync: _ = sync.Semaphore{}
f4() uses io: _ = async.Waker{}
""",
        must_contain=("mem",),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "p10_lambda_mem_cap_err", "cap", "check", "err:E105",
        """apply(f fn(*uint) uint, p *uint) uint: (f)(p)
f(p *uint) uint: apply(|q| load(q), p)
""",
        must_contain=("mem",),
        selfhost_strict=True,
    ),
    Case(
        "w20_fstr_missing_alloc_e105_err", "cap", "check", "err:E105",
        """import std/str
bad(n uint) str.Buf: f"n={n}"
""",
        selfhost_strict=True,
    ),
    Case(
        "w38_clos_eff_violation_e105_err", "cap", "check", "err:E105",
        """apply(f Fn(uint) uint) uint: f(1)
bad() uint uses io: apply(|x| { puts("x"); x })
""",
        selfhost_strict=True,
    ),
    Case(
        "w102_drop_effect_overlap", "cap", "check", "err:E105",
        """struct Hook: n uint
Hook.close() uses io: print_u(n)
wrong<T>(x *T) { print_u(9); drop_val(x) }
g(x *Hook) uses io: wrong(x)
""",
        must_contain=("wrong", "io"), selfhost_strict=True,
    ),
    Case(
        "w102_drop_effect_follows_call", "cap", "check", "err:E105",
        """struct Hook: n uint
Hook.close() uses io: print_u(n)
bad(x *Hook): relay(x)
relay<T>(x *T): discard(x)
discard<T>(x *T): drop_val(x)
""",
        must_contain=("function 'bad'", "io"), selfhost_strict=True,
    ),
    Case(
        "w102_chan_drop_effect", "cap", "check", "err:E105",
        """import std/sync
struct Hook: n uint
Hook.close() uses mem: _=n
bad(q *sync.Chan<Hook>) uses alloc sync: q.close()
""",
        must_contain=("function 'bad'", "mem"), selfhost_strict=True,
    ),
    Case(
        "forward_cast_loses_provisional_mem", "cap", "check", "pass",
        """adjust() uses io:
 n=number()
 print_i(n as int)
 print_i(int(n))
relay() uses io: adjust()
main() uses io: relay()
number(): source()
source(): 55
""",
        selfhost_strict=True,
    ),
    Case(
        "forward_cast_preserves_real_mem", "cap", "check", "err:E105",
        """mut counter=0
read() uses io:
 n=number()
 print_i(n as int)
main() uses io: read()
number() uses mem: counter
""",
        must_contain=("function 'main'", "mem"), min_count=2, selfhost_strict=True,
    ),
    Case(
        "forward_cast_callback", "cap", "check", "pass",
        """adjust() uses io: print_i(number() as int)
run(f fn()): f()
main() uses io: run(adjust)
number(): 7
""",
        selfhost_strict=True,
    ),
    Case(
        "fn_effects_nested_params", "cap", "check", "pass",
        """apply(cb Fn(Fn() uint uses io, uint) uint uses alloc, left, right uint, mem=3) uint uses alloc:
 cb(|| 1, left+right)+mem
""",
        selfhost_strict=True,
    ),
    Case(
        "fn_effects_optional_default", "cap", "check", "pass",
        """apply(cb ?Fn() uint uses io, mem=none) uint uses io mem:
 if f=cb: return f()
 0
f() uint uses io mem: apply()
""",
        selfhost_strict=True,
    ),
    Case(
        "fn_effects_retain_mem", "cap", "check", "err:E105",
        """apply(cb Fn() uint uses io, mem, out uint) uint uses io: cb()+out
""",
        must_contain=("mem",),
        selfhost_strict=True,
    ),
    Case(
        "fn_effects_unknown", "cap", "check", "err:E101",
        """apply<T>(cb Fn(T) T uses io typo, arg T) T uses io: cb(arg)
f() uint uses io: apply(|x| x, 1)
""",
        must_contain=("unknown effect 'typo'",),
        selfhost_strict=True,
    ),
    Case(
        "decl_effects_unknown", "cap", "check", "err:E101",
        """iface I: call() uses bad_iface
extern ext() uses bad_extern
f() uses bad_fn: _=1
""",
        must_contain=("unknown effect 'bad_iface'", "unknown effect 'bad_extern'", "unknown effect 'bad_fn'"),
        min_count=3,
        selfhost_strict=True,
    ),
]
