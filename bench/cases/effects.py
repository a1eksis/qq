from . import ALL_RT_INTERP_PROFILES, Case

CASES = [
    Case(name, "cap", "check", "err:E105", source, must_contain=("mem",))
    for name, source in (
        ("m01_null_ptr_cast", "f():\n _ = 0 as *int\n"),
        ("m02_int_ptr_cast", "f():\n _ = 42 as *int\n"),
        ("m03_ptr_type_pun", "f():\n b byte = 0\n _ = &b as *uint\n"),
        ("m04_const_cast_away", "f(cp const *int):\n _ = cp as *int\n"),
        ("m05_raw_ptr_index", "f(p *int) int:\n p[0]\n"),
        ("m06_ptr_arith", "f(p *int):\n _ = p + 1\n"),
        ("m07_slice_ptr_field", "f(s []byte):\n _ = s.ptr\n"),
        ("m08_vec_ptr_field", "import std/vec\nf(v vec.Vec<uint>):\n _ = v.ptr\n"),
        ("m09_raw_alloc", "f() uses alloc:\n _ = alloc(8)\n"),
    )
]

_PRIVATE_ATOMIC_WRAPPED = """import std/sync
mut _g sync.Atomic=sync.atomic(0)
addr_cast() uses sync state:
 _=&(_g as sync.Atomic)
addr_branch(ok bool) uses sync state:
 _=&(if ok: _g else: _g)
assign_cast() uses sync state:
 (_g as sync.Atomic)=sync.atomic(1)
assign_branch(ok bool) uses sync state:
 (if ok: _g else: _g)=sync.atomic(2)
"""
_PRIVATE_ATOMIC_WIDENED = """import std/sync
mut _g sync.Atomic=sync.atomic(0)
addr_widen() uses sync state:
 p=&(_g as ?sync.Atomic)
assign_widen() uses sync state:
 (_g as ?sync.Atomic)=sync.atomic(1)
"""
_PRIVATE_ATOMIC_COALESCE = """import std/sync
mut _g sync.Atomic=sync.atomic(0)
addr_coalesce() uses sync state:
 _=&((_g as ?sync.Atomic) ?? _g)
assign_coalesce() uses sync state:
 ((_g as ?sync.Atomic) ?? _g)=sync.atomic(3)
"""
_PRIVATE_ATOMIC_BIND_SHADOW = """import std/sync
mut _g sync.Atomic=sync.atomic(0)
addr_local(a sync.Atomic,ok bool) uses sync state mem:
 p=&(if ok: (a as sync.Atomic) else: a)
 _=p
assign_local(_g sync.Atomic) uses sync state:
 _g=sync.atomic(1)
"""
_PRIVATE_ATOMIC_BIND_SHADOW_NON_PLACE = """import std/sync
mut _g sync.Atomic=sync.atomic(0)
assign_local(a sync.Atomic,ok bool) uses sync state:
 (if ok: (a as sync.Atomic) else: a)=sync.atomic(1)
"""
_PRIVATE_ATOMIC_COND_BIND = """import std/sync
mut _g sync.Atomic=sync.atomic(0)
addr_cond(x ?sync.Atomic) uses sync state mem:
 p=&(if _g=x: _g else: x ?? sync.atomic(1))
 _=p
"""
_PRIVATE_ATOMIC_MATCH_BIND = """import std/sync
enum E: A(sync.Atomic), B(sync.Atomic)
mut _counter sync.Atomic=sync.atomic(0)
match_bind(e E) uses sync state mem:
 p=&(match e { A(_counter): _counter, B(_other): _other })
 _=p
"""

CASES += [
    Case(
        "private_atomic_global_methods_use_sync",
        "cap",
        "check",
        "pass",
        """import std/sync
mut _counter sync.Atomic=sync.atomic(0)
ops() uint uses sync:
 _counter.store(2)
 _=_counter.add(1)
 _=_counter.sub(1)
 _=_counter.xchg(3)
 _=_counter.cas(3,4)
 _=_counter.inc()
 _=_counter.dec()
 _counter.load()
""",
    ),
    Case(
        "ordinary_global_read_requires_state",
        "cap",
        "check",
        "err:E105",
        """import std/sync
mut _counter=0
read() uint: _counter
""",
        must_contain=("state",),
    ),
    Case(
        "private_atomic_global_value_read_requires_state",
        "cap",
        "check",
        "err:E105",
        """import std/sync
mut _counter sync.Atomic=sync.atomic(0)
read() sync.Atomic uses sync: _counter
""",
        allow_extra=("E123",),
        must_contain=("state",),
    ),
    Case(
        "private_atomic_global_reassignment_rejected",
        "cap",
        "check",
        "err:E114",
        """import std/sync
mut _counter sync.Atomic=sync.atomic(0)
replace_sync() uses sync:
 _counter=sync.atomic(1)
replace_state() uses sync state:
 _counter=sync.atomic(1)
""",
        allow_extra=("E105",),
        must_contain=("cannot reassign a private sync.Atomic global directly",),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_address_rejected",
        "cap",
        "check",
        "err:E114",
        """import std/sync
mut _counter sync.Atomic=sync.atomic(0)
escape_sync() uses sync:
 _=&_counter
escape_state() uses sync state:
 _=&_counter
""",
        allow_extra=("E105",),
        must_contain=("cannot take address of a private sync.Atomic global",),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_wrapped_places_rejected",
        "cap",
        "check",
        "err:E114",
        _PRIVATE_ATOMIC_WRAPPED,
        must_contain=(
            "cannot take address of a private sync.Atomic global",
            "cannot reassign a private sync.Atomic global directly",
        ),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_wrapped_places_shadow_rejected",
        "cap",
        "check",
        "err:E114",
        _PRIVATE_ATOMIC_WRAPPED,
        check_flags=("--safety-cfg-shadow",),
        must_contain=(
            "cannot take address of a private sync.Atomic global",
            "cannot reassign a private sync.Atomic global directly",
        ),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_widened_cast_rejected",
        "cap",
        "check",
        "err:E114",
        _PRIVATE_ATOMIC_WIDENED,
        must_contain=(
            "cannot take address of a private sync.Atomic global",
            "cannot reassign a private sync.Atomic global directly",
        ),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_widened_cast_shadow_rejected",
        "cap",
        "check",
        "err:E114",
        _PRIVATE_ATOMIC_WIDENED,
        check_flags=("--safety-cfg-shadow",),
        must_contain=(
            "cannot take address of a private sync.Atomic global",
            "cannot reassign a private sync.Atomic global directly",
        ),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_coalesce_rejected",
        "cap",
        "check",
        "err:E114",
        _PRIVATE_ATOMIC_COALESCE,
        must_contain=(
            "cannot take address of a private sync.Atomic global",
            "cannot reassign a private sync.Atomic global directly",
        ),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_field_projection_rejected",
        "cap",
        "check",
        "err:E114",
        """import std/sync
mut _counter sync.Atomic=sync.atomic(0)
addr_field() uses sync state mem:
 _=&_counter._v
assign_field() uses sync state mem:
 _counter._v=trust { _counter._v }
method_field() uses sync state mem:
 _=_counter._v.as_ptr()
branch_method(ok bool) uses sync state mem:
 _=(if ok: _counter else: _counter).load()
""",
        allow_extra=("E113", "E123"),
        must_contain=(
            "cannot take address of a private sync.Atomic global",
            "cannot reassign a private sync.Atomic global directly",
            "'_v' is private to module 'sync'",
        ),
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "atomic_field_privacy_rejected",
        "cap",
        "check",
        "err:E113",
        """import std/sync
f(a *sync.Atomic) uses mem:
 _=a._v.as_ptr()
""",
        must_contain=("'_v' is private to module 'sync'",),
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_shadow_bindings_allowed",
        "cap",
        "check",
        "pass",
        _PRIVATE_ATOMIC_BIND_SHADOW,
        check_flags=("--safety-cfg-shadow",),
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_shadow_non_place_rejected",
        "cap",
        "check",
        "err:E114",
        _PRIVATE_ATOMIC_BIND_SHADOW_NON_PLACE,
        check_flags=("--safety-cfg-shadow",),
        must_contain=("cannot assign to non-place expression",),
        must_not_contain_re=r"cannot reassign a private sync\.Atomic global",
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_condition_binding_allowed",
        "cap",
        "check",
        "pass",
        _PRIVATE_ATOMIC_COND_BIND,
        check_flags=("--safety-cfg-shadow",),
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_match_bindings_allowed",
        "cap",
        "check",
        "pass",
        _PRIVATE_ATOMIC_MATCH_BIND,
        check_flags=("--safety-cfg-shadow",),
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_concurrent_reassign_rejected",
        "cap",
        "check",
        "err:E114",
        """import std/par
import std/sync
mut _g sync.Atomic=sync.atomic(0)
_reader() uint uses sync: _g.load()
main() uses alloc sync state:
 t=par.spawn(move || { _reader() }) !thread: return
 _g=sync.atomic(1)
 _=t.join()
""",
        must_contain=("cannot reassign a private sync.Atomic global directly",),
        selfhost_strict=True,
    ),
    Case(
        "private_atomic_global_concurrent_store_ok",
        "cap",
        "check",
        "pass",
        """import std/par
import std/sync
mut _g sync.Atomic=sync.atomic(0)
_reader() uint uses sync: _g.load()
main() uses alloc sync:
 t=par.spawn(move || { _reader() }) !thread: return
 _g.store(1)
 _=t.join()
""",
        selfhost_strict=True,
    ),
    Case(
        "public_atomic_global_method_requires_state",
        "cap",
        "check",
        "err:E105",
        """import std/sync
mut counter sync.Atomic=sync.atomic(0)
read() uint uses sync: counter.load()
""",
        must_contain=("state",),
    ),
    Case(
        "cross_module_atomic_global_method_requires_state",
        "cap",
        "check",
        "err:E105",
        """import dep
read() uint uses sync: dep.counter.load()
""",
        extra_files=(("dep.qq", "import std/sync\nmut counter sync.Atomic=sync.atomic(0)\n"),),
        must_contain=("state",),
    ),
    Case(
        "ordinary_global_state_survives_atomic_method",
        "cap",
        "check",
        "err:E105",
        """import std/sync
mut _plain=1
mut _counter sync.Atomic=sync.atomic(0)
read() uint uses sync:
 n=_plain
 n+_counter.load()
""",
        must_contain=("state", "_plain"),
    ),
    Case(
        "atomic_method_does_not_steal_state_blame",
        "cap",
        "check",
        "err:E105",
        """import std/sync
mut _counter sync.Atomic=sync.atomic(0)
mut _plain=1
read() uint uses sync:
 n=_counter.load()
 n+_plain
""",
        must_contain=("state", "_plain"),
    ),
    Case(
        "custom_load_global_requires_state",
        "cap",
        "check",
        "err:E105",
        """struct Box: value uint
Box.load() uint uses sync: value
mut _box=Box{1}
read() uint uses sync: _box.load()
""",
        must_contain=("state",),
    ),
]

CASES += [
    Case("m01_null_ptr_default", "cap", "check", "pass",
         "f(p *byte = 0 as *byte) uses mem: _=p\nmain() uses mem: f()\n"),
    Case("m01_null_ptr_default_requires_mem", "cap", "check", "err:E105",
         "f(p *byte = 0 as *byte) uses mem: _=p\nmain(): f()\n", must_contain=("mem",)),
    Case("m01_pure_null_ptr_default", "cap", "check", "err:E108",
         "f(p *int = 0 as *int) int: *p\nmain() int: f()\n", must_contain=("compile-time constant",)),
    Case(
        "effect_cycle_masks", "cap", "check", "err:E105",
        """mut count=0
full(): _=_a(4)
masked(): _=trust { _a(4) }
mixed() uses io:
 _=trust { _a(4) }
 _=_a(4)
_a(n uint) uint: if n==0: 0 else: _b(n-1)
_b(n uint) uint:
 if n==0: return *(0 as *uint)
 puts("visit")
 _a(n-1)
""",
        must_contain=("function 'full' performs undeclared effect(s): mem io",
                      "function 'masked' performs undeclared effect(s): io",
                      "function 'mixed' performs undeclared effect(s): mem"),
        min_count=3, selfhost_strict=True,
    ),
    Case(
        "effect_nested_cleanup", "cap", "check", "err:E105",
        """struct Leaf: n uint
Leaf.close() uses io: puts("closed")
struct Box: item Leaf
main(): _make()
_make(): b=Box{Leaf{1}}
wipe(b *Box): drop_val(b)
keep(n uint, x Box, y Box) Box { _=n; x }
struct Raw: n uint
Raw.close() uses mem: n+=1
masked(p Raw): trust { use x=Raw{2} }
visible(): trust { use x=Box{Leaf{1}} }
""",
        min_count=5, must_contain=("function 'main'", ":5:10: note: implicit cleanup of 'Box' requires io (via main -> _make)",
                                   ":6:15: note: cleanup of 'Box' requires io", ":7:21: note: implicit cleanup of 'Box' requires io",
                                   ":10:8: note: implicit cleanup calling 'Raw.close' requires mem", ":11:20: note: cleanup of 'Box' requires io"),
        selfhost_strict=True,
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
g(): b=|| puts("hi")
""",
        min_count=2, must_contain=(":2:10: note: taking 'say' as a function pointer requires io",
                                   ":3:11: note: calling builtin 'puts' requires io (via g -> closure)"),
        selfhost_strict=True,
    ),
    Case(
        "c9_glob_init_eff_err", "cap", "check", "err:E105",
        """mut G = alloc(8)
mut lit = if true: _io() else: 0
_io() uint { puts("hit"); 1 }
""",
        min_count=2, must_contain=(":1:9: note: calling builtin 'alloc' requires mem", ":3:14: note: calling builtin 'puts' requires io"),
        selfhost_strict=True,
    ),
    Case("global_try_optional", "cap", "check", "err:E116", "read() ?uint: 7\nmut G=read()?\n", selfhost_strict=True),
    Case("global_try_uncaught", "cap", "run", "trap:0x11",
         "read() uint!bad: fail bad\nmut G=read()?\nmain() int uses state: G as int\n",
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("global_try_argument", "cap", "run", "trap:0x11", "read() ?uint!bad: fail bad\nwrap(x ?uint) ?uint!other: x\n"
         "mut G=wrap(read()?) catch {_: none}\nmain() int uses state: (G ?? 9) as int\n", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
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
        must_contain=("calls 'extern' function, which is disallowed in --freestanding mode",),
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
        must_contain=("mem", "E123", "cannot drop the old value automatically"),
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
        must_contain=("global 'g' of type 'Mutex' needs an initialized resource handle",
                      "Create the value in a function and pass it where needed"),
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
        "closure_helper_effects", "cap", "check", "err:E105",
        """apply<T>(f Fn(uint) T): f(4)
_send<T>(n T) T { print_u(n); n }
bad() uses io: _=apply(|n| _send(n))
struct Box<T>: value T
Box<T>.close() uses io: _=apply(|n| _send(n))
main() uses io: if true: x=Box<uint>{3}
""",
        min_count=2, must_contain=("closure performs undeclared effect(s): io",), selfhost_strict=True,
    ),
    Case(
        "closure_cleanup_effects", "cap", "check", "err:E105",
        """struct Receipt: n uint
Receipt.close() uses io: print_u(n)
consume(f Fn() uint) uint: f()
main() uses io:
 _=consume(|| { use first=Receipt{7}; 3 })
 _=consume(|| { second=Receipt{8}; 4 })
""",
        min_count=2, must_contain=("closure performs undeclared effect(s): io",), selfhost_strict=True,
    ),
    Case(
        "owned_mixed_callback_effects", "cap", "check", "err:E105",
        """both<F,G>(f F,g G,run fn(F)) { run(f); _=g() }
bridge<A,B>(a A,b B): both(a,b,|x| { _=x() })
relay<F>(f F): bridge(f,move || { 1 })
local<F>(f F): bridge(f,move || { print_u(3) })
main() uses io:
 relay(move || { print_u(7) })
 local(move || { 1 })
""",
        must_contain=("function 'local' performs undeclared effect(s): io",
                      ":4:35: note: calling builtin 'print_u' requires io (via local -> bridge -> both -> closure)"),
        must_not_contain_re=r"(?s)error\[E105\].*error\[E105\]", selfhost_strict=True,
    ),
    Case(
        "map_live_slot_effects", "cap", "check", "err:E105",
        """import std/map
struct Hook: n uint
Hook.close() uses mem: _=n
replace(m *map.Map<str,Hook>) uses alloc: m.set("key",Hook{1})
remove(m *map.Map<uint,Hook>): _=m.remove(1)
clear(m *map.Map<uint,?Hook>): m.clear()
auto() uses alloc: m=map.new<uint,Hook>()
drain(m *map.Map<uint,Hook>) uses alloc: it=m.into_iter()
grow(m *map.Map<uint,Hook>) uses alloc: m.reserve(64)
guarded(m *map.Map<uint,Hook>): trust { m.clear() }
""",
        must_contain=tuple(f"function '{name}' performs undeclared effect(s): mem"
                           for name in ("replace", "remove", "clear", "auto", "drain")),
        must_not_contain_re="function '(grow|guarded|Map[^']*)'", selfhost_strict=True,
    ),
    # Moving a live value out does not run its close hook. Discarding it below does.
    Case(
        "safe_slot_transfers", "cap", "check", "pass",
        """import std/par
import std/sync
import std/vec
import std/map
struct Hook: n uint
Hook.close() uses mem: _=n
last(s *par.Shared<uint>) ?uint uses alloc sync: s.take_last()
locked(s *par.SharedLock<Hook>) ?Hook uses alloc sync: s.take_last()
release(s *par.Shared<uint>,l *par.SharedLock<uint>) uses alloc sync { s.close(); l.close() }
wait(o *par.OneShot<Hook>) ?Hook uses sync panic: o.recv()
poll(o *par.OneShot<Hook>) ?Hook uses sync panic: o.try_recv()
run(p *sync.Pool,f fn(uint) uint) (uint,uint) uses alloc sync: par.join(p,f,1,f,2)
put(q *sync.Chan<vec.Vec<uint>>,v vec.Vec<uint>) bool uses alloc sync: q.try_send(v)
take(q *sync.Chan<Hook>) ?Hook uses sync: q.try_recv()
update(v *vec.Vec<uint>,m *map.Map<uint,uint>) uses alloc { v.push(7); m.set(1,v.pop()??0); _=m.remove(1) }
""",
        selfhost_strict=True,
    ),
    Case(
        "par_live_slot_effects", "cap", "check", "err:E105",
        """import std/par
import std/sync
struct Hook: n uint
Hook.close() uses mem: _=n
worker(f fn(Hook) uint)!thread uses alloc sync: t=par.go(f,Hook{1})?
start(f fn(Hook))!thread uses alloc sync: t=par.go_void(f,Hook{1})?
pending(f fn(uint) Hook)!thread uses alloc sync: t=par.go(f,1)?
submit(p *sync.Pool,f fn(Hook)) uses alloc sync: _=par.pool_submit(p,f,Hook{1})
replace(p *sync.Pool,s const []uint,d []Hook,f fn(uint) Hook) uses sync panic: par.map(p,s,d,f)
last(s *par.SharedLock<Hook>) uses alloc sync: s.close()
send(q *sync.Chan<Hook>) uses sync: _=q.try_send(Hook{1})
close(m *par.OneShot<Hook>) uses alloc sync: m.close()
cancel(m *par.OneShot<Hook>) uses alloc sync panic: m.cancel()
guarded(p *sync.Pool,f fn(Hook)) uses alloc sync: trust { _=par.pool_submit(p,f,Hook{1}) }
""",
        must_contain=tuple(f"function '{name}' performs undeclared effect(s): mem"
                           for name in ("worker", "start", "pending", "submit", "replace", "last", "send", "close")),
        must_not_contain_re="function '(cancel|guarded|par[^']*)'", selfhost_strict=True,
    ),
    Case(
        "w102_drop_effect_overlap", "cap", "check", "err:E105",
        """struct Hook: n uint
Hook.close() uses io: print_u(n)
wrong<T>(x *T) { drop_val(x); print_u(9) }
g(x *Hook) uses io: wrong(x)
""",
        must_contain=("function 'wrong'", ":3:31: note: calling builtin 'print_u' requires io"), selfhost_strict=True,
    ),
    Case(
        "w102_drop_effect_follows_call", "cap", "check", "err:E105",
        """struct Hook: n uint
Hook.close() uses io: print_u(n)
bad(x *Hook): relay(x)
relay<T>(x *T): discard(x)
discard<T>(x *T): drop_val(x)
""",
        must_contain=("function 'bad'", ":3:15: note: calling 'relay' requires io"), selfhost_strict=True,
    ),
    Case(
        "w102_chan_drop_effect", "cap", "check", "err:E105",
        """import std/sync
import std/vec
import std/box
struct Hook: n uint
Hook.close() uses mem: _=n
bad(q *sync.Chan<Hook>) uses alloc sync: q.close()
clear(v *vec.Vec<Hook>): v.clear()
auto() uses alloc: v=vec.new<Hook>()
guarded(v *vec.Vec<Hook>): trust { v.clear() }
assign(v *vec.Vec<Hook>,h Hook): v.set(0,h)
drain(it *vec.VecIntoIter<Hook>) uses alloc: it.close()
boxed(p *box.Box<Hook>) uses alloc: p.close()
""",
        must_contain=("function 'bad'", "function 'clear'", "function 'auto'",
                      "function 'assign'", "function 'drain'", "function 'boxed'",
                      ":7:26: note: calling 'vec.Vec.clear' requires mem",
                      ":8:20: note: implicit cleanup calling 'vec.Vec.close' requires mem"),
        must_not_contain_re="function 'guarded'", selfhost_strict=True,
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
        """read() uses io:
 n=number()
 print_i(n as int)
main() uses io: read()
number() uint uses mem: *(0 as *uint)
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
    Case(
        "state_safe_global_ok", "cap", "run", "pass",
        """const BASE uint = 10
mut state uint = 0
mut gc = GlobalCounter{k=2}
struct State: state uint
pure_const() uint: BASE + 1
_priv_bump(d uint) uint { state += d; state }
bump(state uint) uint uses state: _priv_bump(state)
bump_ref(d uint) uint uses state { p = &state; *p += d; *p }
State.add(d uint) uint uses state { self.state += d; _priv_bump(d) + self.state }
iface Counter: step(d uint) uint uses state
struct GlobalCounter: k uint
GlobalCounter.step(d uint) uint uses state { state += d * k; state }
run_iface(c Counter, d uint) uint uses state: c.step(d)
run_scoped(cb Fn(uint) uint uses state, state uint) uint uses state: cb(state)
run_fnptr(f fn(uint) uint, x uint) uint uses state: f(x)
make_esc(d uint) { move || { state += d; state } }
main() uses state:
 assert(pure_const() == 11)
 assert(bump(2) == 2 && bump_ref(3) == 5)
 s = State{state=1}
 assert(s.add(4) == 14 && s.state == 5 && state == 9)
 assert(run_iface(&gc, 3) == 15)
 assert(run_scoped(|x| { state += x; state }, 5) == 20)
 fp = bump
 assert(run_fnptr(fp, 7) == 27)
 esc = make_esc(3)
 assert(esc() == 30 && state == 30)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "state_missing_e105", "cap", "check", "err:E105",
        """mut g uint = 0
rd() uint: g
wr(): g = 1
addr() *uint: &g
""",
        must_contain=("function 'rd' performs undeclared effect(s): state",
                      "function 'wr' performs undeclared effect(s): state",
                      "function 'addr' performs undeclared effect(s): state"),
        must_not_contain_re=r"E105[^\n]*\bmem\b",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "state_trust_does_not_mask", "cap", "check", "err:E105",
        """mut g uint = 0
bad() uint: trust { g += 1; g }
""",
        must_contain=("function 'bad' performs undeclared effect(s): state",),
        must_not_contain_re=r"E105[^\n]*\bmem\b",
        selfhost_strict=True,
    ),
    Case(
        "state_closure_violation", "cap", "check", "err:E105",
        """mut g uint = 0
take(cb Fn() uint uses io) uint uses io: cb()
main() uses io state: _ = take(|| { g += 1; g })
""",
        must_contain=("closure performs undeclared effect(s): state",),
        selfhost_strict=True,
    ),
    Case(
        "state_iface_violation", "cap", "check", "err:E116",
        """mut g uint = 0
iface Pure: hit() uint
struct S: k uint
S.hit() uint uses state { g += k; g }
run(p Pure) uint: p.hit()
main() uses state { s = S{k=1}; _ = run(&s) }
""",
        must_contain=("state",),
        selfhost_strict=True,
    ),
    Case(
        "state_global_init_rejected", "cap", "check", "err:E105",
        """mut a uint = 1
mut b uint = a + 1
mut c uint = trust { a }
""",
        must_contain=("global 'b'", "global 'c'", "state"),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "state_freestanding_allowed", "cap", "check", "pass",
        """mut counter uint = 0
inc() uint uses state { counter += 1; counter }
""",
        check_flags=("--freestanding",),
        selfhost_strict=True,
    ),
    Case(
        "state_cycle_not_masked", "cap", "check", "err:E105",
        """mut count = 0
masked(): _ = trust { _a(4) }
_a(n uint) uint: if n == 0: 0 else: _b(n - 1)
_b(n uint) uint: if n == 0: count else: _a(n - 1)
""",
        must_contain=("function 'masked' performs undeclared effect(s): state",),
        must_not_contain_re=r"E105[^\n]*\bmem\b",
        selfhost_strict=True,
    ),
    Case(
        "state_const_write_still_e114", "cap", "check", "err:E114",
        """mut g uint = 0
bad(p const *uint) uses state { g += 1; *p = g }
""",
        selfhost_strict=True,
    ),
    Case(
        "state_iface_global_escape_e122", "temporal", "check", "err:E122",
        """iface Sink: put(p *uint) uses state
h(s Sink, p *uint) uses state: s.put(p)
bad(s Sink) uses state:
 x = 1
 h(s, &x)
""",
        must_contain=("call may store a local reference in a global", "pass a value or borrow global data"),
        selfhost_strict=True,
    ),
    Case(
        "e105_origin_imported_field_chain", "cap", "check", "err:E105",
        """import std/json
_advance(s str) uint:
 p = json.parser(s)
 p.pos = 1
 p.pos
main() int:
 n = _advance("{}")
 if n == 1: 0 else: 1
""",
        must_contain=(
            "writing field 'pos' of protected std struct 'json.Parser' requires mem. Use a public method on the struct when it provides the needed operation (via main -> _advance)",
        ),
        selfhost_strict=True,
    ),
    Case(
        "e105_origin_nested_std_recv_method", "cap", "check", "err:E105",
        """import std/http
main() uses io alloc net:
 srv = http.serve_listen("127.0.0.1", 0) !_: return
 _ = srv.ln.set_nonblock(true) !_: return
 srv.close()
""",
        must_contain=(
            "calling 'set_nonblock' on field 'ln' of protected std struct 'http.Server' requires mem. Use a public method on the struct when it provides the needed operation",
        ),
        selfhost_strict=True,
    ),
    Case(
        "e105_origin_3hop_io_chain", "cap", "check", "err:E105",
        """import std/io
_c(): io.println("hi")
_b(): _c()
_a(): _b()
main(): _a()
""",
        must_contain=("calling 'io.println' requires io (via main -> _a -> _b -> _c)",),
        selfhost_strict=True,
    ),
]
