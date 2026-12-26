from . import ALL_RT_INTERP_PROFILES, Case

CASES = [
    Case(
        "t19_uninit_ptr", "temporal", "check", "err:E133",
        """f():
 p *int
 _ = p
""",
        must_contain=("fn pointer '*int'",), selfhost_strict=True,
    ),
    Case(
        "t20_uninit_struct_ptr_field", "temporal", "check", "err:E133",
        """struct S:
 p *int

f():
 _ = S{}
""",
        selfhost_strict=True,
    ),
    Case(
        "t21_uninit_opt_ptr_ok", "temporal", "check", "pass",
        """f():
 p ?*int
 _ = p
""",
    ),
    Case(
        "t22_chan_non_send", "temporal", "check", "err:E134",
        """import std/sync
f() uses alloc sync panic:
 c = sync.chan<*int>(4)
 _ = c
""",
        selfhost_strict=True,
    ),
    Case(
        "t23_chan_vec_send_ok", "temporal", "check", "pass",
        """import std/sync
import std/vec
f() uses alloc sync panic:
 c = sync.chan<vec.Vec<uint>>(4)
 _ = c
""",
    ),
    Case(
        "t24_const_arr_write", "temporal", "check", "err:E114",
        """const K word[4] = [1, 2, 3, 4]
f():
 K[0] = 1 as word
""",
    ),
    Case(
        "c3_uninit_fnptr_err", "temporal", "check", "err:E133",
        """struct S: f fn()
f():
 g fn()
 _ = g
 _ = S{}
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "c3_missing_ret_ptr_err", "temporal", "check", "err:E116",
        """enum E:
 a
 b
b1() *uint:
 x = 1
 _ = x
b2(c bool, p *uint) *uint:
 if c: p
b3(e E, p *uint) *uint:
 match e:
  .a: p
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "result_void_binding_err", "temporal", "check", "err:E116",
        """mark(): _=0
bad(b bool):
 t=mark()
 u=if b: mark() else: mark()
 v void
 w void=mark()
""",
        min_count=4, selfhost_strict=True,
    ),
    Case(
        "result_void_discard_ok", "temporal", "check", "pass",
        """value() uint: 1
fall() uint !oops: fail oops
literal() void: 7
branch(b bool) void: if b { value() } else { "done" }
pick(n uint) void: match n { 1: value() }
guard(b bool) void { b else return; value() }
handled() void: fall() !oops: _=0
propagate() void !oops: fall()?
apply(cb Fn(uint) void): cb(1)
callback(): apply(|n| n+1)
""",
        selfhost_strict=True,
    ),
    Case(
        "result_void_return_err", "temporal", "check", "err:E116",
        """value() uint: 1
literal() void: return 1
guard(b bool) void { b else return value(); _=0 }
apply(cb Fn(uint) void): cb(1)
callback(): apply(|n| { return n+1 })
""",
        min_count=3, selfhost_strict=True,
    ),
    Case(
        "result_void_unhandled_err", "temporal", "check", "err:E112",
        """fall() uint !oops: fail oops
bad() void: fall()
""",
        selfhost_strict=True,
    ),
    *[
        Case("result_bare_" + name, "temporal", "check", "err:" + code,
             decl + "\nmain(): " + call + "\n", selfhost_strict=True)
        for name, code, decl, call in (
            ("prefix", "E112", "!f(): _=0", "f()"),
            ("suffix", "E112", "f()!: _=0", "f()"),
            ("subtracted", "E112", "f()!bad-bad: _=0", "f()"),
            ("partial", "E112", "!f<T>(x T): _=x", "f(1) catch {one|two: {}}"),
            ("defer", "E116", "!f(): _=0", "defer { f() !one: {} }"),
        )
    ],
    Case("result_bare_optional", "temporal", "run", "pass",
         """read(b bool) ?uint { b else lost; 9 }
!pick<T>(x T) ?uint: if T.is_int: none else: read(x)?
probe() ?uint { _=pick(0)?; 7 }
main():
 assert((probe() ?? 0)==7)
 assert((pick(false) catch {lost: none})==none)
 assert(((pick(true) catch {lost: none}) ?? 0)==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("result_bare_wrapper", "temporal", "run", "pass",
         "!tick(): _=0\n!get() uint: 3\nrelay(): tick()?\nvalue() uint: get()?\nmain() int { relay(); if value()==3: 0 else: 1 }\n",
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case(
        "result_void_tail_err", "temporal", "check", "err:E116",
        """work(x *uint): *x+=1
lost(x *uint) uint: work(x)
discard() uint: _=1
optional() ?uint: x=1
fallible() str !oops: _=false
generic<T>(x T) T: _=x
main(): _=generic(1)
""",
        min_count=5,
        must_contain=("must return a value on all paths",),
        selfhost_strict=True,
    ),
    Case(
        "result_branch_tail_err", "temporal", "check", "err:E116",
        """one(c bool) uint: if c: 1
two(c bool) uint: if c: return 2
three(c bool) uint: if c { return 3 } else { _=0 }
four(n uint) uint: match n { 0: return 4 }
five(c bool) uint: trust { if c: return 5 }
six(n uint) uint: if n==0 { 1 } elif n==1 { 2 }
""",
        min_count=6,
        selfhost_strict=True,
    ),
    Case(
        "result_inferred_empty_err", "temporal", "check", "err:E116",
        """struct Leaf: n uint
Leaf.close() uses mem: n+=1
work(): _=0
early(b bool): if b { return } else { Leaf{1} }
late(b bool): if b { return 2 } else { return }
guard(b bool) { b else return; Leaf{3} }
unwrap(x ?uint) { v=x else return; v }
void_call(b bool): if b { return work() } else { Leaf{4} }
generic<T>(b bool,v T): if b { return } else { v }
main(): _=generic(true,1)
""",
        min_count=6, must_contain=("missing return value",), selfhost_strict=True,
    ),
    Case("result_inferred_opt_try_err", "temporal", "check", "err:E116",
         """get() ?uint: none
unwrap<T>(x ?T): return x?
bad(): return get()?
main() { _=unwrap<uint>(get()); _=get()? }
""", min_count=3, must_contain=("function returns 'uint'", "function returns 'void'", "(opt ?? fallback)"), selfhost_strict=True),
    Case("result_opt_try_outside_fn_err", "temporal", "check", "err:E116",
         """get() ?bool: none
mut G=get()?
extern read() bool req get()?
""", min_count=2, must_contain=("'?' on '?bool' needs an enclosing function that can return 'none'", "(opt ?? fallback)"), selfhost_strict=True),
    Case("result_opt_try_unknown_type_err", "temporal", "check", "err:E102",
         "missing(x ?uint) Foo: x?\n", must_contain=("unknown type 'Foo'",), must_not_contain_re="E116|<err>", selfhost_strict=True),
    Case("result_inferred_opt_try_ok", "temporal", "run", "pass",
         """main(): assert(f(none)? == none && (f(3)? ?? 0)==7)
f(x ?uint) { _=x?; _=read(true)?; return lift(7) }
read<T>(b T) ?uint { b else lost; none }
lift(n uint): n as ?uint
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case(
        "result_empty_callbacks_err", "temporal", "check", "err:E116",
        """apply(cb Fn(bool) uint) uint: cb(true)
captured(n uint) uint: apply(|b| { b else return; n })
plain() { cb=|b bool| { if b { return } else { 7 } }; _=cb(true) }
inferred(n uint) { cb=|b bool| { b else return; n }; _=cb(true) }
typed(b bool) ?uint { b else return; 1 }
""",
        min_count=4, must_contain=("missing return value",), selfhost_strict=True,
    ),
    Case(
        "result_empty_void_ok", "temporal", "check", "pass",
        """work(): _=0
early(b bool) { if b: return; work() }
guard(b bool) void { b else return; work() }
empty(b bool): if b { return work() } else { return }
maybe(b bool) ?uint { b else return none; 3 }
unwrap(x ?uint) { n=x else return none; n }
abort(b bool) uses panic { if b: return trap(); 1 }
callback() { cb=|b bool| { b else return; work() }; cb(true) }
""",
        selfhost_strict=True,
    ),
    Case(
        "result_partial_owner_err", "temporal", "check", "err:E116",
        """struct Leaf: n uint
Leaf.close() uses mem: n+=1
struct Box<T>: item T
enum E: live(Leaf), empty
direct(b bool): match b { true: Leaf{1} }
nested(n uint) Box<Leaf>: match n { 1: Box<Leaf>{Leaf{2}} }
active(n uint) E: match n { 1: E.empty }
array(n uint): match n { 1: [Leaf{3}] }
""",
        min_count=4, must_contain=("must return a value on all paths",), selfhost_strict=True,
    ),
    Case(
        "result_partial_expression_err", "temporal", "check", "err:E116",
        """struct Leaf: n uint
Leaf.close() uses mem: n+=1
direct(n uint) Leaf: return match n { 0: Leaf{1} }
local(n uint) uses mem: a=match n { 1: Leaf{2} }
nested(b bool): return if b { match b { false: Leaf{3} } } else { Leaf{4} }
""",
        min_count=3, must_contain=("owning expression must yield a value",), selfhost_strict=True,
    ),
    Case(
        "result_partial_empty_ok", "temporal", "check", "pass",
        """struct Leaf: n uint
Leaf.close() uses mem: n+=1
struct Box: v ?Leaf
enum E: empty, live(Leaf)
inactive(n uint) E: match n { 1: E.live(Leaf{2}) }
maybe(n uint) ?Leaf: match n { 1: Leaf{3} }
nested(n uint): match n { 1: Box{Leaf{4}} }
empty(n uint, a Leaf[0]) Leaf[0]: match n { 1: a }
complete(b bool): match b { true: Leaf{1}, false: Leaf{2} }
ignored(n uint) uses mem { match n { 1: Leaf{4} }; _=0 }
""",
        selfhost_strict=True,
    ),
    Case(
        "result_break_tail_err", "temporal", "check", "err:E116",
        """a() uint: while true: break
b(c bool) uint: while true: c else break
c(x bool) uint: while true: if x: trust { break }
d(x bool) uint: while x: return 1
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "result_mixed_tail_err", "temporal", "check", "err:E116",
        """work(): _=0
bad(c bool) uint: if c { 1 } else { work() }
""",
        must_not_contain_re="must return a value on all paths",
        selfhost_strict=True,
    ),
    Case(
        "result_exit_tail_ok", "temporal", "check", "pass",
        """enum E: first, second
branch(c bool) uint !oops: if c { return 1 } else { fail oops }
partial(n uint) uint: match n { 0: 4 }
both(x E) uint: match x { .first: 1, .second: 2 }
maybe(c bool) ?uint: if c { none } else { 2 }
abort(c bool) uint uses panic io: if c { trap() } else { exit(1) }
forever(c bool) uint: if c { while true: continue } else { 1 }
inner() uint: while true: while true: break
trusted() uint: trust { return 3 }
unreachable(c bool) uint { if c { return 1 } else { return 2 }; _=0 }
""",
        selfhost_strict=True,
    ),
    Case(
        "c3_glob_uninit_ptr_err", "temporal", "check", "err:E133",
        """mut G *uint
mut GF fn()
""",
        min_count=2,
        must_contain=("fn pointer '*uint'",), selfhost_strict=True,
    ),
    Case(
        "c6_shadow_byval_ok", "temporal", "check", "pass",
        """import std/vec
drop_v(v vec.Vec<uint>) uses alloc: v.close()
f(c bool) uses alloc:
 v = vec.new<uint>()
 if c:
  v uint = 1
  _ = v
 v.push(1)
 drop_v(v)
""",
        selfhost_strict=True,
    ),
    Case(
        "h5_chan_recursive_send_err", "temporal", "check", "err:E134",
        """import std/sync
struct W: c sync.Chan<*int>
f1(c *sync.Chan<*int>): _ = c
f2(c ?sync.Chan<*int>) uses alloc sync: _ = c
f3(w W) uses alloc sync: _ = w
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a3_c4_nonnull_void_err", "temporal", "check", "err:E116",
        """_bad(c bool, p *uint):
 if c: return p
f2(c bool, p *uint) *uint:
 y = 0
 _ = y
 if c { p } else { y = 1 }
f3(n uint, p *uint) *uint:
 y = 0
 _ = y
 match n { 0: p, _: y = 1 }
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a3_c4_diverging_if_ok", "temporal", "check", "pass",
        """f(c bool, p *uint, q *uint) *uint: if c { p } else { return q }
""",
        selfhost_strict=True,
    ),
    Case(
        "a5_c8_const_mut_err", "temporal", "check", "err:E114",
        "struct S: x uint\nS.set(v uint): x = v\nf(p const *S): p.set(9)\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c8_const_ro_ok", "temporal", "check", "pass",
        "struct S: x uint\nS.get() uint: x\nf(p const *S) uint: p.get()\n",
        selfhost_strict=True,
    ),
    Case(
        "p01_par_go_nonsend_err", "temporal", "check", "err:E134",
        """import std/par
f() uses alloc sync:
 x = 1
 _ = par.go(|p *uint| *p, &x) !_: return
""",
        selfhost_strict=True,
    ),
    Case(
        "p02_par_shared_nonsend_err", "temporal", "check", "err:E134",
        """import std/par
f() uses alloc sync:
 x = 1
 use s = par.shared<&uint>(&x)
 _ = s.strong_count()
""".replace("<&uint>", "<*uint>"),
        selfhost_strict=True,
    ),
    Case(
        "p03_par_shared_lock_nonsend_err", "temporal", "check", "err:E134",
        """import std/par
f() uses alloc sync:
 use s = par.shared_lock<str>("hi")
 _ = s.strong_count()
""",
        selfhost_strict=True,
    ),
    Case(
        "p04_par_oneshot_nonsend_err", "temporal", "check", "err:E134",
        """import std/par
f() uses alloc sync:
 use o = par.oneshot<*uint>()
 _ = &o
""",
        selfhost_strict=True,
    ),
    *[
        Case(
            "pool_" + name, "temporal", "check", "err:" + code,
            "import std/sync\nf() uses io alloc sync panic:\n p=sync.pool_new(1)?\n " + body + "\n",
            selfhost_strict=True,
        )
        for name, code, body in (
            ("move", "E123", "q=p; p.wait(); q.wait()"),
            ("double_close", "E123", "p.close(); p.close()"),
            ("drop_close", "E123", "drop_val(&p); p.close()"),
            ("borrow", "E130", "q=&p; p.close(); q.wait()"),
            ("old_pointer", "E116", "q *sync.Pool=p; q.wait()"),
        )
    ],
    Case(
        "pool_duplicate", "temporal", "check", "err:E113",
        """import std/sync
f() uses io alloc sync panic:
 p=sync.pool_new(1)?
 q=sync.Pool{_state=p._state}
 q.wait()
""",
        min_count=2, allow_extra=("E105",), must_contain=("E105", "'_state' is private"),
        selfhost_strict=True,
    ),
    Case(
        "p05_par_map_nonsend_err", "temporal", "check", "err:E134",
        """import std/par
import std/sync
f(p *sync.Pool, s []str, d []uint) uses sync panic:
 par.map(p, s, d, |x| x.len)
""",
        selfhost_strict=True,
    ),
    Case(
        "p08_par_guard_nonsend_err", "temporal", "check", "err:E134",
        """import std/par
f() uses alloc sync:
 use lk = par.locked<uint>(10)
 g = lk.lock()
 _ = par.go(|x| x.get(), g) !_: return
""",
        selfhost_strict=True,
    ),
    Case(
        "w05_tuple_nonsend_chan_e134_err", "temporal", "check", "err:E134",
        """import std/sync
f() uses alloc sync panic:
 use ch = sync.chan<(uint, *uint)>(4)
""",
        selfhost_strict=True,
    ),
    Case(
        "w06_tuple_nonnull_uninit_e133_err", "temporal", "check", "err:E133",
        """f() uint:
 t (uint, *uint)
 t.0
""",
        selfhost_strict=True,
    ),
    Case(
        "w34_clos_uninit_decl_e133_err", "temporal", "check", "err:E133",
        """bad() uint:
 f Fn(uint) uint
 f(1)
""",
        selfhost_strict=True,
    ),
    Case(
        "w35_clos_uninit_struct_e133_err", "temporal", "check", "err:E133",
        """struct Hold: k uint, f Fn(uint) uint
bad() uint:
 h = Hold{k=1}
 h.k
""",
        selfhost_strict=True,
    ),
    Case(
        "w36_clos_chan_nonsend_e134_err", "temporal", "check", "err:E134",
        """import std/sync
bad() uses alloc sync panic:
 use ch = sync.chan<Fn(uint) uint>(4)
""",
        selfhost_strict=True,
    ),
    Case(
        "w37_clos_par_go_nonsend_e134_err", "temporal", "check", "err:E134",
        """import std/par
_w(f Fn(uint) uint) uint: f(1)
bad() uses alloc sync:
 x = 1
 _ = par.go(_w, |y| x + y) !_: return
""",
        selfhost_strict=True,
    ),
    Case(
        "w81_struct_duplicate_field_err", "temporal", "check", "err:E108",
        """struct Pt: x,y uint
f(x,y uint):
 _=Pt{y=y x}
 _=Pt{x=1 x=2}
 _=Pt{=x x}
""",
        min_count=3, must_contain=("duplicate struct field",), selfhost_strict=True,
    ),
    Case(
        "w128_type_prefixes", "temporal", "check", "err:E116",
        """f(p const *?[]*uint) uint: p
g(p []const **byte[12]) uint: p
h(p *?[]const *uint) uint: p
""", min_count=3, must_contain=("const *?[]*uint", "[]const **byte[12]", "*?[]const *uint"), selfhost_strict=True,
    ),
]
