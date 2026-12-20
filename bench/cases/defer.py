from . import Case, ALL_RT_INTERP_PROFILES, DEV_RT_PROFILES, INTERP_ONLY_PROFILE
from .destruction import _TRACE

_TOUCH = """mut calls=0
touch<T>(p *T) *T uses mem { calls++; p }
index() uint uses mem { calls++; 1 }
struct Item: n uint
Item.close() uses mem: calls+=n
"""

_HELPERS = (("helper.qq", """struct Item: n uint
Item.close(): n=0
release(p *Item): p.close()
Item.finish(): release(self)
pair(other,target *Item): release(target)
maybe(p *Item,flag bool): if flag: p.close()
"""),)

CASES = [
    Case("contract_exit_cleanup", "temporal", "run", "pass", _TRACE + """reject() bool!bad: fail bad
missing() ?bool: none
pre(a,b Leaf) bool!bad uses mem req reject()?: true
post(a Leaf) uint!bad uses mem ens pre(Leaf{1},Leaf{2})?:
 defer record(4)
 v=Leaf{5}
 defer record(6)
 5
opt(a Leaf) ?uint uses mem req missing()?: 5
drive() uint uses mem:
 defer record(8)
 record(post(Leaf{3}) catch {bad:9})
 opt(Leaf{7}) ?? 9
main() uses mem: assert(drive()==9&&trace==216543978&&count==9)
""", profiles=INTERP_ONLY_PROFILE + DEV_RT_PROFILES, selfhost_strict=True),
    Case(
        "void_return_order", "temporal", "run", "pass",
        """mut log=0
mark(n uint) uses mem: log=10*log+n
struct Item: n uint
Item.close() uses mem: mark(n)
write(n uint)!bad uses mem:
 mark(n)
 if n==0: fail bad
doit(n uint)!bad uses mem:
 defer mark(3)
 item=Item{2}
 n!=1 else return mark(1)
 return write(n)?
check(n uint) uses mem:
 doit(n) !bad: return mark(4)
 mark(5)
branch(b bool) uses mem:
 return if b: mark(1) else: mark(2)
pick(n uint) uses mem:
 return match n { 1: mark(3), _: mark(4) }
main() uses mem:
 check(1); check(6); check(0)
 assert(log==123562350234)
 log=0
 branch(true); branch(false); pick(1); pick(0)
 assert(log==1234)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "defer_shadow_local", "temporal", "run", "pass",
        """mut log=0
mark(v uint) uses mem: log=log*10+v
go(stop bool) uses mem:
 x=1
 defer mark(x)
 x=2
 p=&x
 x uint=3
 assert(*p==2 && x==3)
 defer mark(x)
 if stop:
  x uint=4
  defer mark(x)
  return
 x=5
main() uses mem:
 go(true)
 go(false)
 assert(log==43252)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "defer_shadow_owner", "temporal", "run", "pass",
        """mut log=0
struct Item: n uint
Item.close() uses mem: log=log*10+n
go() uses mem:
 use x=Item{1}
 use x=Item{2}
 x Item=Item{3}
 defer x.close()
 x Item=Item{4}
 assert(x.n==4)
main() uses mem:
 go()
 assert(log==4321)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "defer_shadow_nested", "temporal", "run", "pass",
        """mut log=0
mark(v uint) uses mem: log=log*10+v
go() uses mem:
 x uint=1
 defer { defer mark(x); x uint=2; mark(x) }
 x uint=3
 defer mark(x)
main() uses mem:
 go()
 assert(log==321)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case("defer_with_" + name, "temporal", "check", result, f"""struct P: a uint
go(s *P,d **uint):
 l=P{{1}}
 with {first}
 defer {{ defer {{ *d=&a }}; with {later}; _=a }}
 with {later}
""", selfhost_strict=True)
        for name, first, later, result in (("param", "s", "l", "pass"), ("local", "l", "s", "err:E122"))
    ],
    Case(
        "drop_eval_primitive", "temporal", "run", "pass",
        """main():
 n uint=37
 drop_val(&n)
 assert(n==37)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "drop_eval_argument_once", "temporal", "run", "pass",
        _TOUCH + """main() uses mem:
 x=Item{7}
 drop_val(touch(&x))
 assert(calls==8)
 n uint=37
 drop_val(touch(&n))
 assert(calls==9 && n==37)
 a uint[2]
 drop_val(&a[index()])
 assert(calls==10)
 empty Item[0]
 drop_val(touch(&empty))
 assert(calls==11)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "drop_eval_argument_try", "temporal", "run", "pass",
        """next(p *uint) *uint!bad: fail bad
go() uint!bad:
 x=9
 drop_val(next(&x)?)
 7
main(): assert((go() !bad: 11)==11)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "t25_implicit_no_leak", "temporal", "check", "pass",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.push(1)
""",
        check_flags=("--warn-leaks",),
        must_not_contain_re=r"\bE131\b",
        selfhost_strict=True,
    ),
    Case(
        "c6_defer_move_shadow_err", "temporal", "check", "err:E123",
        """import std/vec
f1() uses alloc:
 v = vec.new<uint>()
 defer v.close()
 w = v
 w.close()
f2() uses alloc:
 v = vec.new<uint>()
 defer v.close()
 v = vec.new<uint>()
f3(c bool) uses alloc:
 v = vec.new<uint>()
 v.close()
 if c:
  v uint = 1
  _ = v
 v.push(1)
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a4_17b_use_bind_nonclosing_ok", "temporal", "check", "pass",
        """f() uint:
 x = 1
 if true:
  use p = &x
  _ = p
 y = x
 y
""",
        selfhost_strict=True,
    ),
    Case(
        "defer_pointer_rebind", "temporal", "check", "err:E123",
        """import std/str
before() uses alloc:
 a=str.buf_new()
 b=str.buf_new()
 p=&a
 defer p.close()
 p=&b
after() uses alloc:
 a=str.buf_new()
 q=&a
 defer q.close()
 b=str.buf_new()
 q=&b
explicit() uses alloc:
 a=str.buf_new()
 b=str.buf_new()
 r=&a
 defer (*r).close()
 r=&b
""",
        must_contain=("cannot reassign 'p'", "cannot reassign 'q'", "cannot reassign 'r'"),
        selfhost_strict=True,
    ),
    *[
        Case(name, "temporal", "check", "err:E123" if pinned else "pass",
             f"""import helper
f():
 a=helper.Item{{1}}
 b=helper.Item{{2}}
 p=&a
 {cleanup}
 p=&b
""", extra_files=_HELPERS, selfhost_strict=True,
             must_contain=("cannot reassign 'p'",) if pinned else ())
        for name, cleanup, pinned in (
            ("mod_defer_helper_close_rebind", "defer helper.release(p)", True),
            ("defer_helper_receiver", "defer p.finish()", True),
            ("defer_drop_val_rebind", "defer drop_val(p)", True),
            ("defer_helper_named", "c=helper.Item{3}\n defer helper.pair(target=p,other=&c)", True),
            ("defer_helper_other", "c=helper.Item{3}\n defer helper.pair(target=&c,other=p)", False),
            ("defer_helper_scope", "if true: defer helper.release(p)", False),
            ("defer_helper_shadow", "defer:\n  p *helper.Item=&b\n  helper.release(p)", False),
            ("double_indirection_defer_rebind", "q=&p\n defer (*q).close()", True),
        )
    ],
    Case(
        "defer_helper_conditional_param", "temporal", "check", "pass",
        """import helper
f(a,b *helper.Item,flag bool):
 p=a
 defer helper.maybe(p,flag)
 p=b
""", extra_files=_HELPERS, selfhost_strict=True,
    ),
    Case(
        "defer_stale_single_target", "temporal", "check", "err:E130",
        """import helper
f():
 a=helper.Item{1}
 p=&a
 a=helper.Item{2}
 defer p.close()
""", extra_files=_HELPERS, must_contain=("cleanup of 'p' invalidated by mutation of 'a'",),
        selfhost_strict=True,
    ),
    Case(
        "defer_pointer_scope", "temporal", "check", "pass",
        """struct Item: n uint
Item.close(): n=0
struct Row: item Item
branch(flag bool):
 for i..3:
  a=Item{i}
  b=Item{0}
  p=&a
  q=p
  if flag:
   defer q.close()
   if i==0: continue
   (*q).n+=1
   p=&b
  q=&b
  q.n=i
nested():
 a=Row{Item{1}}
 b=Row{Item{2}}
 p=&a.item
 if true:
  defer (*p).close()
  p.n=3
 a.item=Item{4}
 p=&b.item
 p.n=5
ordinary():
 a=Item{1}
 b=Item{2}
 p=&a
 defer _=p.n
 p=&b
shadow():
 a=Item{1}
 b=Item{2}
 p=&a
 defer p.close()
 p *Item=&b
 defer p.close()
""", selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_ret_tail_err", "temporal", "check", "err:E130",
        "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_ret_exp_err", "temporal", "check", "err:E130",
        "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n return s\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_ret_ptr_err", "temporal", "check", "err:E123",
        "import std/vec\nbad(v *vec.Vec<uint>) *vec.Vec<uint> uses alloc:\n defer: v.close()\n v\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_ret_push_err", "temporal", "check", "err:E130",
        "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n defer: v.push(1)\n v.as_slice()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_ret_len_ok", "temporal", "check", "pass",
        "import std/vec\ngood(v *vec.Vec<uint>) uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s.len\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_blk_close_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n if true:\n  defer: v.close()\n v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_use_after_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: v.push(1)\n v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_lifo_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: _ = v.len\n defer: v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_arena_err", "temporal", "check", "err:E130",
        "struct A: p *byte\nmk() A uses alloc: trust { A{p=alloc(16)} }\nA.dup() str uses alloc: trust arena { p[0..4] as str }\nA.close() uses alloc: trust { free(p) }\nf() byte uses alloc:\n a = mk()\n s = a.dup()\n if true:\n  defer: a.close()\n s[0]\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_break_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  break\n v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_cont_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  continue\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c3_defer_drop_no_leak_ok", "temporal", "check", "pass",
        "import std/vec\ndrop_v(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n defer: drop_v(&v)\n",
        check_flags=("--warn-leaks",),
        must_not_contain_re=r"\bE131\b",
        selfhost_strict=True,
    ),
    Case(
        "a5_c6_use_snap_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v1 = vec.new<uint>(); v2 = vec.new<uint>()\n q = &v1\n if true:\n  use p = q\n  _ = p\n  q = &v2\n _ = v2.len\n v1.close(); v2.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c6_use_break_err", "temporal", "check", "err:E123",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  break\n v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "w10_opt_try_cleanup_defer_rt_ok", "temporal", "run", "pass",
        """_get(x uint) ?uint: if x > 0: x else: none
_step(x uint, log *uint) ?uint:
 defer { *log += 10 }
 v = _get(x)?
 defer { *log += 1 }
 v + 5
main() uses panic:
 log = 0
 r0 = _step(0, &log) ?? 99
 assert(r0 == 99 && log == 10)
 r1 = _step(3, &log) ?? 99
 assert(r1 == 8 && log == 21)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w12_opt_try_implicit_no_leak", "temporal", "check", "pass",
        """import std/str
_get(x uint) ?uint: if x > 0: x else: none
f(x uint) ?uint uses alloc:
 b = str.buf_new()
 v = _get(x)?
 v + b.len
""",
        check_flags=("--warn-leaks",),
        must_not_contain_re=r"\bE131\b",
        selfhost_strict=True,
    ),
    Case(
        "w19_vec_nested_drop_rt_ok", "temporal", "run", "pass",
        """import std/str
import std/vec
enum Opt<T>:
 None
 Some(v T)
Opt<T>.unwrap_or(d T) T:
 match self:
  None: d
  Some(v): v
main() uses alloc panic:
 use v = vec.new<str.Buf>()
 for i..5: v.push(f"item={i}")
 assert(v.len == 5 && v[3].as_str() == "item=3")
 o = Opt<uint>.Some(42)
 n = Opt<uint>.None
 assert(o.unwrap_or(0) == 42 && n.unwrap_or(7) == 7)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w24_fstr_implicit_no_leak", "temporal", "check", "pass",
        """import std/str
f(n uint) uint uses alloc:
 b = f"n={n}"
 b.len
""",
        check_flags=("--warn-leaks",),
        must_not_contain_re=r"\bE131\b",
        selfhost_strict=True,
    ),
    Case(
        "w25_fstr_borrows_buf_ok", "temporal", "check", "pass",
        """import std/str
f() uint uses alloc:
 use a = str.buf_new(); a.push("ok")
 use b = f"[{a}]"
 a.len + b.len
""",
        check_flags=("--warn-leaks",),
        must_not_contain_re=r"\bE131\b",
        selfhost_strict=True,
    ),
]
