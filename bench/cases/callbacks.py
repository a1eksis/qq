"""Callback ownership and callee resolution checks."""
from . import Case, ALL_RT_INTERP_PROFILES


# Two local callbacks of identical type can have different close effects.
_HEADER = """import std/str
append(p *str.Buf) uses alloc: p.push("x")
finish(p *str.Buf) uses alloc: p.close()
discard(p *str.Buf) uses alloc:
 cb=finish
 cb(p)
"""


def _case(name, source, expected="pass", contains=()):
    return Case("ownership_callback_" + name, "temporal", "check", expected,
                _HEADER + source + "\n", selfhost_strict=True, must_contain=contains)


def _closed(name, body):
    source = f"""run(p *str.Buf,n uint) uint uses alloc:
 {body}
 p.len"""
    return _case(name, source, "err:E123", ("use of closed/freed variable 'p'",))


_SHADOW = """cb=finish
 if n>0:
  cb fn(*str.Buf)=append
  cb(p)"""


CASES = [
    # Indirect-call summaries conservatively mark reference-bearing arguments as mutated.
    Case("callback_moved_last", "temporal", "run", "pass", """mut count=0
struct Mark: token ?*uint
Mark.close() uses state: count+=1
keep(a Mark) Mark: a
forward(cb fn(Mark) Mark,a Mark) Mark: cb(a)
work() uses state:
 a=Mark{none}
 _=forward(keep,a)
main() uses state:
 work()
 assert(count==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _case("move_source", """run() uses alloc:
 b=str.buf_new()
 cb=move || { b.len }
 _=b.len""", "err:E123"),
    _case("move_view", """make() uses alloc:
 b=str.repeat("x",1)
 view=b.as_str()
 move || { view.len }""", "err:E122"),
    _case("move_close", """run() uses alloc:
 b=str.buf_new()
 cb=move || { b.close() }
 cb()""", "err:E123"),
    _case("repeat", """run(p *str.Buf) uses alloc:
 cb=append
 cb(p)
 cb(p)"""),
    _case("typed_shadow", "run(p *str.Buf,n uint) uses alloc:\n " + _SHADOW + "\n p.close()"),
    _closed("shadow_exit", _SHADOW + "\n cb(p)"),
    _case("read_then_close", """inspect(p *str.Buf): _=p.len
run(p *str.Buf) uses alloc:
 cb=inspect
 cb(p)
 p.close()"""),
    _case("unknown_const", """run(p const *str.Buf,cb fn(const *str.Buf)) uint:
 v=p.as_str()
 cb(p)
 v.len"""),
    _case("unknown_mut", """run(p *str.Buf,cb fn(*str.Buf)) uint uses alloc:
 cb(p)
 p.len""", "err:E123", ("use of closed/freed variable 'p'",)),
    _case("stale_view", """run() uint uses alloc:
 b=str.repeat("x",1)
 v=b.as_str()
 cb=append
 cb(&b)
 v.len""", "err:E130", ("'v'",)),
    # Each construct can retire a previously exact binding.
    _closed("branch", "cb=append\n if n>0: cb=finish\n cb(p)"),
    _closed("tuple", "cb=append\n _,cb=(n,finish)\n cb(p)"),
    _closed("address", "cb=append\n slot=&cb\n *slot=finish\n cb(p)"),
    _closed("capture", "cb=append\n change=|| { cb=finish }\n change()\n cb(p)"),
    _closed("backedge", "cb=append\n for _..n:\n  d=cb\n  d(p)\n  cb=finish"),
    _closed("defer", "cb=finish\n if n>0: defer cb(p)"),
]


# Read the caller's owner after forwarding through the helper. Check the
# owner name too, so an unrelated cleanup diagnostic cannot satisfy E123.
def _forward(name, helper, call, closes):
    source = f"""{helper}
run() uint uses alloc:
 b=str.buf_new()
 {call}
 b.len"""
    if closes:
        return _case(name, source, "err:E123", ("use of closed/freed variable 'b'",))
    return _case(name, source)


for action in ("append", "finish"):
    closes = action == "finish"
    CASES.append(_forward("helper_" + action, f"""helper(p *str.Buf) uses alloc:
 cb={action}
 cb(p)""", "apply=helper\n apply(&b)", closes))
    CASES.append(_forward("identity_" + action, f"""identity(p *str.Buf) *str.Buf: p
helper(p *str.Buf) uses alloc:
 cb=identity
 q=cb(p)
 {action}(q)""", "helper(&b)", closes))

CASES.append(_forward("unknown_relay", """relay(action fn(*str.Buf),p *str.Buf) uses alloc:
 cb=action
 cb(p)""", "apply=relay\n apply(finish,&b)", True))

_HANDLER = """struct Handler: cb,done fn(*str.Buf)
struct Panel: actions Handler
helper(p *str.Buf) uses alloc:
 h=Panel{actions=Handler{done=finish cb=append}}
 other=h
"""
CASES.append(_forward("record_repeat", _HANDLER + " h.actions.cb(p)\n other.actions.cb(p)", "helper(&b)", False))
CASES.append(_forward("record_rebind", _HANDLER + " other.actions.cb=h.actions.done\n other.actions.cb(p)", "helper(&b)", True))

for kind, ty, arg in (("field", "str.Buf", "&s.buf"), ("pointer", "*str.Buf", "s.buf")):
    CASES.append(_case("relay_" + kind, f"""struct State: buf {ty}
relay(s *State,action fn(*str.Buf)) uses alloc: action({arg})
run(s *State) uint uses alloc:
 relay(s,finish)
 s.buf.len""", "err:E123"))

# With no later read, only a definite close can disarm implicit cleanup.
for kind, invoke in (("always", "d(p)"), ("maybe", "if done: d(p)")):
    CASES.append(_case("cleanup_" + kind, f"""helper(p *str.Buf,done bool) uses alloc:
 cb=finish
 d=cb
 {invoke}
run(done bool) uses alloc:
 b=str.buf_new()
 helper(&b,done)""", "pass" if kind == "always" else "err:E123",
                       () if kind == "always" else ("only conditionally closed",)))

# W only forwards a pointer. Watch actually reads it during destruction.
_WRAP = """import std/vec
struct W: p *vec.Vec<uint>
kill(w W) uses alloc: w.p.close()
struct Watch: p *vec.Vec<uint>
Watch.close(): _=p.len
f() uses alloc:
 v=vec.new<uint>()
 w=W{p=&v}
 """
_TWICE = "double-close of already-closed 'v'"
CASES += [
    Case("ownership_callback_wrap_double", "temporal", "check", "err:E123",
         _WRAP + "kill(w)\n v.close()\n", must_contain=(_TWICE,), selfhost_strict=True),
    Case("ownership_callback_wrap_prior", "temporal", "check", "err:E130",
         _WRAP + "v.close()\n fp=kill\n fp(w)\n", allow_extra=("E123",),
         must_contain=("use of 'w' invalidated by mutation of 'v'", "E123", _TWICE), selfhost_strict=True),
    Case("ownership_callback_wrap_cleanup", "temporal", "check", "err:E130",
         _WRAP + "g=Watch{&v}\n fp=kill\n fp(w)\n", allow_extra=("E123",),
         must_contain=("cleanup of 'g' invalidated by mutation of 'v'", "E123", "only conditionally closed"),
         must_not_contain_re=r"cleanup of 'w' invalidated", selfhost_strict=True),
]


# An exact selector returns a view of b. A reassigned or unknown callback
# can return either argument, so both mutations must invalidate the result.
def _result_pair(name, source):
    for owner in ("a", "b"):
        stale = owner == "b" or name in ("rebound", "unknown")
        required = (f"use of 'view' invalidated by mutation of '{owner}'",) if stale else ()
        if name == "unknown":
            required += ("E122", "function pointer call may store a local reference in a global")
        yield Case(f"ownership_callback_result_{name}_mutate_{owner}", "temporal", "check",
                   "err:E130" if stale else "pass", source.replace("@", owner),
                   must_contain=required, allow_extra=("E122",) if name == "unknown" else (),
                   selfhost_strict=True)


_SELECT = """import std/str
first(x,y str) str: x
second(x,y str) str: y
"""
_RELAY = """struct Selector: pick fn(str,str) str
relay(x,y str) str:
 cb=second
 source=(Selector{cb},first)
 h=source
 f=h.0.pick
 f(x,h.1(y,x))
"""
for name, params, call in (
    ("alias", "", "cb=second\n view=cb(x,y)"),
    ("relay", "", "select=relay\n view=select(x,y)"),
    ("rebound", "flag bool", "cb=second\n if flag: cb=first\n view=cb(x,y)"),
    ("unknown", "cb fn(str,str) str", "view=cb(x,y)"),
):
    CASES += _result_pair(name, _SELECT + (_RELAY if name == "relay" else "") + f"""run({params}) uint uses alloc:
 a=str.repeat("a",1)
 b=str.repeat("b",1)
 x=a.as_str()
 y=b.as_str()
 {call}
 @.push("!")
 view.len
""")

CASES += _result_pair("array", """struct Leaf: n uint
Leaf.close(): _=n
take(a Leaf[2]) uint: a[0].n
second(x,y const []Leaf) const []Leaf: y
run() uint:
 a=[Leaf{2},Leaf{5}]
 b=[Leaf{3},Leaf{4}]
 cb=second
 view=cb(a,b)
 _=take(@)
 view[0].n
""")


_CALLEES = """struct Callback: pick fn(uint) uint
struct Scalar: pick uint
step(x uint) uint: x+42
other(x uint) uint: x+86
Callback.apply() uint: pick(2)
Callback.local() uint { pick fn(uint) uint=other; pick(2) }
Callback.capture() uint { pick fn(uint) uint=other; cb=move || { pick(2) }; cb() }
Callback.shadow(s Scalar) uint:
 with(s)
 pick(pick)
Scalar.apply() uint: pick(pick)
value(c Callback) uint:
 with(c)
 pick(2)
pointer(c *Callback) uint:
 with(c)
 pick(2)
main():
 c=Callback{step}
 s=Scalar{7}
 assert(c.apply()==44 && c.pick(2)==44)
 assert(c.local()==88 && c.capture()==88)
 assert(s.apply()==7 && c.shadow(s)==7)
 assert(value(c)==44 && pointer(&c)==44)
 with(c)
 assert(pick(2)==44)
 if true:
  with(s)
  assert(pick(pick)==7)
 assert(pick(2)==44)
"""

CASES += [
    Case("implicit_callee_" + name, "cap", "run", "pass", prefix + _CALLEES,
         extra_files=files, profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)
    for name, prefix, files in (
        ("functions", "pick<T>(x T) T: x\n", ()),
        ("imports", "import helper: pick\n", (("helper.qq", "pick<T>(x T) T: x\n"),)),
    )
]
CASES += [
    Case("implicit_callee_methods", "cap", "run", "pass", """struct Runner: n uint
struct Callback: pick fn(uint) uint
struct Scalar: pick,plain uint
step(x uint) uint: x+42
Runner.pick<T>(x T) uint: n
Runner.plain(x uint) uint: n+x
Runner.apply(c Callback) uint:
 with(c)
 pick(2)
Runner.fallback(s Scalar) uint:
 with(s)
 pick(pick)+plain(plain)
main():
 r=Runner{11}
 assert(r.apply(Callback{step})==44)
 assert(r.fallback(Scalar{2 3})==25)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("implicit_callee_owned", "cap", "run", "pass", """struct Job: pick OwnedFn(uint) uint
pick<T>(x T) T: x
Job.apply() uint: pick(2)
with_job(j *Job) uint:
 with(j)
 pick(3)
main() uses alloc:
 base=42
 j=Job{move |x| { base+x }}
 assert(j.apply()==44 && with_job(&j)==45)
 cb=move || { j.pick(4) }
 assert(cb()==46)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("implicit_callee_lexical_scalar", "cap", "check", "err:E110", """pick<T>(x T) T: x
local() { pick=4; pick(1) }
capture() { pick=4; cb=move || { pick(1) }; cb() }
""", min_count=2, selfhost_strict=True),
    Case("implicit_callee_field_type_args", "cap", "check", "err:E111", """struct Callback: pick fn(uint) uint
struct Job: pick OwnedFn(uint) uint
pick<T>(x T) T: x
Callback.apply() uint: pick<uint>(2)
with_callback(c Callback) uint:
 with(c)
 pick<uint>(2)
field(c Callback) uint: c.pick<uint>(2)
Job.invoke() uint: pick<uint>(2)
main() uses alloc:
 j=Job{move |x| { x }}
 _=j.invoke()
""", min_count=4, selfhost_strict=True),
    Case("implicit_method_receiver_effect", "cap", "check", "err:E105", """struct Receiver<T>: data T
emit<T>(x T): _=x
Receiver<T>.emit(x uint) uses io: print_u(x)
Receiver<T>.run(): emit(7)
main():
 r=Receiver<uint>{3}
 r.run()
""", min_count=2, selfhost_strict=True),
]


_METHOD_FUNCTIONS = """plain(x uint) uint: 2
mixed<T>(x T) uint: 2
inferred(x uint) uint: 2
generic<T>(x T) uint: 2
"""
_METHOD_RECEIVER = """R.plain(x uint) uint: 44
R.mixed(x uint) uint: 44
R.inferred<T>(x T) uint: 44
R.generic<T>(x T) uint: 44
R.run():
 assert(plain(0)==44 && inferred(0)==44)
 assert(mixed(0)==44 && generic(0)==44)
 assert(inferred<uint>(0)==44 && generic<uint>(0)==44)
 assert(mixed<uint>(0)==2)
"""

CASES += [
    Case("implicit_method_" + receiver + "_" + origin, "cap", "run", "pass",
         declaration + prefix + _METHOD_RECEIVER + "main() { r=" + value + "; r.run() }\n",
         extra_files=files, profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)
    for receiver, declaration, value in (
        ("struct", "struct R: n uint\n", "R{0}"),
        ("enum", "enum R: A\n", "R.A"),
    )
    for origin, prefix, files in (
        ("local", _METHOD_FUNCTIONS, ()),
        ("imported", "import helper.*\n", (("helper.qq", _METHOD_FUNCTIONS),)),
    )
]
# Resolve against all callable imports before choosing a generic candidate.
_GENERIC = ("other.qq", "pick<T>(x T) T: x\n")
CASES += [
    Case("implicit_callee_" + name, "cap", "check", "err:" + code,
         "import other.*\n" + declaration + "main() uses state: _=pick<uint>(1)\n",
         extra_files=(_GENERIC,) + files, selfhost_strict=True)
    for name, declaration, code, files in (
        ("plain_shadow", "pick(x uint) uint: x+2\n", "E111", ()),
        ("global_shadow", "mut pick uint=1\n", "E110", ()),
        ("ambiguous", "import more.*\n", "E118", (("more.qq", "pick(x uint) uint: x+2\n"),)),
    )
]
CASES.append(Case("implicit_callee_constant", "cap", "run", "pass",
                  "import other.*\npick=2\nmain(): assert(pick(3)+pick<uint>(4)==7 && pick==2)\n",
                  extra_files=(_GENERIC,), profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True))
