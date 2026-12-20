from . import Case, ALL_RT_INTERP_PROFILES

deep_types = "".join(f"struct S{i}: item S{i+1}\n" for i in range(70))
deep_field = "x" + ".item" * 70 + ".value"
CASES = [
    Case(
        "c7_trust_arena_ok", "temporal", "check", "pass",
        """struct P: buf *byte, used uint
pnew() P uses alloc: trust { P{buf=alloc(32) used=0} }
P.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
P.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 arena = 42
 sp = pnew()
 a = sp.take(2)
 b = sp.take(2)
 r = a.len + b.len + arena
 sp.close()
 r
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c14_arena_gaps_err", "temporal", "check", "err:E130",
        """struct Pool:
 buf *byte
 used uint
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *byte
struct Holder: v Pool
f1() uint uses alloc:
 a = Holder{v=pool_new()}
 s = a.v.take(2)
 drop_val(&a)
 s.len
f2() uint uses alloc:
 use a = pool_new()
 s = a.take(2)
 a.reset()
 s.len
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a4_20_arena_reborrow_reset_err", "temporal", "check", "err:E130",
        """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() byte uses alloc:
 use a = pnew()
 s = a.take(4)
 q = &s[0]
 a.reset()
 *q
""",
        selfhost_strict=True,
    ),
    Case(
        "p06_par_lockguard_uau_err", "temporal", "check", "err:E130",
        """import std/par
f() uint uses alloc sync:
 use lk = par.locked<uint>(10)
 g = lk.lock()
 p = g.as_mut()
 g.close()
 *p
""",
        selfhost_strict=True,
    ),
    Case(
        "w101_guard_lifetime", "temporal", "check", "err:E130",
        """import std/par
import std/sync
read() uint uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 v.close()
 g.get()
manual() uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 v.close()
 g.close()
automatic() uses alloc sync:
 v=par.locked(1)
 use g=v.lock()
 v.close()
deferred() uses alloc sync:
 v=sync.mutex()
 g=v.guard()
 defer g.close()
 v.close()
moved() uses alloc sync:
 v=par.locked(1)
 use g=v.lock()
 w=v
 w.close()
""",
        min_count=5, selfhost_strict=True,
    ),
    Case(
        "w101_shared_guard_lifetime", "temporal", "check", "err:E130",
        """import std/sync
import std/par
read_lock() uses alloc sync:
 v=sync.rwlock()
 use g=v.rguard()
 v.close()
permit() uses alloc sync:
 v=sync.semaphore(2)
 use g=v.guard()
 v.close()
last() uses alloc sync panic:
 v=par.shared_lock(1)
 use g=v.lock()
 _=v.take_last()
""",
        min_count=3, selfhost_strict=True,
    ),
    Case(
        "w101_custom_cleanup", "temporal", "check", "err:E130",
        """import std/str
import std/io
struct Reader: data str
Reader.close() uses io: io.print(data)
f(b *str.Buf) uses alloc io:
 use r=Reader{b.as_str()}
 b.reserve(4096)
""",
        selfhost_strict=True,
    ),
    Case(
        "w101_guard_valid", "temporal", "check", "pass",
        """import std/par
import std/sync
import std/str
import std/vec
f(ok bool) uses alloc sync:
 v=par.locked(1)
 defer v.close()
 if ok {use g=v.lock(); g.set(3)}
 g=v.lock()
 _=g.get()
 g.close()
 v.set(4)
 use rw=sync.rwlock()
 if ok {use a=rw.rguard(); use b=rw.rguard()}
 use sem=sync.semaphore(2)
 if ok {use p=sem.guard(); _=sem.try_acquire()}
 use xs=vec.new<str>()
 b=str.repeat("x",1)
 xs.push(b.as_str())
 b.close()
""",
        selfhost_strict=True,
    ),
    Case(
        "w103_optional_guard", "temporal", "run", "pass",
        """import std/str
pick(o ?uint) uint!bad { x=o else bad; x+7 }
pair(p ?(uint,uint)) uint { a,b=p else return 3; a*b }
one(n *uint) ?uint { *n+=1; 0 }
tick(n *uint,o ?uint) { defer *n+=10; x=o else return; *n+=x }
size(o ?str.Buf) uint uses alloc { use b=o else return 9; b.len }
main() uses alloc panic:
 n=0
 v uint=one(&n) else return trap()
 assert(v==0&&n==1)
 tick(&n,none); tick(&n,2)
 assert(n==23&&pair(none)==3&&pair((3,4))==12)
 a=pick(0) catch {bad: 1}
 b=pick(none) catch {bad: 1}
 assert(a==7&&b==1&&size(none)==9&&size(str.buf_new())==0)
 r=0; s="az"
 for i..3:
  x=s?[i] else continue
  r+=x as uint
 for i..3:
  y=s?[i] else break
  r-=y as uint
 assert(r==0)
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w103_guard_view", "temporal", "check", "err:E130",
        """import std/str
get(s str) ?str: s
f() uses alloc:
 use b=str.buf_new()
 v=get(b.as_str()) else return
 b.push("a")
 _=v.len
""", selfhost_strict=True,
    ),
    Case(
        "w122_deep_arena_replacement", "temporal", "check", "err:E130",
        """struct Pool: buf *byte
Pool.take() []byte uses alloc: trust arena { buf[0..2] }
""" + deep_types + f"""struct S70: value Pool
f(x *S0,y S0) uint uses alloc:
 s={deep_field}.take()
 *x=y
 s.len
""", selfhost_strict=True,
    ),
]

CASES += [
    Case("incoming_vec_" + name, "temporal", "check", expected,
         """import std/str
import std/vec
struct Doc: text str.Buf
struct Other: text str.Buf
struct Holder: p *Doc
act(h *vec.Vec<Holder>) uses alloc panic:
 """ + body + """
inspect(s *""" + owner + """,h vec.Vec<Holder>) uint uses alloc panic:
 v=s.text.as_str(); act(&h); v.len
""", selfhost_strict=True)
    for name, owner, body, expected in (
        ("write", "Doc", 'h[0].p.text.push("!")', "err:E130"),
        ("local", "Doc", 'p=h[0].p; p.text.push("!")', "err:E130"),
        ("record", "Doc", 'e=h[0]; e.p.text.push("!")', "err:E130"),
        ("foreign", "Other", 'h[0].p.text.push("!")', "pass"),
        ("reserve", "Doc", "h.reserve(2)", "pass"),
    )
]
