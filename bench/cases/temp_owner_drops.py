"""Regression cases for temporary owners projected into iteration and slices."""

from . import ALL_RT_INTERP_PROFILES, Case, INTERP_ONLY_PROFILE


_ARRAY = """mut log=0
struct Item: n uint, opt ?uint
Item.close() uses state:
 log=log*10+n
 n=0
 opt=none
Item.read(x uint) uint uses state:
 log=log*10+5
 n+x
make() Item[2]: [Item{1,7},Item{2,8}]
"""

_ARRAY_READS = _ARRAY + """next(b bool) uint!stop uses state:
 log=log*10+4
 if b: fail stop
 0
field(i uint) uint uses state: make()[i].n
optional(i uint) ?uint uses state: make()[i].opt
read(i uint) uint uses state: make()[i].read(7)
index_exit(b bool) uint!stop uses state: make()[next(b)?].n
arg_exit(b bool) uint!stop uses state: make()[next(false)?].read(next(b)?)
struct Grid: items Item[2][2]
grid() Grid: Grid{[[Item{1,7},Item{2,8}],[Item{3,9},Item{4,10}]]}
nested(i,j uint) uint uses state: grid().items[i][j].n
main() int uses state:
 if field(0)!=1 || log!=21: return 1
 log=0
 if optional(0)!=7 || log!=21: return 2
 log=0
 if read(1)!=9 || log!=521: return 3
 log=0
 v=index_exit(true) catch { stop: 2 }
 if v!=2 || log!=421: return 4
 log=0
 w=arg_exit(true) catch { stop: 2 }
 if w!=2 || log!=4421: return 5
 log=0
 x=arg_exit(false) catch { stop: 2 }
 if x!=1 || log!=44521: return 6
 log=0
 if nested(1,0)!=3 || log!=4321: return 7
 0
"""

_ARRAY_DEFER = """import std/vec
mut G=vec.new<uint>()
struct Item: n uint
Item.close() uses alloc state: G.push(n)
Item.read(k uint) uint: n+k
make() Item[2]: [Item{1},Item{2}]
index(b bool) uint!stop:
 if b: fail stop
 0
read_index(b bool) uint!stop uses alloc state:
 s=G[..]
 defer: _ = s[0]
 make()[index(b)?].n
read_argument(b bool) uint!stop uses alloc state:
 s=G[..]
 defer: _ = s[0]
 make()[0].read(index(b)?)
"""

_ARRAY_FALLIBLE = _ARRAY + """Item.try_value(ok bool) uint!stop:
 if !ok: fail stop
 n
Item.require(ok bool)!stop: ok else fail stop
run(i uint, ok bool) uint uses state: make()[i].try_value(ok) !stop: 9
recover(i uint, ok bool) uses state:
 make()[i].require(ok) !stop: log=log*10+5
main() int uses state:
 if run(0,true)!=1 || log!=21: return 1
 log=0
 if run(1,false)!=9 || log!=21: return 2
 log=0
 recover(0,true)
 if log!=21: return 3
 log=0
 recover(1,false)
 if log!=215: return 4
 0
"""

_ARRAY_TEXT = """import std/str
mut log=0
struct Item: b str.Buf, n uint
Item.close() uses alloc state:
 log=log*10+n
 b.close()
Item.view() str: b.as_str()
Item.default_view(k uint=0) str: if k==0: b.as_str() else: ""
make(n uint=1) Item[2] uses alloc: [Item{str.buf_from("a"),n},Item{str.buf_from("b"),2}]
accept(s str) bool: s=="a"
"""

_ARRAY_SYNC_VIEW = _ARRAY_TEXT + """left() str uses state:
 log=log*10+3
 "a"
mark(k uint) uint uses state:
 log=log*10+k
 1
after_close() str uses state: if log==21: "b" else: ""
main() int uses alloc state:
 if !accept(make()[0].view()) || log!=21: return 1
 log=0
 if left()!=make(mark(4))[0].b.as_str() || log!=3421: return 2
 log=0
 if !(make()[0].view() in "x","a") || log!=21: return 3
 log=0
 if !("a" in "a",make(mark(4))[0].b.as_str()) || log!=0: return 4
 if !("b" in "x",make()[1].view()) || log!=21: return 5
 log=0
 if "a"!=make()[0].default_view() || log!=21: return 6
 log=0
 if !("b" in make()[0].default_view(),after_close()) || log!=21: return 7
 0
"""

_ARRAY_TWO_VIEWS = """import std/str
mut log=0
struct Item: b str.Buf, close_mark uint
Item.close() uses alloc state:
 log=log*10+close_mark
 b.close()
Item.view() str uses state:
 log=log*10+3
 b.as_str()
make(close_mark uint) Item[1] uses alloc: [Item{str.buf_from("a"),close_mark}]
mark(event,close_mark uint) uint uses state:
 log=log*10+event
 close_mark
next(stop bool) uint!absent uses state:
 log=log*10+4
 if stop: fail absent
 0
accept(a,b str) bool uses state:
 log=log*10+5
 a==b
call(stop bool) bool!absent uses alloc state: accept(make(mark(1,7))[0].view(),make(mark(2,8))[next(stop)?].view())
compare(stop bool) bool!absent uses alloc state: make(mark(1,7))[0].view()==make(mark(2,8))[next(stop)?].view()
main() int uses alloc state:
 ok=call(false) catch { absent: false }
 if !ok || log!=13243587: return 1
 log=0
 exited=call(true) catch { absent: false }
 if exited || log!=132487: return 2
 log=0
 equal=compare(false) catch { absent: false }
 if !equal || log!=1324387: return 3
 log=0
 stopped=compare(true) catch { absent: false }
 if stopped || log!=132487: return 4
 0
"""

_ARRAY_COMPARE_SAVED_LEFT = """import std/str
struct Item: data byte[600000000], b str.Buf
Item.close() uses alloc: b.close()
Item.view() str: b.as_str()
make() Item[1]: [Item{}]
check() bool uses alloc:
 pad byte[473741792]
 _=pad[0]
 "x"==make()[0].view()
main() int uses alloc:
 if check(): 0 else: 1
"""

_ARRAY_VIEW_CLOSE = _ARRAY_TEXT + """call() uses alloc state:
 p=&log
 _=accept(make()[0].view())
 _=*p
comparison() uses alloc state:
 p=&log
 _="a"==make()[0].b.as_str()
 _=*p
member() uses alloc state:
 p=&log
 _=("a" in "x",make()[0].b.as_str())
 _=*p
comparison_default() uses alloc state:
 p=&log
 _="a"==make()[0].default_view()
 _=*p
member_default() uses alloc state:
 p=&log
 _=("a" in "x",make()[0].default_view())
 _=*p
"""

_ARRAY_VIEW_ESCAPE = _ARRAY_TEXT + """stored() uses alloc:
 v=make()[0].b.as_str()
 _=v[0]
returned() str uses alloc: make()[0].view()
"""

CASES = [
    Case(
        "for_method_temp_owner_f134",
        "temporal",
        "run",
        "pass",
        '''import std/str
mut closed=0
struct TextOwner: text str.Buf
TextOwner.close() uses alloc state:
 closed++
 text.close()
TextOwner.view() str: text.as_str()
make_text() TextOwner uses alloc: TextOwner{str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}
main() int uses alloc state:
 sum=0
 for ch in make_text().view(): sum+=ch as uint
 if sum==40*65 && closed==1: 0 else: 1
''',
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case("array_projection_cleanup", "temporal", "run", "pass", _ARRAY_READS,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_projection_cleanup_no_warning", "temporal", "check", "pass", _ARRAY_READS,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("array_projection_fallible_call", "temporal", "run", "pass", _ARRAY_FALLIBLE,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_projection_sync_view", "temporal", "run", "pass", _ARRAY_SYNC_VIEW,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_projection_two_views", "temporal", "run", "pass", _ARRAY_TWO_VIEWS,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_projection_compare_saved_left_frame", "temporal", "check", "err:E117", _ARRAY_COMPARE_SAVED_LEFT,
         selfhost_strict=True),
    Case("array_projection_compare_at_frame_limit", "temporal", "check", "pass",
         _ARRAY_COMPARE_SAVED_LEFT.replace("473741792", "473741784"), selfhost_strict=True),
    Case("array_projection_view_close", "temporal", "check", "err:E130", _ARRAY_VIEW_CLOSE,
         must_contain=("borrow invalidated here",), must_not_contain_re=r"(?s)(?:error\[E130\].*?){6}",
         min_count=5, selfhost_strict=True),
    Case("array_projection_view_escape", "temporal", "check", "err:E122", _ARRAY_VIEW_ESCAPE,
         must_contain=("view of a temporary owner",), min_count=2, selfhost_strict=True),
    Case("array_projection_deferred_read", "temporal", "check", "err:E130", _ARRAY_DEFER,
         must_contain=("borrow invalidated here",), min_count=2, selfhost_strict=True),
    Case("array_projection_close_effect", "temporal", "check", "err:E105", _ARRAY + """
read(i uint) uint: make()[i].n
""", must_contain=("implicit cleanup of 'Item[2]' requires state",), selfhost_strict=True),
]
