"""Mutable argument overlap and implicit array-to-slice conversions."""

from . import ALL_RT_INTERP_PROFILES, Case

_WRITE = "write(x,y bytes): x[0]=y[0]\n"
_ARRAY = "run(m uint):\n a byte[4]=[1,2,3,4]\n "


def _check(name, program, expected="err:E132"):
    return Case("slice_" + name, "temporal", "check", expected, program + "\n", selfhost_strict=True)


CASES = [
    Case(
        "slice_split_at_constant", "temporal", "run", "pass",
        """const MID=2
write(x,y bytes) { x[0]=7; y[0]=9 }
split(s bytes): write(s[MID..],s[..MID])
pair(x,y []uint) { x[0]++; y[0]++ }
main():
 a byte[4]=[1,2,3,4]
 write(a[..2],a[2..])
 assert(a[0]==7 && a[2]==9)
 split(a)
 assert(a[0]==9 && a[2]==7)
 v=[1,2,3,4]
 pair(v[0..1],v[3..4])
 assert(v[0]==2 && v[3]==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_independent_array_copy", "temporal", "run", "pass",
        """copy(x byte[4],y bytes): y[0]=x[0]+1
main():
 a byte[4]=[1,2,3,4]
 b=a
 v bytes=a
 v=b
 copy(a,a)
 assert(a[0]==2 && v[0]==1)
 v[0]=4
 assert(b[0]==4 && a[0]==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        _check(name, _WRITE + _ARRAY + stmt)
        for name, stmt in (
            ("overlap", "write(a[..3],a[2..])"),
            ("same", "write(a[..],a[..])"),
            ("reversed", "write(a[2..1],a[2..])"),
            ("past_end", "write(a[..2],a[2..5])"),
            ("truncated", "write(a[..2],a[(256 as byte)..4])"),
            ("unknown", "write(a[..m],a[m..])"),
            ("implicit_both", "write(a,a)"),
            ("implicit_one", "write(a[..2],a)"),
            ("typed", "v bytes=a\n write(a,v)"),
            ("typed_subrange", "v bytes=a\n write(a[..2],v[..2])"),
            ("copied", "v bytes=a\n t=v\n write(t,a)"),
            ("indirect", "f=write\n f(a[..2],a[2..])"),
        )
    ],
    _check("parameter", _WRITE + "run(a bytes): write(a[..3],a[2..])"),
    _check("resliced", _WRITE + "run(a bytes): write(a[..][..2],a[..2])"),
    _check("read_write", "mix(x str,y bytes): y[0]=x[0]\n" + _ARRAY + "mix(a,a)"),
    _check("reads", "read(x,y str): _=x.len+y.len\n" + _ARRAY + "read(a,a)", "pass"),
    _check("retained", "keep(x,y bytes) bytes: x\n" + _ARRAY + "_=keep(a[..2],a[2..])"),
    _check("non_scalar", """struct Row: v uint
pair(x,y []Row): x[0]=y[0]
run():
 a Row[4]
 pair(a[..2],a[2..])"""),
    _check("third_argument", """touch(x bytes) uint { x[0]=4; 1 }
three(x,y bytes,n uint): x[0]=y[n]
run():
 a byte[4]
 three(a[..2],a[2..],touch(a))"""),
    _check("nested_mutation", """touch(x bytes) uint { x[0]=4; 1 }
set(x bytes,n uint): x[0]=n as byte
run():
 a byte[4]
 set(a,touch(a))"""),
    *[
        _check(name, "pick(x bytes) bytes: x\n" + _ARRAY + bind + "\n a[0]=7\n _=v[0]", "err:E130")
        for name, bind in (
            ("stale", "v bytes=a"),
            ("stale_explicit", "v=a[..]"),
            ("stale_rebound", "b=a\n v bytes=b\n v=a"),
            ("stale_returned", "v=pick(a)"),
        )
    ],
    _check("words", """write(x,y []uint): x[0]=y[0]
run():
 a=[1,2,3,4]
 v []uint=a
 write(a,v)"""),
]
