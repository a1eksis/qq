"""Disjoint scalar-slice arguments, named views and proof invalidation."""

from . import ALL_RT_INTERP_PROFILES, Case
from .slices import _ARRAY, _WRITE, _check

_THREE = "three(x,y,z bytes): x[0]=y[0]+z[0]\n"
_FOUR = """paint(w,x,y,z bytes):
 if w.len>0: w[0]=1
 if x.len>0: x[0]=2
 if y.len>0: y[0]=3
 if z.len>0: z[0]=4
"""
_FOUR_INLINE = _FOUR + """split(a bytes,i,j,k uint):
 paint(y=a[j..k],w=a[..i],z=a[k..],x=a[i..j])
"""
_FIVE_LIVE = _FOUR + """five(v,w,x,y,z bytes) { v[0]=1; w[0]=2; x[0]=3; y[0]=4; z[0]=5 }
run(i,j,k,m uint):
 a byte[5]
 p=a[..i]; q=a[i..j]; r=a[j..k]; t=a[k..m]; u=a[m..]
 five(u,r,p,t,q)
 """
_METHOD_CHAIN = """struct Counter: n uint
Counter.paint(w,x,y,z bytes):
 n++
 if w.len>0: w[0]=1
 if x.len>0: x[0]=2
 if y.len>0: y[0]=3
 if z.len>0: z[0]=4
"""
_METHOD_CUT = _METHOD_CHAIN + """split(a bytes,i,j,k uint):
 c=Counter{}
 c.paint(w=a[j..k],z=a[..i],x=a[k..],y=a[i..j])
 assert(c.n==1)
"""
_METHOD = """struct Counter: n uint
Counter.mix(dst []uint,src const []uint,k uint=1) { n++; dst[0]+=src[0]+n+k }
run(a []uint,m uint):
 c=Counter{}
 """

_LONG_BACK_EDGE = (
    "mix(dst []uint,src const []uint): dst[0]=src[0]\n"
    "run(a []uint):\n l=a[..1]; "
    + "; ".join(f"s{i}=a[1..]" for i in range(16))
    + "\n for i..17 { mix(l,s0); t=s1[..]; s0=t[..]; "
    + "; ".join(f"s{i}=s{i+1}" for i in range(1, 15))
)
_LONG_BACK_EDGE_OVERLAP = _LONG_BACK_EDGE + "; s15=a[..1] }\n"
_LONG_BACK_EDGE_SAFE = _LONG_BACK_EDGE + "; s15=a[1..] }\n"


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
        "slice_named_reuse", "temporal", "run", "pass",
        """write(x,y bytes): x[0]=y[0]
main():
 a byte[4]=[1,2,3,4]
 m=2
 left=a[..m]
 if m==2:
  right=a[m..]
  write(right,left)
  write(left,right)
 assert(a[0]==1 && a[2]==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        _check("named_" + name, _WRITE + "run(a bytes,m uint,b bool):\n " + body)
        for name, body in (
            ("overlap", "x=a[..m]; y=a[..m]; write(x,y)"),
            ("pivot", "x=a[..m]; m=1; y=a[m..]; write(x,y)"),
            ("compound", "x=a[..m]; m-=1; write(x,a[m..])"),
            ("step", "x=a[..m]; m--; write(x,a[m..])"),
            ("capture_before", "f Fn() void=|| { m=1 }; x=a[..m]; f(); write(x,a[m..])"),
            ("capture_after", "x=a[..m]; f Fn() void=|| { m=1 }; f(); write(x,a[m..])"),
            ("capture_defer", "x=a[..m]; defer write(x,a[m..]); f Fn() void=|| { m=1 }; f()"),
            ("addr_before", "p=&m; x=a[..m]; *p=1; write(x,a[m..])"),
            ("addr_after", "x=a[..m]; p=&m; *p=1; write(x,a[m..])"),
            ("rebind", "x=a[..m]; y=a[m..]; y=x; write(x,y)"),
            ("slice_address", "x=a[..m]; y=a[m..]; r=&y; *r=x; write(x,y)"),
            ("descriptor", "s=a[1..]; x=s[..m]; s=a; write(x,s[m..])"),
            ("source_address", "s=a[1..]; r=&s; x=s[..m]; *r=a; write(x,s[m..])"),
            ("different_base", "s=a[1..]; x=s[..m]; y=a[m..]; write(x,y)"),
            ("relative_bounds", "s=a[1..]; x=s[..m]; y=a[m..]; write(x,y[..])"),
            ("rebound_overlap", "x=a[..m]; y=a[m..]; z=y[..]; y=x; y=z; write(y,z[..])"),
            ("copy_loop", "x=a[..m]; y=a[m..]; for k..2 { z=y; write(x,z[..]); y=x }"),
            ("reborrow_branch", "x=a[..m]; y=a[m..]; z=y[..]\n if b: z=x\n write(x,z[..])"),
            ("shift", "x=a[..m]; y=a[m-1..]; write(x,y)"),
            ("sequential", "x=a[..m]; y=a[m..]; m--; y=a[m..]; write(x,y)"),
            ("branch", "x=a[..m]; y=a[m..]\n if b: y=x\n write(x,y)"),
            ("one_arm", "x=a[..m]; y=x\n if b: y=a[m..]\n write(x,y)"),
            ("zero_trips", "x=a[..m]; y=x; n=if b: 0 else: 1\n for i..n: y=a[m..]\n write(x,y)"),
            ("loop", "x=a[..m]; y=a[m..]\n for i..2 { write(x,y); y=x }"),
            ("defer_rebind", "x=a[..m]; y=a[m..]; defer write(x,y); y=x"),
            ("defer_pivot", "x=a[..m]; defer write(x,a[m..]); m--"),
        )
    ],
    _check("capture_callback", _WRITE + """apply(f Fn() void): f()
run(a bytes,m uint):
 x=a[..m]
 apply(|| { m=1 })
 write(x,a[m..])"""),
    _check("capture_invalidation", _ARRAY + """x=a[..m]
 f Fn() void=|| { m=1 }
 f()
 y const []byte=a[m..]
 x[0]=99
 _=y[0]""", "err:E130"),
    _check("inline_writer_overlap", _WRITE + _ARRAY + """live const []byte=a[..m]
 write(y=a[m..],x=a[..m])
 _=live[0]""", "err:E130"),
    Case(
        "slice_rebind_reuse", "temporal", "run", "pass",
        """paint(x,y []uint) { x[0]=10; y[0]=20 }
mix(dst []uint,src const []uint): dst[0]+=src[0]
main():
 a=[1,2,3,4,5,6]
 m=3
 lo=a[..m]
 paint(lo,a[m..])
 assert(lo[0]==10 && a[m]==20)
 hi const []uint=lo
 hi=a[m..]
 tail=hi[1..]
 copy=tail[..]
 hi=copy
 for i..2: mix(lo,hi[..])
 assert(lo[0]==20 && hi[0]==5)
 live const []uint=a[m..]
 mix(src=a[m..],dst=a[..m])
 assert(a[0]==40 && live[0]==20)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_pair_defaults", "temporal", "run", "pass",
        """paint(x,y []uint,k uint=10,d uint=2) { x[0]+=k; y[0]+=d }
run(a []uint,m uint):
 l=a[..m]; r=a[m..]
 paint(l,r)
 paint(y=l,x=r)
 paint(a[..m],a[m..])
 assert(l[0]==23 && r[0]==17)
 paint(k=m,x=l,y=r)
 paint(r,l,1,2)
main():
 a=[1,2,3,4]
 run(a,2)
 assert(a[0]==27 && a[2]==20)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("pair_default_overlap", """paint(x,y bytes,k byte=10): x[0]=y[0]+k
run(a bytes,m uint): paint(a[..m],a[..m])"""),
    Case(
        "slice_method_pair", "temporal", "run", "pass",
        _METHOD + """c.mix(a[..m],a[m..])
 c.mix(a[..m],a[m..],1)
 l=a[..m]; r=a[m..]
 c.mix(src=l,dst=r)
 c.mix(src=r,k=m,dst=l)
 assert(c.n==4 && l[0]==37 && r[0]==19)
 // Rebinding tmp must keep the other views in declaration order.
 tmp=a[..m]; src const []uint=r
 tail=src[1..]; copy=tail[..]
 tmp=l
 for k..2: c.mix(l,copy[..])
 assert(copy[0]==4)
main():
 a=[1,2,3,4]
 run(a,2)
 assert(a[0]==58 && a[2]==19)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_method_boundaries", "temporal", "run", "pass",
        """struct Counter: n uint
Counter.mark(left,right []uint):
 n++
 if left.len>0: left[left.len-1]+=n
 if right.len>0: right[0]+=10*n
main():
 c=Counter{}
 a=[0,0]
 for m..=a.len: c.mark(a[..m],a[m..])
 assert(c.n==3 && a[0]==12 && a[1]==23)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("method_scalar_overlap", _METHOD + "c.mix(k=m,src=a[..m],dst=a[..m])"),
    _check("method_scalar_pivot", _METHOD + "l=a[..m]; m--; c.mix(l,a[m..],1)"),
    _check("method_scalar_call", "next(p *uint) uint { *p+=1; *p }\n" + _METHOD
           + "c.mix(dst=a[..m],k=next(&m),src=a[m..])"),
    _check("method_loop_rebind", _METHOD + "l=a[..m]; r=a[m..]; for i..2 { c.mix(l,r); r=l }"),
    _check("method_pointer", _METHOD + "p=&c; p.mix(a[..m],a[m..])"),
    _check("method_owner", _METHOD.replace("Counter.mix", "Counter.close(): _=n\nCounter.mix")
           + "c.mix(a[..m],a[m..])"),
    _check("method_trust", _METHOD.replace("n++;", "trust { n++ };") + "c.mix(a[..m],a[m..])"),
    _check("method_overlap", _METHOD + "c.mix(src=a[..m],dst=a[..m])"),
    _check("method_pivot", _METHOD + "l=a[..m]; m--; c.mix(l,a[m..])"),
    _check("method_address", _METHOD + "for i..2 { c.mix(a[..m],a[m..]); p=&m }"),
    _check("method_receiver", """struct Holder: data bytes
Holder.mix(x,y bytes): data[0]+=x[0]+y[0]
run(a bytes,m uint):
 h=Holder{a}
 h.mix(a[..m],a[m..])"""),
    _check("method_retained", """struct Counter: n uint
Counter.keep(x,y bytes) bytes: x
run(a bytes,m uint):
 c=Counter{}
 _=c.keep(a[..m],a[m..])"""),
    _check("named_rebind_branch_same", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m uint,b bool):
 l=a[..m]; r=a[m..]
 if b: r=a[m..]
 mix(l,r)""", "pass"),
    _check("correlated_branch_join", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool):
 l=a[..m]; r=a[m..]
 if c { l=b[..m]; r=b[m..] }
 mix(l,r)""", "pass"),
    _check("correlated_branch_scope", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool):
 l=a[..m]; r=a[m..]
 if c {
  l=b[..m]; r=b[m..]
  temp=1
 }
 _=a[..m]
 mix(l,r)""", "pass"),
    _check("correlated_branch_defer", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool):
 l=a[..m]; r=a[m..]
 if c { l=b[..m]; r=b[m..] }
 defer { mix(l,r) }""", "pass"),
    _check("correlated_branch_partial", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool):
 l=a[..m]; r=a[m..]
 if c: l=b[..m]
 mix(l,r)"""),
    Case("correlated_method_pair_join", "temporal", "run", "pass", """struct Mixer: n uint
Mixer.mix(dst []uint, src const []uint, k uint=1):
 n++
 dst[0] += src[k] + n
run(a, b []uint, m uint, c bool) uint:
 left = a[..m]
 right = a[m..]
 if c { left = b[..m]; right = b[m..] }
 mixer = Mixer{}
 mixer.mix(dst=left, k=0, src=right)
 left[0] + right[0]
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 print_u(run(a, b, 2, false) + run(a, b, 2, true))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("correlated_method_overlap", """struct Mixer: n uint
Mixer.mix(dst []uint,src const []uint):
 n++
 dst[0]=src[0]
run(a,b []uint,m uint,c bool):
 left=a[..m]; right=a[m..]
 if c { left=b[..m]; right=b[..m] }
 mixer=Mixer{}
 mixer.mix(left,right)"""),
    _check("correlated_method_loop_join", """struct Mixer: n uint
Mixer.mix(dst []uint,src const []uint):
 n++
 dst[0]+=src[0]
run(a,b []uint,m uint,c bool,k uint):
 left=a[..m]; right=a[m..]
 for i..k:
  if c { left=b[..m]; right=b[m..] }
 mixer=Mixer{}
 mixer.mix(left,right)""", "pass"),
    _check("correlated_method_defer_join", """struct Mixer: n uint
Mixer.mix(dst []uint,src const []uint):
 n++
 dst[0]+=src[0]
run(a,b []uint,m uint,c bool):
 left=a[..m]; right=a[m..]
 if c { left=b[..m]; right=b[m..] }
 mixer=Mixer{}
 defer mixer.mix(left,right)""", "pass"),
    _check("correlated_branch_reslice", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool):
 l=a[..m]; r=a[m..]
 if c { l=b[..m]; r=b[m..] }
 mix(l,r[..])"""),
    _check("correlated_loop_join", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool,k uint):
 l=a[..m]; r=a[m..]
 for i..k:
  if c { l=b[..m]; r=b[m..] }
 mix(l,r)""", "pass"),
    _check("correlated_loop_partial", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a,b []uint,m uint,c bool,k uint):
 l=a[..m]; r=a[m..]
 for i..k:
  if c: l=b[..m]
 mix(l,r)"""),
    _check("shift_pointer_slots", """struct Box: x uint
run(a,b,c const *Box) uint:
 arr=[a,b,c]
 s=arr[..]
 for i..2: s=s[1..]
 s[0].x""", "pass"),
    _check("named_scope_reborrow", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m uint,b bool):
 l=a[..m]; r=a[m..]
 if b { t=a[m..]; r=t[..] }
 mix(l,r)""", "pass"),
    _check("named_branch_hull", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m,n,k uint,b bool):
 l=a[..m]; r=a[m..]
 if b: r=a[m..k]
 else: r=a[m..n]
 mix(l,r)""", "pass"),
    _check("named_loop_scope_reborrow", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m,k uint):
 l=a[..m]; r=a[m..]
 for i..k { t=a[m..]; r=t[1..] }
 mix(l,r)""", "pass"),
    _check("named_long_back_edge_safe", _LONG_BACK_EDGE_SAFE, "pass"),
    _check("named_long_back_edge_overlap", _LONG_BACK_EDGE_OVERLAP),
    _check("named_rebind_branch_overlap", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m uint,b bool):
 l=a[..m]; r=a[m..]
 if b: r=a[..m]
 mix(l,r)"""),
    _check("named_rebind_loop_same", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m,n uint):
 l=a[..m]; r=a[m..]
 for k..n: r=a[m..]
 mix(l,r)""", "pass"),
    _check("named_rebind_loop_repair", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m,n uint):
 l=a[..m]; r=a[m..]
 for k..n { r=a[..m]; r=a[m..] }
 mix(l,r)""", "pass"),
    _check("named_rebind_loop_zero_trip", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m,n uint):
 l=a[..m]; r=a[..m]
 for k..n: r=a[m..]
 mix(l,r)"""),
    _check("named_rebind_deferred_break", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m uint):
 l=a[..m]; r=a[m..]
 for k..1 { defer { r=a[m..] }; break }
 mix(l,r)""", "pass"),
    _check("named_rebind_after_address", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m uint):
 l=a[..m]; r=a[..m]; p=&r
 r=a[m..]
 mix(l,r)"""),
    _check("named_full_reborrow", """mix(dst []uint,src const []uint): dst[0]=src[0]
run(a []uint,m uint):
 l=a[..m]; r=a[m..]
 mix(l,r[..])""", "pass"),
    Case(
        "slice_named_pair", "temporal", "run", "pass",
        """write(x,y bytes):
 if x.len>0: x[0]=7
 if y.len>0: y[0]=9
split(s bytes,m uint):
 left=s[..m]
 right=s[m..]
 write(left,right)
deferred(s bytes,m uint):
 left=s[..m]; right=s[m..]
 defer write(left,right)
pair(x []uint,y const []uint): x[0]+=y[0]
middle(a []uint,lo,m,hi uint):
 l=a[lo..m]; r const []uint=a[m..hi]
 pair(l,r)
 pair(l,r[..])
 pair(l,a[m..hi][..])
main():
 a byte[4]=[1,2,3,4]
 for m in [0,1,4]:
  split(a,m)
  if m>0: assert(a[0]==7)
  if m<4: assert(a[m]==9)
 deferred(a,2)
 assert(a[0]==7 && a[2]==9)
 l=a[2..]; r=a[..2]; write(l,r)
 assert(a[0]==9 && a[2]==7)
 v=[1,2,3,4]
 middle(v,1,2,4)
 assert(v[1]==11)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_split_at_local", "temporal", "run", "pass",
        """write(x,y bytes):
 if x.len>0: x[0]=7
 if y.len>0: y[0]=9
split(s bytes,m uint): write(s[m..],s[..m])
pair(x,y []uint) { x[0]++; y[0]++ }
middle(s []uint,lo,m,hi uint): pair(s[lo..m],s[m..hi])
main():
 a byte[4]=[1,2,3,4]
 for m in [0,1,4]:
  write(a[..m],a[m..])
  if m>0: assert(a[0]==7)
  if m<4: assert(a[m]==9)
  split(a,m)
  if m>0: assert(a[0]==9)
  if m<4: assert(a[m]==7)
 v=[1,2,3,4]
 middle(v,1,2,4)
 assert(v[1]==3 && v[2]==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_dynamic_oob", "spatial", "run", "trap:0x05",
        """write(x,y bytes): _=x.len+y.len
split(s bytes,m uint): write(s[..m],s[m..])
main():
 a byte[4]
 split(a,5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("distinct_limits", _WRITE + "run(a bytes,m,n uint): write(a[..m],a[n..])"),
    _check("dynamic_offset", _WRITE + "run(a bytes,m uint):\n b=a[1..]\n write(b[..m],a[m..])"),
    _check("dynamic_call", _WRITE + """next(v *uint) uint { *v+=1; *v }
run(s bytes,m uint): write(s[..next(&m)],s[m..])"""),
    _check("reborrow_bound_call", _WRITE + """shift(p *uint) uint { *p-=1; 0 }
run(a bytes,m uint): write(a[..m][shift(&m)..],a[m..])"""),
    _check("dynamic_three", """three(x,y bytes,n uint): x[0]=y[n]
run(m uint):
 a byte[4]
 three(a[..m],a[m..],0)""", "pass"),
    _check("dynamic_scalar_options", """struct Options: gain uint
blend(x,y []uint,k uint,add bool): if add: x[0]+=y[0]*k
run(a []uint,m uint,opt Options):
 l=a[..m]; r=a[m..]
 blend(add=true,x=l,k=opt.gain,y=r)""", "pass"),
    _check("dynamic_scalar_call", """scale() uint: 2
blend(x,y []uint,k uint): x[0]+=y[0]*k
run(a []uint,m uint): blend(a[..m],a[m..],scale())"""),
    _check("dynamic_retained", "keep(x,y bytes) bytes: x\n" + _ARRAY + "_=keep(a[..m],a[m..])"),
    _check("dynamic_record", """struct Row: v uint
pair(x,y []Row): x[0]=y[0]
run(a []Row,m uint): pair(a[..m],a[m..])"""),
    Case(
        "slice_named_boundaries", "temporal", "run", "pass",
        """write(x,y bytes):
 if x.len>0: x[0]=2
 if y.len>0: y[0]=3
split(s bytes,m uint):
 x=s[..m]; y=s[m..s.len]
 write(x,y)
 write(s[m..s.len],s[..m])
empty(s bytes,m uint):
 mid=s[m..m]; all=s[..]
 write(mid,all)
main():
 a byte[4]
 split(a,2)
 assert(a[0]==3 && a[2]==2)
 write(a[..2],a[2..a.len])
 assert(a[0]==2 && a[2]==3)
 empty(a,2)
 assert(a[0]==3 && a[2]==3)
 write(a[..],a[1..1])
 assert(a[0]==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("same_len_overlap", _WRITE + "run(s bytes,m uint): write(s[..s.len],s[m..s.len])"),
    Case(
        "slice_three_direct", "temporal", "run", "pass",
        """fill(s bytes,n byte):
 for k..s.len: s[k]=n
paint(x,y,z bytes) { fill(x,1); fill(y,2); fill(z,3) }
split(s bytes,i,j uint): paint(s[..i],s[i..j],s[j..])
pair(x []uint,y const []uint,z []uint) { x[0]+=y[0]; z[0]+=y[0] }
scan(a []uint,i,j uint): pair(z=a[j..a.len],x=a[..i],y=a[i..j])
main():
 a byte[4]
 for i..5:
  for j in i..5:
   split(a,i,j)
   for k..4:
    want=if k<i: 1 elif k<j: 2 else: 3
    assert(a[k]==want)
   paint(a[i..j],a[j..],a[..i])
   for k..4:
    want=if k<i: 3 elif k<j: 1 else: 2
    assert(a[k]==want)
 v=[2,3,5,7]
 scan(v,1,3)
 assert(v[0]==5 && v[3]==10)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_three_named", "temporal", "run", "pass",
        """struct Opts: ink byte
paint(x,y,z bytes,ink byte):
 if x.len>0: x[0]=1
 if y.len>0: y[0]=2
 if z.len>0: z[0]=ink
split(a bytes,i,j uint):
 l=a[..i]; mid=a[i..j]; h=a[j..a.len]
 paint(l,mid,h,3)
mixed(a bytes,i,j uint):
 mid=a[i..j]
 paint(z=a[j..],ink=3,y=mid[..],x=a[..i])
main():
 a byte[4]
 split(a,1,3)
 assert(a[0]==1 && a[1]==2 && a[3]==3)
 mixed(a,0,0)
 assert(a[0]==3)
 i=1; j=3
 l=a[..i]; mid=a[i..j]; h=a[j..]
 paint(l,mid,h,3)
 assert(l[0]==1 && mid[0]==2 && h[0]==3)
 opts=Opts{9}
 paint(z=l,ink=opts.ink,x=h,y=mid)
 assert(l[0]==9 && mid[0]==2 && h[0]==1)
 paint(h,a[i..j],l,3)
 assert(a[0]==3 && a[1]==2 && a[3]==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_three_reversed", "spatial", "run", "trap:0x05",
        """three(x,y,z bytes): _=x.len+y.len+z.len
split(a bytes,i,j uint): three(a[..i],a[i..j],a[j..])
main():
 a byte[4]
 split(a,3,1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        _check("three_" + name, _THREE + "run(a bytes,i,j uint):\n " + body)
        for name, body in (
            ("overlap", "three(a[..i],a[i..j],a[i..])"),
            ("detached", "three(a[..i],a[j..j],a[j..])"),
            ("different_base", "b=a[1..]; three(a[..i],b[i..j],a[j..])"),
            ("offset", "three(a[..i],a[i..j],a[j-1..])"),
            ("pivot_address", "p=&i; three(a[..i],a[i..j],a[j..])"),
            ("descriptor_address", "p=&a; three(a[..i],a[i..j],a[j..])"),
            ("loop_address", "for k..2 { three(a[..i],a[i..j],a[j..]); p=&j }"),
            ("named_rebind", "mid=a[i..j]; i++; three(a[..i],mid,a[j..])"),
            ("named_overlap", "l=a[..j]; mid=a[i..j]; h=a[j..]; three(l,mid,h)"),
            ("named_address", "mid=a[i..j]; p=&mid; three(a[..i],mid,a[j..])"),
            ("named_branch", "l=a[..i]; mid=a[i..j]; h=a[j..]\n if i>0: mid=l\n three(l,mid,h)"),
            ("named_loop", "mid=a[i..j]; for k..2 { three(a[..i],mid,a[j..]); j-- }"),
            ("named_defer", "l=a[..i]; h=a[j..]; defer three(l,a[i..j],h); i--"),
            ("indirect", "f fn(bytes,bytes,bytes)=three; f(a[..i],a[i..j],a[j..])"),
        )
    ],
    _check("three_call", _THREE + """step(p *uint) uint { *p+=1; *p }
run(a bytes,i,j uint): three(a[..i],a[i..step(&j)],a[j..])"""),
    _check("three_scalar_call", """step(p *uint) uint { *p+=1; *p }
mix(x,y,z bytes,k uint): x[0]=y[k]+z[k]
run(a bytes,i,j uint): mix(x=a[..i],k=step(&i),y=a[i..j],z=a[j..])"""),
    _check("three_default", """four(x,y,z bytes,n uint=0): x[0]=z[n]
run(a bytes,i,j uint): four(a[..i],a[i..j],a[j..])"""),
    _check("three_retained", """keep(x,y,z bytes) bytes: y
run(a bytes,i,j uint): _=keep(a[..i],a[i..j],a[j..])"""),
    _check("three_named_mutation", _THREE + """run(i,j uint):
 a byte[4]
 l=a[..i]; mid=a[i..j]; h=a[j..]
 a[0]=7
 three(l,mid,h)""", "err:E130"),
    *[
        _check("three_use_" + name, _THREE + """write(x bytes): x[0]=7
run(i,j uint,b bool):
 a byte[4]
 l=a[..i]; h=a[j..]
 """ + body + "\n _=h.len", "err:E130")
        for name, body in (
            ("branch", "if b { mid=a[i..j]; _=mid.len }\n write(l)"),
            ("loop", "for k..i { mid=a[i..j]; _=mid.len }\n write(l)"),
            ("later_call", "mid=a[i..j]; three(l,mid,h); write(l)"),
            ("other_view", "mid=a[i..j]; r=a[j..]; three(l,mid,r)"),
        )
    ],
    _check("three_implicit", """struct Sink: n byte
Sink.take(x,y,z bytes): n=x[0]+y[0]+z[0]
Sink.run(a bytes,i,j uint): take(a[..i],a[i..j],a[j..])"""),
    _check("three_record", """struct Row: v uint
fill(x,y,z []Row): x[0]=y[0]
run(a []Row,i,j uint): fill(a[..i],a[i..j],a[j..])"""),
    Case(
        "slice_four_order", "temporal", "run", "pass",
        _FOUR_INLINE + """main():
 a byte[4]
 split(a,0,2,2)
 assert(a[0]==2 && a[2]==4)
 split(a,1,1,4)
 assert(a[0]==1 && a[1]==3)
 i=1; j=2; k=3
 p=a[..i]; q=a[i..j]; r=a[j..k]; s=a[k..]
 paint(x=r,z=p,w=s,y=q)
 assert(p[0]==4 && q[0]==3 && r[0]==2 && s[0]==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_four_reversed", "spatial", "run", "trap:0x05",
        _FOUR_INLINE + """main():
 a byte[4]
 split(a,1,3,2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        _check("four_" + name, _FOUR + "run(a bytes,i,j,k uint):\n " + body)
        for name, body in (
            ("overlap", "paint(a[..i],a[i..k],a[j..k],a[k..])"),
            ("detached", "paint(a[..i],a[i..j],a[k..k],a[k..])"),
            ("other_base", "b=a[1..]; paint(a[..i],a[i..j],b[j..k],a[k..])"),
            ("changed_bound", "q=a[i..j]; j--; paint(a[..i],q,a[j..k],a[k..])"),
        )
    ],
    Case(
        "slice_five_reuse_prefix", "temporal", "run", "pass",
        _FIVE_LIVE + """assert(p[0]==3 && q[0]==5 && r[0]==2 && t[0]==4 && u[0]==1)
 paint(t,p,r,q)
 assert(p[0]==2 && q[0]==4 && r[0]==3 && t[0]==1)
main(): run(1,2,3,4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("five_missing_middle", _FIVE_LIVE + "paint(t,p,u,q)"),
    _check("five_omitted_tail", _FIVE_LIVE + "paint(t,p,r,q)\n _=u.len", "err:E130"),
    _check("five_inline_bridge", _FIVE_LIVE + "paint(t,p,r,a[i..j])\n _=t.len", "err:E130"),
    _check("four_branch_rebind", _FOUR + """run(a bytes,i,j,k uint,change bool):
 p=a[..j]
 if change: p=a[..i]
 paint(p,a[i..j],a[j..k],a[k..])"""),
    Case(
        "slice_method_chain", "temporal", "run", "pass",
        _METHOD_CUT + """Counter.stamp(x,y,z bytes,step uint) { n+=step; z[0]=x[0]+y[0] }
main():
 a byte[4]
 split(a,1,1,4)
 assert(a[0]==4 && a[1]==1)
 i=1; j=2; k=3
 p=a[..i]; q=a[i..j]; r=a[j..k]; s=a[k..]
 c=Counter{}
 c.paint(z=p,x=q,w=s,y=r)
 assert(p[0]==4 && q[0]==2 && r[0]==3 && s[0]==1 && c.n==1)
 c.stamp(p,q,r,2)
 assert(r[0]==6 && c.n==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_method_chain_reversed", "spatial", "run", "trap:0x05",
        _METHOD_CUT + """main():
 a byte[4]
 split(a,1,3,2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        _check("method_chain_" + name, _METHOD_CUT.replace(old, new))
        for name, old, new in (
            ("overlap", "a[..i]", "a[..j]"),
            ("default", "z bytes)", "z bytes,off uint=0)"),
            ("trust", " n++", " trust { n++ }"),
            ("receiver", "n uint", "n uint, data bytes"),
            ("pointer", " c.paint(", " p=&c; p.paint("),
        )
    ],
    _check("method_chain_mixed", _METHOD_CHAIN + """run(i,j,k uint):
 a byte[4]
 p=a[..i]; q=a[i..j]; s=a[k..]
 c=Counter{}
 c.paint(p,q,a[j..k],s)
 _=p.len""", "err:E130"),
]
