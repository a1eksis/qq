"""Call, index and slice operands evaluate once in source order."""
from . import ALL_RT_INTERP_PROFILES, Case

VIEW_ORDER = """import std/vec
import std/str

at(v *vec.Vec<uint>, i uint) ?uint: v?[i]
byte_at(v *str.Buf, i uint) ?byte: v?[i]

main() uses sync alloc mem panic:
 use v=vec.zeros<uint>(4)
 v[2]=31
 part=v[..trust { atomic_sub(&v.len,1) }]
 assert(part.len==4 && v.len==3 && part[2]==31)
 // Redirect the header while both buffers are live, then restore its owner.
 use other=vec.zeros<uint>(4)
 saved=v.ptr
 view=v[..trust { atomic_xchg(&v.ptr as *uint,other.ptr as uint) - (saved as uint) } + 3]
 ok=view.len==3 && view[2]==31 && v.ptr==other.ptr
 v.ptr=saved
 assert(ok)
 assert(at(&v,2)==31 && at(&v,3)==none)
 sample=v?[trust { atomic_sub(&v.len,1) } - 1]
 assert((sample ?? 0)==31 && v.len==2)
 assert(v?[2]==none && v?[0x1_0000_0000]==none)
 use b=str.buf_with_cap(3); b.push("qq")
 assert(byte_at(&b,1)=='q' && byte_at(&b,2)==none)
"""

CASES = [
    Case(
        "postcondition_result_slot", "temporal", "run", "pass",
        """struct Pair: a,b uint
bump(x *uint) bool:
 *x+=1
 true
implicit(x uint) uint ens bump(&ret): x
explicit(x uint) uint!bad ens bump(&ret):
 x>0 else bad
 return x
pair(x uint) Pair ens bump(&ret.a):
 if x==0: return Pair{a=x b=7}
 Pair{a=x b=9}
main() uses panic:
 assert(implicit(4)==5)
 assert((explicit(4) !bad: 0)==5)
 assert((explicit(0) !bad: 77)==77)
 assert(pair(0)==Pair{a=1 b=7})
 assert(pair(4)==Pair{a=5 b=9})
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "optional_postcondition_slot", "temporal", "run", "pass",
        """struct Pair: a,b uint
fill(p *?Pair) bool:
 if *p==none: *p=Pair{a=7 b=8}
 true
wrap(x ?uint) ?Pair ens fill(&ret):
 n=x?
 Pair{a=n b=n+1}
main() uses panic:
 assert((wrap(3) ?? Pair{})==Pair{a=3 b=4})
 assert((wrap(none) ?? Pair{})==Pair{a=7 b=8})
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "optional_postcondition_exit", "temporal", "run", "trap:0x03",
        """wrap(x ?uint, n uint) ?uint ens n>0:
 if x?==1: n++
 n=1
 x
main(): _=wrap(none,0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "checked_index_raw_pointer", "spatial", "check", "err:E116",
        "read(p *byte, i uint) ?byte uses mem: p?[i]\n",
        must_contain=("checked indexing requires a length",), selfhost_strict=True,
    ),
    Case(
        "view_evaluation_order", "spatial", "run", "pass", VIEW_ORDER,
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_evaluation_order", "spatial", "run", "pass",
        """packed struct Row: tag byte, data uint[3]
source(t *uint, stop uint=0) str!done:
 *t=(*t)*10+1
 stop!=1 else done
 "abcd"
edge(t *uint,k,stop uint) uint!done:
 *t=(*t)*10+k
 stop!=k else done
 k
cut(t *uint, stop uint) str!done:
 (source(t,stop)?)[(edge(t,2,stop)?)..edge(t,3,stop)?]
main()!done:
 t=0
 assert(cut(&t,0)?=="c" && t==123)
 for k in 1..4:
  t=0
  _=cut(&t,k) !done {
   assert(t==[1,12,123][k-1])
   continue
  }
  assert(false)
 t=0
 assert((source(&t)?)[(edge(&t,2,0)?)..]=="cd" && t==12)
 t=0
 assert((source(&t)?)[..edge(&t,3,0)?]=="abc" && t==13)
 t=1
 assert("abcd"[t..edge(&t,3,0)?]=="bc" && t==13)
 rows byte[3][3]
 rows[0][0]='a'
 rows[2][0]='b'
 t=0
 assert(rows[t][..edge(&t,2,0)?][0]=='a' && t==2)
 t=0
 rows[t][edge(&t,2,0)?]='x'
 assert(rows[0][2]=='x' && rows[2][2]==0 && t==2)
 t=0
 assert(rows[t][edge(&t,2,0)?]=='x' && t==2)
 t=0
 assert(t==0 || rows[(1/t)&1][(2/t)&1]==0)
 r Row
 r.data[t]=edge(&t,2,0)?
 assert(r.data[0]==2 && r.data[2]==0 && t==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "call_explicit_receiver", "temporal", "run", "pass",
        """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
bump(b *Box) uint { b.seq++; b.seq }
put(b *Box,n uint): b.seq+=n
Box.next() uint { seq++; seq }
Box.add(n uint): seq+=n
Box.run() uses alloc:
 put(self,bump(self))
 put(self,self.next())
 self.add(bump(self))
 self.ids.push(bump(self))
main() uses alloc:
 b=Box{ids=vec.new<uint>()}
 b.run()
 assert(b.seq==15 && b.ids[0]==15)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "call_copied_scalar", "temporal", "run", "pass",
        """mut g uint=3
bump(p *uint) uint { *p+=1; *p }
take(p *uint,n uint): *p+=n
main() uses state:
 x=g
 take(&x,bump(&x))
 assert(x==8 && g==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "deref_after_block", "arith", "run", "pass",
        """guard(ok bool) !bad:
 ok else bad
get() uint!bad: fail bad
scale(n uint) uint: n
write(out *uint,ok bool) !bad:
 guard(ok) !_:
  fail bad
 *out=6
 delta=if ok:
  2
 else:
  3
 *out+=delta
main():
 n=0
 write(&n,false) !bad: assert(n==0)
 write(&n,true) !bad: assert(false)
 x=get() !bad:
  3
 *scale(n=14)
 assert(n==8 && x==42)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "format_eq", "arith", "run", "pass",
        """step(p *uint) uint { *p+=1; *p }
eq(a,b str) bool: false
gate(ok bool) uint!bad { ok else bad; 9 }
pair(ok bool) bool!bad uses alloc: f"{9}"==f"{gate(ok)?}"
check(str str) uses alloc panic:
 assert(str==f"{str}" && f"{str}"==str)
 assert(f"{str}!"!=str && str!=f"{str}!")
main() uses alloc panic:
 check("ok"); check(""); check("λ\\x00x")
 i=0
 assert(f"{step(&i)}2"==f"1{step(&i)}" && i==2)
 assert(f"{step(&i)}"==f"{3}" && i==3)
 assert(i==3 || f"{step(&i)}"=="4")
 assert(i==3)
 a=pair(true) !bad: false
 b=pair(false) !bad: false
 assert(a && !b)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "aggregate_operand_order", "arith", "run", "pass",
        """struct Item: x uint
step(p *uint) uint { *p+=1; *p }
show(a Item,n uint) uint: 10*a.x+n
code(a Item,m uint,b Item,n uint) uint: 1000*a.x+100*m+10*b.x+n
main():
 a=Item{2}
 assert(code(a,step(&a.x),a,step(&a.x))==2334)
 a=Item{2}
 assert(code(b=a,n=step(&a.x),a=a,m=step(&a.x))==3423)
 a=Item{2}
 f=show
 assert(f(a,1+step(&a.x))==24)
 a=Item{2}
 assert(show(a,if a.x==2 { a.x=8; 1 } else: 0)==21)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "call_operand_order", "arith", "run", "pass",
        """struct Point: x uint
Point.pair(n uint) uint: x*10+n
pair(a,b uint) uint: a*10+b
step(p *uint) uint { *p+=1; 4 }
main():
 x=4
 assert(align_up(x,step(&x))==4 && x==5)
 x=4
 assert(pair(b=align_up(x,step(&x)),a=x)==54)
 x=4
 assert(pair(x,step(&x))==44 && x==5)
 ps=[Point{2},Point{9}]
 i=0
 assert(ps[i].pair(n=step(&i))==24 && i==1)
 assert(ps[i].pair(4)==94)
 p=Point{2}
 assert(p.pair(step(&i))==24 && i==2)
 q=Point{9}
 ptrs=[&p,&q]
 i=0
 assert(ptrs[i].pair(step(&i))==24 && i==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "builtin_operand_order", "arith", "run", "pass",
        """bump(p *uint) uint { *p+=1; 0 }
main() uses io panic:
 paths=["one.txt","two.txt"]
 i=0
 fd=open_fd(paths[i],0,bump(&i))
 assert(i==1 && file_size(fd)==1 && close_fd(fd)==0)
 i=0
 fd=open_fd(paths[i],bump(&i),0)
 assert(i==1 && file_size(fd)==1 && close_fd(fd)==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        extra_files=(("one.txt", "a"), ("two.txt", "bb")),
    ),
]
