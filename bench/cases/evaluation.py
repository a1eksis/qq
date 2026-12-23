"""Call and slice operands evaluate once in source order."""
from . import ALL_RT_INTERP_PROFILES, Case

VIEW_ORDER = """import std/vec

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

"""

CASES = [
    Case(
        "view_evaluation_order", "spatial", "run", "pass", VIEW_ORDER,
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "slice_evaluation_order", "spatial", "run", "pass",
        """source(t *uint, stop uint=0) str!done:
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
