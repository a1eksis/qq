"""Call operands evaluate once in source order before dispatch."""
from . import ALL_RT_INTERP_PROFILES, Case

CASES = [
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
