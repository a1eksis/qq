"""Check builtin operands and address tables under strict interpretation."""


def strict_cases():
    """Keep tags attached to borrowed operands through nested operations."""
    yield "optional-payload", """struct Line: size uint
struct Record: part ?byte, line ?Line
Record.read() ?uint:
 p=part?
 (p as uint)+line?.size
fill(r *Record):
 r.part=0
 r.line=Line{4}
 assert(r.part!=none && none!=r.line)
 assert((r.part ?? 42)==0 && (r.line ?? Line{}).size==4)
 assert(r.read()==4)
 if s=r.line: assert(s.size==4)
 while r.part as b { assert(b==0); r.part=none }
 assert(r.read()==none && (r.part ?? 7)==7)
main():
 r=Record{}
 fill(&r)
""", [], None
    yield "optional-temporary", """main():
 value=3
 pos=(&value) as uint
 assert("x"?[pos]==none)
 item ?uint=5
 assert((if true { defer { _=&value }; item } else: none) != none)
""", [], None
    yield "optional-tag", """import std/mem
probe(p *?uint) ?uint: (*p)?
main() uses mem:
 u=mem.uninit<?uint>()
 _=probe(u.as_ptr())
""", [], 0x28
    yield "nested-copy", """size(n uint) uint: popcnt(n)
copy(dst,src []byte,n uint):
 dst[0]=1
 src[0]=2
 trust { memcpy(dst.ptr,src.ptr,size(n)) }
 assert(dst[0]==2)
main():
 a byte[3]; b byte[3]
 copy(a[..],b[..],7)
""", [], None
    yield "argv-tables", """import std/os
import std/vec
same(x uint) uint: x
run(words []uint,s str) uses io:
 trust:
  words[0]=same(s.ptr as uint)
  words[1]=s.len
  assert(run_proc(words.ptr,&words[1],popcnt(1))==0)
text(buf []byte) uses io alloc:
 buf[0]='x'
 assert(os.exec(["/usr/bin/true",buf[..1] as str])==0)
main() uses io alloc:
 words uint[2]
 run(words[..],"/usr/bin/true")
 bytes byte[8]
 text(bytes[..])
 args=vec.new<str>()
 args.push("/usr/bin/true")
 for i..32: args.push("x")
 assert(os.exec(args[..])==0)
""", [], None
    yield "atomic-poll", """check(fds []int, ev, rev []uint) uses io net sync:
 fds[0]=-1
 ev[0]=1
 rev[0]=9
 trust:
  assert(poll_fds(fds.ptr,ev.ptr,rev.ptr,popcnt(1),0)==0)
  assert(rev[0]==0)
  atomic_store(ev.ptr,popcnt(7))
  assert(atomic_load(ev.ptr)==3)
main() uses io net sync:
 fds int[1]; ev uint[1]; rev uint[1]
 check(fds[..],ev[..],rev[..])
""", [], None
    yield "const-copy", """copy(dst const *byte,src const *byte):
 trust { memcpy(dst as *byte,src,popcnt(1)) }
main():
 x byte=1; y byte=2
 copy(&x,&y)
""", [], 0x27
    yield "aliased-copy", """copy(dst,src *byte):
 trust { memcpy(dst,src,popcnt(1)) }
main():
 x byte=1
 trust { copy(&x,&x) }
""", [], 0x27
    yield "stale-argv", """bad(words []uint) uses io alloc:
 trust:
  p=alloc(16)
  p[0]='x'
  words[0]=p as uint
  words[1]=1
  free(p)
  _=run_proc(words.ptr,&words[1],popcnt(1))
main() uses io alloc:
 words uint[2]
 bad(words[..])
""", [], 0x20
    yield "str-match-in-self", """struct S:
 buf byte[8]
 x uint
S.check() bool:
 x=1
 m=match buf[..3] as str { "abc": true, _: false }
 lhs=(buf[..3] as str) in "abc","def"
 a=buf[..3] as str
 rhs="abc" in a,"def"
 m && lhs && rhs
main():
 s=S{}
 s.buf[0]='a'; s.buf[1]='b'; s.buf[2]='c'
 assert(s.check())
""", [], None
    yield "str-match-in-alias-trap", """bad(s *byte, view str) bool:
 *s='a'
 match view:
  "a": true
  _: false
main():
 b byte[4]
 b[0]='a'
 trust { _=bad(&b[0], b[..1] as str) }
""", [], 0x27
    yield "str-in-alias-trap", """bad(s *byte, view str) bool:
 *s='a'
 view in "a","b"
main():
 b byte[4]
 b[0]='a'
 trust { _=bad(&b[0], b[..1] as str) }
""", [], 0x27
