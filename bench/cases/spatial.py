from . import Case, ALL_RT_INTERP_PROFILES, INTERP_ONLY_PROFILE

_PAIR_LOOKUP = """symbols(src const *byte,n uint,out *byte,table str) uses mem:
 for i..n { v=src[i]; out[i*2]=table[v>>4]; out[i*2+1]=table[v&15] }
"""

CASES = [
    Case("pair_lookup_bytes", "spatial", "run", "pass", _PAIR_LOOKUP + """main() uses mem panic:
 src byte[49]; out byte[100]
 digits="ponmlkjihgfedcba"
 for i..49: src[i]=(79*i) as byte
 for n..50:
  out[0]=33; out[2*n+1]=44
  symbols(src.ptr,n,out.ptr+1,digits)
  assert(out[0]==33&&out[2*n+1]==44)
  for i..n { assert(out[2*i+1]=='p'-(src[i]>>4)&&out[2*i+2]=='p'-(src[i]&15)) }
 // Each write can change the next input.
 out[0]=0; out[1]=0
 trust { symbols(out.ptr,33,out.ptr+1,digits) }
 assert(out[1]=='p'&&out[2]=='p'&&out[3]=='i'&&out[4]=='p')
 for i..16 { src[i]=0x10; out[i]=(97+i) as byte }
 trust { symbols(src.ptr,16,out.ptr,out[..16] as str) }
 assert(out[0]=='b'&&out[1]=='b')
 for i..17: src[i]=0
 symbols(src.ptr,17,out.ptr,"Z")
 for i..34: assert(out[i]=='Z')
""", selfhost_strict=True),
    Case("pair_lookup_short_table", "spatial", "run", "trap:0x05", _PAIR_LOOKUP + """main() uses mem:
 src byte[33]; out byte[66]
 src[32]=0x10
 symbols(src.ptr,33,out.ptr,"0")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("pair_pack_bytes", "spatial", "run", "pass", """classify(c byte) byte: if c-10<16: c-4 elif c<32: c-129 else: 0
pack(s const *byte,n uint,out *byte,seed byte) byte uses mem:
 for i..n:
  h=classify(s[i*2]); l=classify(s[i*2+1])
  seed min=h&l
  out[i]=(h<<4)|(l&15)
 seed
// Reducing into a digit changes the value used by the store.
mutate_hi(s const *byte,n uint,out *byte) uses mem:
 for i..n:
  h=classify(s[i*2]); l=classify(s[i*2+1])
  h min=h&l
  out[i]=(h<<4)|(l&15)
mutate_lo(s const *byte,n uint,out *byte) uses mem:
 for i..n:
  h=classify(s[i*2]); l=classify(s[i*2+1])
  l min=h&l
  out[i]=(h<<4)|(l&15)
main() uses mem panic:
 s byte[98]; out byte[52]
 for i..49 { s[i*2]=19; s[i*2+1]=11+((i&7) as byte) }
 s[0]=11
 for n..50:
  out[0]=33; out[n+1]=44
  assert(pack(s.ptr,n,out.ptr+1,3)==3)
  assert(pack(s.ptr,n,out.ptr+1,255)==(if n==0: 255 else: 7))
  assert(out[0]==33&&out[n+1]==44)
  for i..n:
   h=classify(s[i*2]); l=classify(s[i*2+1])
   assert(out[i+1]==((h<<4)|(l&15)))
 trust { pack(s.ptr,17,s.ptr+2,255) }
 assert(s[2]==119&&s[3]==8)
 s[1]=12
 mutate_hi(s.ptr,17,out.ptr)
 assert(out[0]==8)
 mutate_lo(s.ptr,17,out.ptr)
 assert(out[0]==112)
""", selfhost_strict=True),
    Case(
        "s01_slice_oob_read", "spatial", "run", "trap:0x05",
        """main() uses io:
 a byte[4]
 s = a[0..4]
 i = 4 + (args_len() >> 30)
 print_u(s[i] as uint)
""",
    ),
    Case(
        "s02_slice_oob_write", "spatial", "run", "trap:0x05",
        """main() uses io:
 a byte[4]
 s = a[0..4]
 i = 4 + (args_len() >> 30)
 s[i] = 1 as byte
 print_u(s[0] as uint)
""",
    ),
    Case(
        "s03_slice_neg_idx", "spatial", "run", "trap:0x05",
        """main() uses io:
 a byte[4]
 s = a[0..4]
 z = (args_len() >> 30) as int
 i = z - (1 as int)
 print_u(s[i] as uint)
""",
    ),
    Case(
        "s04_arr_oob", "spatial", "run", "trap:0x05",
        """main() uses io:
 a uint[3]
 i = 3 + (args_len() >> 30)
 print_u(a[i])
""",
    ),
    Case(
        "s05_arr_neg_i8", "spatial", "run", "trap:0x05",
        """main() uses io:
 a uint[3]
 z = (args_len() >> 30) as i8
 i = (z - (1 as i8)) as int
 print_u(a[i])
""",
    ),
    Case(
        "s06_slice_inverted", "spatial", "run", "trap:0x05",
        """main() uses io:
 a byte[4]
 s = a[0..4]
 lo = 3 + (args_len() >> 30)
 hi = 2 + (args_len() >> 30)
 t = s[lo..hi]
 print_u(t.len)
""",
    ),
    Case(
        "s07_slice_past_end", "spatial", "run", "trap:0x05",
        """main() uses io:
 a byte[4]
 s = a[0..4]
 hi = 5 + (args_len() >> 30)
 t = s[0..hi]
 print_u(t.len)
""",
    ),
    Case(
        "s08_slice_end_empty_ok", "spatial", "run", "pass",
        """main() uses io:
 a byte[4]
 s = a[0..4]
 k = 4 + (args_len() >> 30)
 t = s[k..k]
 if t.len != 0: exit(1)
""",
    ),
    Case(
        "s09_vec_oob", "spatial", "run", "trap:0x05",
        """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 i = args_len() >> 30
 print_u(v[i])
""",
    ),
    Case(
        "s10_vec_write_oob", "spatial", "run", "trap:0x05",
        """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(7)
 i = 2 + (args_len() >> 30)
 v[i] = 1
 print_u(v[0])
""",
    ),
    *(Case(
        "s11_vec_" + method + "_oob", "spatial", "run", "trap:0x05",
        """import std/vec
main() uses alloc io:
 v=vec.with_cap<uint>(8)
 v.push(7)
 i=v.len+(args_len()>>30)
 print_u(*v.""" + method + """(i))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ) for method in ("ref", "ref_mut")),
    Case(
        "s11_vec_get_oob", "spatial", "run", "trap:0x01",
        """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(7)
 i = 5 + (args_len() >> 30)
 print_u(v.get(i))
""",
    ),
    Case(
        "s12_buf_oob", "spatial", "run", "trap:0x05",
        """import std/str
main() uses alloc io:
 b = str.buf_new()
 b.push_byte(65 as byte)
 i = 1 + (args_len() >> 30)
 print_u(b[i] as uint)
""",
    ),
    Case(
        "s13_vec_checked_none_ok", "spatial", "run", "pass",
        """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(42)
 i = 99 + (args_len() >> 30)
 if x = v?[i]:
  _ = x
  exit(1)
""",
    ),
    Case(
        "s14_const_arr_oob", "spatial", "run", "trap:0x05",
        """const K word[4] = [1, 2, 3, 4]
main() uses io:
 i = 4 + (args_len() >> 30)
 print_u(K[i] as uint)
""",
    ),
    Case(
        "a5_rt_ptr_byte_offset_ok", "spatial", "run", "pass",
        """main() uses mem panic:
 a uint[3] = [11, 22, 33]
 p = &a[0]
 assert(*(p + 8) == 22)
 assert(*(p + 16) == 33)
 q = p + 16
 assert(*(q - 8) == 22)
 assert((q - p) == (16 as int))
 d int=p-q
 assert(d==-16 && p-p==0)
 assert(*(8+p)==22)
 assert(q+d==p)
 p += 8
 assert(*p == 22)
 p -= 8
 assert(*p == 11)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_open_fd_excl_ok", "spatial", "run", "pass",
        """main() uses io mem panic:
 ps = "exclusive.tmp"
 assert(open_fd(ps, 5, 0o600) == (-1 as int))
 fd = open_fd(ps, 4, 0o600)
 assert(fd >= (3 as int))
 msg = "keep"
 assert(write_fd(fd, msg.ptr, msg.len) == (4 as int))
 assert(close_fd(fd) == (0 as int))
 assert(open_fd(ps, 4, 0o600) == (-1 as int))
 assert(open_fd(ps, 6, 0o600) == (-1 as int))
 rw = open_fd(ps, 5, 0o600)
 assert(rw >= (3 as int) && file_size(rw) == (4 as int))
 assert(close_fd(rw) == (0 as int))
 rfd = open_fd(ps, 0, 0)
 assert(file_size(rfd) == (4 as int))
 assert(close_fd(rfd) == (0 as int))
 assert(remove_file(ps) == (0 as int))
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_uaf_read_trap", "spatial", "run", "trap:0x20",
        "main() uint uses alloc mem:\n p = alloc(8); a = p as uint; free(p); *(a as *byte) as uint\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_uaf_write_trap", "spatial", "run", "trap:0x20",
        "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); *(a as *byte) = 1 as byte\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_oob1_trap", "spatial", "run", "trap:0x20",
        "main() uint uses alloc mem:\n p = alloc(4); v = p[4] as uint; free(p); v\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_redzone_trap", "spatial", "run", "trap:0x20",
        "main() uint uses alloc mem:\n p = alloc(16); q = alloc(16); v = p[16] as uint; free(p); free(q); v\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_shrink_trap", "spatial", "run", "trap:0x20",
        "main() uint uses alloc mem:\n p = alloc(16); p = realloc(p, 4); v = p[8] as uint; free(p); v\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_move_uaf_trap", "spatial", "run", "trap:0x20",
        "main() uint uses alloc mem:\n p = alloc(8); old = p as uint; p = realloc(p, 4096); v = *(old as *byte) as uint; free(p); v\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_dfree_trap", "spatial", "run", "trap:0x20",
        "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); free(a as *byte)\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_rfree_trap", "spatial", "run", "trap:0x20",
        "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); _ = realloc(a as *byte, 16)\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_alloc0_trap", "spatial", "run", "trap:0x20",
        "main() uint uses alloc mem:\n p = alloc(0); v = *p as uint; free(p); v\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_heap_ok", "spatial", "run", "pass",
        """main() uses alloc mem panic:
 p = alloc(16)
 for i..16: p[i] = (i + 1) as byte
 p = realloc(p, 4)
 assert(p[0] == 1 && p[3] == 4)
 p = realloc(p, 128)
 assert(p[0] == 1 && p[3] == 4)
 p[127] = 99 as byte
 free(p)
 q = alloc(16)
 q[0] = 42 as byte
 assert(q[0] == 42)
 free(q)
""",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "w57_vec_slice_oob_trap", "spatial", "run", "trap:0x05",
        """import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 sl = v[0..5]
 print_u(sl.len)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w58_vec_slice_inv_trap", "spatial", "run", "trap:0x05",
        """import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2); v.push(3)
 sl = v[2..1]
 print_u(sl.len)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w59_buf_slice_oob_trap", "spatial", "run", "trap:0x05",
        """import std/str
main() uses alloc io:
 use b = str.buf_new()
 b.push("ab")
 s str = b[1..4]
 puts(s)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    *(
        Case("copy_within_" + name, "spatial", "run", "trap:0x05",
             f"""import std/mem
main():
 a byte[8]
 mem.copy_within(a[..], {args})
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)
        for name, args in (
            ("empty_src_oob", "0, 9, 0"),
            ("empty_dst_oob", "9, 0, 0"),
            ("equal_wrap", "1, 1, 0xffff_ffff_ffff_ffff"),
        )
    ),
    Case(
        "w78_a64_fast_slice_u8_wrap_trap", "spatial", "run", "trap:0x05",
        """main() uses io:
 buf byte[260]
 lo byte = 250
 sl = buf[lo..lo + (10 as byte)]
 print_u(sl.len)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w85_aggregate_load_store", "spatial", "run", "pass",
        """struct Pair: a,b uint
main() uses mem:
 p=Pair{1 42}; q=load(&p)
 store(&p,Pair{9 8})
 assert(q.a==1&&q.b==42&&p.a==9&&p.b==8)
 a byte[17]; a[0]=10; a[16]=88
 b=load(&a); a[16]=2
 c byte[17]; store(&c,b)
 assert(c[0]==10&&c[16]==88&&a[16]==2)
 s="two"
 store(&s,"longer")
 assert(load(&s)=="longer")
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *(
        Case(
            "aggregate_index_" + side, "spatial", "run", "trap:0x05",
            f"""struct Record: data byte[65]
copy(a []Record, end uint) uses panic: {assignment}
main() uses io panic:
 a Record[2]
 copy(a, a.len + (args_len() >> 30))
 print_u(a[0].data[0] as uint)
""",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        )
        for side, assignment in (("read", "a[0]=a[end]"), ("write", "a[end]=a[0]"))
    ),
    Case(
        "w118_forward_constants_and_lengths", "spatial", "run", "pass",
        "".join(
            f"struct S{i} {{ data byte[W{i}] }}; const W{i}=S{i+1}.size+1; const K{i}=K{i+1}+1"
            + ("\n" if i % 2 else "; ")
            for i in range(520)
        )
        + """struct S520: value uint
const K520=1
const Table uint[_]=[K0,S0.size,S0.align,W0]
main():
 assert(Table[0]==521 && Table[1]==528 && Table[2]==1 && Table[3]==528)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w113_forward_layout_chain", "spatial", "run", "pass",
        "".join(f"struct S{i}: next S{i+1}\n" for i in range(260))
        + "struct S260: val uint\nmain(): assert(S0.size==8 && S0.align==8)\n",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w112_forward_tuple_layout", "spatial", "run", "pass",
        """struct Holder: pair (Later,uint)
struct Grid: rows Row<Later>[2]
struct Row<T>: pair (T,uint), tail uint
Row<T>.width(base uint=T.size) uint: base+tail
enum Message: Pair((Wide,uint),uint), End
struct Slim: pair (Tiny,byte), tail uint
struct Later: value uint
struct Wide: a,b uint
struct Tiny: val byte
read(e Message) uint: match e { Message.Pair(p,n): p.0.a+p.0.b+p.1+n, _: 0 }
main():
 h=Holder{pair=(Later{value=3},7)}
 a,b=h.pair
 assert(Holder.size==16 && a.value==3 && b==7)
 assert(Grid.size==48 && Message.size==40)
 r=Row<Later>{tail=11 pair=(Later{5},7)}
 assert(r.width()==19 && r.pair.0.value==5 && r.pair.1==7)
 msg=Message.Pair((Wide{a=5 b=11},13),17)
 assert(read(msg)==46)
 s=Slim{pair=(Tiny{val=23},29) tail=31}
 assert(Slim.size==16 && s.pair.0.val==23 && s.pair.1==29 && s.tail==31)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "wide_named_layout", "spatial", "run", "pass",
        """struct Batch: row Samples<Header>, after uint
struct Samples<T>:
 head T
 step00ms,step01ms,step02ms,step03ms,step04ms,step05ms,step06ms,step07ms uint
 step08ms,step09ms,step10ms,step11ms,step12ms,step13ms,step14ms,step15ms uint
struct Header: start,end uint
main():
 b=Batch{after=23 row=Samples<Header>{step15ms=17 head=Header{2 5} step00ms=3}}
 x=Samples<byte>{step00ms=9 head=4 step15ms=11}
 assert(Batch.size==152 && b.after==23 && b.row.head.end==5)
 assert(b.row.step15ms==17 && b.row.step00ms==3 && x.step00ms==9 && x.step15ms==11)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w116_const_array_layout", "spatial", "run", "pass",
        """struct Box: item Later
struct Later: n uint
const WIDTH=Box.size+1
const Sizes uint[_]=[Box.size,Box.align,WIDTH,Box.size+Box.align]
const Count=Sizes.len
const More uint[2]=[Count,WIDTH]
main():
 assert(Sizes.len==4 && Sizes[0]==8 && Sizes[1]==8)
 assert(Sizes[2]==9 && Sizes[3]==16 && More[0]==4 && More[1]==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "array_bound_forward", "spatial", "run", "pass",
        """struct Frame: raw byte[Header.size], pad [Header.align]byte, tag byte[TAG.len]
const Values byte[Keys.len]=[9,8,7]
packed struct Header: code byte, n word
const Keys word[3]=[1,2,3]
const TAG="πxy"
const WIDTH=Header.size
last(x byte[WIDTH]) byte: x[WIDTH-1]
main():
 f Frame
 f.raw[4]=Values[2]
 assert(Frame.size==10 && f.tag.len==4 && f.pad.len==1 && last(f.raw)==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "array_bound_generic", "spatial", "run", "pass",
        """struct Pair: a,b word
shape<T>(raw byte[T.size], pad [T.align]byte) uint:
 local byte[T.size]
 assert(local.len==raw.len)
 raw.len*10+pad.len
main():
 a byte[8]
 b byte[4]
 assert(shape<Pair>(a,b)==84 && shape<word>(b,b)==44)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "a64_shared_immediate", "spatial", "run", "pass",
        """width(raw byte[4]) uint:
 local byte[4]
 assert(local.len==raw.len)
 assert(local.len-raw.len==0)
 local.len+raw.len
main():
 block byte[4]
 assert(width(block)==8)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w110_layout_control", "spatial", "run", "pass",
        """struct Item: value ?uint, tag uint
main():
 a Item[2]
 a[1]=Item{value=5 tag=7}
 assert(Item.size==24 && ((&a[1]) as uint)-((&a[0]) as uint)==Item.size)
 assert((a[1].value ?? 0)==5 && a[1].tag==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w110_layout_stride", "spatial", "run", "pass",
        """struct Header: kind byte, opt ?byte, tail byte
struct Zero: empty byte[0], tag uint
struct Aligned: first byte, empty uint[0], last byte
enum E: Item(?word,uint), End
enum Z: Item(byte[0],uint), End
stride<T>(p,q *T) uint: (q as uint)-(p as uint)
main():
 h Header[2]
 z Zero[2]
 a Aligned[2]
 e E[2]
 t Z[2]
 assert(Header.size==32 && stride(&h[0],&h[1])==Header.size)
 assert(stride(&h[0].kind,&h[0].tail)==24)
 assert(Zero.size==8 && stride(&z[0],&z[1])==Zero.size)
 assert(((&z[0].tag) as uint)==((&z[0]) as uint))
 assert(Aligned.size==16 && stride(&a[0],&a[1])==Aligned.size)
 assert(stride(&a[0].first,&a[0].last)==8)
 assert(E.size==32 && stride(&e[0],&e[1])==E.size)
 assert(Z.size==16 && stride(&t[0],&t[1])==Z.size)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w110_layout_raw", "spatial", "run", "pass",
        """struct Zero: empty byte[0], tag uint
enum E: End, Item(?byte,uint)
value(e E) uint: match e { E.Item(_,n): n, _: 0 }
main() uses mem:
 // Leave spare words on both sides, even for a mismatched C layout.
 a uint[8]
 b uint[8]
 a[0]=91
 a[5]=92
 b[0]=93
 b[2]=94
 empty byte[0]
 store((&a[1]) as *E,E.Item(7,11))
 store((&b[1]) as *Zero,Zero{empty=empty tag=13})
 assert(a[0]==91 && a[5]==92 && load((&a[1]) as *word)==1 && a[4]==11)
 assert(b[0]==93 && b[2]==94 && b[1]==13)
 a[4]=17
 b[1]=19
 assert(value(load((&a[1]) as *E))==17 && load((&b[1]) as *Zero).tag==19)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w110_layout_collections", "spatial", "run", "pass",
        """import std/vec
struct Item: opt ?byte, a,b uint
struct Zero: z byte[0], x uint
main() uses alloc:
 use v=vec.with_cap<Item>(8)
 v.push(Item{opt=1 a=11 b=12})
 v.push(Item{opt=2 a=21 b=22})
 assert(v.get(1).b==22 && v[1].b==22 && v.as_slice()[1].b==22)
 use z=vec.with_cap<Zero>(8)
 empty byte[0]
 z.push(Zero{z=empty x=31})
 z.push(Zero{z=empty x=32})
 z.push(Zero{z=empty x=33})
 assert(z.get(1).x==32 && z[1].x==32 && z.as_slice()[1].x==32)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "index_evaluation_order", "spatial", "run", "pass",
        """mut trace=0
mut item uint[1]
base() []uint uses state { trace=trace*10+1; item[..] }
idx(ok bool) uint!bad uses state { trace=trace*10+2; ok else bad; 0 }
read(ok bool)!bad uses state: _=base()[idx(ok)?]
checked(ok bool)!bad uses state: _=base()?[idx(ok)?]
write(ok bool)!bad uses state: base()[idx(ok)?]=3
main() uses state:
 read(true) !bad: assert(false)
 read(false) !bad: trace=trace*10+3
 checked(true) !bad: assert(false)
 checked(false) !bad: trace=trace*10+3
 write(true) !bad: assert(false)
 write(false) !bad: trace=trace*10+3
 assert(trace==121231212312123&&item[0]==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]
