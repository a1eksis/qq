from . import Case, ALL_RT_INTERP_PROFILES, INTERP_ONLY_PROFILE

CASES = [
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
        """main() uint uses alloc mem panic:
 p = alloc(8)
 p[0] = 31 as byte
 neighbor = alloc(8)
 neighbor[0] = 47 as byte
 old = p as uint
 p = realloc(p, 4096)
 assert((p as uint) != old)
 assert(p[0] == 31 && neighbor[0] == 47)
 v = *(old as *byte) as uint
 free(p)
 free(neighbor)
 v
""",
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
]
