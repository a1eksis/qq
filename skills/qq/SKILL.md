---
name: qq
description: Write, review, debug and test .qq programs or qq.toml projects with the qq compiler and standard library.
---

# Working in qq

Check `qq --version` against the project’s pinned SDK. Start with the requested file or `qq.toml`. Use [llms.txt](../../llms.txt) for setup. Consult [ai.txt](../../ai.txt) only for missing examples.

## Syntax

Import modules at the top of the file with `import std/fs` or `import std/str as text`. Inside a function, `use f=fs.open(path)?` closes the file on scope exit.

Combine conditions with `&&`, `||` and `!`.

| Task | Write |
|---|---|
| Function | Start with the name, as in `add(x,y uint) uint: x+y`. Use `fn(uint) uint` for a function pointer. The last expression returns. Use `return` for an early exit. List effects after the result, as in `f() int!read uses io:`. |
| Local | `x=1`, then `x+=1`. Locals are mutable. `rc=0` infers `uint`. Use `rc int=0` for signed exit codes. |
| Numbers | `byte`, `half`, `word`, `uint` are unsigned 8, 16, 32, 64 bits. `int` is signed 64-bit. |
| Bytes | `'a'`, `'"'`, `'\\'` and `'\n'` are byte literals. `s[i]` reads a byte. |
| Arrays | `buf byte[32]` declares 32 zero bytes. `xs=[1,2,3]` is a fixed array. For repeated values use `vec.filled<uint>(n,7)` with `uses alloc`. |
| Flow | `if ok && !done:`, `elif retry:`, `else:`. Loop with `while i<n:`, `for i..n:` or `for x in xs:`. |
| Blocks | Indent after `:` or use braces. Inside braces use `if ok { ... }`. A bare `{ ... }` is a record literal. Use `if true { ... }` for a scope. |
| Types | `struct P: x,y int` and `P{x=1 y=2}`. Top-level names are public. `pkg` limits access to the package and `_name` to the file. |
| Enum | Declare `enum Cell: empty number(uint)`. Construct `Cell.number(7)`. Read it with `match c { .empty: 0, .number(n): n }`. |
| Option | `?T` holds a value or `none`. Use `if x=opt:`, `x=opt else return 0` or `opt ?? 0`. |
| Errors | `uint!bad`, `fail bad`, `f()?` to propagate, `f() !bad: 0` to recover. Inside an outer handler write `f() !bad: { ... }`. Bind the tag string with `!_ as tag:`. |

## Borrowing and cleanup

- `s str=b` borrows a `str.Buf`. `s=b` moves it. Use `b.push(s)` or `f"{x:08x}"` with `uses alloc`. Pass `str` and `const []byte` to each other without copying. `bytes` is writable.
- For `E123` on a field through `*T` or `v.at_mut(i)`, return a new record or reuse the buffer with `p.name.clear()` then `p.name.push(s)`. A method can borrow the whole record until the last use of its view.
- If `E134` blocks sharing `sync.Chan<T>`, pass each worker its input with `job=par.go(f,arg)?` and collect `job.join()`.
- For percent escapes use `import std/url` and `b=url.decode(s)?` (`str.Buf!badurl`, `uses alloc`). A literal `+` stays `+`.
- Read a vector through `v.as_const_slice()` or `v[..]`. Use `v.as_slice()` for writes. Borrow an owner with `v.at(i)` or `v.at_mut(i)`. For a slice use `&xs[i]` after a bounds check, or iterate with `iter.refs(xs)`.
- Locals drop at scope exit. Move an owning `Buf` or `Vec` field with `.take()`. To replace contents through a slice, mutate the existing buffer. Finish using borrowed views before changing their owner. For `E130` or `E132` inspect `qq ownership NAME --full --json FILE`.
- Bind `g=lock.lock()` before `p=g.as_mut()`. Finish using `p` before `g.close()`. For shared updates pass a cloned handle to each worker. `with_mut` allows `alloc` in the callback. Use a bound guard for I/O.
- `json.obj_iter` yields the raw key interior and raw JSON value. Decode escaped keys with `json.unescape_str` and check `it.ok()` after iteration. `bufio.writer_file` takes ownership of its file.
- `fs.walk_dir` returns joined paths. You can collect names as `str` across iterations. Keep the `DirList` alive. `fs.path_kind` leaves the final symlink unresolved. `fs.write_atomic` creates its replacement with mode `0o600`. Use `write_atomic_ex` to set a mode.

```qq
test "read a borrowed buffer":
 items=vec.new<str.Buf>()
 items.push(str.buf_from("ABCD"))
 it=iter.refs(items.as_const_slice())
 p=it.next() else trap()
 r=bytes.reader(p.as_str())
 assert(r.u32_le()?==0x44434241)
```

## Everyday `std` signatures

Each row starts with the module to import. Run `qq guide std vec json` to narrow the list. Use `qq find "read line"` to search and `qq std MOD` for full docs.

<!-- qq guide std -->
```text
std/str  buf_new() Buf  buf_with_cap(cap uint) Buf uses alloc  buf_from(s str) Buf uses alloc  Buf.push(s str) uses alloc  Buf.push_byte(b byte) uses alloc  Buf.push_bytes(b const []byte) uses alloc  Buf.push_u64(v uint) uses alloc  Buf.reserve(extra uint) uses alloc  Buf.push_hex_slice(data const []byte) uses alloc  Buf.as_str() str  Buf.clear()  Buf.take() Buf  contains(hay, needle str) bool  starts_with(s, pre str) bool  split_once(s, sep str) ?(str, str)  split_by(s str, sep byte) SplitByte  SplitByte.next() ?str  trim(s str) str  parse_u64_strict(s str) uint!badint  parse_i64_strict(s str) int!badint
std/bytes  crc32(data str, init word = 0) word  crc32_bytes(data const []byte, init word = 0) word  push_u16_le(out *str.Buf, v uint) uses alloc  push_u32_le(out *str.Buf, v uint) uses alloc  push_u64_le(out *str.Buf, v uint) uses alloc  push_u64_be(out *str.Buf, v uint) uses alloc  reader(s const []byte) Reader  Reader.take(n uint) const []byte!short  Reader.take_str(n uint) str!short  Reader.u32_le() uint!short  Reader.u64_le() uint!short  writer() Writer  writer_with_cap(cap uint) Writer uses alloc  Writer.u32_le(v uint) uses alloc  Writer.u64_le(v uint) uses alloc  Writer.len() uint  Writer.as_str() str
std/crypto  sha256_bytes(s str) byte[32]  sha256_into(data const []byte, out []byte) req out.len >= 32  sha256_hex_buf(s str) str.Buf uses alloc  sha256_init() Sha256  Sha256.update_str(s str) req s.len <= (_SHA256_MAX_BYTES - total)  Sha256.update_bytes(data const []byte) req data.len <= (_SHA256_MAX_BYTES - total)  Sha256.finish_bytes() byte[32]  Sha256.finish_into(out []byte) req out.len >= 32  hmac_sha256_init(key str) HmacSha256  HmacSha256.update_str(s str) req s.len <= (_SHA256_MAX_BYTES - self.inner.total)  HmacSha256.update_bytes(data const []byte) req data.len <= (_SHA256_MAX_BYTES - self.inner.total)  HmacSha256.fork() HmacSha256  HmacSha256.finish_bytes() byte[32]  HmacSha256.finish_into(out []byte) req out.len >= 32  ct_eq_bytes(a, b const []byte) bool  hex_encode_str(s str) str.Buf uses alloc  hex_decode(s str, dst *str.Buf) bool uses alloc
std/vec  new<T>() Vec<T>  with_cap<T>(cap uint) Vec<T> uses alloc  zeros<T>(n uint) Vec<T> uses alloc  filled<T>(n uint, val T) Vec<T> uses alloc  Vec<T>.push(val T) uses alloc  Vec<T>.pop() ?T  Vec<T>.at(i uint) ?const *T  Vec<T>.at_mut(i uint) ?*T  Vec<T>.as_slice() []T  Vec<T>.as_const_slice() const []T  Vec<T>.extend_slice(s const []T) uses alloc  Vec<T>.sort_by(cmp Fn(const *T, const *T) int)  Vec<T>.sort_by_key<K>(key Fn(const *T) K)  Vec<T>.take() Vec<T>
std/iter  refs<T>(src const []T) Refs<T>  Refs<T>.next() ?const *T
std/map  new<K, V>() Map<K, V>  Map<K, V>.get(key K) ?V  Map<K, V>.set(key K, val V) uses alloc  Map<K, V>.get_or_put(key K, def V) *V uses alloc
std/owned_map  new<V>() OwnedStrMap<V>  with_cap<V>(cap uint) OwnedStrMap<V> uses alloc  OwnedStrMap<V>.len() uint  OwnedStrMap<V>.get(k str) ?V  OwnedStrMap<V>.get_ref(k str) ?const *V  OwnedStrMap<V>.get_mut(k str) ?*V  OwnedStrMap<V>.set(k str, v V) uses alloc  OwnedStrMap<V>.get_or_put(k str, def V) *V uses alloc  OwnedStrMap<V>.get_or_put_with(k str, mk Fn() V uses alloc) *V uses alloc  OwnedStrMap<V>.key_at(i uint) str  OwnedStrMap<V>.val_at(i uint) const *V
std/collections  deque_new<T>() Deque<T>  heap_new<T>(less fn(T, T) bool) Heap<T>  str_set() StrSet
std/json  validate(s str) bool  obj_iter(s str) ObjIter  ObjIter.next() ?(str, str)  ObjIter.ok() bool  unescape_str(raw_inner str, out *str.Buf)!badjson uses alloc  obj_get(json, key str) ?str  obj_get_str(json, key str) ?str.Buf uses alloc  arr_iter(s str) ArrIter  ArrIter.next() ?str  ArrIter.ok() bool  parser(s str) Parser  Parser.parse_str(out *str.Buf) bool uses alloc  Parser.parse_u64() ?uint  push_str(b *str.Buf, s str) uses alloc
std/json_builder  new(cap uint = 128) Obj uses alloc  array(cap uint = 128) Arr uses alloc  Obj.add_str(k, v str) uses alloc  Obj.add_u64(k str, v uint) uses alloc  Obj.add_raw(k, raw str) uses alloc  Obj.finish() str uses alloc  Obj.into_buf() str.Buf uses alloc  Obj.reset() uses alloc  Arr.add_str(v str) uses alloc  Arr.add_u64(v uint) uses alloc  Arr.add_raw(raw str) uses alloc  Arr.finish() str uses alloc  Arr.reset() uses alloc
std/io  println(s str) uses io  eprintln(s str) uses io  flush() uses io  read_stdin_limit(max_bytes uint) str.Buf!limit|read uses io alloc
std/path  dir(p str) str  base(p str) str  ext(p str) str  join(a, b str) str.Buf uses alloc  is_safe_rel(p str) bool
std/fs  open(path str) File!open uses io  create(path str) File!open uses io  read_limit(path str, max_bytes uint) str.Buf!limit|open|read uses io alloc  read_into(path str, out *str.Buf)!open|read uses io alloc  write_atomic(path, data str, durable bool = false)!io|open|write uses io alloc  write_atomic_ex(path, data str, mode uint, exec_bit bool, replace_link bool = false, durable bool = false)!io|open|write uses io alloc  size(path str) uint!io uses io  path_kind(path str) int uses io  list_dir(path str) DirList!io uses io alloc  walk_dir(root str) DirList!io uses io alloc  DirList.len() uint  DirList.name(i uint) str  DirList.kind(i uint) int  DirList.sort_names()  File.read_into(buf bytes) uint!read uses io  File.write_all(data str)!write uses io  File.sync_data()!io uses io
std/bufio  reader_stdin(cap uint = 8192) Reader uses alloc  reader_file(f fs.File, cap uint = 8192) Reader uses alloc  Reader.read_line_into(out *str.Buf, max_bytes uint = 1048576) bool!read|toolong uses io alloc  writer_file(f fs.File, cap uint = 8192) Writer uses alloc  writer_stdout(cap uint = 8192) Writer uses alloc  Writer.write_str(s str)!write uses io alloc  Writer.flush()!write uses io
std/os  argc() uint uses io  argv(i uint) str uses io  arg_at(i uint) ?str uses io  now_ns() uint uses io  exit(code int) uses io
std/time  now() Instant uses io  Instant.elapsed() Dur uses io  Dur.as_ms() uint  sleep_ms(ms uint) uses sync
std/math  min_u(a, b uint) uint  max_u(a, b uint) uint  checked_add_u64(a, b uint) ?uint  checked_mul_i64(a, b int) ?int
std/sync  atomic(v uint) Atomic  Atomic.load() uint uses sync  Atomic.add(x uint) uint uses sync  pool_new(workers uint) Pool!thread uses alloc io sync  Pool.wait() uses sync
std/par  shared<T>(v T) Shared<T> uses alloc sync  Shared<T>.as_ref() const *T  shared_lock<T>(v T) SharedLock<T> uses alloc sync  SharedLock<T>.clone() SharedLock<T> uses sync  SharedLock<T>.get() T uses sync  SharedLock<T>.lock() LockGuard<T> uses sync  LockGuard<T>.as_mut() *T  LockGuard<T>.close() uses sync  SharedLock<T>.with_mut<R>(f Fn(*T) R uses alloc) R uses alloc sync  scope() Scope uses alloc  Scope.go<A>(f fn(A), arg A)!thread uses alloc sync  Scope.spawn<F>(task F)!thread uses alloc sync  Scope.wait() uses sync  pool_submit<A>(p *sync.Pool, f fn(A), arg A) bool uses alloc sync
std/net  listen(host str, port uint) TcpListener!net uses net  connect(host str, port uint) TcpStream!net uses net  TcpListener.port() uint!net uses net  TcpListener.accept() TcpStream!net uses net  TcpStream.fd int  TcpStream.read_into(buf bytes) uint!net uses io  TcpStream.write_str_timeout(s str, timeout_ms int) uint!net uses io net  poller() Poller uses alloc  Poller.add(fd int, events uint) uses alloc  Poller.wait(timeout_ms int) uint!net uses net  Poller.revents(i uint) uint  Poller.clear()
std/http  serve_listen(host str, port uint) Server!net uses net  Server.accept_conn() Conn!net uses net  Conn.read_req(max_body uint, idle_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, read_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, raw_query bool = false) Req!badhttp|eof|limit|net|timeout uses alloc io net  Conn.write_resp(status uint, ct, body str, keep bool, timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS)!net uses alloc io net  Conn.write_raw(data str, timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS) uint!net uses io net  Req.method() str  Req.path() str  Req.body() str  Req.header(name str) ?str  Req.should_keep_alive() bool
```

## Make and verify a change

- Run `qq pkg-verify --json` offline to check the lockfile, sources and effects. `qq sync --locked --json` requires a lockfile and a populated cache. Preview dependencies with `qq add SOURCE --dry-run --json`.
- `qq x NAME -b 512 FILE` caps context at 512 bytes. Use `qq cost --fn NAME --json FILE` to inspect effects and exact generic names.
- Run `qq c --json FILE` and `qq explain CODE`. Preview UTF-8 byte edits with `qq check --fix --dry-run --json FILE` even at exit 1. `--fix --atomic` writes after a clean recheck.
- Extend the nearest test. Use `qq impact NAME --tests FILE` and `qq t --affected NAME FILE` while iterating. Check how many tests ran or skipped.
- Run `qq fmt --check FILE`, `qq test -t interp --strict-borrows FILE` and the project’s target tests. `qq d FILE` compares backends. Inspect `unresolved_obligations` and `assumed` in `qq safety --json FILE` even on success.

Use `qq help COMMAND` for flags, [SPEC.md](../../SPEC.md) for language rules and [STABILITY.md](../../STABILITY.md) for JSON contracts. With only the Rust bootstrap, use `qqc check --json FILE` and `qqc test -t interp FILE`.
