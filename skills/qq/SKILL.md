---
name: qq
description: Write, review, debug and test .qq programs or qq.toml projects with the qq compiler and standard library.
---

# Working in qq

Check `qq --version`. Reuse the project’s pinned SDK or follow [llms.txt](../../llms.txt) for setup. Use [ai.txt](../../ai.txt) from the same SDK or checkout for syntax and examples.

## Make a change

- Start from `qq.toml` or the requested file. With a populated cache and `qq.lock`, use `qq sync --locked --json` offline. Preview new dependencies with `qq add SOURCE --dry-run --json` and inspect the commit, hash and effects.
- `qq x NAME -b 512 FILE` caps context at 512 bytes. Replace `-b 512` with `--all` for all references. Find APIs with `qq find "parse decimal without allocation"`.
- Inspect borrows and writes with `qq ownership NAME --full --json FILE`. For generics, quote an exact `name` from `qq cost --fn NAME --json FILE`.
- Extend the nearest test for a distinct failure. Use `qq impact NAME --tests FILE` and `qq t --affected NAME FILE` while iterating. Run each affected test root and check how many tests ran or skipped.

## Everyday `std` signatures

Run `qq guide std` for your SDK or narrow it with `qq guide std vec json`. Each line starts with the module to import. Use `qq std MOD` for the full API with docs.

<!-- qq guide std -->
```text
std/str  buf_new() Buf  buf_with_cap(cap uint) Buf uses alloc  buf_from(s str) Buf uses alloc  Buf.push(s str) uses alloc  Buf.push_byte(b byte) uses alloc  Buf.push_bytes(b const []byte) uses alloc  Buf.push_u64(v uint) uses alloc  Buf.as_str() str  Buf.clear()  Buf.take() Buf  contains(hay, needle str) bool  starts_with(s, pre str) bool  split_once(s, sep str) ?(str, str)  split_by(s str, sep byte) SplitByte  SplitByte.next() ?str  trim(s str) str  parse_u64_strict(s str) uint!badint  parse_i64_strict(s str) int!badint
std/bytes  crc32(data str, init word = 0) word  crc32_bytes(data const []byte, init word = 0) word  reader(s const []byte) Reader  Reader.take(n uint) const []byte!short  Reader.u32_le() uint!short  writer() Writer  Writer.u32_le(v uint) uses alloc  Writer.as_str() str
std/vec  new<T>() Vec<T>  with_cap<T>(cap uint) Vec<T> uses alloc  filled<T>(n uint, val T) Vec<T> uses alloc  Vec<T>.push(val T) uses alloc  Vec<T>.pop() ?T  Vec<T>.at(i uint) ?const *T  Vec<T>.at_mut(i uint) ?*T  Vec<T>.as_slice() []T  Vec<T>.extend_slice(s const []T) uses alloc  Vec<T>.sort_by(cmp Fn(const *T, const *T) int)  Vec<T>.sort_by_key<K>(key Fn(const *T) K)  Vec<T>.take() Vec<T>
std/map  new<K, V>() Map<K, V>  Map<K, V>.get(key K) ?V  Map<K, V>.set(key K, val V) uses alloc  Map<K, V>.get_or_put(key K, def V) *V uses alloc
std/owned_map  new<V>() OwnedStrMap<V>  with_cap<V>(cap uint) OwnedStrMap<V> uses alloc  OwnedStrMap<V>.len() uint  OwnedStrMap<V>.get(k str) ?V  OwnedStrMap<V>.get_ref(k str) ?const *V  OwnedStrMap<V>.get_mut(k str) ?*V  OwnedStrMap<V>.set(k str, v V) uses alloc  OwnedStrMap<V>.get_or_put(k str, def V) *V uses alloc  OwnedStrMap<V>.get_or_put_with(k str, mk Fn() V uses alloc) *V uses alloc  OwnedStrMap<V>.key_at(i uint) str  OwnedStrMap<V>.val_at(i uint) const *V
std/collections  deque_new<T>() Deque<T>  heap_new<T>(less fn(T, T) bool) Heap<T>  str_set() StrSet
std/json  validate(s str) bool  obj_iter(s str) ObjIter  ObjIter.next() ?(str, str)  ObjIter.ok() bool  unescape_str(raw_inner str, out *str.Buf)!badjson uses alloc  obj_get(json, key str) ?str  obj_get_str(json, key str) ?str.Buf uses alloc  arr_iter(s str) ArrIter  ArrIter.next() ?str  ArrIter.ok() bool  parser(s str) Parser  Parser.parse_str(out *str.Buf) bool uses alloc  Parser.parse_u64() ?uint  push_str(b *str.Buf, s str) uses alloc
std/json_builder  new(cap uint = 128) Obj uses alloc  array(cap uint = 128) Arr uses alloc  Obj.add_str(k, v str) uses alloc  Obj.add_u64(k str, v uint) uses alloc  Obj.add_raw(k, raw str) uses alloc  Obj.finish() str uses alloc  Obj.into_buf() str.Buf uses alloc
std/io  println(s str) uses io  eprintln(s str) uses io  flush() uses io  read_stdin_limit(max_bytes uint) str.Buf!limit|read uses io alloc
std/fs  open(path str) File!open uses io  create(path str) File!open uses io  read_limit(path str, max_bytes uint) str.Buf!limit|open|read uses io alloc  write_atomic(path, data str)!io|open|write uses io alloc  File.read_into(buf bytes) uint!read uses io  File.write_all(data str)!write uses io  File.sync_data()!io uses io
std/bufio  reader_stdin(cap uint = 8192) Reader uses alloc  reader_file(f fs.File, cap uint = 8192) Reader uses alloc  Reader.read_line_into(out *str.Buf, max_bytes uint = 1048576) bool!read|toolong uses io alloc  writer_stdout(cap uint = 8192) Writer uses alloc  Writer.write_str(s str)!write uses io alloc  Writer.flush()!write uses io
std/os  argc() uint uses io  argv(i uint) str uses io  arg_at(i uint) ?str uses io  now_ns() uint uses io  exit(code int) uses io
std/time  now() Instant uses io  Instant.elapsed() Dur uses io  Dur.as_ms() uint  sleep_ms(ms uint) uses sync
std/math  min_u(a, b uint) uint  max_u(a, b uint) uint  checked_add_u64(a, b uint) ?uint  checked_mul_i64(a, b int) ?int
std/sync  atomic(v uint) Atomic  Atomic.load() uint uses sync  Atomic.add(x uint) uint uses sync  pool_new(workers uint) Pool!thread uses alloc io sync  Pool.wait() uses sync
std/par  shared<T>(v T) Shared<T> uses alloc sync  Shared<T>.as_ref() const *T  shared_lock<T>(v T) SharedLock<T> uses alloc sync  SharedLock<T>.clone() SharedLock<T> uses sync  SharedLock<T>.get() T uses sync  SharedLock<T>.lock() LockGuard<T> uses sync  LockGuard<T>.as_mut() *T  LockGuard<T>.close() uses sync  SharedLock<T>.with_mut<R>(f Fn(*T) R uses alloc) R uses alloc sync  scope() Scope uses alloc  Scope.go<A>(f fn(A), arg A)!thread uses alloc sync  Scope.spawn<F>(task F)!thread uses alloc sync  Scope.wait() uses sync  pool_submit<A>(p *sync.Pool, f fn(A), arg A) bool uses alloc sync
std/net  listen(host str, port uint) TcpListener!net uses net  connect(host str, port uint) TcpStream!net uses net  TcpListener.port() uint!net uses net  TcpListener.accept() TcpStream!net uses net  TcpStream.read_into(buf bytes) uint!net uses io  TcpStream.write_str_timeout(s str, timeout_ms int) uint!net uses io net  poller() Poller uses alloc  Poller.add(fd int, events uint) uses alloc  Poller.wait(timeout_ms int) uint!net uses net  Poller.revents(i uint) uint  Poller.clear()
std/http  serve_listen(host str, port uint) Server!net uses net  Server.accept_conn() Conn!net uses net  Conn.read_req(max_body uint, idle_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, read_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS) Req!badhttp|eof|limit|net|timeout uses alloc io net  Conn.write_resp(status uint, ct, body str, keep bool, timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS)!net uses alloc io net  Conn.write_raw(data str, timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS) uint!net uses io net  Req.method() str  Req.path() str  Req.body() str  Req.header(name str) ?str  Req.should_keep_alive() bool
```

## Verify

- Run `qq c --json FILE`. Use `qq explain CODE` for details. For a stale view, inspect the write and last use. End the borrow before mutation.
- Review `qq check --fix --dry-run --json FILE`. UTF-8 byte edits can appear at exit 1. `--fix --atomic` writes only after a clean recheck.
- Run `qq fmt --check FILE` and test the deployment target. Use `qq d FILE` to compare backends. Inspect `unresolved_obligations` and `assumed` in `qq safety --json FILE` even on success.

With only the Rust bootstrap, use `qqc check --json FILE` and `qqc test -t interp FILE`. For the self-hosted compiler, use `qq help COMMAND` for flags, [SPEC.md](../../SPEC.md) for language rules and [STABILITY.md](../../STABILITY.md) for JSON contracts.
