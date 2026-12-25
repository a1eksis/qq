---
name: qq
description: Write, review, debug and test .qq programs or qq.toml projects with the qq compiler and standard library.
---

# Working in qq

Check `qq --version` against the pinned SDK. Start at the requested file or `qq.toml`. Write a `test "..."` alongside the first function. For an app over 600 lines, split it into three or four sibling files by task. Import a sibling `parse.qq` with `import parse` and call `parse.read(s)`.

## Syntax

- Put `import std/fs` or `import std/str as text` at file scope. Inside a function, `use f=fs.open(path)?` closes the file on scope exit.
- Start a function with its name, as in `add(x,y uint) uint: x+y`. The last expression returns. Use `return` for early exits and `fn(uint) uint` for a function pointer. Declare effects after the result, as in `f() int!read uses io:`.
- Write `x=1`, then `x+=1`. Locals are mutable. `rc=0` infers `uint`. Use `rc int=0` for signed exit codes. `byte`, `half`, `word`, `uint` are unsigned 8, 16, 32, 64 bits. `int` is signed 64-bit.
- `s[i]` reads a byte. Byte literals include `'a'`, `'"'`, `'\\'` and `'\n'`. `buf byte[32]` declares 32 zero bytes. `xs byte[3]=[1,2,3]` initializes a fixed array.
- Use `if ok && !done:`, `elif retry || ready:`, `else:`. Loop with `while i<n:`, `for i..n:` or `for x in xs:`. Indent after `:` or use braces. Inside braces write `if ok { ... }`. Bare `{ ... }` is a record literal. Use `if true { ... }` for a scope.
- Construct `struct P: x,y int` with `P{x=1 y=2}`. Top-level names are public. Use `pkg` for package access and `_name` for file access.
- `?T` is a value or `none`. Use `if x=opt:`, `x=opt else return 0` or `opt ?? 0`. For `uint!bad`, raise `fail bad`, propagate `f()?` or handle `f() !bad: 0`. In an outer handler use `f() !bad: { ... }`. Bind a tag with `!_ as tag:`.

## Ownership and effects

- `s str=b` borrows a `str.Buf`. `s=b` moves it. Append with `b.push(s)`. Formatting `f"{x:08x}"` creates a `str.Buf` and needs `uses alloc`. Pass `str` and `const []byte` interchangeably. `bytes` is writable.
- Read a vector with `v.as_const_slice()` or `v[..]`. Use `v.as_slice()` for writes. Borrow owners with `v.at(i)`, `v.at_mut(i)` or `iter.refs(xs)`.
- Locals drop at scope exit. For `E123` moving a field, use `.take()` on a `Buf` or `Vec`. Through `*T`, `v.at_mut(i)` or a slice, reuse storage with `p.name.clear()` then `p.name.push(s)`. Let the record close its fields.
- A method can borrow the whole record until the last use of its view. Finish using views before mutating the owner. For `E130` or `E132` run `qq ownership NAME --full --json FILE`.
- `json.obj_iter` returns the raw key interior and raw JSON value. Decode escapes before comparing keys. Check `it.ok()` after iteration.

```qq
import std/json
import std/owned_map
import std/str

enum Keys: raw decoded

count(doc str,mode Keys,key *str.Buf) owned_map.OwnedStrMap<uint>!badjson uses alloc:
 counts=owned_map.new<uint>()
 it=json.obj_iter(doc)
 while pair=it.next():
  name,_=pair
  key.clear()
  match mode:
   .raw: key.push(name)
   .decoded: json.unescape_str(name,key)?
  slot=counts.get_or_put_with(key.as_str(),||0)
  *slot+=1
 it.ok() else badjson
 counts

test "escaped and literal keys":
 doc="{\"x\":1,\"\\u0078\":2,\"y\":3}"
 key=str.buf_new()
 a=count(doc,Keys.decoded,&key)?
 b=count(doc,Keys.raw,&key)?
 assert(a.get("x")==2&&a.get("y")==1)
 assert(b.get("x")==1&&b.get("\\u0078")==1)

test "an invalid suffix fails the whole object":
 key=str.buf_new()
 _=count("{\"x\":1,bad}",Keys.decoded,&key) !badjson: return
 assert(false)
```

- For test-local files or time, import `std/mock` and bind `use files=mock.fs_guard()` or `use clock=mock.clock_guard(1234)`. Child threads use the host.
- `par.Shared<T>` requires `Sync` (`sync.Chan<T>` with `Send` `T` works via `par.shared(sync.chan<T>(cap))`, or `E134` rejects non-`Send` payloads). Clone a handle per worker, or pass input with `job=par.go(f,arg)?` and collect `job.join()`.
- `with_mut` and `mutate` allow `alloc` in the callback. For I/O, bind `g=lock.lock()` before `p=g.as_mut()`. Finish using `p` before `g.close()`. Use `move ||` for an owning closure.

```qq
import std/par

total() uint!thread uses alloc sync:
 locked=par.shared_lock<uint>(0)
 scope=par.scope()
 for _..4:
  shared=locked.clone()
  scope.spawn(move|| {shared.mutate(|v| { *v+=1})})?
 scope.wait()
 locked.get()

test "each worker increments once":
 assert(total()? ==4)
```

## Everyday standard library

Import the module at the start of each row. Run `qq guide std vec json` for more signatures, `qq find "read line"` to search and `qq std MOD` for details.

- `bufio.writer_file` takes ownership of its file. `fs.walk_dir` returns joined paths. Keep its `DirList` alive while using names. `fs.path_kind` leaves the last symlink unresolved. `fs.write_atomic` creates its replacement with mode `0o600`. Use `write_atomic_ex` to set a mode.
- For percent escapes use `import std/url` and `b=url.decode(s)?`. A literal `+` stays `+`.

<!-- qq guide std -->
```text
std/str  buf_new() Buf  buf_with_cap(cap uint) Buf uses alloc  buf_from(s str) Buf uses alloc  Buf.push(s str) uses alloc  Buf.push_byte(b byte) uses alloc  Buf.push_bytes(b const []byte) uses alloc  Buf.push_hex_slice(data const []byte) uses alloc  Buf.as_str() str  Buf.take() Buf  split_once(s, sep str) ?(str, str)  split_by(s str, sep byte) SplitByte  trim(s str) str  parse_u64_strict(s str) uint!badint  parse_i64_strict(s str) int!badint
std/bytes  crc32(data str, init word = 0) word  crc32_bytes(data const []byte, init word = 0) word  reader(s const []byte) Reader  Reader.take(n uint) const []byte!short  Reader.u32_le() uint!short  writer() Writer  Writer.u32_le(v uint) uses alloc  Writer.as_str() str
std/crypto  sha256_bytes(s str) byte[32]  sha256_init() Sha256  Sha256.update_bytes(data const []byte) req data.len <= (_SHA256_MAX_BYTES - total)  Sha256.finish_bytes() byte[32]  hex_decode(s str, dst *str.Buf) bool uses alloc
std/vec  new<T>() Vec<T>  with_cap<T>(cap uint) Vec<T> uses alloc  zeros<T>(n uint) Vec<T> uses alloc  filled<T>(n uint, val T) Vec<T> uses alloc  Vec<T>.push(val T) uses alloc  Vec<T>.pop() ?T  Vec<T>.at(i uint) ?const *T  Vec<T>.at_mut(i uint) ?*T  Vec<T>.as_const_slice() const []T  Vec<T>.sort_by(cmp Fn(const *T, const *T) int)  Vec<T>.sort_by_key<K>(key Fn(const *T) K)
std/iter  refs<T>(src const []T) Refs<T>  Refs<T>.next() ?const *T
std/map  new<K, V>() Map<K, V>  Map<K, V>.get(key K) ?V  Map<K, V>.set(key K, val V) uses alloc
std/owned_map  new<V>() OwnedStrMap<V>  OwnedStrMap<V>.get(k str) ?V  OwnedStrMap<V>.get_ref(k str) ?const *V  OwnedStrMap<V>.get_mut(k str) ?*V  OwnedStrMap<V>.get_or_put_with(k str, mk Fn() V uses alloc) *V uses alloc  OwnedStrMap<V>.key_at(i uint) str  OwnedStrMap<V>.val_at(i uint) const *V
std/collections  deque_new<T>() Deque<T>  heap_new<T>(less fn(T, T) bool) Heap<T>  str_set() StrSet
std/json  validate(s str) bool  obj_iter(s str) ObjIter  ObjIter.next() ?(str, str)  ObjIter.ok() bool  unescape_str(raw_inner str, out *str.Buf)!badjson uses alloc  obj_get(json, key str) ?str  obj_get_str(json, key str) ?str.Buf uses alloc  arr_iter(s str) ArrIter  ArrIter.next() ?str  parser(s str) Parser  Parser.parse_str(out *str.Buf) bool uses alloc  push_str(b *str.Buf, s str) uses alloc
std/json_builder  new(cap uint = 128) Obj uses alloc  array(cap uint = 128) Arr uses alloc  Obj.add_str(k, v str) uses alloc  Obj.add_raw(k, raw str) uses alloc  Obj.finish() str uses alloc  Obj.into_buf() str.Buf uses alloc
std/io  println(s str) uses io  eprintln(s str) uses io  read_stdin_limit(max_bytes uint) str.Buf!limit|read uses io alloc
std/path  join(a, b str) str.Buf uses alloc  is_safe_rel(p str) bool
std/fs  open(path str) File!open uses io  create(path str) File!open uses io  read_limit(path str, max_bytes uint) str.Buf!limit|open|read uses io alloc  write_atomic(path, data str, durable bool = false)!io|open|write uses io alloc  path_kind(path str) int uses io  walk_dir(root str) DirList!io uses io alloc  DirList.name(i uint) str  File.read_into(buf bytes) uint!read uses io  File.write_all(data str)!write uses io
std/bufio  reader_file(f fs.File, cap uint = 8192) Reader uses alloc  Reader.read_line_into(out *str.Buf, max_bytes uint = 1048576) bool!read|toolong uses io alloc  writer_stdout(cap uint = 8192) Writer uses alloc  Writer.write_str(s str)!write uses io alloc  Writer.flush()!write uses io
std/os  argc() uint uses io  arg_at(i uint) ?str uses io  exit(code int) uses io
std/time  now() Instant uses io  Instant.elapsed() Dur uses io  Dur.as_ms() uint
std/math  min_u(a, b uint) uint  max_u(a, b uint) uint  checked_add_u64(a, b uint) ?uint
std/sync  atomic(v uint) Atomic  Atomic.add(x uint) uint uses sync  pool_new(workers uint) Pool!thread uses alloc io sync  Pool.wait() uses sync
std/par  shared<T>(v T) Shared<T> uses alloc sync  shared_lock<T>(v T) SharedLock<T> uses alloc sync  SharedLock<T>.with_mut<R>(f Fn(*T) R uses alloc) R uses alloc sync  scope() Scope uses alloc  Scope.spawn<F>(task F)!thread uses alloc sync  Scope.wait() uses sync  pool_submit<A>(p *sync.Pool, f fn(A), arg A) bool uses alloc sync
std/net  listen(host str, port uint) TcpListener!net uses net  connect(host str, port uint) TcpStream!net uses net  TcpListener.accept() TcpStream!net uses net  TcpStream.fd int  TcpStream.read_into(buf bytes) uint!net uses io  poller() Poller uses alloc  Poller.wait(timeout_ms int) uint!net uses alloc net io
std/http  serve_listen(host str, port uint) Server!net uses net  Server.accept_conn() Conn!net uses net  Conn.read_req(max_body uint, idle_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, read_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, raw_query bool = false, ready uint = 0) Req!badhttp|eof|limit|net|timeout uses alloc io net  Conn.write_resp(status uint, ct, body str, keep bool, timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS)!net uses alloc io net  Req.path() str  Req.body() str
```

## Make and verify a change

- Preview dependencies with `qq add SOURCE --dry-run --json`. Run `qq pkg-verify --json` offline to check the lockfile, sources and effects. Review dependency E105 before granting `trust`, `mem` or `extern` under `[allow-unsafe]`.
- `qq x NAME -b 512 FILE` caps context at 512 bytes. Use `qq cost --fn NAME --json FILE` to inspect effects and exact generic names.
- Run `qq c --json FILE` and `qq explain CODE`. Preview UTF-8 byte edits with `qq check --fix --dry-run --json FILE` even at exit 1. `--fix --atomic` writes after a clean recheck.
- Use `qq impact NAME --tests FILE` and `qq t --affected NAME FILE` while iterating. Check how many tests ran. For a fresh compile use `--no-cache` on `check` or `test`, or set `QQ_NO_CACHE=1`. Tests always run.
- Run `qq fmt --check FILE`, `qq check --warn-leaks --dead FILE`, `qq test -t interp --strict-borrows FILE` and the project’s target tests. `qq d FILE` compares backends. Inspect `unresolved_obligations` and `assumed` in `qq safety --json FILE` even on success.

Use `qq help COMMAND` for flags, [SPEC.md](../../SPEC.md) for language rules and [STABILITY.md](../../STABILITY.md) for JSON contracts. For the Rust bootstrap use `qqc check --json FILE` and `qqc test -t interp FILE`.
