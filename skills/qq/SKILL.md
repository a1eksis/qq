---
name: qq
description: Write, review, debug and test .qq programs or qq.toml projects with the qq compiler and standard library.
---

# Working in qq

Check `qq --version` and use the project SDK. Start at the requested file or `qq.toml`. Add `test "..."` for changed behavior. For apps over 600 lines, split by task and import siblings with `import parse`.

## Syntax

- Import modules at file scope. `import std/fs` and `use f=fs.open(path)?` open a file and close it at scope exit. Functions start with their name, not `fn`. Write `add(x,y uint) uint: x+y`. Effects follow the result. Use `rc int=0` for signed exit codes.
- `byte`, `half`, `word` and `uint` are unsigned. `int` is signed. `T[N]` is an array, `[]T` a writable slice and `const []T` a read-only slice. `str` is a read-only byte view and can be passed directly to `const []byte` parameters. Byte literals include `'a'`, `'\\'` and `'\n'`.
- Indent one space after `:` or use braces. Write `v=if ok: a else: b` for a value, `if ok { ... }` for a branch and `if true { ... }` for a scope. Unwrap with `x=opt else return 0`. Write `Pt{1,2}` for a record literal or `p Pt=.{1,2}` when the type is known. `while i<n:` and `for x in xs:` loop. For owned closures, write `move || { ... }` or indent after `move ||:`.
- Chain branches with `elif`. Use `pub import parse: decode` to re-export a public name. At statement start, `use name = value` declares an ownership binding.
- Local types follow the name as in `mask byte[4] = [...]`. Constants use `const X:uint = 1`. Declare a zeroed fixed array as `rbuf byte[16384]`. Array literals list elements explicitly.
- Use `opt ?? fallback` for a value on `none`, or `opt ?? return v`, `opt ?? fail tag`, `opt ?? break` or `opt ?? continue` to exit. In braced bodies, including closures and `!tag: { ... }`, nest blocks as `if ok { ... }` or `while ok { ... }`.
- Define an enum with `enum E: a b(uint)` and handle it with `match`. Alternatives in `a|b` need identical bindings. `?T` holds a value or `none`. Test absence with `opt==none` without moving the payload. Unwrap with `if x=opt:`, `opt ?? fallback` or `opt?`.
- Declare errors with `type E=a|b` and return `R!E`. Use `fail tag` to raise, `return f()?` or a final `f()?` to propagate, and `!_: ...` to handle any tag. Keep `?` even when error sets match. E112 marks an unhandled fallible call. `qq check` accepts typed payloads such as `read() uint!bad(uint): fail bad(3)` handled by `read() !bad(n): n`. Use bare tags for build, run and test.
- An f-string such as `f"{x:08x}"` creates a `Buf` and needs `uses alloc` where effects are declared. A returned slice borrows from its input root. Use `qq ownership NAME --json FILE` and inspect `return_from`.

## Ownership and effects

- `s str=buf` borrows a `Buf`. `s=buf` moves it. Finish using a view before changing its owner. A method can borrow the whole record until its last view use.
- For E123 through a `*T` parameter, close or drop the old value before replacing it, or mutate in place. Use `Buf.take()` or `Vec.take()` to transfer storage. To return owning fields from local records, write `return (row.name.take(), row.items.take())`. Through a pointer, clear before reusing with `.clear()` and `.push()`. Read vectors with `.as_const_slice()`.
- E130 and E132 describe borrow conflicts. Run `qq ownership NAME --full --json FILE` for their binding details.
- Public callers declare effects such as `uses io alloc`. Raw pointer arithmetic and loads need `mem` or `trust`. `trust` masks only `mem`.
- Values crossing threads must be `Send`. Values in `par.shared` also need `Sync` (E134). Share a `Chan<T>` with `par.shared(sync.chan<T>(cap))`. Clone the handle per worker and use `.as_ref()` for channel operations. Use `par.shared_lock(v)` for `with_mut` or a named `.lock()` guard. Finish using `.as_mut()` before calling `.close()` on the guard.
- Move owning locals into a worker's job record with `group.go(run_job, .{title=title body=body})?`. The worker takes the record by value. `use group=par.scope()` joins workers on scope exit.
- For URL percent escapes, use `std/url` and `url.decode(s)?`. A literal `+` stays `+`. `json.obj_iter` yields raw key text. Keep an `fs.DirList` alive while using its names.

## Find standard library APIs

- `qq doc --compact std/MOD` prints compact signatures and effects, for example `qq doc --compact std/json std/bytes`. `qq guide std json` shows common patterns. `qq std json` gives full module notes. `qq doc std/json.Parser.parse_str` shows one declaration. Search with `qq find "read line"`.
- Use `qq explain E123` for a diagnostic rule. See [ai.txt](../../ai.txt) for more syntax and standard library notes.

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
std/par  shared<T>(v T) Shared<T> uses alloc sync  shared_lock<T>(v T) SharedLock<T> uses alloc sync  SharedLock<T>.with_mut<R>(f Fn(*T) R uses alloc) R uses alloc sync  scope() Scope uses alloc  Scope.go<A>(f fn(A), arg A)!thread uses alloc sync  Scope.spawn<F>(task F)!thread uses alloc sync  Scope.wait() uses sync  pool_submit<A>(p const *sync.Pool, f fn(A), arg A) bool uses alloc sync
std/net  listen(host str, port uint) TcpListener!net uses net  connect(host str, port uint) TcpStream!net uses net  TcpListener.accept() TcpStream!net uses net  TcpStream.fd int  TcpStream.read_into(buf bytes) uint!net uses io  poller() Poller uses alloc  Poller.wait(timeout_ms int) uint!net uses alloc net io
std/http  serve_listen(host str, port uint) Server!net uses net  Server.accept_conn() Conn!net uses net  Conn.read_req(max_body uint, idle_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, read_timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS, raw_query bool = false, ready uint = 0) Req!badhttp|eof|limit|net|timeout uses alloc io net  Conn.write_resp(status uint, ct, body str, keep bool, timeout_ms int = net.DEFAULT_IO_TIMEOUT_MS)!net uses alloc io net  Req.path() str  Req.body() str
```

## Curated examples

The small examples show declarations, JSON parsing, loops, enums, matches, scoped callbacks and owned closures.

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

## Verify a change

- Run `qq check --warn-leaks --dead FILE`, `qq test -t interp --strict-borrows FILE` and `qq d FILE`. Use `qq test specs -k NAME` to run matching tests under `specs` and its subdirectories.
- In a test for one expected tag, write `_=parse("bad") catch { invalid: return }?` and then `assert(false)`. The trailing `?` fails the test on other tags.
- Use `qq fmt --check FILE` to validate formatting and `qq fmt -w FILE` to rewrite it. Add `--no-cache` for a fresh compile. Inspect `qq safety --json FILE` for unresolved obligations.
- For packages, run `qq add SOURCE --dry-run --json`, grant only needed effects under `[allow-unsafe]` and verify with `qq pkg-verify --json`.

Read [SPEC.md](../../SPEC.md) for language rules and [STABILITY.md](../../STABILITY.md) for module contracts.
