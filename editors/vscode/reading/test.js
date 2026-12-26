const assert = require('node:assert/strict')

// Keep the same two-name syntax distinct for indexed sequences and pair iterators.
module.exports = function checkIterationAndTrust(read, style) {
  require('./tagged.test')(read, style)
  function project(source) {
    const view = read(source + '\n', style)
    assert.ok(!view.paused && !view.mixed, view.text)
    return view.text
  }
  const loop = (text, py, js, go) => {
    const header = ['', 'for ' + py + ':', 'for (const ' + js + ')', 'for ' + go + ' {'][style]
    assert.ok(text.includes(header), text)
  }
  const demo = project(`import std/owned_map as keys
_sum(xs const []uint) uint: xs[0]
test "reuse the key":
 m=keys.new<uint>()
 key=Buf{}
 key.push("qq")
 xs Vec<uint>=[1,2,3]
 m.set(key,_sum(xs))
 key.clear()
 assert(m.get("qq")?==1)
 for i,x in xs: assert(i+1==x)
 for k,v in m: assert(*v==1)
 for pair in m: assert(pair.0=="qq")
 it=m.iter()
 for k,v in it: assert(k=="qq")`)
  assert.match(demo, /m\.set\(key, _sum\(xs\)\)/)
  assert.match(demo, /require_value\(m\.get\("qq"\)\)/)
  if (style === 3) assert.match(demo, /Vec\[uint\]\{1, 2, 3\}/)
  loop(demo, 'i, x in enumerate(xs)', '[i, x] of xs.entries()', 'i, x := range xs')
  loop(demo, 'k, v in m.items()', '[k, v] of m.entries()', 'k, v := range m')
  loop(demo, 'pair in m.items()', 'pair of m.entries()', 'pair := range m.iter()')
  loop(demo, 'k, v in it', '[k, v] of it', 'k, v := range it')
  const typed = project('import std/owned_map: OwnedStrMap\n_scan(m OwnedStrMap<uint>):\n for k,v in m: _=*v')
  loop(typed, 'k, v in m.items()', '[k, v] of m.entries()', 'k, v := range m')
  const local = project(`struct It: pos uint
It.next() ?(str,uint): none
struct OwnedStrMap<T>: pos uint
OwnedStrMap<T>.iter() It: It{}
_scan(m OwnedStrMap<uint>):
 for k,v in m: _=k`)
  loop(local, 'k, v in m', '[k, v] of m', 'k, v := range m')
  const files = project('import std/fs\n_scan() void!io uses io alloc:\n entries=fs.walk_dir(".")?\n for name,kind in entries: _=name')
  loop(files, 'name, kind in entries', '[name, kind] of entries', 'name, kind := range entries')
  const refs = project('import std/iter as it\n_scan(xs const []uint):\n for x in it.refs(xs): _=*x')
  loop(refs, 'x in it.refs(xs)', 'x of it.refs(xs)', 'x := range it.refs(xs)')

  const maps = project(`import std/map
import std/owned_map
test "map references yield pairs":
 m=map.str_new_fast()
 m.set("a",1)
 c=m.clone()
 for k,v in c: assert(v==1)
 for kv in &m: assert(kv.0=="a")
 n=owned_map.new<uint>()
 n.set("x",1)
 for a,b in &n: assert(*b==1)`)
  loop(maps, 'k, v in c.items()', '[k, v] of c.entries()', 'k, v := range c')
  loop(maps, 'kv in m.items()', 'kv of m.entries()', 'kv := range m.iter()')
  loop(maps, 'a, b in n.items()', '[a, b] of n.entries()', 'a, b := range n')

  const contextual = project(`_vec() Vec<uint> uses alloc: [1,2]
_first(xs Vec<uint>) uint uses alloc: xs[0]
_values() Vec<uint>!empty: fail empty
struct Pair: fixed uint[2], xs Vec<uint>
test "array and vector":
 xs Vec<uint>=[]
 xs=[3]
 a=[4,5]
 pair=Pair{xs=[7] fixed=[1,2]}
 opt ?Vec<uint> = [8]
 r=_values() !empty: []
 t Vec<uint>=if r.len==0: [9] else: [10]
 assert(pair.xs[0]==7&&opt!=none&&t[0]==9)
 assert(_first([6])==6&&xs[0]==3&&a[0]==4)`)
  if (style === 3) {
    assert.match(contextual, /return Vec\[uint\]\{1, 2\}/)
    assert.match(contextual, /xs = Vec\[uint\]\{3\}/)
    assert.match(contextual, /_first\(Vec\[uint\]\{6\}\)/)
    assert.match(contextual, /a := \[\.\.\.\]uint\{4, 5\}/)
    assert.match(contextual, /Pair\{xs: Vec\[uint\]\{7\}, fixed: \[2\]uint\{1, 2\}\}/)
    assert.match(contextual, /opt Optional\[Vec\[uint\]\] = Vec\[uint\]\{8\}/)
    assert.match(contextual, /r = Vec\[uint\]\{\}/)
    assert.match(contextual, /t = Vec\[uint\]\{9\}\s+\} else \{\s+t = Vec\[uint\]\{10\}/)
  }
  const scope = project(`import view_expr.*
struct Local: seen uint
_update(use v *View,n uint) uint:
 seen=n
 seen
_select(use outer *Local,inner *View,flag bool) uint:
 if flag:
  with inner
  seen=1
  return seen
 seen`)
  assert.match(scope, /Fields of v are in scope\n\s+seen = n/)
  assert.match(scope, /Fields of inner and outer are in scope\n\s+seen = 1\n\s+return seen/)
  assert.match(scope, /return outer\.seen/)
  const callScope = read('_get() uint:\n with current()\n seen\n', style)
  assert.ok(callScope.mixed && callScope.text.includes('current()'))

  const picked = project(`import std/str.*
_pick(i *uint) bool { *i=1; true }
_write(slot uint, rhs uint):
 data uint[2]
 i=0
 data[i]=if _pick(&i): slot else: rhs`)
  assert.match(picked, [/slot1 = qq\.ref\(data\[i\]\)[\s\S]*slot1\[0\] = slot if _pick\(/, /data\[i\] = _pick\([\s\S]*\? slot : rhs/, /if slot1 := &data\[i\]; _pick\(&i\)[\s\S]*\*slot1 = slot/][style - 1])

  const mixed = project(`_mix(a uint) uint:
 a,b=(a+1,a)
 a+b`)
  assert.match(mixed, [/a, b = \(a \+ 1, a\)/, /let b\s+;\[a, b\] = \[a \+ 1, a\]/, /a, b := a \+ 1, a/][style - 1])

  require('./callback.test')(read, style)
  const lazyArm = project('f(a,b bool) uint:\n n=0\n if a && (if b: true else { mark(7); n=4; n>3 }): n++\n n')
  assert.match(lazyArm, style === 1 ? /a and \(True if b else \(mark\(7\), \(n := 4\), n > 3\)\[-1\]/ : style === 2 ? /a && \(b \? true : \(mark\(7\), n = 4, n > 3\)/ : /a && func\(\) bool \{ if b \{ return true \}; mark\(7\); n = 4; return n > 3/)
  const nestedArm = project('f(n uint,b bool) uint: one(match n { 0: if b: x() else: y(), _: z() })')
  assert.match(nestedArm, style === 1 ? /\(x\(\) if b else y\(\)\) if n == 0 else z\(\)/ : style === 2 ? /n === 0 \? \(b \? x\(\) : y\(\)\) : z\(\)/ : /if n == 0 \{\s+return func\(\) auto \{ if b \{ return x\(\) \}; return y\(\) \}\(\)/)
  assert.ok(read('f(a,b bool) uint:\n if a && (if b: true else { n=4; n>3 }): return 1\n 0\n', style).mixed)
  if (style === 1) assert.ok(read('f(a ?bool,b bool) uint:\n n=0\n _=a ?? (if b: true else { n=4; n>3 })\n n\n', style).mixed)

  const modeSource = `import std/decimal
enum Local: HalfEven Other
_mode(x decimal.Round) decimal.Round: x
_round(d decimal.Decimal) ?decimal.Decimal:
 _=_mode(.HalfEven)
 d.rescale(2,.HalfEven)
`
  const mode = read(modeSource, style)
  assert.ok(!mode.paused && !mode.mixed, mode.text)
  assert.match(mode.text, /_mode\(decimal\.Round\.HalfEven\)/)
  assert.match(mode.text, /d\.rescale\(2, variant\.HalfEven\)/)
  assert.ok(mode.sites.some(s => s.symbol && s.start === modeSource.lastIndexOf('HalfEven') && s.at === mode.text.lastIndexOf('HalfEven')))
  for (const names of [': Round', '.*']) {
    const direct = project(`import std/decimal${names}\n_mode(n Round) Round: n\n_choose() Round: _mode(.HalfEven)`)
    assert.match(direct, /_mode\(Round\.HalfEven\)/)
  }
  const shadowed = project(`enum Main: A B
enum Side: A C
struct Inner: choose fn(Main)uint, variant byte
choose(x Side) uint: 2
_show(other *Inner) uint:
 with other
 variant=1
 choose(.A)`)
  assert.match(shadowed, /choose\(variant1\.A\)/)
  assert.doesNotMatch(shadowed, /choose\(Side[._]A\)/)

  const arms = project(`_try() !bad|late: fail bad
_value() uint!bad: fail bad
_pair() (uint,uint)!bad: fail bad
struct State: code str
State.recover() str:
 _=_try() !_ as code { assert(code=="bad") }
 _value() !bad {}
 _=_pair() !bad {}
 code`)
  assert.match(arms, [/except Exception as code:\s+code = code\.__class__\.__name__/, /catch \(err\) \{\s+let code = err\.tag/, /if err := _try\(\); err != nil \{\s+code := err\.Error\(\)/][style - 1])
  assert.match(arms, /assert[ (]code ===? "bad"/)
  assert.match(arms, style === 2 ? /return this\.code/ : /return self\.code/)
  if (style === 3) {
    assert.match(arms, /if _, err := _value\(\);/)
    assert.match(arms, /if _, _, err := _pair\(\);/)
  }

  const pair = `_pair() (uint,uint)!bad|late: fail bad
_total() uint!late:
 seen=false
 a,b=_pair() !bad { seen=true; (1,2) } !late: (3,4)
 a+b`
  const handled = project(pair)
  assert.match(handled, [/except bad:\s+seen = True\s+a, b = \(1, 2\)\s+except late:/, /err\.tag === "bad"[\s\S]*?;\[a, b\] = \[1, 2\][\s\S]*?err\.tag === "late"/, /err\.Error\(\) == "bad"[\s\S]*?a, b = 1, 2[\s\S]*?err\.Error\(\) == "late"/][style - 1])
  const partialPair = read(pair.replace(' !late: (3,4)', '') + '\n', style)
  assert.ok(partialPair.mixed && !partialPair.paused, partialPair.text)

  require('./optional.test.js')(read, style)

  const trusted = project(`_value() ?uint: 1
_inc(n uint) uint: n+1
test "require a value inside trust":
 x=trust { _value()? }
 y=trust:
  n=_value()?
  _inc(n)
 assert(x==1&&y==2)`)
  assert.equal((trusted.match(/require_value\(_value\(\)\)/g) || []).length, 2, trusted)

  if (style === 3) assert.match(trusted, /func\(\) uint \{[\s\S]*return _inc\(n\)/)

  const trustBranch = project('_branch(flag bool):\n value=trust:\n  if flag: 1\n  else: 2\n value\n_match(x uint):\n value=trust:\n  match x:\n   1 => 5\n   _ => 6\n value')
  if (style === 1) assert.match(trustBranch, /def _branch\(flag: bool\):\s+def _qq_trust_\d+_\d+\(\):\s+if flag:\s+return 1/)
  else if (style === 2) assert.match(trustBranch, /function _branch\(flag: boolean\) \{\s+const value = trust\(/)
  else {
    assert.match(trustBranch, /func _branch\(flag bool\) uint \{\s+value := trust\(func\(\) uint \{\s+if flag \{\s+return 1/)
    assert.match(trustBranch, /func _match\(x uint\) uint \{\s+value := trust\(func\(\) uint \{\s+switch x \{\s+case 1:/)
  }

  const fields = project(`import std/html
import std/json
const N=2
type Full=bad|missing
type Part=Full-missing
_name(s str) str: s
test "borrow a slice and skip a call":
 xs Vec<uint>=[1,2,3]
 nums=xs as const []uint
 ys uint[N+1]=[1,2,3]
 assert(nums.len==ys.len)
 s="qq"
 assert((s in "qq",_name("z")))
 qq_unused1=true
 assert(json.obj_each("{}",|_,_| qq_unused1))
 tag=html.Tag{name=s "data"}
 assert(tag.raw=="data")`)
  assert.match(fields, /qq_slot1(?:=|: )"data"/)
  if (style !== 3) assert.match(fields, /_, qq_unused1_/)
  if (style === 2) {
    assert.match(fields, /xs as readonly number\[\]/)
    assert.match(fields, /FixedArray<number, number \/\* N \+ 1 \*\/>/)
    assert.match(fields, /Exclude<Full, missing>/)
  }
  assert.match(fields, [/lambda: _name/, /\(\) => _name/, /func\(\) auto \{ return _name/][style - 1])
  const range = project('import std/html.*\n_f(n uint) uint:\n match n:\n  1..4: 2\n  _: 0')
  assert.match(range, /qq_match\d+ >= 1/)

  const choices = project(`const A=1
const B=2
const NAME="qq"
_next(calls *uint) uint:
 *calls+=1
 *calls
_pick(calls *uint) uint:
 match _next(calls):
  A | B | 3: 5
  _: 10
_name(s str) bool: match s { NAME | "other": true, _: false }
enum Size: Small Medium Large
enum Scale: Small Medium Large
struct Item: size Size
_size(i Item) bool: match i.size { .Small | .Medium: true, _: false }
_score(i Item) uint: 2+(match i.size { .Small | .Medium: 3, .Large: 4 })
_ok(s str) bool: (match s=="x" { false: 2, true: 0 })==0`)
  if (style === 1) {
    assert.equal((choices.match(/_next\(calls\)/g) || []).length, 1)
    assert.match(choices, /case (qq_match\d+) if \1 in \(A, B, 3\):/)
    assert.match(choices, /case _ if s in \(NAME, "other"\):/)
  }
  assert.match(choices, [/case Size\.Small \| Size\.Medium:/, /case Size\.Small:\s+case Size\.Medium:/, /case Size_Small, Size_Medium:/][style - 1])

  assert.match(choices, [/i\.size == Size\.Small or i\.size == Size\.Medium/, /i\.size === Size\.Small \|\| i\.size === Size\.Medium/, /i\.size == Size_Small \|\| i\.size == Size_Medium/][style - 1])
  assert.match(choices, [/0 if s == "x" else 2/, /s === "x" \? 0 : 2/, /choose\(s == "x", 0, 2\)/][style - 1])
  const partial = read('enum Size: Small Medium Large\n_score(s Size) uint: 2+(match s { .Small: 3, .Large: 4 })\n', style)
  assert.ok(partial.mixed, partial.text)

  const callbacks = project(`_step(p *uint,f Fn(uint) uint) *uint:
 *p=f(*p)
 p
_index(n uint,f Fn(uint) uint) ?uint: f(n)
_read(p const *uint) uint: *p

test "two callbacks in a sum":
 task=4
 qq_task1=[13,19]
 n uint=trust { *_step(&task,|x| {
  y=x+1
  y*2
 })+_read(&qq_task1[_index(2,|x| {
  y=x+1
  y-2
 })?]) }
 assert(n==29)`)
  if (style === 1) {
    assert.match(callbacks, /def task1\(x\):[\s\S]+return y \* 2/)
    assert.match(callbacks, /def qq_task1_\(x\):[\s\S]+return y - 2/)
    assert.match(callbacks, /trust\(deref\(_step\(ref\(task\), task1\)\) \+ _read\(/)
    assert.match(callbacks, /ref\(qq_task1\[require_value\(_index\(2, qq_task1_\)\)\]\)/)
  }

  const moved = read(`_step(n int) int: n+1
_use(n int) int:
 value=trust:
  local=_step(n)
  -local
 value
`, style)
  assert.ok(!moved.paused && !moved.mixed, moved.text)
  assert.match(moved.text, /return -local/)
  assert.ok(moved.sites.every((s,i,a) => !i || a[i-1].at + a[i-1].value.length <= s.at))
  for (const name of ['local', '_step', 'value']) {
    assert.equal(moved.sites.filter(s => s.symbol && s.value === name).length, 2, moved.text)
  }

  const writes = `import std/vec as lists
_add(x uint) uint: x+1
_run(buf Buf,input uint) uses alloc:
 buf.push("π🌲")
 pending=lists.with_cap<uint>(2)
 pending.push(_add(input))
 starts Vec<uint>=[]
 starts.push(pending.len)
`
  const output = read(writes, style)
  assert.ok(!output.paused && !output.mixed, output.text)
  const call = ['pending.append(_add(input))', 'pending.push(_add(input))', 'pending = append(pending, _add(input))'][style - 1]
  const offset = output.text.indexOf(call)
  assert.ok(offset >= 0, output.text)
  assert.equal(output.lines[output.text.slice(0, offset).split('\n').length - 1], 6)
  assert.match(output.text, /buf\.push\(/)
  assert.match(output.text, [/starts\.append\(len\(pending\)\)/, /starts\.push\(pending\.length\)/, /starts = append\(starts, len\(pending\)\)/][style - 1])
  for (const name of ['pending', '_add', 'input']) {
    const links = output.sites.filter(s => s.symbol && s.start === writes.indexOf(name, writes.indexOf('pending.push')))
    assert.deepEqual(links.map(s => s.at), [offset + call.indexOf(name)])
  }
  const custom = project(`import local/collections as vec
import other/containers: Vec
_f(items Vec<uint>,dst vec.Vec<uint>):
 other=vec.new<uint>()
 items.push(1)
 dst.push(2)
 other.push(3)`)
  assert.equal(custom.match(/\.push\(/g)?.length, 3, custom)
  const implicit = project(`_f(items vec.Vec<uint>):
 dst=vec.new<uint>()
 dst.push(1)
 items.push(2)
 dst.sort_by(|a,b| if *a<*b: -1 elif *a>*b: 1 else: 0)`)
  assert.equal(implicit.match(/\.push\(/g)?.length, 2, implicit)
  if (style === 3) {
    assert.match(implicit, /dst\.sort_by\(func\(a .*\*uint, b .*\*uint\) int/)
    assert.match(project('_f(v Vec<uint>,append uint): v.push(append)'), /v\.push\(append\)/)
  }
}
