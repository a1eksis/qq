const assert = require('node:assert/strict')
const { setTimeout: delay } = require('node:timers/promises')

exports.checkReader = async function (bytes) {
  const { makeReader } = require('./reading/reader')
  const read = await makeReader(bytes)
  const preview = await makeReader(bytes, { linesOnly: true })
  const nativeInstance = WebAssembly.Instance
  try {
    WebAssembly.Instance = class {
      constructor() {
        return {exports:{memory:new WebAssembly.Memory({initial:1}),qq_alloc:()=>0,main:()=>0}}
      }
    }
    const missingFree = await makeReader(bytes)
    assert.equal(missingFree('main()', 1).text, 'Reading paused. Finish the qq expression to resume.')
  } finally {
    WebAssembly.Instance = nativeInstance
  }
  for (const style of [1, 2, 3]) {
    const project = source => {
      const view = read(source + '\n', style)
      assert.ok(!view.paused && !view.mixed, view.text)
      return view.text
    }
    const source = 'struct Triple: x,y,z uint\n_submit(t Triple,job fn() uint) uint: t.x+job()\ndemo() uint:\n _submit(Triple{x=1 y=2 z=3},move || {\n  4\n })\n'
    const ranges = project(`const TWENTY uint = 20
_classify(x int) uint:
 match x:
  -10..=-1 => 1
  0..10 => 2
  TWENTY | 25..=30 => 3
  100..=99 => 4
  _ => 5
_next(calls *uint) int { *calls += 1; 4 }
_next_signed(calls *uint) int { *calls += 1; -4 }
_select(calls *uint) uint:
 match _next(calls) { 0..=10 => 1, _ => 2 }
_select_signed(calls *uint) uint:
 match _next_signed(calls) { -10..=-1 => 1, _ => 2 }
`)
    assert.match(ranges, style === 1 ? /qq_match\d+ >= -10 and qq_match\d+ <= -1/ : /qq_match\d+ >= -10 && qq_match\d+ <= -1/)
    assert.match(ranges, style === 1 ? /qq_match\d+ >= 0 and qq_match\d+ <= 9/ : /qq_match\d+ >= 0 && qq_match\d+ <= 9/)
    assert.match(ranges, style === 1 ? /qq_match\d+ == TWENTY or qq_match\d+ >= 25 and qq_match\d+ <= 30/ : style === 2 ? /qq_match\d+ === TWENTY \|\| qq_match\d+ >= 25 && qq_match\d+ <= 30/ : /qq_match\d+ == TWENTY \|\| qq_match\d+ >= 25 && qq_match\d+ <= 30/)
    assert.match(ranges, style === 1 ? /elif False:/ : style === 2 ? /else if \(false\)/ : /else if false/)
    assert.match(ranges, style === 1 ? /elif False:\s+return 4\s+else:\s+return 5/ : style === 2 ? /else if \(false\) \{\s+return 4\s+\} else \{\s+return 5/ : /else if false \{\s+return 4\s+\} else \{\s+return 5/)
    const chained = project('between(a,b,c uint) bool: a<b<c')
    assert.match(chained, style === 1 ? /return a < b < c/ : /return a < b && b < c/)
    const enumContext = project(`enum Shade: Dark Light
enum Weight: Light Heavy
struct Ink: shade Shade, weight Weight
_light() Shade: .Light
_choose(flag bool) Shade: if flag: .Light else: .Dark
_weight() Weight: .Light
_ink() Ink: Ink{shade=.Light weight=.Heavy}
_count(values Vec<Shade>) uint:
 shades=values.take()
 count=0
 for shade in shades:
  if shade==.Light: count++
 count`)
    assert.match(enumContext, style === 3 ? /return Shade_Light/ : /return Shade\.Light/)
    assert.match(enumContext, style === 1 ? /return Shade\.Light if flag else Shade\.Dark/ : style === 2 ? /return flag \? Shade\.Light : Shade\.Dark/ : /if flag \{\s+return Shade_Light\s+\} else \{\s+return Shade_Dark/)
    assert.match(enumContext, style === 3 ? /return Weight_Light/ : /return Weight\.Light/)
    assert.match(enumContext, style === 1 ? /Ink\(shade=Shade\.Light, weight=Weight\.Heavy\)/ : style === 3 ? /shade: Shade_Light, weight: Weight_Heavy/ : /shade: Shade\.Light, weight: Weight\.Heavy/)
    assert.match(enumContext, style === 1 ? /for shade in shades:[\s\S]*Shade\.Light/ : style === 2 ? /for \(const shade of shades\)[\s\S]*Shade\.Light/ : /for _, shade := range shades[\s\S]*Shade_Light/)
    const effectfulChain = read(`_bump(x *uint) uint:\n *x += 1\n *x\n_chain(x *uint) bool:\n 0 < _bump(x) <= 3\n`, style)
    if (style === 1) assert.match(effectfulChain.text, /0 < _bump\(x\) <= 3/)
    else {
      assert.doesNotMatch(effectfulChain.text, /qq \| /)
      assert.match(effectfulChain.text, /qq_chain\d* := _bump\(x\)|const qq_chain\d* = _bump\(x\)/)
      assert.match(effectfulChain.text, /<= 3/)
      if (style === 2) assert.match(effectfulChain.text, /return \(\(\) => \{[\s\S]*?if \(!\([\s\S]*?\)\) \{[\s\S]*?\}\s+return [\s\S]*?\}\)\(\)/)
    }
    const finalOperandChain = read(`_bump(x *uint) uint:\n *x += 1\n *x\n_chain(x *uint) bool:\n 0 < *x < _bump(x)\n`, style)
    if (style === 1) assert.match(finalOperandChain.text, /0 < deref\(x\) < _bump\(x\)/)
    else if (style === 2) {
      assert.doesNotMatch(finalOperandChain.text, /qq \| /)
      assert.match(finalOperandChain.text, /0 < deref\(x\) && deref\(x\) < _bump\(x\)/)
    } else {
      assert.doesNotMatch(finalOperandChain.text, /qq \| /)
      assert.match(finalOperandChain.text, /qq_chain\d* := \*x/)
      assert.match(finalOperandChain.text, /qq_chain\d* < _bump\(x\)/)
    }
    const firstOperandChain = read(`_bump(x *uint) uint:\n *x += 1\n *x\n_chain(x *uint) bool:\n _bump(x) <= *x < 3\n`, style)
    assert.doesNotMatch(firstOperandChain.text, /qq \| /)
    if (style === 3) {
      assert.match(firstOperandChain.text, /qq_chain\d* := _bump\(x\)/)
      assert.match(firstOperandChain.text, /qq_chain\d* := \*x/)
    }
    const chainCollision = read(`_bump(x *uint) uint:\n *x += 1\n *x\n_chain(x *uint, qq_chain uint) bool:\n qq_chain < _bump(x) < 3\n`, style)
    assert.doesNotMatch(chainCollision.text, /qq \| /)
    if (style === 3) {
      assert.match(chainCollision.text, /qq_chain_ := qq_chain/)
      assert.match(chainCollision.text, /qq_chain\d+ := _bump\(x\)/)
    }
    const fallibleChain = read(`_next() uint!read: 1\n_chain() bool!read:\n 0 < _next()? < 3\n`, style)
    if (style === 3) {
      assert.match(fallibleChain.text, /qq \| /)
      assert.doesNotMatch(fallibleChain.text, /propagate\(_next\(\)\)/)
    } else assert.doesNotMatch(fallibleChain.text, /qq \| /)
    const tupleIf = project(`_pair(flag uint) (uint,uint):
 a,b=if flag==0:
  seen=flag+1
  (seen,2)
 elif flag==1:
  (3,4)
 else:
  (5,6)
 a+b`)
    assert.match(tupleIf, style === 1 ? /seen = flag \+ 1\s+a, b = \(seen, 2\)\s+elif flag == 1:/ : style === 2 ? /const seen = flag \+ 1\s+;\[a, b\] = \[seen, 2\]\s+\} else if \(flag === 1\)/ : /var a uint\s+var b uint\s+if flag == 0 \{\s+seen := flag \+ 1\s+a, b = seen, 2\s+\} else if flag == 1/)
    const duplicateTuple = read(`_pair(flag bool) (uint,uint):
 a,a=if flag: (1,2) else: (3,4)
 (a,a)`, style)
    if (style === 2) assert.match(duplicateTuple.text, /qq \| /)
    else assert.doesNotMatch(duplicateTuple.text, /qq \| /)
    if (style === 3) assert.match(duplicateTuple.text, /var a uint\s+if flag \{\s+a, a = 1, 2/)
    const expressionCatch = project(`_refill() uint!read: 1
_check(out *str.Buf,start uint) bool!read:
 (_refill() !read { out.truncate(start); fail read }) > 0`)
    assert.doesNotMatch(expressionCatch, /qq \| /)
    assert.match(expressionCatch, /out\.truncate\(start\)/)
    assert.match(expressionCatch, style === 1 ? /raise read/ : style === 2 ? /throw \{ tag: "read" \}/ : /return false, errors\.New\("read"\)/)
    if (style === 3) {
      assert.match(expressionCatch, /import "errors"/)
      assert.match(expressionCatch, /if err != nil && \(err\.Error\(\) == "read"\)/)
      assert.doesNotMatch(expressionCatch, /return false, read/)
    }
    const expressionCatchForms = project(`_refill() uint!read: 1
_assign_catch(out *str.Buf,start uint) bool!read:
 value = (_refill() !read { out.truncate(start); fail read }) > 0
 value
_return_catch(out *str.Buf,start uint) bool!read:
 return (_refill() !read { out.truncate(start); fail read }) > 0`)
    assert.doesNotMatch(expressionCatchForms, /qq \| /)
    assert.equal((expressionCatchForms.match(/out\.truncate\(start\)/g) || []).length, 2)
    if (style === 3) {
      assert.match(expressionCatchForms, /func _assign_catch[\s\S]*value := result\d+ > 0/)
      assert.match(expressionCatchForms, /func _return_catch[\s\S]*return result\d+ > 0, nil/)
    }
    const trustedTry = project(`_refill() uint!read: 1
_read_open() bool!read:
 n=trust { _refill()? }
 n>0`)
    assert.doesNotMatch(trustedTry, /qq \| |if  != nil/)
    if (style === 3) assert.match(trustedTry, /n, err := _refill\(\)\s+if err != nil \{\s+return false, err/s)
    const tupleTrust = read(`_pair() (uint,uint)!read: (1,2)
_use() (uint,uint)!read:
 value=trust { _pair()? }
 value
`, style)
    if (style === 3) assert.match(tupleTrust.text, /qq \| /)
    const inlineClosure = project(`struct Input: ptr const *byte, len word
Input.as_str() str: trust { ptr[..len as uint] as str }
extern "web_on_text" _web_on_text(id word, cb fn(str), invoke fn(fn(str), const *byte, word)) uses io
on_text<R>(id word, cb fn(str) R) uses io:
 invoke = |f fn(str), p const *byte, n word| {
  input = Input{p, n}
  f(input.as_str())
 }
 trust { _web_on_text(id, cb, invoke) }`)
    assert.doesNotMatch(inlineClosure, /qq \| /)
    assert.match(inlineClosure, /input = Input|const input = new Input|input := Input/)
    assert.match(inlineClosure, /f\(input\.as_str\(\)\)/)
    if (style === 3) {
      assert.match(inlineClosure, /func\(qq_callback func\(str\) R\) func\(str\) \{ return func\(qq_callback_arg0 str\) \{ qq_callback\(qq_callback_arg0\) \} \}\(cb\)/)
      assert.doesNotMatch(inlineClosure, / auto/)
    }
    const voidCallback = project(`extern "web" _web(invoke fn(fn(uint),uint)) uses io
on_text() uses io:
 invoke=|f fn(uint),x uint| {f(x)}
 trust { _web(invoke) }`)
    if (style === 3) {
      assert.match(voidCallback, /invoke := func\(f func\(uint\), x uint\) \{\s+f\(x\)/)
      assert.doesNotMatch(voidCallback, /auto/)
    }
    const sortBy = project(`import std/vec
_sort(v vec.Vec<uint>) uses alloc:
 v.sort_by(|a,b| if *a < *b: -1 elif *a > *b: 1 else: 0)`)
    assert.match(sortBy, style === 1 ? /v\.sort_by\(\s*lambda a,\s*b:/ : style === 2 ? /v\.sort_by\(\(a, b\) =>/ : /v\.sort_by\(func\(a \/\* readonly \*\/ \*uint, b \/\* readonly \*\/ \*uint\) int/)
    const localSortBy = project(`import std/vec
_sort() uses alloc:
 values=vec.new<uint>()
 values.sort_by(|a,b| if *a < *b: -1 elif *a > *b: 1 else: 0)`)
    assert.doesNotMatch(localSortBy, /qq \| /)
    if (style === 3) assert.match(localSortBy, /values\.sort_by\(func\(a \/\* readonly \*\/ \*uint, b \/\* readonly \*\/ \*uint\) int/)
    const fieldSortBy = project(`import std/vec
import std/str
struct Pair: name str
struct Box: pairs vec.Vec<Pair>
Box.sort() uses alloc:
 pairs.sort_by(|a,b| str.cmp(a.name,b.name))`)
    assert.doesNotMatch(fieldSortBy, /qq \| /)
    if (style === 3) assert.match(fieldSortBy, /self\.pairs\.sort_by\(func\(a \/\* readonly \*\/ \*Pair, b \/\* readonly \*\/ \*Pair\) int/)
    const tupleCallback = project(`extern "web" _web(invoke fn(fn(uint) (uint,uint),uint) (uint,uint)) uses io
on_text() uses io:
 invoke=|f fn(uint) (uint,uint),x uint| {f(x)}
 trust { _web(invoke) }`)
    if (style === 3) assert.match(tupleCallback, /invoke := func\(f func\(uint\) \(uint, uint\), x uint\) \(uint, uint\) \{\s+return f\(x\)/)
    const localCallback = project(`_apply(f fn(uint) uint,x uint) uint: f(x)
_run() uint:
 invoke = |f fn(uint) uint, x uint| { f(x) }
 invoke(|n uint| { n+1 }, 2)`)
    assert.doesNotMatch(localCallback, /qq \| /)
    if (style === 3) {
      assert.match(localCallback, /invoke\(func\(n uint\) uint \{\s+return n \+ 1/)
      assert.doesNotMatch(localCallback, /auto/)
    }
    const localClosureResult = project(`_make() uint: 7
_local():
 f = || { _make() }
 f()
_local2():
 _f = || { 3 }
 _f()
test "local closure result": assert(_local()==7&&_local2()==3)
`)
    if (style === 1) assert.match(localClosureResult, /def _local\(\):\s+f = lambda: _make\(\)\s+return f\(\)/)
    else if (style === 2) assert.match(localClosureResult, /function _local\(\) \{\s+const f = \(\) => _make\(\)\s+return f\(\)/)
    else {
      assert.match(localClosureResult, /func _local\(\) uint \{\s+f := func\(\) uint \{\s+return _make\(\)\s+\}\s+return f\(\)/)
      assert.match(localClosureResult, /func _local2\(\) uint \{\s+_f := func\(\) uint \{ return 3 \}\s+return _f\(\)/)
    }
    assert.match(ranges, style === 1 ? /qq_match\d+ = _next\(calls\)/ : style === 2 ? /const qq_match\d+ = _next\(calls\)/ : /qq_match\d+ := _next\(calls\)/)
    assert.equal((ranges.match(/_next\(/g) || []).length, 2)
    assert.match(ranges, style === 1 ? /qq_match\d+ = _next_signed\(calls\)\n[ \t]+if qq_match\d+ >= -10 and qq_match\d+ <= -1/ : style === 2 ? /const qq_match\d+ = _next_signed\(calls\)\n[ \t]+if \(qq_match\d+ >= -10 && qq_match\d+ <= -1\)/ : /qq_match\d+ := _next_signed\(calls\)\n[ \t]+if qq_match\d+ >= -10 && qq_match\d+ <= -1/)
    const matchExpression = project(`_range_value(n int) bool:
 assert(match n { -3..=-1 => true, 0..2 => false, 3..=4 => true, _ => false } == (n>=-3&&n<=-1||n>=3&&n<=4))
`)
    assert.doesNotMatch(matchExpression, /qq \| /)
    assert.match(matchExpression, /n >= -3/)
    assert.match(matchExpression, style === 1 ? /True if / : style === 2 ? / \? true : / : /func\(\) bool/)
    const trustedValue = project('_trusted() uint:\n value=trust:\n  n=1\n  n+1\n value')
    assert.doesNotMatch(trustedValue, /trust:\s*$/m)
    assert.match(trustedValue, style === 1 ? /def _qq_trust_\d+_\d+\(\):\n\s+n = 1\n\s+return n \+ 1/ : style === 2 ? /trust\(\(\(\) => \{\s+const n = 1\s+return n \+ 1/ : /trust\(func\(\) uint \{\s+n := uint\(1\)\s+return n \+ 1/)
    const inferredTrust = project('_inferred_trust():\n value=trust:\n  n=1\n  n+1\n value\ntest "inferred trust result": assert(_inferred_trust()==2)')
    if (style === 1) assert.match(inferredTrust, /def _inferred_trust\(\):\s+def _qq_trust_\d+_\d+\(\):\s+n = 1\s+return n \+ 1\s+value = trust\(_qq_trust_\d+_\d+\(\)\)\s+return value/)
    else if (style === 2) assert.match(inferredTrust, /function _inferred_trust\(\) \{\s+const value = trust\(\(\(\) => \{\s+const n = 1\s+return n \+ 1/)
    else assert.match(inferredTrust, /func _inferred_trust\(\) uint \{\s+value := trust\(func\(\) uint \{\s+n := uint\(1\)\s+return n \+ 1/)
    const trustWrite = project('effect() uint: 4\ncompute() uint:\n total=0\n value=trust:\n  total=effect()\n  total+1\n value+total')
    assert.equal((trustWrite.match(/\beffect\(/g) || []).length, 2, trustWrite)
    if (style === 1) assert.match(trustWrite, /def _qq_trust_\d+_\d+\(\):\n\s+nonlocal total\n\s+total = effect\(\)/)
    else assert.match(trustWrite, /total = effect\(\)/)
    const trustControl = project('compute(flag bool) uint:\n value=trust:\n  total=0\n  for i..2: total+=i\n  if flag: total+=3\n  total\n value')
    assert.match(trustControl, style === 1 ? /for i in range\(2\):/ : style === 2 ? /for \(let i = 0; i < 2; i\+\+\)/ : /for i := range uint\(2\)/)
    const trustExit = read('compute(n uint) uint:\n value=trust:\n  if n>0: return n\n  0\n value\n', style)
    assert.ok(trustExit.mixed)
    assert.match(trustExit.text, /qq \|  value=trust:/)
    const trustShadow = project('f() uint:\n x=1\n y=trust:\n  x uint=2\n  x=3\n  x\n y+x')
    assert.doesNotMatch(trustShadow, /nonlocal x/)
    if (style === 1) assert.match(trustShadow, /def _qq_trust_\d+_\d+\(\):\n\s+x: uint = 2/)
    else assert.match(trustShadow, style === 2 ? /x: number = 2/ : /var x uint = 2/)
    const callbackShadow = read('_apply<F>(f F) uint: f()\nf() uint:\n x=1\n _apply(|| { x uint=2; x+=1; x })\n x', style)
    if (style === 3) assert.ok(callbackShadow.mixed)
    else assert.doesNotMatch(callbackShadow.text, /qq \| /)
    assert.doesNotMatch(callbackShadow.text, /nonlocal x/)
    if (style === 1) assert.doesNotMatch(callbackShadow.text, /qq \| /)
    const iface = project('iface Adder:\n add(x int) int\n tag()\niface Empty:')
    assert.doesNotMatch(iface, /qq \| /)
    assert.match(iface, style === 1 ? /class Adder:\s+def add\(self, x: int\) -> int:\s+(?:pass|\.\.\.)\s+def tag\(self\) -> None:/ : style === 2 ? /interface Adder \{\s+add\(x: number\): number;\s+tag\(\): void;\s+\}/ : /type Adder interface \{\s+add\(x int\) int\s+tag\(\)\s+\}/)
    assert.match(iface, style === 1 ? /class Empty:\s+pass/ : /interface Empty \{|type Empty interface \{/)
    const extern = project('extern "host_call" host_call(x int) int\nextern "host_stop" host_stop()\nextern "host_void" host_void() void')
    assert.doesNotMatch(extern, /qq \| /)
    assert.match(extern, style === 1 ? /# external "host_call"\ndef host_call\(x: int\) -> int:/ : style === 2 ? /declare function host_call\(x: number\): number \/\* external "host_call" \*\// : /func host_call\(x int\) int \/\/ external "host_call"/)
    assert.match(extern, style === 1 ? /def host_stop\(\) -> None:/ : style === 2 ? /declare function host_stop\(\): void/ : /func host_stop\(\) \/\/ external "host_stop"/)
    const loops = project(`_width(c byte) ?uint: if c=='b': none else: 2
_ready(tries *uint) ?bool:
 *tries+=1
 if *tries==1: return none
 true
_probe() uint:
 tries=0; total=0
 for i..3:
  while (_ready(&tries) else continue):
   if i==1: break
  while (_width('a') else continue)==0:
   total+=1
   break
  for c in "abc":
   for j..(_width(c) else continue): total+=j
  for c in "abc" if (_width(c) else break)>0: total+=1
  total+=10
 total
`)
    assert.match(loops, style === 1 ? /qq_skip\d+ = False/ : style === 2 ? /let qq_skip\d+ = false/ : /qq_skip\d+ := false/)
    assert.match(loops, style === 1 ? /qq_skip\d+ = True/ : /qq_skip\d+ = true/)
    assert.match(loops, style === 1 ? /if qq_option\d+ is None:/ : style === 2 ? /if \(qq_option\d+ === null\)/ : /if qq_option\d+ == nil/)
    assert.match(loops, style === 1 ? /if not qq_option\d+/ : style === 2 ? /if \(!qq_option\d+\)/ : /if !\*qq_option\d+/)
    assert.match(loops, style === 1 ? /if qq_option\d+ != 0:/ : style === 2 ? /if \(qq_option\d+ !== 0\)/ : /if \*qq_option\d+ != 0/)
    assert.match(loops, style === 1 ? /qq_exit\d+ = True/ : /qq_exit\d+ = true/)
    assert.equal((loops.match(/_width\(c\)/g) || []).length, 2)
    assert.doesNotMatch(loops, /qq \| /)
    const shortCircuit = project(`mut calls uint = 0
_probe() ?bool uses state:
 calls++
 none

test "short circuit exits stay lazy":
 seen=0; after=0
 for outer in 0..2:
  for c in "ab" if true || (_probe() else break): seen++
  after++
 for outer in 0..2:
  while false && (_probe() else continue): seen++
  after++
 assert(calls==0 && seen==4 && after==4)
`)
    assert.equal((shortCircuit.match(/_probe\(\)/g) || []).length, 1)
    assert.doesNotMatch(shortCircuit, /qq_(?:exit|option|skip)\d+/)
    const rangeOrder = project(`_low(trace *uint) uint { *trace=*trace*10+1; 1 }
_high(trace *uint) ?uint { *trace=*trace*10+2; 3 }
_order(trace *uint) uint:
 sum=0
 for outer in 0..1:
  for i in _low(trace)..(_high(trace) else continue): sum+=i
 sum
`)
    const orderStart = rangeOrder.indexOf('_order(')
    const lowCall = rangeOrder.indexOf('_low(trace)', orderStart)
    const highCall = rangeOrder.indexOf('_high(trace)', orderStart)
    assert.ok(lowCall >= 0 && highCall > lowCall, rangeOrder)
    assert.equal((rangeOrder.match(/_low\(trace\)/g) || []).length, 1)
    const optionalLower = project(`_low(trace *uint) ?uint { *trace=*trace*10+1; 2 }
_optional_order(trace *uint) uint:
 sum=0
 for outer in 0..2:
  for i in (_low(trace) else continue)..3: sum+=i
  sum+=10
 sum
`)
    const optionalStart = optionalLower.indexOf('_optional_order(')
    const optionalCall = optionalLower.indexOf('_low(trace)', optionalStart)
    const optionalLoop = optionalLower.indexOf(style === 1 ? 'for i in range(' : style === 2 ? 'for (let i = ' : 'for i := ', optionalStart)
    assert.ok(optionalCall >= 0 && optionalLoop > optionalCall, optionalLower)
    assert.equal((optionalLower.slice(optionalStart).match(/_low\(trace\)/g) || []).length, 1)
    const caughtTuple = project(`_values() (uint,uint)!bad: fail bad
_tuple_values() uint:
 fallback_seen=false
 a,b=_values() catch { bad: { fallback_seen=true; (1,2) } _: (0,0) }
 a+b
`)
    const tupleCall = style === 1 ? /a, b = _values\(\)/ : style === 2 ? /\[a, b\] = _values\(\)/ : /a, b, err := _values\(\)/
    assert.equal((caughtTuple.match(tupleCall) || []).length, 1)
    assert.match(caughtTuple, style === 1 ? /except bad:\s+fallback_seen = True\s+a, b = \(1, 2\)\s+except Exception:\s+a, b = \(0, 0\)/ : style === 2 ? /if \(err\.tag === "bad"\) \{\s+fallback_seen = true\s+;\[a, b\] = \[1, 2\]/ : /if err != nil && \(err\.Error\(\) == "bad"\) \{\s+fallback_seen = true\s+a, b = 1, 2\s+\} else if err != nil \{\s+a, b = 0, 0/)
    const collision = project(`_keep(c byte) ?bool: true

test "generated signal collision":
 after=0
 for outer in 0..2:
  for c in "ab" if (_keep(c) else break):
   qq_exit6 = true
  after++
 assert(after==2)
`)
    assert.match(collision, style === 1 ? /qq_exit6_ = False/ : style === 2 ? /let qq_exit6_ = false/ : /qq_exit6_ := false/)
    assert.match(collision, style === 1 ? /qq_exit6 = True/ : style === 2 ? /qq_exit6 = true/ : /qq_exit6 := true/)
    const effectfulMatch = read(`_next(calls *uint) uint { *calls += 1; 2 }
_check(calls *uint) bool:
 assert(match _next(calls) { 0..2 => true, _ => false })
`, style)
    assert.ok(effectfulMatch.mixed, effectfulMatch.text)
    if (style === 3) {
      const typedMatch = project('use_int(x int) int: x\nchoose(n int) int: use_int(match n { 0..10 => 1, _ => 2 })')
      assert.match(typedMatch, /func\(\) int \{/)
      assert.doesNotMatch(typedMatch, /func\(\) uint \{/)
      const genericCallback = read(`struct Vec<T>: ptr *T, len uint
Vec<T>.sort_by(cmp Fn(const *T,const *T) int): return
_cmp_key<K>(a,b K) int: return 0
Vec<T>.f<K>(key Fn(const *T) K):
 sort_by(|a,b| _cmp_key<K>(key(a),key(b)))`, style)
      assert.ok(!genericCallback.paused && !genericCallback.mixed, genericCallback.text)
      assert.match(genericCallback.text, /func qq_Vec_f\[T any, K any\]\(self \*Vec\[T\]/)
      assert.doesNotMatch(genericCallback.text, /func \(self \*Vec\[T\]\) f\[K any\]/)
      const genericMethod = project(`struct Box<T>: value T
Box<T>.get<U>(x U) U: x
main() uint:
 b=Box<uint>{value=1}
 b.get<uint>(2)
`)
      assert.match(genericMethod, /func qq_Box_get\[T any, U any\]\(self \*Box\[T\], x U\) U/)
      assert.match(genericMethod, /qq_Box_get\[uint\]\(&b, 2\)/)
    }
    const { sites, ...task } = read(source, style)
    assert.deepEqual(preview(source, style), task)
    assert.ok(sites.length && !task.paused && !task.mixed && task.lines.every((n, i, lines) => !i || lines[i - 1] <= n), task.text)
    const update = project('mut total = 0\nset(x uint) uses state: total=x')
    assert.match(update, style === 1 ? /global total\n +total = x/ : /^\s+total = x$/m)
    require('./reading/test')(read, style)
    const pairs = project('import std/map\nscan(m map.Map<str,uint>) uses io alloc:\n for _,v in m.iter(): print_u(v)')
    assert.doesNotMatch(pairs, /enumerate\(|\.entries\(\)/)
    const nestedChoice = project('f(x uint,bp uint) uint:\n bp+=if x<184 { if x<80: 5 else: 6 } else { if x<248: 7 else: 8 }\n bp')
    assert.match(nestedChoice, style === 1 ? /bp \+= .* if .* else / : style === 2 ? /bp \+= .*\?/ : /bp \+= func\(\) auto/)
    if (style === 2) {
      const callback = project('take<F>(f F, n uint) uint: f(n)\nmain() uint: take(|x uint| { y=x; y+=1; y }, 0)')
      assert.match(callback, /=> \{\s+let y = x\s+y \+= 1\s+return y\s+\}/)
      const branch = project('take<F>(f F, n uint) uint: f(n)\nmain() uint: take(|x uint| if x>0 { y=x+1; y } else { y=x-1; y }, 0)')
      assert.match(branch, /=> \{\s+if \(x > 0\) \{\s+const y = x \+ 1\s+return y\s+\} else \{\s+const y = x - 1\s+return y\s+\}/)
    }
    const indexed = project('pick(i *uint) bool { *i=1; true }\nf():\n data uint[2]\n i=0\n data[i]=if pick(&i): 7 else: 9')
    assert.match(indexed, [/ref\(data\[i\]\).*pick\(/s, /data\[i\] = pick\(/, /&data\[i\]; pick\(/][style - 1])
    const store = project('store(p *uint, pair ?(uint,uint)) uses mem:\n i,n=pair else return\n result2=n+1\n *(p+i*uint.size)=result2')
    assert.doesNotMatch(store, /\bresult2 :?= pair\b/)
    if (style === 2) assert.match(store, /n \+ 1(?:;\s+\(|\s+;\()/)
    const work = call => project(`check(n) uint!bad:\n if n==0: fail bad\n n\nf(n) uint!bad:\n _=${call}\n 7`)
    for (const call of ['check(n)', 'check(check(n)?)']) {
      assert.notEqual(work(call), work(call + '?'))
    const callback = project('each(n uint, f fn() uint, initial uint) uint: initial\nsum(n uint) uint:\n total=0\n each(n, move || {\n  total+=1\n  total\n }, 0)\n total')
    if (style === 1) assert.match(callback, /def task\(\):\n\s+nonlocal total\n/)
    if (style === 1) {
      const capturedCallback = read('uint=int\n_apply_twice(f,n) { f(n); f(n) }\ntest "capture":\n rc=0; cells=0\n _apply_twice(|v| { rc+=1; cells+=v; if rc==2: cells+=3 },2)\n assert(rc==2&&cells==7)\n', style)
      assert.ok(!capturedCallback.paused && !capturedCallback.mixed, capturedCallback.text)
      assert.match(capturedCallback.text, /def task\(v\):\n\s+nonlocal rc, cells\n\s+rc \+= 1/)
      assert.match(capturedCallback.text, /_apply_twice\(task, 2\)/)
      assert.doesNotMatch(capturedCallback.text, /qq \| /)
    }
    const unpack = project('take<F>(f F,n uint) uint: f(n)\nmain() uint:\n a=0\n b=0\n take(move |x uint| { a,b=(x,x+1); a+b },0)\n a+b')
    if (style === 1) assert.match(unpack, /nonlocal a, b\n/)
    }
    const byte = expr => project(`byte(n) uint: n+1\nf() uint: ${expr} as uint`)
    assert.notEqual(byte('byte(32)'), byte("' '"))
    const field = expr => project(`struct Cell: value *uint\nf(p *Cell): _=${expr}`)
    assert.notEqual(field('(*p).value'), field('*p.value'))
  }
}

exports.checkRename = async function () {
  const vscode = require('vscode')
  const fs = require('node:fs/promises')
  const path = require('node:path')
  const base = vscode.workspace.workspaceFolders?.find(folder => folder.uri.scheme === 'file')?.uri.fsPath ?? require('node:os').tmpdir()
  const root = await fs.mkdtemp(path.join(base, '.qq-rename-test-'))
  const originals = {
    'helper.qq': 'old(x uint) uint:x+1\n',
    'main.qq': 'import helper\nmain() { _="🦘é"; _=helper.old(x=2) }\n'
  }
  const helperUri = vscode.Uri.file(path.join(root, 'helper.qq'))
  const mainUri = vscode.Uri.file(path.join(root, 'main.qq'))
  try {
    for (const [name, text] of Object.entries(originals)) await fs.writeFile(path.join(root, name), text)
    const helper = await vscode.workspace.openTextDocument(helperUri)
    await vscode.window.showTextDocument(helper)
    await vscode.extensions.getExtension('a1eksis.qq').activate()
    const rename = () => vscode.commands.executeCommand('vscode.executeDocumentRenameProvider', helperUri, new vscode.Position(0, 1), 'renamed')
    const check = (plan, mainText) => {
      assert.ok(plan instanceof vscode.WorkspaceEdit)
      assert.equal(plan.entries().length, 2)
      assert.equal(plan.get(helperUri).length, 1)
      const edits = plan.get(mainUri)
      assert.equal(edits.length, 1)
      assert.equal(edits[0].range.start.line, 1)
      assert.equal(edits[0].range.start.character, mainText.split('\n')[1].indexOf('old'))
    }
    check(await rename(), originals['main.qq'])
    const main = await vscode.workspace.openTextDocument(mainUri)
    const unsaved = originals['main.qq'].replace('🦘é', '🚀🦘é').replace('x=2', 'x=4')
    const change = new vscode.WorkspaceEdit()
    change.replace(mainUri, new vscode.Range(main.positionAt(0), main.positionAt(main.getText().length)), unsaved)
    assert.ok(await vscode.workspace.applyEdit(change))
    const version = main.version
    const plan = await rename()
    check(plan, unsaved)
    assert.ok(await vscode.workspace.applyEdit(plan))
    assert.ok(main.version > version)
    assert.equal(helper.getText(), originals['helper.qq'].replace('old', 'renamed'))
    assert.equal(main.getText(), unsaved.replace('old', 'renamed'))
    for (const [name, text] of Object.entries(originals)) assert.equal(await fs.readFile(path.join(root, name), 'utf8'), text)
  } finally {
    for (const doc of vscode.workspace.textDocuments.filter(doc => doc.uri.scheme === 'file' && doc.uri.fsPath.startsWith(root + path.sep))) {
      await vscode.window.showTextDocument(doc)
      await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
    }
    await fs.rm(root, { recursive: true, force: true })
  }
}

exports.run = async function () {
  const vscode = require('vscode')
  const wasm = require('node:path').join(__dirname, 'dist/reader/app.wasm')
  await exports.checkReader(await require('node:fs/promises').readFile(wasm))
  const doc = await vscode.workspace.openTextDocument({
    language: 'qq',
    content: '/// Add one.\ninc(x uint) uint: x + 1\nmain(): puts("hello")\n'
  })
  await vscode.window.showTextDocument(doc)
  await vscode.extensions.getExtension('a1eksis.qq').activate()
  const diagnostics = () => vscode.languages.getDiagnostics(doc.uri)
  for (let i = 0; i < 100 && !diagnostics().length; ++i) await delay(50)
  assert.equal(diagnostics()[0]?.code, 'E105')
  const command = (name, ...args) => vscode.commands.executeCommand(name, doc.uri, ...args)
  const fixes = await command('vscode.executeCodeActionProvider', diagnostics()[0].range, 'quickfix')
  const fix = fixes.find(f => f.edit)
  assert.ok(fix && await vscode.workspace.applyEdit(fix.edit))
  for (let i = 0; i < 100 && diagnostics().length; ++i) await delay(50)
  assert.deepEqual(diagnostics(), [])
  assert.match(doc.getText(), /main\(\) uses io/)
  const hovers = await command('vscode.executeHoverProvider', new vscode.Position(1, 1))
  assert.ok(hovers.some(h => h.contents.some(c => c.value?.includes('Add one.'))))
  await vscode.commands.executeCommand('editor.action.formatDocument')
  assert.match(doc.getText(), /uint: x\+1/)
  await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
  await exports.checkRename()

  const uri = vscode.Uri.joinPath(vscode.Uri.file(__dirname), '../../examples/latency/main.qq')
  const source = await vscode.workspace.openTextDocument(uri)
  await vscode.window.showTextDocument(source)
  const config = vscode.workspace.getConfiguration('qq')
  const previous = config.inspect('readingStyle').globalValue
  try {
    await vscode.commands.executeCommand('qq.readAs', 1)
    const view = vscode.window.activeTextEditor.document
    assert.equal(view.uri.scheme, 'qq-read')
    assert.ok(view.uri.path.endsWith('/main.qq.py'))
    const at = view.positionAt(view.getText().indexOf('summarize('))
    const hits = await vscode.commands.executeCommand('vscode.executeDefinitionProvider', view.uri, at)
    assert.ok(hits.some(hit => hit.uri.path.endsWith('/latency/report.qq')))
    assert.ok(!source.isDirty)
  } finally {
    await config.update('readingStyle', previous, vscode.ConfigurationTarget.Global)
  }
}
