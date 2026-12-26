const assert = require('node:assert/strict')

module.exports = function checkCallbacks(read, style) {
  const source = `_check<F>(f F,n uint) bool: f(n)
_owned(n uint) bool: _check(move |i uint| { next=i+1; next>n },1)
_scoped(n uint) bool: _check(|i uint| { next=i+1; return next>n },1)
_visit(root uint) bool!bad:
 if root==0: fail bad
 _check(|i uint| { if i>root: return false; true },1)
_typed(f OwnedFn(uint) uint) uint uses alloc: f(1)
_shadow(move uint) uint uses alloc: _typed(move |i| { i+move })
`
  const view = read(source, style)
  assert.ok(!view.paused && !view.mixed, view.text)
  assert.match(view.text, [/_check\(move\(task\), 1\)/, /_check\(move\(\(i: number\) =>/, /_check\(move\(func\(i uint\) bool/][style - 1])
  assert.equal((view.text.match(/_check\(move\(/g) || []).length, 1)
  assert.match(view.text, /_typed\(qq\.move\(/)
  const at = view.text.indexOf('next > n')
  assert.ok(view.sites.some(site => site.symbol && site.start === source.indexOf('next>n') && site.at === at))
  assert.equal(view.lines[view.text.slice(0, at).split('\n').length - 1], 2)
  if (style === 3) {
    assert.match(view.text, /return true\s+\}, 1\), nil/)
    assert.match(view.text, /qq\.move\(func\(i uint\) uint/)
    const unknown = read('_apply<F>(f F) uint: f()\n_unknown(n uint) uint: _apply(move || { next=n+1; next })\n', style)
    assert.match(unknown.text, /_apply\(move\(func\(\) auto/)
    const unresolved = read('import std/par\n_worker(lock par.SharedLock<uint>): move || { g=lock.lock(); g.set(1) }\n', style)
    assert.match(unresolved.text, /qq \| _worker/)
    const nested = read(`_scope() uint:
 a=2
 b=3
 f=move || {
  a,b=(a+1,b+2)
  g=move || {
   a,b=(a+1,b+2)
   a+b
  }
  a,b=(a,b+g())
  a+b
 }
 a,b=(a+1,b+2)
 a+b+f()
`, style)
    assert.equal((nested.text.match(/a, b := a \+ 1, b \+ 2/g) || []).length, 2)
    assert.match(nested.text, /a, b = a, b \+ g\(\)/)
    assert.match(nested.text, /a, b = a \+ 1, b \+ 2/)
    const conditional = read('_scope(flag bool) uint:\n a=1; b=1\n f=move || { a,b=if flag: (a+1,b+1) else: (b,a); a+b }\n f()\n', style)
    assert.match(conditional.text, /qq \| _scope/)
    const errors = read(`_bad() uint!bad: fail bad
_check(n uint) bool!bad:
 f=move |x uint| { if x==0: fail bad; x>0 }
 f(n)?
_another(n uint) uint!bad:
 f=move |x uint| { if x==0: _=_bad()?; x }
 f(n)?
`, style)
    assert.match(errors.text, /qq \| _check/)
    assert.match(errors.text, /qq \| _another/)
  }
}
