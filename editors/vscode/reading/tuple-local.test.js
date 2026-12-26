const assert = require('node:assert/strict')

module.exports = function checkTupleLocals(read, preview, style) {
  const project = source => {
    const view = read(source, style)
    const { sites, ...basic } = view
    assert.ok(!view.paused && !view.mixed, view.text)
    assert.deepEqual(preview(source, style), basic)
    return view
  }
  const unpack = project('take<F>(f F,n uint) uint: f(n)\nmain() uint:\n a=0\n b=0\n take(move |x uint| { a,b=(x,x+1); a+b },0)\n a+b')
  assert.doesNotMatch(unpack.text, /nonlocal/)
  assert.match(unpack.text, [/a, b = \(x, x \+ 1\)/, /const \[a, b\] = \[x, x \+ 1\]/, /a, b := x, x \+ 1/][style - 1])

  const source = `// 🐎
_read(n uint) uint:
 buf=0
 f=move || {
  buf,n=(2,n+1)
  buf+n
 }
 f()+f()+buf+n
`
  const capture = project(source)
  assert.match(capture.text, [
    /buf, local_n = \(2, n \+ 1\)\s+return buf \+ local_n/,
    /const \[buf, local_n\] = \[2, n \+ 1\]\s+return buf \+ local_n/,
    /buf, n := 2, n \+ 1\s+return buf \+ n/
  ][style - 1])
  assert.match(capture.text, /f\(\) \+ f\(\) \+ buf \+ n/)
  for (const [input, output, line] of [
    ['n=(2', ['n = (2', 'n] = [2', 'n := 2'][style - 1], 5],
    ['n+1', 'n + 1', 5],
    ['n\n }', 'n\n', 6]
  ]) {
    const start = source.indexOf(input)
    const site = capture.sites.find(s => s.symbol && s.start === start)
    assert.ok(site && capture.text.startsWith(output, site.at), capture.text)
    assert.equal(capture.lines[capture.text.slice(0, site.at).split('\n').length - 1], line)
  }
  if (style === 3) return
  const collision = project('_pair(n uint) uint:\n local_n=7\n f=move || { n,v=(n+1,local_n); n+v }\n f()+n\n')
  assert.match(collision.text, /local__n, v[\] ]/)
  assert.match(collision.text, /n \+ 1, local_n/)
  assert.match(collision.text, /return local__n \+ v/)
  const mixed = project('_mixed(n uint) uint:\n f=move |x uint| { x,n=(n+1,x+2); x+n }\n f(3)+n\n')
  assert.match(mixed.text, style === 1 ? /x, local_n = \(n \+ 1, x \+ 2\)/ : /let local_n\s+;\[x, local_n\] = \[n \+ 1, x \+ 2\]/)
  assert.doesNotMatch(mixed.text, /nonlocal/)
  const param = project('_param(x uint) uint:\n f=move |x uint| { x,y=(x+1,x+2); x+y }\n f(3)+x\n')
  assert.doesNotMatch(param.text, /nonlocal|local_x|const \[x,/)
  const nested = project('_deep(x uint) uint:\n f=move || {\n  g=move |x uint| { x,v=(x+1,x+2); x+v }\n  g(3)+x\n }\n f()+x\n')
  assert.doesNotMatch(nested.text, /nonlocal x|local_x|const \[x,/)
  for (const body of ['if n>0 { n,v=(n+1,1); return n+v }; n', 'n,v=if n>0: (n+1,2) else: (3,4); n+v']) {
    const branched = read(`_scope(n uint) uint:\n f=move || { ${body} }\n f()+n\n`, style)
    assert.match(branched.text, /qq \| _scope/)
  }
}
