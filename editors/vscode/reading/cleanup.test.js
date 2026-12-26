const assert = require('node:assert/strict')

module.exports = function checkCleanup(read, preview, style) {
  const src = `import std/fs
import std/str
_read(path str) int uses io alloc:
 puts("🌲")
 use file=fs.open(path) !open: { puts("missing"); return 1 }
 defer puts(path)
 use buf=str.buf_new()
 for i..3:
  use part=str.buf_new()
  defer puts(part)
  part.push(path)
  if i==1: continue
  buf.push(part)
 0
`
  const { sites, ...view } = read(src, style)
  const { text, lines } = view
  assert.ok(!view.paused && !view.mixed, text)
  assert.deepEqual(preview(src, style), view)
  assert.equal(lines.length, text.split('\n').length)
  assert.ok(lines.every((n, i) => !i || n >= lines[i - 1]))
  assert.equal(text.match(/fs\.open\(path\)/g)?.length, 1, text)
  assert.match(text, [/except open:/, /catch \(err\)/, /if err != nil/][style - 1])
  const registered = [/closing\(file\)/, /using file = qq_resource\d+/, /defer file\.close\(\)/][style - 1].exec(text)
  assert.ok(registered && registered.index > text.indexOf('return 1'), text)
  assert.equal(lines[text.slice(0, registered.index).split('\n').length - 1], 5)
  for (const needle of ['fs.open', 'part.push', 'buf.push']) {
    const site = sites.find(s => s.start === src.indexOf(needle))
    assert.ok(site?.symbol && site.at === text.indexOf(needle), text)
  }
  if (style === 1) {
    assert.match(text, /with ExitStack\(\) as (\w+):\n\s+\1\.enter_context\(closing\(file\)\)\s+@\1\.callback/)
    assert.match(text, /buf = \w+\.enter_context\(closing\(str\.buf_new\(\)\)\)/)
  } else if (style === 2) {
    assert.match(text, /using (\w+) = new DisposableStack\(\)\n\s+\1\.defer\(\(\) => \{\s+puts\(path\)/)
    assert.match(text, /using part = str\.buf_new\(\)/)
  } else {
    assert.match(text, /defer func\(\) \{\s+puts\(path\)/)
    assert.match(text, /onBlockExit\(func\(\) \{ part\.close\(\) \}\)/)
    assert.match(text, /onBlockExit\(func\(\) \{\s+puts\(part\)/)
    assert.doesNotMatch(text, /defer part\.close/)
  }
  const scoped = read('_f():\n if ok():\n  use handle=open_file()\n  use_it(handle)\n done()\n', style)
  if (style === 1) assert.match(scoped.text, /with closing\(open_file\(\)\) as handle:\n {12}use_it\(handle\)\n {4}done\(\)/)
  const collisions = read(`import std/str
_work(n uint) uses io alloc:
 defer puts("done")
 use ExitStack=str.buf_new()
 use DisposableStack=str.buf_new()
 match n:
  1:
   use closing=str.buf_from("a")
   puts(closing)
  _:
   use closing=str.buf_from("b")
   puts(closing)
`, style)
  assert.ok(!collisions.paused && !collisions.mixed, collisions.text)
  if (style === 1) {
    assert.match(collisions.text, /with contextlib\.ExitStack\(\)/)
    assert.match(collisions.text, /with contextlib\.closing\(str\.buf_from\("a"\)\) as closing:/)
  } else if (style === 2) {
    assert.match(collisions.text, /new globalThis\.DisposableStack\(\)/)
    assert.equal(collisions.text.match(/: \{\s+using closing =/g)?.length, 2)
  }
  const shadow = read('import std/str\n_f(name str,flag bool) uses io alloc:\n if flag:\n  use name=str.buf_from(name)\n  puts(name)\n puts(name)\n', style)
  assert.ok(!shadow.paused && shadow.mixed === (style !== 3), shadow.text)
}
