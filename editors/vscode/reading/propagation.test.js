const assert = require('node:assert/strict')

module.exports = function checkPropagation(read, style) {
  const source = `import std/fs as disk
_get(n uint) uint!read:
 if n==0: fail read
 n
_pair(n uint) (uint,uint)!read:
 a=_get(n)?
 (a,n)
_log(n uint)!read: _=_get(n)?
_identity(n uint) uint: n
_forward(n uint) uint!read: _get(n)?
_plain(n uint) uint!read: _identity(n)?
_run(err uint) (uint,uint)!read:
 first=_get(err)?
 _log(first)?
 first=_get(first)?
 a,b=_pair(first)?
 _=_pair(b)?
 plain=_identity(b)?
 typed uint=_get(a)?
 (typed,plain)
_shadow(n uint) uint!read:
 if n>0:
  n uint=_get(n)?
  return n
 0
struct Counts: size uint
_read(file *disk.File) Counts!read uses io:
 buf byte[64]
 n=file.read(buf)?
 Counts{size=n}
_write(path str)!open|write uses io:
 file=disk.create(path)?
 file.write_all("🍋")?
 file.close_checked()?
_optional(input ?uint) ?uint:
 n=input?
 n
test "require the value":
 n=_get(1)?
 assert(n==1)
`
  const view = read(source, style)
  const { text, lines, sites } = view
  assert.ok(!view.paused && !view.mixed, text)
  assert.equal(lines.length, text.split('\n').length)
  assert.match(text, /require_value\(_get\(1\)\)/)
  assert.match(text, /propagate\(input\)/)
  for (const call of ['_get(err)', '_log(first)', '_get(first)', '_pair(first)', '_pair(b)', 'read(buf)', 'write_all("🍋")', 'close_checked()']) {
    const start = source.indexOf(call)
    const site = sites.find(s => s.symbol && s.start === start)
    assert.ok(site, call)
    assert.equal(lines[text.slice(0, site.at).split('\n').length - 1], source.slice(0, start).split('\n').length)
  }
  if (style !== 3) return
  assert.match(text, /first, err1 := _get\(err\)\s+if err1 != nil \{\s+return 0, 0, err1/)
  assert.match(text, /if err1 := _log\(first\); err1 != nil/)
  const saved = /(result\d+), err1 := _get\(first\)\s+if err1 != nil \{\s+return 0, 0, err1\s+\}\s+first = \1\b/.exec(text)
  assert.ok(saved, text)
  const clash = read(source.replaceAll('plain=', saved[1] + '=').replace('typed,plain', 'typed,' + saved[1]), style)
  assert.ok(clash.text.includes(saved[1] + '_, err1 := _get(first)'), clash.text)
  assert.match(text, /a, b, err1 := _pair\(first\)/)
  assert.match(text, /if _, _, err1 := _pair\(b\); err1 != nil/)
  assert.match(text, /(result\d+), err1 := _get\(a\)[^}]*\}\s+var typed uint = \1/)
  assert.match(text, /if n > 0 \{\s+(result\d+), err1 := _get\(n\)[^}]*\}\s+var n uint = \1/)
  assert.match(text, /return _get\(n\)\s+\}/)
  assert.match(text, /return _identity\(n\), nil/)
  assert.match(text, /plain := _identity\(b\)/)
  assert.match(text, /n, err1 := file\.read\(buf\)\s+if err1 != nil \{\s+return Counts\{\}, err1/)
  assert.match(text, /file, err1 := disk\.create\(path\)/)
  assert.match(text, /if err1 := file\.write_all\("🍋"\); err1 != nil/)
  const inferred = read(`bad(n uint) uint:
 if n==0: fail read
 n
relay(n uint) uint!read:
 value=bad(n)?
 value
`, style)
  assert.match(inferred.text, /value := propagate\(bad\(n\)\)/)
  const untyped = read(`_pair(n uint)!bad:
 if n==0: fail bad
 (n,n+1)
_caller(n uint) uint!bad:
 _=_pair(n)?
 n
`, style)
  assert.match(untyped.text, /_ = propagate\(_pair\(n\)\)/)
  const field = read(`struct R: n uint
_get(n uint) uint!bad: n
R.read() uint!bad:
 n uint=_get(n)?
 n
`, style)
  assert.match(field.text, /_get\(self.n\)[^}]*\}\s+var n uint = result/)
  const global = read(`import std/fs
struct Probe: value uint
Probe.open(path str) uint: value
mut fs=Probe{3}
_run() uint!bad uses state:
 n=fs.open("ok")?
 n
`, style)
  assert.match(global.text, /n := propagate\(fs.open\("ok"\)\)/)
  const sibling = read(source.replace('std/fs', 'local/files'), style)
  assert.match(sibling.text, /n := propagate\(file\.read\(buf\)\)/)
  assert.match(sibling.text, /file := propagate\(disk\.create\(path\)\)/)
}
