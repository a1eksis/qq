const assert = require('node:assert/strict')

module.exports = function checkOptionals(read, style) {
  const source = `pick(x ?uint) ?uint: x
fallback() uint: 7
choose(previous uint, value ?uint) uint:
 previous=pick(value) else return previous
 previous
reuse(previous uint, value ?uint) uint:
 previous=value else { previous+1 }
 previous
once(value ?uint) uint:
 x=pick(value) ?? fallback()
 x
nested(a,b ?uint, flag bool) uint:
 if flag: a ?? (b ?? 4) else: 6
last(value ?bool) bool: value ?? true
update(i *uint,x ?uint) ?uint { *i=1; x }
saved(input ?uint) uint:
 data=[2,3]
 i=0
 data[i]=update(&i,input) else { i+=1; data[0]+i }
 data[0]
checked(ok bool) ?uint!bad:
 if !ok: fail bad
 none
recover(ok bool) uint:
 x=(checked(ok) !bad: return 9) ?? fallback()
 x
`
  const view = read(source, style)
  const { text, lines, sites } = view
  const guarded = /(qq_value\d+) :?= pick\(value\)\s+if \(?\1 (?:is None:|=== null\) \{|== nil \{)\s+return previous\s+\}?\s*previous = \1\b/.exec(text)
  assert.ok(guarded && !view.mixed && !view.paused, text)
  const clash = read(source.replaceAll('previous', guarded[1]), style)
  assert.ok(clash.text.includes(guarded[1] + ' = ' + guarded[1] + '_'), clash.text)
  assert.match(text, [
    /previous = value if value is not None else previous \+ 1/,
    /previous = value \?\? previous \+ 1/,
    /if (qq_value\d+) == nil \{\s+previous = previous \+ 1\s+\} else \{\s+previous = \1/
  ][style - 1])
  assert.match(text, [
    /x = pick\(value\)\s+if x is None:\s+x = fallback\(\)/,
    /const x = pick\(value\) \?\? fallback\(\)/,
    /x := pick\(value\)\s+if x == nil \{\s+x = fallback\(\)/
  ][style - 1])
  if (style === 1) {
    assert.match(text, /return \(a if a is not None else b if b is not None else 4\) if flag else 6/)
    assert.match(text, /return value if value is not None else True/)
  }
  assert.match(text, /(qq_slot\d+) :?= (?:ref\(|&)data\[i\]\)?\s+(?:const )?(qq_value\d+) :?= update\([\s\S]*?\*?\1(?:\[0\])? = data\[0\] \+ i[\s\S]*?\*?\1(?:\[0\])? = \2/)
  assert.match(text, /checked\(ok\)[\s\S]*?bad[\s\S]*?return 9[\s\S]*?fallback\(\)/)
  assert.equal((text.match(/checked\(ok\)/g) || []).length, 1)
  assert.equal(lines.length, text.split('\n').length)
  assert.ok(!sites.some(s => /^qq_(?:value|slot)\d/.test(s.value)))
  for (const token of ['pick(value)', 'data[i]', 'update(&i', 'checked(ok)', 'fallback()\n x']) {
    const site = sites.find(s => s.symbol && s.start === source.indexOf(token))
    assert.ok(site, token)
    assert.equal(lines[text.slice(0, site.at).split('\n').length - 1], source.slice(0, site.start).split('\n').length)
  }
}
