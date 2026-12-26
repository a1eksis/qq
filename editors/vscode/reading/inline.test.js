const assert = require('node:assert/strict')

// The same file can use the prelude Vec or a wildcard import with by-value callbacks.
module.exports = function checkInline(read, preview, style) {
  const fragment = '|a, b| str.cmp(a.name, b.name)'
  const source = `import other.*
struct Item: name str
_sort(v *Vec<Item>) uses io:
 puts("🦦")
 v.sort_by(${fragment})
 puts("done")
`
  const { sites, ...view } = read(source, style)
  assert.ok(!view.paused, view.text)
  assert.deepEqual(preview(source, style), view)
  assert.equal(view.mixed, style === 3, view.text)
  assert.equal(view.lines.length, view.text.split('\n').length)
  assert.doesNotMatch(view.text, /qq \| /)
  if (style !== 3) return
  assert.ok(view.text.includes('v.sort_by(/* qq */ ' + fragment + ')'), view.text)
  assert.match(view.text, /func _sort\(v \*Vec\[Item\]\)/)
  assert.match(view.text, /\/\/ uses io/)
  const from = source.indexOf(fragment), to = view.text.indexOf(fragment)
  for (const m of fragment.matchAll(/\w+/g)) {
    const hit = sites.find(s => s.start === from + m.index)
    assert.ok(hit?.symbol && hit.value === m[0], m[0])
    assert.equal(hit.at, to + m.index)
    assert.equal(view.lines[view.text.slice(0, hit.at).split('\n').length - 1], 5)
  }
  assert.ok(sites.some(s => s.start === source.lastIndexOf('puts') && s.at === view.text.lastIndexOf('puts')))
  const literal = read('_label() str: "/* qq */ |x| next(x)"\n', style)
  assert.equal(literal.mixed, false)
  const known = read(source.replace('import other.*', 'import std/vec').replace('*Vec', '*vec.Vec'), style)
  assert.ok(!known.mixed && known.text.includes('/* readonly */ *Item'), known.text)
  for (const unknown of ['|a,b| { str.cmp(a.name,b.name) }', '|a,b| (str.cmp(a.name,b.name))']) {
    const block = read(source.replace(fragment, unknown), style)
    assert.ok(block.mixed && block.text.includes('// qq |  v.sort_by(' + unknown + ')'), block.text)
  }
}
