const assert = require('node:assert/strict')

module.exports = function (read, preview, style) {
  const project = source => {
    const {sites, ...view} = read(source, style)
    assert.ok(!view.paused && !view.mixed, view.text)
    assert.deepEqual(preview(source, style), view)
    assert.equal(view.lines.length, view.text.split('\n').length)
    return {...view, sites}
  }
  const source = `import std/str as text
start(class str) bool: text.starts_with(class,"é")
end(class str) bool: !text.ends_with(class,"🚲")
has(class,part str) bool: text.contains(class,part)
same(s,t str,b bool) bool: text.contains(s,t)==b&&b!=!text.contains(s,t)
either(s,t str) bool: !text.contains(s,t)||text.contains(t,s)
`
  const view = project(source)
  const returns = view.text.split('\n').map(line => line.trim()).filter(line => line.startsWith('return '))
  assert.deepEqual(returns, style === 1 ? [
    'return class_.startswith("é")',
    'return not class_.endswith("🚲")',
    'return part in class_',
    'return (t in s) == b and b != (t not in s)',
    'return t not in s or s in t'
  ] : style === 2 ? [
    'return $class.startsWith("é")',
    'return !$class.endsWith("🚲")',
    'return $class.includes(part)',
    'return s.includes(t) === b && b !== !s.includes(t)',
    'return !s.includes(t) || t.includes(s)'
  ] : [
    'return text.starts_with(class, "é")',
    'return !text.ends_with(class, "🚲")',
    'return text.contains(class, part)',
    'return text.contains(s, t) == b && b != !text.contains(s, t)',
    'return !text.contains(s, t) || text.contains(t, s)'
  ])
  // The membership operands switch places in Python. Both still lead to their original tokens.
  for (const token of ['class', 'part', '"é"', '"🚲"']) {
    const site = view.sites.find(s => s.start === source.lastIndexOf(token))
    assert.equal(site?.value, token)
    assert.equal(view.text.slice(site.at, site.at + token.length), token)
    assert.equal(view.lines[view.text.slice(0, site.at).split('\n').length - 1], source.slice(0, site.start).split('\n').length)
  }
  const selected = project('import std/str: contains\nempty(x str) bool: contains(x,"")\n')
  assert.match(selected.text, style === 1 ? /return "" in x/ : style === 2 ? /return x\.includes\(""\)/ : /return contains\(x, ""\)/)

  const kept = project(String.raw`import std/str as text
user(text Box,s,t str) bool: text.contains(s,t)
calls(s,t str) bool: text.contains(id(s),t)||text.contains(s,id(t))
index(s []str,t str) bool: text.contains(s[0],t)
named(s,t str) bool: text.contains(needle=t,hay=s)
buffer(s text.Buf,t str) bool uses alloc: text.contains(s,t)
binary(s bytes,t str) bool: text.contains(s,t)
raw(s str) bool: text.contains(s,"\xff")
`)
  assert.equal(kept.text.match(/text\.contains\(/g)?.length, 8)
  for (const prefix of ['', 'import other as str\n', 'import std/str\nstruct str: value bool\n']) {
    assert.match(project(prefix + 'f(x str) bool: str.starts_with(x,"a")\n').text, /str\.starts_with\(x, "a"\)/)
  }
}
