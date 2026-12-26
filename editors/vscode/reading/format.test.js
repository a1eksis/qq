const assert = require('node:assert/strict')

module.exports = function checkFormats(read, preview, style) {
  const source = String.raw`import std/str
_signed(n int) str.Buf uses alloc:
 f"{n:x}|{n:04X}|{n:b}|{n:o}|{n:04d}"
_named(format,fmt,fmt1 uint) str.Buf uses alloc:
 f"π:{format:03}:{fmt:04}:{fmt1:x}"
_bytes(c byte) str.Buf uses alloc: f"{c:c} \xff %"
_packet(body bytes,pad []byte,n int) str.Buf uses alloc:
 f"{body}{pad}/{n:c}\xff{n}"
_letter(n int) str.Buf uses alloc: f"{n:c}"
_ok(active bool) str.Buf!empty uses alloc:
 if !active: fail empty
 f"{{work}} {active}"
_plain(value uint) str.Buf uses alloc:
 f"{value:04x} {value:04} {value:d}"
`
  const { sites, ...view } = read(source, style)
  const { text, lines } = view
  assert.ok(!view.paused && !view.mixed, text)
  assert.equal(lines.length, text.split('\n').length)
  assert.equal(preview(source, style).text, text)
  assert.deepEqual(preview(source, style).lines, lines)
  for (const arg of ['n:04X', 'format:03', 'fmt:04', 'fmt1:x', 'c:c', 'body}', 'pad}', 'n:c', 'active}', 'value:04x']) {
    const start = source.indexOf(arg)
    const site = sites.find(s => s.symbol && s.start === start)
    assert.ok(site, arg)
    assert.equal(text.slice(site.at, site.at + site.value.length), site.value)
    assert.equal(lines[text.slice(0, site.at).split('\n').length - 1], source.slice(0, start).split('\n').length)
  }
  assert.ok(!sites.some(s => ['x', '04X', 'π', 'work'].includes(s.value)))
  if (style === 1) {
    assert.match(text, /\{n & 0xffffffffffffffff:04X\}/)
    assert.match(text, /\{n:04d\}/)
    assert.match(text, /\{value:04x\}/)
    assert.ok(text.includes(String.raw`(bytes([c]) + b" \xff %")`), text)
    assert.ok(text.includes(String.raw`bytes(body) + bytes(pad) + b"/" + bytes([n & 255]) + b"\xff" + f"{n}".encode()`), text)
    assert.ok(text.includes('f"{n & 255:c}"'), text)
    assert.match(text, /'true' if active else 'false'/)
  } else if (style === 2) {
    assert.ok(text.includes('new Uint8Array([c, 0x20, 0xff, 0x20, 0x25])'), text)
    assert.ok(text.includes('...body, ...pad, 0x2f, n & 255, 0xff, ...new TextEncoder().encode(`${n}`)'), text)
    assert.ok(text.includes('String.fromCharCode(n & 255)'), text)
    assert.match(text, /\$\{qq\.format\(format, "03"\)\}/)
    assert.match(text, /\$\{format\(n, "04X"\)\}/)
  } else {
    assert.match(text, /^import "errors"\nimport fmt2 "fmt"\n/)
    assert.match(text, /fmt2\.Sprintf\("%x\|%04X\|%b\|%o\|%04d", uint64\(n\), uint64\(n\), uint64\(n\), uint64\(n\), n\)/)
    assert.match(text, /fmt2\.Sprintf\("%s \\xff %%", \[\]byte\{c\}\)/)
    assert.match(text, /fmt2\.Sprintf\("%04x %04d %d", value, value, value\)/)
    assert.ok(text.includes(String.raw`"%s%s/%s\xff%v", body, pad, []byte{byte(n)}, n`), text)
    assert.ok(!sites.some(s => s.value === 'fmt2'))
    const raw = read('_next() uint!read: 1\nf(n uint) bool!read:\n _=f"{n}"\n 0<_next()?<3\n', style)
    assert.ok(raw.mixed, raw.text)
    assert.doesNotMatch(raw.text, /import "fmt"/)
  }
}
