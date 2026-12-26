const assert = require('node:assert/strict')

module.exports = function checkTagged(read, style) {
  const source = `enum Packet: Empty, Text(str), Point(uint,uint), Moved(byte,uint,uint)
_get(input Packet) Packet: input
_read(input Packet) uint:
 match _get(input):
  .Text(text): text.len
  .Point(x,y) | Packet.Moved(_,y,x): x*100+y
  .Empty: 0
_consume(item Packet) uint:
 match item:
  .Text(item): item.len
  .Point(_,y): y
  .Moved(_,_,y): y
  _: 0
_until(items const []Packet) uint:
 total=0
 for item in items:
  match item:
   .Empty: break
   .Point(x,_): total+=x
   _: continue
 total
_flags(item Packet) bool:
 match item:
  .Empty: true
  _: false
`
  const exchange = read(`enum Item: One(uint), Two(uint)
_exchange() uint:
 a=Item.One(1)
 b=Item.Two(2)
 a=b
 b=a
 x=match a:
  .One(x): x+1
  _: 0
 x
`, style)
  assert.ok(!exchange.paused && !exchange.mixed, exchange.text)
  if (style !== 1) assert.match(exchange.text, /(qq_result\d+) = x \+ 1[\s\S]*x = \1\s+return x/)
  const view = read(source, style)
  const { text, lines, sites } = view
  assert.ok(!view.paused && !view.mixed, text)
  assert.equal(text.match(/_get\(input\)/g)?.length, 1)
  assert.equal(text.split('\n').length, lines.length)
  const token = sites.find(s => s.start === source.indexOf('text)'))
  assert.equal(token?.value, 'text')
  assert.equal(lines[text.slice(0, token.at).split('\n').length - 1], 5)
  if (style === 1) {
    assert.match(text, /match _get\(input\):\s+case Packet\.Text\(text\):/)
    return
  }
  const js = style === 2
  assert.doesNotMatch(text, /case Packet[._]\w+\(/)
  assert.match(text, js ? /switch \((qq_match\d+)\.tag\) \{\s+case Packet\.Text: \{\s+let \[text\] = \1\.payload/ : /switch (qq_match\d+)\.tag \{\s+case Packet_Text:\s+text := \1\.payload\[0\]/)
  assert.match(text, js ? /\[, y, x\] = qq_match\d+\.payload/ : /y, x = (qq_match\d+)\.payload\[1\], \1\.payload\[2\]/)
  assert.match(text, js ? /let \[item\] = qq_match\d+\.payload/ : /item := qq_match\d+\.payload\[0\]/)
  assert.match(text, js ? /if \(item\.tag === Packet\.Empty\) \{\s+break/ : /if item\.tag == Packet_Empty \{\s+break/)
  assert.match(text, js ? /switch \(item\.tag\) \{\s+case Packet\.Empty:/ : /switch item\.tag \{\s+case Packet_Empty:/)
  for (const name of ['Packet', 'Moved']) {
    const start = source.indexOf(name, source.indexOf('|'))
    assert.ok(sites.some(s => s.start === start && s.value === name))
  }
}
