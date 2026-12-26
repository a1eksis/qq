const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { parse: parseWithParser, query, withParser } = require('./parser-cli')

const root = path.resolve(__dirname, '..')
const file = path.join(root, `.scanner-regressions-${process.pid}.qq`)
const trailing = ['']
for (let width = 1; width <= 3; width++) {
  for (let bits = 0; bits < (1 << width); bits++) {
    trailing.push(Array.from({ length: width }, (_, i) => bits & (1 << i) ? '\t' : ' ').join(''))
  }
}
for (let bits = 0; trailing.length < 28; bits++) {
  trailing.push(Array.from({ length: 4 }, (_, i) => bits & (1 << i) ? '\t' : ' ').join(''))
}
const layoutCases = trailing.map((suffix, i) => [
  `layout_${i}() uint:`,
  ' match 1:',
  `  0: 1${suffix}`,
  '  1: 2',
].join('\n'))
const source = [
  'cast_before_eof(x uint) bool:',
  ' x as uint < 10',
  'cast_before_later_gt(x uint,y uint) bool:',
  ' x as uint < 10',
  ' y > 2',
  'cast_function_target(x uint) Box<fn() -> uint>:',
  ' x as Box<fn() -> uint>',
  'match_trailing(x uint) uint:',
  ' match x {',
  '  0: 1,',
  '  1: 2,',
  ' }',
  'match_trailing_layout(x uint) uint:',
  ' match x:',
  '  0: 1,',
  '',
  ...layoutCases,
].join('\n')

let parser
function parse(text) {
  fs.writeFileSync(file, text)
  return parseWithParser(parser, [file])
}

fs.writeFileSync(file, source)
try {
  withParser(root, current => {
    parser = current
  const result = parse(source)
  if (result.error) throw result.error
  if (result.status !== 0 || /\b(ERROR|MISSING)\b/.test(result.stdout)) {
    process.stderr.write(`${result.stderr || ''}${result.stdout.slice(-2000)}\n`)
    process.exitCode = 1
  } else {
    const comparison = parse('main(a,b,c,d uint) uint:\n f(a as uint<b, c > d)\n')
    if (comparison.error) throw comparison.error
    if (comparison.status !== 0 || /\b(ERROR|MISSING)\b/.test(comparison.stdout) ||
        /\btype_arguments\b/.test(comparison.stdout)) {
      process.stderr.write(`${comparison.stderr || ''}${comparison.stdout.slice(-2000)}\n`)
      process.exitCode = 1
    } else {
      const ambiguous = parse([
        'main(a,b,c,d uint) uint:',
        ' f(a as uint<b, c > -1)',
        ' f(a as uint<b, c > (d + 1))',
        ' f(a as uint<b, c > !d)',
        ' f(a as uint<b, c > ~d)',
        ' f(a as uint<b, c > *p)',
        ' f(a as uint<b, c > "a")',
      ].join('\n'))
      if (ambiguous.error) throw ambiguous.error
      if (ambiguous.status !== 0 || /\b(ERROR|MISSING)\b/.test(ambiguous.stdout) ||
          /\btype_arguments\b/.test(ambiguous.stdout)) {
        process.stderr.write(`${ambiguous.stderr || ''}${ambiguous.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      }
      const operators = parse([
        'main(a,b,c,d uint) uint:',
        ' f(a as uint<b, c >= d)',
        ' f(a as uint<b, c >> d)',
        ' f(a as uint<b,',
        '   c >= d)',
        ' f(a as uint<b,',
        '   c >> d)',
      ].join('\n'))
      if (operators.error) throw operators.error
      if (operators.status !== 0 || /\b(ERROR|MISSING)\b/.test(operators.stdout) ||
          /\btype_arguments\b/.test(operators.stdout)) {
        process.stderr.write(`${operators.stderr || ''}${operators.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      }
      const invalidSuffix = parse('main(a,b,c,d uint) uint:\n f(a as uint<b, c > d=1)\n')
      if (invalidSuffix.error) throw invalidSuffix.error
      if (/\btype_arguments\b/.test(invalidSuffix.stdout)) {
        process.stderr.write(`${invalidSuffix.stderr || ''}${invalidSuffix.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      }
      const generic = parse('id<T>(x T) T: x\nmain(x Box<uint>) Box<uint>: id<Box<uint>>(x)\n')
      if (generic.error) throw generic.error
      if (generic.status !== 0 || /\b(ERROR|MISSING)\b/.test(generic.stdout) ||
          (generic.stdout.match(/\btype_arguments\b/g) || []).length < 3) {
        process.stderr.write(`${generic.stderr || ''}${generic.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      }
      const withBlock = parse([
        'struct Point: x uint',
        'main(p Point) uint: match true { true: { with(p); x }, false: 0 }',
      ].join('\n'))
      if (withBlock.error) throw withBlock.error
      if (withBlock.status !== 0 || /\b(ERROR|MISSING|record)\b/.test(withBlock.stdout) ||
          !/\bblock\b/.test(withBlock.stdout)) {
        process.stderr.write(`${withBlock.stderr || ''}${withBlock.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      }
      const scopedBlocks = parse([
        'struct ScopedKeywords: x,with uint',
        'use_block() uint: match true { true: { use value = 1; value }, false: 0 }',
        'with_block(p ScopedKeywords) uint: match true { true: { with(p); x }, false: 0 }',
        'record_keywords() ScopedKeywords: ScopedKeywords{with: 1}',
      ].join('\n'))
      if (scopedBlocks.error) throw scopedBlocks.error
      if (scopedBlocks.status !== 0 || /\b(ERROR|MISSING)\b/.test(scopedBlocks.stdout) ||
          (scopedBlocks.stdout.match(/\brecord\b/g) || []).length !== 1 ||
          (scopedBlocks.stdout.match(/\bblock\b/g) || []).length < 2) {
        process.stderr.write(`${scopedBlocks.stderr || ''}${scopedBlocks.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      }
    }
  }
    const tags = query(parser, path.join(root, 'queries', 'tags.scm'),
      [path.join(root, 'test', 'tags', 'navigation.qq')], 1024 * 1024)
    if (tags.error) throw tags.error
    const leaked = tags.stdout.split('\n').some(line =>
      line.includes('reference.type') && /text: `(?:uint|int)`/.test(line))
    if (tags.status !== 0 || leaked) {
      process.stderr.write(`${tags.stderr || ''}${tags.stdout.slice(-2000)}\n`)
      process.exitCode = 1
    } else if (process.exitCode !== 1) console.log('layout spacing, generic comparisons and builtin type tags stay precise')

    const highlights = query(parser, path.join(root, 'queries', 'highlights.scm'),
      [path.join(root, 'test', 'highlights', 'calls.qq')], 1024 * 1024)
    if (highlights.error) throw highlights.error
    assert.equal(highlights.status, 0, highlights.stderr)
    const calls = [...highlights.stdout.matchAll(/ - function\.call,[^\n]*text: `([^`]+)`/g)]
      .map(match => match[1]).sort()
    assert.deepEqual(calls, ['identity', 'min_u', 'new', 'plain', 'plain', 'read', 'read'])
    assert.match(highlights.stdout, / - property, start: \(11, 16\), end: \(11, 21\), text: `value`/)
  })
} finally {
  fs.rmSync(file, { force: true })
}
