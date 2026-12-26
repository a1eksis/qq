const fs = require('node:fs')
const path = require('node:path')
const { parse: parseWithParser, query, withParser } = require('./parser-cli')

const root = path.resolve(__dirname, '..')
const file = path.join(root, `.semicolon-elif-${process.pid}.qq`)
const source = [
  'prefix(k uint) uint:',
  ' if k==0 { return 0 }; elif_count=k+1',
  ' elif_count',
  'choose(k uint) uint:',
  ' if k==0 { return 0 }; elif k==1 { return 1 };\telif k==2: return 2',
  ' 3',
  'inline(k uint) uint:',
  ' if k==0: return 0; elif k==1: return 1; elif k==2: return 2',
  ' 3',
  'newline(k uint) uint:',
  ' if k==0 { return 0 }',
  ' elif k==1 { return 1 }',
  ' 2',
  'commented(k uint) uint:',
  ' if k==0 { return 0 }; // keep the branch together',
  ' elif k==1 { return 1 }',
  ' 2',
  'commented_prefix(k uint) uint:',
  ' if k==0 { return 0 }; // this starts a local name',
  ' elif_count=k+1',
  ' elif_count',
  '',
].join('\n')

fs.writeFileSync(file, source)
try {
  withParser(root, parser => {
    const result = parseWithParser(parser, [file])
    if (result.error) throw result.error
    if (result.status !== 0 || /\b(ERROR|MISSING)\b/.test(result.stdout)) {
      process.stderr.write(`${result.stderr || ''}${result.stdout.slice(-2000)}\n`)
      process.exitCode = 1
    } else {
      const highlights = query(parser, path.join(root, 'queries', 'highlights.scm'), [file])
      if (highlights.error) throw highlights.error
      const captures = highlights.stdout.match(/keyword\.control[^\n]*text: `elif`/g) || []
      if (highlights.status !== 0 || captures.length !== 6) {
        process.stderr.write(`${highlights.stderr || ''}${highlights.stdout.slice(-2000)}\n`)
        process.exitCode = 1
      } else console.log('semicolon and newline elif clauses parse and highlight')
    }
  })
} finally {
  fs.rmSync(file, { force: true })
}
