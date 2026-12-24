const fs = require('node:fs')
const path = require('node:path')
const { spawnSync } = require('node:child_process')

const root = path.resolve(__dirname, '..')
const cli = path.join(
  path.dirname(require.resolve('tree-sitter-cli/cli.js')),
  process.platform === 'win32' ? 'tree-sitter.exe' : 'tree-sitter',
)
const file = path.join(root, `.deep-indent-${process.pid}.qq`)
let source = 'main() uint:\n'
for (let depth = 1; depth < 512; depth++) {
  source += `${' '.repeat(depth * 4)}if true:\n`
}
source += `${' '.repeat(512 * 4)}true\n`
fs.writeFileSync(file, source)
try {
  const result = spawnSync(cli, ['parse', '--grammar-path', root, file], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
  })
  if (result.error) throw result.error
  const branches = (result.stdout.match(/\(if_expression\b/g) || []).length
  if (
    result.status !== 0 ||
    !result.stdout.includes('(source_file') ||
    branches !== 511 ||
    /\b(ERROR|MISSING)\b/.test(result.stdout)
  ) {
    process.stderr.write(`${result.stderr || ''}${result.stdout.slice(-2000)}\n`)
    process.exitCode = 1
  } else console.log('512 indentation levels parsed')
} finally {
  fs.rmSync(file, { force: true })
}
