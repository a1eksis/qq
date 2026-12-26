const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { spawnSync } = require('node:child_process')

function treeSitterCli() {
  if (process.env.QQ_TREE_SITTER_CLI) return process.env.QQ_TREE_SITTER_CLI
  return path.join(
    path.dirname(require.resolve('tree-sitter-cli/cli.js')),
    process.platform === 'win32' ? 'tree-sitter.exe' : 'tree-sitter',
  )
}

function run(parser, command, args, maxBuffer = 8 * 1024 * 1024) {
  return spawnSync(parser.cli, [command, '--lib-path', parser.library,
    '--lang-name', 'qq', ...args], {
    cwd: parser.root,
    encoding: 'utf8',
    maxBuffer,
  })
}

function withParser(root, callback) {
  const cli = treeSitterCli()
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'tree-sitter-qq-'))
  const suffix = process.platform === 'win32' ? '.dll' :
    process.platform === 'darwin' ? '.dylib' : '.so'
  const parser = { cli, root, library: path.join(temp, `qq${suffix}`) }

  try {
    const build = spawnSync(cli, ['build', '--output', parser.library, root], {
      cwd: root,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    })
    if (build.error) throw build.error
    if (build.status !== 0) {
      throw new Error(`${build.stderr || ''}${build.stdout || ''}`)
    }
    return callback(parser)
  } finally {
    fs.rmSync(temp, { recursive: true, force: true })
  }
}

module.exports = { parse: (parser, files, maxBuffer) =>
  run(parser, 'parse', files, maxBuffer),
query: (parser, queryPath, files, maxBuffer) =>
  run(parser, 'query', [queryPath, ...files], maxBuffer),
withParser }
