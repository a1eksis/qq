const path = require('node:path')
const vscode = require('vscode')

let client
let starting

function executable() {
  return vscode.workspace.getConfiguration('qq').get('executablePath') || 'qq'
}

async function run(verb) {
  const doc = vscode.window.activeTextEditor?.document
  if (doc?.languageId !== 'qq' || doc.uri.scheme !== 'file') return
  if (doc.isDirty && !await doc.save()) return

  const folder = vscode.workspace.getWorkspaceFolder(doc.uri)
  const cwd = folder?.uri.fsPath ?? path.dirname(doc.fileName)
  const task = new vscode.Task(
    { type: 'qq', verb, file: doc.fileName },
    folder ?? vscode.TaskScope.Workspace,
    verb + ' ' + path.basename(doc.fileName), 'qq',
    new vscode.ProcessExecution(executable(), [verb, doc.fileName], { cwd })
  )
  return vscode.tasks.executeTask(task)
}

function activate(context) {
  if (!vscode.workspace.isTrusted) {
    context.subscriptions.push(vscode.workspace.onDidGrantWorkspaceTrust(() => activate(context)))
    return
  }

  require('./reading').activate(context)
  const { LanguageClient } = require('vscode-languageclient/node')
  const outputChannel = vscode.window.createOutputChannel('qq', { log: true })
  async function start() {
    await client?.dispose()
    const server = { command: executable(), args: ['lsp'] }
    client = new LanguageClient('qq', 'qq', server, {
      outputChannel,
      documentSelector: [{ language: 'qq', scheme: 'file' }, { language: 'qq', scheme: 'untitled' }]
    })
    try {
      await client.start()
    } catch {
      // The client reports the startup error. A failed instance cannot restart.
      client = undefined
      outputChannel.warn('Check qq.executablePath in User Settings, then run qq: Restart Language Server.')
    }
  }
  const restart = () => starting ??= start().finally(() => { starting = undefined })

  context.subscriptions.push(
    outputChannel,
    vscode.commands.registerCommand('qq.runFile', () => run('run')),
    vscode.commands.registerCommand('qq.testFile', () => run('test')),
    vscode.commands.registerCommand('qq.restartServer', restart)
  )
  return restart()
}

async function deactivate() {
  await starting
  return client?.dispose()
}

module.exports = { activate, deactivate }
