const assert = require('node:assert/strict')
const fs = require('node:fs/promises')
const path = require('node:path')
const { setTimeout: delay } = require('node:timers/promises')
const vscode = require('vscode')

module.exports = async function checkEditor(checkRename) {
  const doc = await vscode.workspace.openTextDocument({
    language: 'qq',
    content: '/// Add one.\ninc(x uint) uint: x + 1\nmain(): puts("hello")\n'
  })
  await vscode.window.showTextDocument(doc)
  await vscode.extensions.getExtension('a1eksis.qq').activate()
  const diagnostics = () => vscode.languages.getDiagnostics(doc.uri)
  for (let i = 0; i < 100 && !diagnostics().length; ++i) await delay(50)
  assert.equal(diagnostics()[0]?.code, 'E105')
  const command = (name, ...args) => vscode.commands.executeCommand(name, doc.uri, ...args)
  const fixes = await command('vscode.executeCodeActionProvider', diagnostics()[0].range, 'quickfix')
  const fix = fixes.find(f => f.edit)
  assert.ok(fix && await vscode.workspace.applyEdit(fix.edit))
  for (let i = 0; i < 100 && diagnostics().length; ++i) await delay(50)
  assert.deepEqual(diagnostics(), [])
  assert.match(doc.getText(), /main\(\) uses io/)
  const hovers = await command('vscode.executeHoverProvider', new vscode.Position(1, 1))
  assert.ok(hovers.some(h => h.contents.some(c => c.value?.includes('Add one.'))))
  const edits = await command('vscode.executeFormatDocumentProvider', { tabSize: 1, insertSpaces: true })
  const format = new vscode.WorkspaceEdit()
  format.set(doc.uri, edits)
  assert.ok(await vscode.workspace.applyEdit(format))
  assert.match(doc.getText(), /uint: x\+1/)
  await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
  await checkRename()
  await checkReadingPane()
}

async function checkReadingPane() {
  const folder = vscode.workspace.workspaceFolders?.filter(f => f.uri.scheme === 'file').at(-1)
  const root = await fs.mkdtemp(path.join(folder?.uri.fsPath ?? require('node:os').tmpdir(), '.qq-reading-test-'))
  const uri = vscode.Uri.file(path.join(root, 'main.qq'))
  const report = vscode.Uri.file(path.join(root, 'report.qq'))
  const original = 'import report\nmain() uint: report.summarize(2)\n'
  const config = vscode.workspace.getConfiguration('qq')
  const previous = config.inspect('readingStyle').globalValue
  try {
    await fs.writeFile(uri.fsPath, original)
    await fs.writeFile(report.fsPath, 'summarize(n uint) uint: n+1\n')
    const source = await vscode.workspace.openTextDocument(uri)
    await vscode.window.showTextDocument(source)
    await vscode.commands.executeCommand('qq.readAs', 1)
    const view = vscode.window.activeTextEditor.document
    assert.equal(view.uri.scheme, 'qq-read')
    assert.ok(view.uri.path.endsWith('/main.qq.py'))
    async function checkDefinition(doc) {
      const index = doc.getText().indexOf('summarize(')
      assert.ok(index >= 0, doc.getText())
      const at = doc.positionAt(index)
      const hits = await vscode.commands.executeCommand('vscode.executeDefinitionProvider', doc.uri, at)
      assert.deepEqual(hits.map(hit => hit.uri.toString()), [report.toString()], doc.languageId + ' ' + doc.getText())
    }
    await checkDefinition(view)
    const plain = await vscode.languages.setTextDocumentLanguage(view, 'plaintext')
    await checkDefinition(plain)
    assert.ok(!source.isDirty)
    const update = new vscode.WorkspaceEdit()
    update.insert(uri, source.positionAt(original.indexOf('2')), '4')
    assert.ok(await vscode.workspace.applyEdit(update))
    for (let i = 0; i < 100 && !plain.getText().includes('summarize(42)'); ++i) await delay(50)
    assert.match(plain.getText(), /summarize\(42\)/)
    await checkDefinition(plain)
    assert.equal(await fs.readFile(uri.fsPath, 'utf8'), original)
  } finally {
    await config.update('readingStyle', previous, vscode.ConfigurationTarget.Global)
    const source = vscode.workspace.textDocuments.find(doc => doc.uri.toString() === uri.toString())
    if (source) {
      await vscode.window.showTextDocument(source)
      await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
    }
    await fs.rm(root, { recursive: true, force: true })
  }
}
