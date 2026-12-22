const assert = require('node:assert/strict')
const { setTimeout: delay } = require('node:timers/promises')

exports.checkReader = async function (bytes) {
  const { makeReader } = require('./reading/reader')
  const read = await makeReader(bytes)
  const preview = await makeReader(bytes, { linesOnly: true })
  const nativeInstance = WebAssembly.Instance
  try {
    WebAssembly.Instance = class {
      constructor() {
        return {exports:{memory:new WebAssembly.Memory({initial:1}),qq_alloc:()=>0,main:()=>0}}
      }
    }
    const missingFree = await makeReader(bytes)
    assert.equal(missingFree('main()', 1).text, 'Reading paused. Finish the qq expression to resume.')
  } finally {
    WebAssembly.Instance = nativeInstance
  }
  for (const style of [1, 2, 3]) {
    const project = source => {
      const view = read(source + '\n', style)
      assert.ok(!view.paused && !view.mixed, view.text)
      return view.text
    }
    const source = 'struct Triple: x,y,z uint\n_submit<F>(t Triple,job F) uint: t.x+job()\ndemo() uint:\n _submit(Triple{x=1 y=2 z=3},move || {\n  4\n })\n'
    const { sites, ...task } = read(source, style)
    assert.deepEqual(preview(source, style), task)
    assert.ok(sites.length && !task.paused && !task.mixed && task.lines.every((n, i, lines) => !i || lines[i - 1] <= n), task.text)
    const update = project('mut total = 0\nset(x uint) uses state: total=x')
    assert.match(update, style === 1 ? /global total\n +total = x/ : /^\s+total = x$/m)
    const pairs = project('import std/map\nscan(m map.Map<str,uint>) uses io alloc:\n for _,v in m.iter(): print_u(v)')
    assert.doesNotMatch(pairs, /enumerate\(|\.entries\(\)/)
    const nestedChoice = project('f(x uint,bp uint) uint:\n bp+=if x<184 { if x<80: 5 else: 6 } else { if x<248: 7 else: 8 }\n bp')
    assert.match(nestedChoice, style === 1 ? /bp \+= .* if .* else / : style === 2 ? /bp \+= .*\?/ : /bp \+= func\(\) auto/)
    if (style === 2) {
      const callback = project('take<F>(f F, n uint) uint: f(n)\nmain() uint: take(|x uint| { y=x; y+=1; y }, 0)')
      assert.match(callback, /=> \{\s+let y = x\s+y \+= 1\s+return y\s+\}/)
      const branch = project('take<F>(f F, n uint) uint: f(n)\nmain() uint: take(|x uint| if x>0 { y=x+1; y } else { y=x-1; y }, 0)')
      assert.match(branch, /=> \{\s+if \(x > 0\) \{\s+const y = x \+ 1\s+return y\s+\} else \{\s+const y = x - 1\s+return y\s+\}/)
    }
    const indexed = project('pick(i *uint) bool { *i=1; true }\nf():\n data uint[2]\n i=0\n data[i]=if pick(&i): 7 else: 9')
    assert.match(indexed, [/ref\(data\[i\]\).*pick\(/s, /data\[i\] = pick\(/, /&data\[i\]; pick\(/][style - 1])
    const store = project('store(p *uint, pair ?(uint,uint)) uses mem:\n i,n=pair else return\n result2=n+1\n *(p+i*uint.size)=result2')
    assert.doesNotMatch(store, /\bresult2 :?= pair\b/)
    if (style === 2) assert.match(store, /n \+ 1(?:;\s+\(|\s+;\()/)
    const work = call => project(`check(n) uint!bad:\n if n==0: fail bad\n n\nf(n) uint!bad:\n _=${call}\n 7`)
    for (const call of ['check(n)', 'check(check(n)?)']) {
      assert.notEqual(work(call), work(call + '?'))
    const callback = project('sum(n uint) uint:\n total=0\n each(n, move || {\n  total+=1\n  total\n }, 0)\n total')
    if (style === 1) assert.match(callback, /def task\(\):\n\s+nonlocal total\n/)
    const unpack = project('take<F>(f F,n uint) uint: f(n)\nmain() uint:\n a=0\n b=0\n take(move |x uint| { a,b=(x,x+1); a+b },0)\n a+b')
    if (style === 1) assert.match(unpack, /nonlocal a, b\n/)
    }
    const byte = expr => project(`byte(n) uint: n+1\nf() uint: ${expr} as uint`)
    assert.notEqual(byte('byte(32)'), byte("' '"))
    const field = expr => project(`struct Cell: value *uint\nf(p *Cell): _=${expr}`)
    assert.notEqual(field('(*p).value'), field('*p.value'))
  }
}

exports.checkRename = async function () {
  const vscode = require('vscode')
  const fs = require('node:fs/promises')
  const path = require('node:path')
  const base = vscode.workspace.workspaceFolders?.find(folder => folder.uri.scheme === 'file')?.uri.fsPath ?? require('node:os').tmpdir()
  const root = await fs.mkdtemp(path.join(base, '.qq-rename-test-'))
  const originals = {
    'helper.qq': 'old(x uint) uint:x+1\n',
    'main.qq': 'import helper\nmain() { _="🦘é"; _=helper.old(x=2) }\n'
  }
  const helperUri = vscode.Uri.file(path.join(root, 'helper.qq'))
  const mainUri = vscode.Uri.file(path.join(root, 'main.qq'))
  try {
    for (const [name, text] of Object.entries(originals)) await fs.writeFile(path.join(root, name), text)
    const helper = await vscode.workspace.openTextDocument(helperUri)
    await vscode.window.showTextDocument(helper)
    await vscode.extensions.getExtension('a1eksis.qq').activate()
    const rename = () => vscode.commands.executeCommand('vscode.executeDocumentRenameProvider', helperUri, new vscode.Position(0, 1), 'renamed')
    const check = (plan, mainText) => {
      assert.ok(plan instanceof vscode.WorkspaceEdit)
      assert.equal(plan.entries().length, 2)
      assert.equal(plan.get(helperUri).length, 1)
      const edits = plan.get(mainUri)
      assert.equal(edits.length, 1)
      assert.equal(edits[0].range.start.line, 1)
      assert.equal(edits[0].range.start.character, mainText.split('\n')[1].indexOf('old'))
    }
    check(await rename(), originals['main.qq'])
    const main = await vscode.workspace.openTextDocument(mainUri)
    const unsaved = originals['main.qq'].replace('🦘é', '🚀🦘é').replace('x=2', 'x=4')
    const change = new vscode.WorkspaceEdit()
    change.replace(mainUri, new vscode.Range(main.positionAt(0), main.positionAt(main.getText().length)), unsaved)
    assert.ok(await vscode.workspace.applyEdit(change))
    const version = main.version
    const plan = await rename()
    check(plan, unsaved)
    assert.ok(await vscode.workspace.applyEdit(plan))
    assert.ok(main.version > version)
    assert.equal(helper.getText(), originals['helper.qq'].replace('old', 'renamed'))
    assert.equal(main.getText(), unsaved.replace('old', 'renamed'))
    for (const [name, text] of Object.entries(originals)) assert.equal(await fs.readFile(path.join(root, name), 'utf8'), text)
  } finally {
    for (const doc of vscode.workspace.textDocuments.filter(doc => doc.uri.scheme === 'file' && doc.uri.fsPath.startsWith(root + path.sep))) {
      await vscode.window.showTextDocument(doc)
      await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
    }
    await fs.rm(root, { recursive: true, force: true })
  }
}

exports.run = async function () {
  const vscode = require('vscode')
  const wasm = require('node:path').join(__dirname, 'dist/reader/app.wasm')
  await exports.checkReader(await require('node:fs/promises').readFile(wasm))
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
  await vscode.commands.executeCommand('editor.action.formatDocument')
  assert.match(doc.getText(), /uint: x\+1/)
  await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
  await exports.checkRename()

  const uri = vscode.Uri.joinPath(vscode.Uri.file(__dirname), '../../examples/latency/main.qq')
  const source = await vscode.workspace.openTextDocument(uri)
  await vscode.window.showTextDocument(source)
  const config = vscode.workspace.getConfiguration('qq')
  const previous = config.inspect('readingStyle').globalValue
  try {
    await vscode.commands.executeCommand('qq.readAs', 1)
    const view = vscode.window.activeTextEditor.document
    assert.equal(view.uri.scheme, 'qq-read')
    assert.ok(view.uri.path.endsWith('/main.qq.py'))
    const at = view.positionAt(view.getText().indexOf('summarize('))
    const hits = await vscode.commands.executeCommand('vscode.executeDefinitionProvider', view.uri, at)
    assert.ok(hits.some(hit => hit.uri.path.endsWith('/latency/report.qq')))
    assert.ok(!source.isDirty)
  } finally {
    await config.update('readingStyle', previous, vscode.ConfigurationTarget.Global)
  }
}
