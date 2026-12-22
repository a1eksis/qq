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
    const indexed = project('pick(i *uint) bool { *i=1; true }\nf():\n data uint[2]\n i=0\n data[i]=if pick(&i): 7 else: 9')
    assert.match(indexed, [/ref\(data\[i\]\).*pick\(/s, /data\[i\] = pick\(/, /&data\[i\]; pick\(/][style - 1])
    const store = project('store(p *uint, pair ?(uint,uint)) uses mem:\n i,n=pair else return\n result2=n+1\n *(p+i*uint.size)=result2')
    assert.doesNotMatch(store, /\bresult2 :?= pair\b/)
    if (style === 2) assert.match(store, /n \+ 1(?:;\s+\(|\s+;\()/)
    const work = call => project(`check(n) uint!bad:\n if n==0: fail bad\n n\nf(n) uint!bad:\n _=${call}\n 7`)
    for (const call of ['check(n)', 'check(check(n)?)']) {
      assert.notEqual(work(call), work(call + '?'))
    }
    const byte = expr => project(`byte(n) uint: n+1\nf() uint: ${expr} as uint`)
    assert.notEqual(byte('byte(32)'), byte("' '"))
    const field = expr => project(`struct Cell: value *uint\nf(p *Cell): _=${expr}`)
    assert.notEqual(field('(*p).value'), field('*p.value'))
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
