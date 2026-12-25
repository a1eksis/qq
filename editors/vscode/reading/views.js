const v = require('vscode')
const { readFile } = require('node:fs/promises')
const { makeReader, starts, bound } = require('./reader')

const extensions = ['', '.py', '.ts', '.go']
const normalize = text => text.replace(/\r\n/g, '\n')
const find = uri => v.workspace.textDocuments.find(doc => doc.uri.toString() === uri.toString())

// This relative root only exists on our virtual scheme. Real .qq.py files stay Python.
function readingUri(source, style, label = '') {
  // Network shares on different hosts can have the same path.
  const query = source.authority ? JSON.stringify([source.authority, label]) : label
  return v.Uri.from({ scheme: 'qq-read', path: 'qq' + source.path + extensions[style], query })
}

function sourcePosition(r, index) {
  const offsets = r.view.starts ??= starts(r.code)
  const row = bound(offsets, n => n > index) - 1
  return new v.Position(row, index - offsets[row])
}

class Views {
  constructor(wasm) { this.wasm = wasm }
  records = new Map()
  events = new v.EventEmitter()
  onDidChange = this.events.event

  dispose() {
    this.events.dispose()
    for (const r of this.records.values()) clearTimeout(r.timer)
    this.records.clear()
  }
  get(uri) { return this.records.get(uri.toString()) }

  async provideTextDocumentContent(uri) {
    const cached = this.get(uri)
    if (cached) return cached.view.text
    // Only a source already open in VS Code can restore a reading.
    const style = extensions.findIndex(ext => ext && uri.path.endsWith(ext))
    if (style > 0) {
      const source = v.workspace.textDocuments.find(doc => doc.uri.scheme === 'file' && doc.languageId === 'qq' &&
        readingUri(doc.uri, style).toString() === uri.toString())
      if (source) return (await this.open(source, style)).view.text
    }
    return 'Open the qq source to refresh this reading.'
  }

  update(r, code) {
    const view = this.project(code, r.style)
    const changed = view.text !== r.view?.text
    r.code = code
    r.view = view
    r.snapshot = undefined
    if (changed && find(r.uri)) this.events.fire(r.uri)
  }
  async open(source, style, snapshot, label = '') {
    this.reader ??= readFile(this.wasm).then(makeReader)
    this.project ??= await this.reader
    const code = normalize(snapshot ?? source.getText())
    const uri = readingUri(source.uri, style, label)
    const r = this.get(uri) || { source: source.uri, uri, style, fixed: !!label }
    if (code !== r.code) this.update(r, code)
    this.records.set(uri.toString(), r)
    return r
  }

  refresh(source) {
    if (source && source.uri.scheme !== 'file') return
    // VS Code may keep closed previews in memory. Only reparse visible readings.
    for (const { document } of v.window.visibleTextEditors) {
      const r = this.get(document.uri)
      if (!r || r.fixed) continue
      const doc = source || find(r.source)
      if (!doc || doc.uri.toString() !== r.source.toString()) continue
      clearTimeout(r.timer)
      r.timer = setTimeout(() => {
        if (doc.isClosed || document.isClosed) return
        const code = normalize(doc.getText())
        if (code === r.code) return
        this.update(r, code)
      }, 150)
    }
  }
  release(doc) {
    // A language change emits close and open for the same live document.
    if (!doc.isClosed) return
    const r = this.get(doc.uri)
    if (!r) return
    clearTimeout(r.timer)
    this.records.delete(doc.uri.toString())
  }
}

module.exports = { Views, normalize, sourcePosition }
