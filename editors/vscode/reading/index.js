const v = require('vscode')
const path = require('node:path')
const { Views } = require('./views')
const { mapped, connect, providers, visible, select } = require('./navigation')
const qq = d => d?.uri.scheme === 'file' && d.languageId === 'qq'
function tab(doc) {
  if (!doc) return
  const uri = doc.uri.toString()
  return v.window.tabGroups.all.flatMap(g => g.tabs).find(t => t.input?.uri?.toString() === uri)
}
const config = () => v.workspace.getConfiguration('qq')

function activate(context) {
  const { configuration } = context.extension.packageJSON.contributes
  const styles = configuration.properties['qq.readingStyle'].enum
  const selected = () => Math.max(0, styles.indexOf(config().get('readingStyle')))
  const views = new Views(context.asAbsolutePath('dist/reader/app.wasm'))
  const book = v.window.createStatusBarItem('qq.reading', v.StatusBarAlignment.Right, 101)
  book.name = 'qq reading style'
  book.command = 'qq.readAs'
  let style = selected(), last = style || 1, pair, busy = false, skipped

  async function close(doc) {
    const item = tab(doc)
    if (item && doc.uri.scheme === 'qq-read' && !item.isPinned && !item.isDirty && !doc.isDirty)
      await v.window.tabGroups.close(item, true)
  }

  async function current() {
    const ed = v.window.activeTextEditor
    if (!ed) return
    const { document, selection } = ed
    if (qq(document)) return { source: document, pos: selection.active }
    const r = views.get(document.uri)
    if (!r || r.fixed) return
    const source = await v.workspace.openTextDocument(r.source)
    return { source, pos: mapped(r, source, document, selection.active, true).point }
  }

  async function present({ source, pos }, follow = false) {
    const old = pair?.view
    const left = visible(source)
    if (!style) {
      pair = undefined
      if (!follow) await v.window.showTextDocument(source, {
        viewColumn: left?.viewColumn, selection: select(source.validatePosition(pos)), preview: false
      })
      return close(old)
    }
    const r = await views.open(source, style)
    const view = await v.workspace.openTextDocument(r.uri)
    if (source.isClosed || view.isClosed || follow && !visible(source)) return
    // F12 can open a real file over the reading. Put the two editors back in their original groups.
    const jumped = follow && pair && left?.viewColumn === pair.right && visible(pair.source)
    if (jumped && pair.right === pair.left + 1 && v.window.tabGroups.activeTabGroup.activeTab?.isPreview && !source.isDirty)
      await v.commands.executeCommand('workbench.action.moveEditorToLeftGroup')
    const primary = jumped || !left ? await v.window.showTextDocument(source, {
      viewColumn: jumped ? pair.left : v.ViewColumn.Active, selection: select(pos), preview: !!jumped
    }) : left
    const right = pair && pair.right !== primary.viewColumn ? pair.right : primary.viewColumn + 1
    const group = v.window.tabGroups.all.find(g => g.viewColumn === right)
    const preview = !group?.tabs.some(t => t.isPreview && t.input?.uri?.scheme !== 'qq-read')
    const { point } = mapped(r, source, view, pos)
    const ed = await v.window.showTextDocument(view, { viewColumn: right, selection: select(point), preview, preserveFocus: follow })
    pair = { source, view, r, left: primary.viewColumn, right: ed.viewColumn, style }
    if (old !== view) await close(old)
  }

  async function compare({ source }) {
    if (!source.isDirty) return v.window.setStatusBarMessage('qq · The file matches the saved version.', 3000)
    const before = new TextDecoder('utf-8', { fatal: true }).decode(await v.workspace.fs.readFile(source.uri))
    const left = await views.open(source, last, before, '.before')
    const right = await views.open(source, last, source.getText(), '.now')
    const title = path.basename(source.fileName) + ' · ' + styles[last] + ' · saved ↔ current'
    await v.commands.executeCommand('vscode.diff', left.uri, right.uri, title, { preview: false })
  }

  async function choose(value) {
    const state = await current()
    if (!state) return
    const { source } = state
    if (typeof value !== 'number' && value !== 'diff') {
      const items = styles.slice(1).map((label, i) => ({
        label, value: i + 1,
        description: style === i + 1 ? 'Current' : i === 1 ? 'With types (.ts)' : ''
      }))
      if (source.isDirty) items.push({ label: '$(diff) Compare changes', value: 'diff' })
      if (style) items.push({ label: '$(close) Turn off reading', value: 0 })
      value = (await v.window.showQuickPick(items, { placeHolder: 'Read qq files beside the source' }))?.value
    }
    if (value === 'diff') return compare(state)
    if (!styles[value] || source.isClosed) return
    style = value
    if (style) last = style
    skipped = undefined
    await present(state)
    if (selected() !== style) {
      const cfg = config()
      const global = cfg.inspect('readingStyle').workspaceValue === undefined
      await cfg.update('readingStyle', styles[style], global)
    }
  }

  async function run(action, automatic = false) {
    if (busy) return
    busy = true
    try { await action() }
    catch (error) {
      if (!automatic) throw error
      const doc = v.window.activeTextEditor?.document
      if (doc) skipped = { doc, version: doc.version }
      v.window.setStatusBarMessage('qq · ' + error.message, 3500)
    } finally { busy = false; refresh() }
  }

  function update(ed) {
    if (busy) return false
    const focus = ed?.document
    const r = focus && views.get(focus.uri)
    if (r && pair?.view === focus) ed = v.window.visibleTextEditors.find(e => e.viewColumn === pair.left && qq(e.document)) || ed
    const doc = ed?.document
    if (pair && (!style || doc?.uri.scheme === 'file' && !qq(doc) && ed.viewColumn === pair.left)) {
      const old = pair.view
      pair = undefined
      void run(() => close(old), true)
    }
    if (r?.fixed || !qq(doc) && !r) {
      book.hide()
      return false
    }
    const open = pair && visible(pair.view)
    if (pair && !open && ed.viewColumn !== pair.right && !tab(pair.view)) {
      if (doc === pair.source) skipped = { doc, version: doc.version }
      pair = undefined
    }
    if (skipped?.doc !== doc || skipped.version !== doc.version) skipped = undefined
    const on = style && (r || open && pair?.source === doc)
    const view = (r || pair?.r)?.view
    const suffix = view?.paused ? ' · paused' : view?.mixed ? ' + qq' : ''
    book.text = '$(book) ' + (on ? styles[style] + suffix : 'Read beside') + ' $(chevron-down)'
    book.tooltip = on ? 'Switch reading style or turn it off' : 'Choose how to read qq files'
    book.show()
    if (style && qq(doc) && !skipped &&
      (!pair || pair.style !== style || pair.source !== doc || !open) &&
      (!pair || ed.viewColumn === pair.left || ed.viewColumn === pair.right && visible(pair.source))) {
      void run(() => present({ source: doc, pos: ed.selection.active }, true), true)
      return false
    }
    return !!on
  }
  const command = (id, fn) => v.commands.registerCommand('qq.' + id, arg => run(() => choose(fn(arg))))
  context.subscriptions.push(views, book,
    v.workspace.registerTextDocumentContentProvider('qq-read', views),
    command('readAs', arg => arg), command('toggleReading', () => style && pair ? 0 : last),
    command('readSource', () => 0), command('readDiff', () => 'diff'),
    v.workspace.onDidCloseTextDocument(doc => views.release(doc)),
    v.workspace.onDidChangeConfiguration(e => {
      if (!e.affectsConfiguration('qq.readingStyle')) return
      style = selected()
      if (style) last = style
      skipped = undefined
      refresh()
    }))
  const refresh = connect(views, context.subscriptions, update, () => pair)
  providers(views, context.subscriptions)
  refresh()
}
module.exports = { activate }
