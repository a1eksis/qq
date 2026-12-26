const {strict: assert} = require('node:assert')
const {readFileSync} = require('node:fs')
const mod = new WebAssembly.Module(readFileSync(process.argv[2]))
const max = (1n << 63n) - 1n
const limit = (1n << 64n) - 1n
const min = -(1n << 63n)
const ways = [0, 1, 2]
const origins = ways.map(BigInt)
const bounds = [0n, 1n, 2n, max - 1n, max, max + 1n, max + 2n, limit - 1n, limit]
const deltas = [min, min + 1n, -3n, -2n, -1n, 0n, 1n, 2n, 3n, max - 1n, max]
const imports = WebAssembly.Module.imports(mod).map(entry => entry.name)
assert(imports.includes('fd_seek') && imports.includes('proc_exit'))
assert(imports.every(name => ['fd_filestat_get', 'fd_seek', 'proc_exit'].includes(name)))

let state, instance
const host = {
  fd_filestat_get(fd, out) {
    assert.equal(fd, 7)
    state.calls.push(['stat'])
    if (state.noStat) return 76
    new DataView(instance.exports.memory.buffer).setBigUint64(out + 32, state.size, true)
    return 0
  },
  fd_seek(fd, delta, how, out) {
    assert.equal(fd, 7)
    assert(ways.includes(how))
    state.calls.push([how, delta])
    if (state.stop === 'query' && how === 1 && delta === 0n) return 29
    if (state.stop === 'commit' && how === 0) return 29
    const base = how === 1 ? state.cursor : how === 2 ? state.size : 0n
    const proposed = base + delta
    if (proposed < 0n || proposed > limit) return 28
    state.cursor = proposed
    new DataView(instance.exports.memory.buffer).setBigUint64(out, proposed, true)
    return 0
  },
  proc_exit(code) { assert.fail('unexpected exit ' + code) },
}
instance = new WebAssembly.Instance(mod, {wasi_snapshot_preview1: host})

function check(cursor, size, delta, how, stop) {
  state = {cursor, size, calls: [], stop}
  const seen = instance.exports.seek_probe(7n, delta, how)
  const base = how === 1n ? cursor : how === 2n ? size : 0n
  const desired = base + delta
  const valid = origins.includes(how) && desired >= 0n && desired <= max
  const successful = valid && !stop
  const context = JSON.stringify({cursor: String(cursor), size: String(size), delta: String(delta), how: String(how), stop, seen: String(seen), desired: String(desired), calls: state.calls}, (_, value) => typeof value === 'bigint' ? String(value) : value)
  assert.equal(seen, successful ? desired : -1n, context)
  assert.equal(state.cursor, successful ? desired : cursor, context)
  if (!origins.includes(how)) assert.deepEqual(state.calls, [])
}

let cases = 0
for (const cursor of bounds) for (const size of bounds) {
  for (const delta of deltas) for (const how of [...origins, -1n, 3n]) {
    check(cursor, size, delta, how)
    cases++
  }
}
for (const [delta, how, stop] of [[0n, 1n, 'query'], [1n, 0n, 'commit']]) {
  check(2n, 6n, delta, how, stop)
  cases++
}
for (const [cursor, size, delta, expected] of [
  [2n, 6n, 1n, 7n], [2n, 6n, -2n, 4n],
]) {
  state = {cursor, size, calls: [], noStat: true}
  const seen = instance.exports.seek_probe(7n, delta, 2n)
  assert.equal(seen, expected, `END without FD_FILESTAT_GET, delta ${delta}`)
  assert.equal(state.cursor, expected, `END cursor without FD_FILESTAT_GET, delta ${delta}`)
  cases++
}
for (const cursor of [2n, max + 2n]) {
  state = {cursor, size: max, calls: [], noStat: true}
  const seen = instance.exports.seek_probe(7n, 1n, 2n)
  assert.equal(seen, -1n, 'out-of-range END result without FD_FILESTAT_GET')
  assert.equal(state.cursor, cursor, 'restore cursor after out-of-range END without FD_FILESTAT_GET')
  cases++
}
console.log(`PASS ${cases} emitted seek boundary and cursor-preservation cases`)
