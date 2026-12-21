// Count the source and optional input texts for every attempt, including failed tasks.
const fs = require('node:fs')
const path = require('node:path')
const assert = require('node:assert/strict')
const tokenizer = process.env.QQ_TIKTOKEN_PATH
const { getEncoding } = require(tokenizer ? path.resolve(tokenizer) : 'js-tiktoken')
const texts = xs => Array.isArray(xs) && xs.every(s => typeof s === 'string')

function score(rows) {
  const seen = new Set()
  const runs = new Map()
  const missingInputs = new Set()
  for (const [i, { run, task, result, attempts, inputs }] of rows.entries()) {
    const key = JSON.stringify([run, task])
    const valid = [run, task].every(s => typeof s === 'string' && s.trim()) &&
      ['pass', 'fail', 'unsupported'].includes(result) &&
      texts(attempts) && (inputs === undefined || texts(inputs) && inputs.length === attempts.length) &&
      (result !== 'pass' || attempts.length > 0) &&
      (result !== 'unsupported' || attempts.length === 0)
    if (!valid || seen.has(key)) throw new Error('Invalid or duplicate trial on line ' + (i + 1))
    seen.add(key)
    if (!runs.has(run)) runs.set(run, { run, tasks: 0, unsupported: 0, first_pass: 0, verified: 0, attempts: 0 })
    const group = runs.get(run)
    if (result === 'unsupported') {
      group.unsupported++
      continue
    }
    if (!inputs) missingInputs.add(run)
    group.tasks++
    group.attempts += attempts.length
    if (result === 'pass') {
      group.verified++
      if (attempts.length === 1) group.first_pass++
    }
  }
  for (const group of runs.values()) {
    group.first_pass_rate = group.tasks ? group.first_pass / group.tasks : null
  }
  for (const name of ['cl100k_base', 'o200k_base']) {
    const enc = getEncoding(name)
    for (const group of runs.values()) {
      group[name] = { initial: 0, repairs: 0 }
      if (group.tasks && !missingInputs.has(group.run)) group[name].inputs = { initial: 0, repairs: 0 }
    }
    for (const { run, attempts, inputs } of rows) {
      const counts = runs.get(run)[name]
      attempts.forEach((s, i) => {
        const phase = i ? 'repairs' : 'initial'
        counts[phase] += enc.encode(s, [], []).length
        if (counts.inputs) counts.inputs[phase] += enc.encode(inputs[i], [], []).length
      })
    }
    for (const group of runs.values()) {
      const counts = group[name]
      counts.total = counts.initial + counts.repairs
      counts.source_per_verified = group.verified ? counts.total / group.verified : null
      if (counts.inputs) {
        const text = counts.total + counts.inputs.initial + counts.inputs.repairs
        counts.text_per_verified = group.verified ? text / group.verified : null
      }
    }
  }
  return [...runs.values()]
}

if (process.argv[2] === '--test') {
  const row = { run: 'qq', task: 'one', result: 'pass', attempts: ['x'] }
  const retry = { ...row, task: 'two', result: 'fail', attempts: ['x', 'y'], inputs: ['x', 'x y'] }
  const [a, b, c, d] = score([row, { ...row, task: 'two', attempts: ['x', 'y'] },
    { ...row, task: 'three', result: 'fail', attempts: ['x', 'y', 'x y'] }, { ...row, run: 'other', result: 'fail' },
    { ...row, task: 'four', result: 'unsupported', attempts: [] },
    { ...row, run: 'unavailable', result: 'unsupported', attempts: [] },
    { ...retry, run: 'other' }, { ...row, run: 'logged', inputs: ['x'] }, { ...retry, run: 'logged' }])
  assert.deepEqual([a.tasks, a.unsupported, a.first_pass, a.verified, a.attempts], [3, 1, 1, 2, 6])
  assert.deepEqual([a.first_pass_rate, b.first_pass_rate, c.first_pass_rate], [1 / 3, 0, null])
  assert.deepEqual(a.cl100k_base, { initial: 3, repairs: 4, total: 7, source_per_verified: 3.5 })
  assert.deepEqual(a.o200k_base, a.cl100k_base)
  assert.equal(b.o200k_base.source_per_verified, null)
  assert.equal(b.o200k_base.text_per_verified, undefined)
  assert.deepEqual(d.o200k_base.inputs, { initial: 2, repairs: 2 })
  assert.equal(d.o200k_base.text_per_verified, 7)
  assert.deepEqual(d.cl100k_base, d.o200k_base)
  assert.throws(() => score([{ ...retry, inputs: ['x'] }]), /Invalid/)
  assert.throws(() => score([row, row]), /duplicate/)
  assert.throws(() => score([{ ...row, attempts: [] }]), /Invalid/)
} else {
  const lines = fs.readFileSync(0, 'utf8').trim().split(/\r?\n/)
  const rows = lines.map((line, i) => {
    try { return JSON.parse(line) } catch { throw new Error('Invalid JSON on line ' + (i + 1)) }
  })
  console.log(JSON.stringify(score(rows), null, 2))
}
