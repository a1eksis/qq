// Count the source and optional input texts for every attempt, including failed tasks.
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const assert = require('node:assert/strict')
const tokenizerRequest = process.env.QQ_TIKTOKEN_PATH
  ? path.resolve(process.env.QQ_TIKTOKEN_PATH)
  : 'js-tiktoken'
const tokenizerEntry = require.resolve(tokenizerRequest)
const { getEncoding } = require(tokenizerEntry)
function tokenizerMetadata(entry) {
  let directory = path.dirname(entry)
  while (path.dirname(directory) !== directory) {
    const packagePath = path.join(directory, 'package.json')
    if (fs.existsSync(packagePath)) {
      const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8'))
      if (pkg.name === 'js-tiktoken') {
        const entrypointSha256 = crypto.createHash('sha256')
          .update(fs.readFileSync(entry))
          .digest('hex')
        return { package: pkg.name, version: pkg.version, entrypoint_sha256: entrypointSha256 }
      }
    }
    directory = path.dirname(directory)
  }
  throw new Error('Could not identify the js-tiktoken package for ' + entry)
}
const tokenizerInfo = tokenizerMetadata(tokenizerEntry)
const texts = xs => Array.isArray(xs) && xs.every(s => typeof s === 'string')
const nonblank = s => typeof s === 'string' && s.trim().length > 0
const fields = new Set(['run', 'task', 'result', 'attempts', 'post_verification_attempts', 'inputs', 'acceptance', 'retry_budget'])

function score(rows) {
  if (!Array.isArray(rows) || !rows.length) throw new Error('No trials to score')
  const seen = new Set()
  const runs = new Map()
  const tasks = new Map()
  const missingInputs = new Set()
  for (const [i, row] of rows.entries()) {
    if (!row || Array.isArray(row) || typeof row !== 'object' || Object.keys(row).some(k => !fields.has(k))) {
      throw new Error('Invalid trial on line ' + (i + 1))
    }
    const { run, task, result, attempts, post_verification_attempts, inputs, acceptance, retry_budget } = row
    const key = JSON.stringify([run, task])
    const valid = [run, task].every(nonblank) &&
      ['pass', 'fail', 'unsupported'].includes(result) &&
      texts(attempts) &&
      (post_verification_attempts === undefined || texts(post_verification_attempts) &&
        result === 'pass' && post_verification_attempts.every(nonblank)) &&
      (inputs === undefined || texts(inputs) && inputs.length === attempts.length) &&
      (result === 'unsupported' ? attempts.length === 0 : attempts.length > 0 && attempts.every(nonblank)) &&
      (acceptance === undefined || nonblank(acceptance)) &&
      (retry_budget === undefined || Number.isSafeInteger(retry_budget) && retry_budget >= 0 &&
        attempts.length - 1 <= retry_budget)
    if (!valid || seen.has(key)) throw new Error('Invalid or duplicate trial on line ' + (i + 1))
    seen.add(key)
    if (tasks.has(task)) {
      const prior = tasks.get(task)
      if (prior.acceptance !== acceptance || prior.retry_budget !== retry_budget) {
        throw new Error('Inconsistent acceptance or retry_budget for task ' + JSON.stringify(task))
      }
    } else tasks.set(task, { acceptance, retry_budget })
    if (!runs.has(run)) runs.set(run, { run, tokenizer: tokenizerInfo,
      tasks: 0, unsupported: 0, first_pass: 0, verified: 0, attempts: 0,
      post_verification_attempts: 0,
      metadata_checked: { acceptance: true, retry_budget: true } })
    const group = runs.get(run)
    group.metadata_checked.acceptance &&= acceptance !== undefined
    group.metadata_checked.retry_budget &&= retry_budget !== undefined
    if (result === 'unsupported') {
      group.unsupported++
      continue
    }
    if (!inputs) missingInputs.add(run)
    group.tasks++
    group.attempts += attempts.length
    group.post_verification_attempts += post_verification_attempts?.length || 0
    if (result === 'pass') {
      group.verified++
      if (attempts.length === 1) group.first_pass++
    }
  }
  for (const group of runs.values()) {
    if (group.tasks + group.unsupported !== tasks.size) throw new Error('Mismatched task IDs for run ' + JSON.stringify(group.run))
    group.first_pass_rate = group.tasks ? group.first_pass / group.tasks : null
  }
  for (const name of ['cl100k_base', 'o200k_base']) {
    const enc = getEncoding(name)
    for (const group of runs.values()) {
      group[name] = { initial: 0, repairs: 0, post_verification: { attempts: 0, total: 0 } }
      if (group.tasks && !missingInputs.has(group.run)) group[name].inputs = { initial: 0, repairs: 0 }
    }
    for (const { run, attempts, post_verification_attempts = [], inputs } of rows) {
      const counts = runs.get(run)[name]
      attempts.forEach((s, i) => {
        const phase = i ? 'repairs' : 'initial'
        counts[phase] += enc.encode(s, [], []).length
        if (counts.inputs) counts.inputs[phase] += enc.encode(inputs[i], [], []).length
      })
      for (const source of post_verification_attempts) {
        counts.post_verification.attempts++
        counts.post_verification.total += enc.encode(source, [], []).length
      }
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
  const unsupported = task => ({ ...row, task, result: 'unsupported', attempts: [] })
  const qq = [row, { ...row, task: 'two', attempts: ['x', 'y'] },
    { ...row, task: 'three', result: 'fail', attempts: ['x', 'y', 'x y'] }, unsupported('four')]
  const other = [{ ...row, result: 'fail' }, retry, unsupported('three'), unsupported('four')]
  const logged = [{ ...row, inputs: ['x'] }, retry, unsupported('three'), unsupported('four')]
  const [a, b, c, d] = score([...qq, ...other.map(r => ({ ...r, run: 'other' })),
    ...qq.map(r => ({ ...unsupported(r.task), run: 'unavailable' })),
    ...logged.map(r => ({ ...r, run: 'logged' }))])
  assert.deepEqual([a.tasks, a.unsupported, a.first_pass, a.verified, a.attempts], [3, 1, 1, 2, 6])
  assert.equal(a.tokenizer.package, 'js-tiktoken')
  assert.ok(/^\d+\.\d+\.\d+$/.test(a.tokenizer.version))
  assert.ok(/^[0-9a-f]{64}$/.test(a.tokenizer.entrypoint_sha256))
  assert.deepEqual([a.first_pass_rate, b.first_pass_rate, c.first_pass_rate], [1 / 3, 0, null])
  assert.deepEqual(a.cl100k_base, {
    initial: 3, repairs: 4, total: 7, post_verification: { attempts: 0, total: 0 }, source_per_verified: 3.5,
  })
  assert.deepEqual(a.o200k_base, a.cl100k_base)
  assert.equal(b.o200k_base.source_per_verified, null)
  assert.equal(b.o200k_base.text_per_verified, undefined)
  assert.deepEqual(d.o200k_base.inputs, { initial: 2, repairs: 2 })
  assert.equal(d.o200k_base.text_per_verified, 7)
  assert.deepEqual(d.cl100k_base, d.o200k_base)
  const repeated = score([{
    run: 'rust_repeat', task: 'one', result: 'pass', attempts: ['x', 'y'],
    post_verification_attempts: ['x y'],
  }])[0]
  assert.equal(repeated.attempts, 2)
  assert.equal(repeated.post_verification_attempts, 1)
  assert.deepEqual(repeated.o200k_base.post_verification, { attempts: 1, total: 2 })
  assert.equal(repeated.o200k_base.source_per_verified, 2)
  assert.throws(() => score([{ ...row, result: 'fail', post_verification_attempts: ['y'] }]), /Invalid/)
  assert.throws(() => score([{ ...row, post_verification_attempts: [' '] }]), /Invalid/)
  assert.deepEqual(a.metadata_checked, { acceptance: false, retry_budget: false })
  const recorded = { ...row, acceptance: 'square-suite-v1', retry_budget: 1 }
  const recordedTwo = { ...recorded, task: 'two', acceptance: 'other-suite-v1', retry_budget: 0 }
  const measured = score([recorded, recordedTwo,
    { ...recordedTwo, run: 'rust' }, { ...recorded, run: 'rust', attempts: ['x', 'y'] }])
  assert.deepEqual(measured.map(r => r.metadata_checked), [
    { acceptance: true, retry_budget: true }, { acceptance: true, retry_budget: true }])
  assert.throws(() => score([row, { ...row, run: 'rust', task: 'different' }]), /Mismatched task IDs/)
  assert.throws(() => score([row, { ...row, task: 'two' }, { ...row, run: 'rust' }]), /Mismatched task IDs/)
  for (const field of ['acceptance', 'retry_budget']) {
    const missing = { ...recorded, run: 'rust' }
    delete missing[field]
    assert.throws(() => score([recorded, missing]), /Inconsistent/)
    assert.throws(() => score([recorded, { ...recorded, run: 'rust', [field]: field === 'acceptance' ? 'other' : 2 }]), /Inconsistent/)
  }
  for (const value of [null, '', ' ', 1, [], {}]) {
    assert.throws(() => score([{ ...row, acceptance: value }]), /Invalid/)
  }
  for (const value of [null, -1, 0.5, '1', Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => score([{ ...row, retry_budget: value }]), /Invalid/)
  }
  assert.throws(() => score([{ ...retry, retry_budget: 0 }]), /Invalid/)
  for (const result of ['pass', 'fail']) {
    for (const attempts of [[], [''], [' '], ['x', '']]) {
      assert.throws(() => score([{ ...row, result, attempts }]), /Invalid/)
    }
  }
  for (const invalid of [null, [], 'text', true, 3, { ...row, retryBudget: 1 }]) {
    assert.throws(() => score([invalid]), /Invalid/)
  }
  assert.throws(() => score([]), /No trials/)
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
