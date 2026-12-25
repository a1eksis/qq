// Direct host checks for the generated browser input imports.
const assert = require('node:assert/strict');
const fs = require('node:fs');

const file = process.argv[2];
if (!file) throw Error('usage: web_input.cjs qq_web.js');

class Target {
  constructor() { this.listeners = new Map(); }
  addEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    list.push(fn);
    this.listeners.set(type, list);
  }
  dispatch(type, event = {}) {
    for (const fn of this.listeners.get(type) || []) fn({...event, type, target: this});
  }
}

(async () => {
  const {createWebImports} = await import('data:text/javascript;base64,' + fs.readFileSync(file).toString('base64'));
  const body = new Target();
  const view = new Target();
  view.navigator = {
    getGamepads: () => [{connected: true,
      buttons: Array.from({length: 17}, (_, i) => ({value: i / 16})),
      axes: [.25, -.5, .75, -1, 0, 0, 0, 0]}],
  };
  const doc = new Target();
  doc.body = body;
  doc.defaultView = view;
  doc.createElement = () => new Target();
  doc.getElementById = () => body;
  const mem = new WebAssembly.Memory({initial: 1});
  const calls = [];
  const state = {mem, exports: {__qq_tbl: new Map([[0, (...args) => calls.push(args)]])}};
  const {env} = createWebImports(doc, state);
  // Output callbacks can grow memory and detach the view used for the write.
  const text = 'hé🟢';
  const bytes = new TextEncoder().encode(text);
  const writes = [];
  state.out = s => { writes.push([1, s]); mem.grow(1); };
  state.err = s => { writes.push([2, s]); mem.grow(1); };
  new Uint8Array(mem.buffer).set(bytes, 32);
  for (const fd of [1, 2]) assert.equal(env.write_fd(fd, 32, bytes.length), bytes.length);
  assert.deepEqual(writes, [[1, text], [2, text]]);
  const id = env.web_body();
  env.web_on_keydown(id, 0);
  env.web_on_keyup(id, 0);
  doc.dispatch('keydown', {keyCode: 65});
  body.dispatch('keydown', {keyCode: 65});
  assert.equal(env.web_key_held(65), 1);
  assert.deepEqual(calls.pop(), [65n]);
  body.dispatch('keydown', {key: 'ArrowLeft'});
  assert.equal(env.web_key_held(37), 1);
  assert.deepEqual(calls.pop(), [37n]);
  body.dispatch('keyup', {key: 'ArrowLeft'});
  assert.equal(env.web_key_held(37), 0);
  body.dispatch('keydown', {key: ' '});
  assert.equal(env.web_key_held(32), 1);
  assert.deepEqual(calls.pop(), [32n]);
  body.dispatch('keyup', {key: ' '});
  assert.equal(env.web_key_held(32), 0);
  view.dispatch('blur');
  assert.equal(env.web_key_held(65), 0);
  body.dispatch('keyup', {keyCode: 65});
  assert.equal(env.web_key_held(65), 0);
  // Capture and target see the same press. Repeats and late releases must not change the count.
  function key(type, event, held) {
    doc.dispatch(type, event);
    assert.equal(env.web_key_held(event.keyCode), held, type + ' ' + JSON.stringify(event));
    body.dispatch(type, event);
    assert.deepEqual(calls.pop(), [BigInt(event.keyCode)]);
    assert.equal(env.web_key_held(event.keyCode), held);
  }
  for (const [a, b] of [
    [{keyCode: 16, code: 'ShiftLeft'}, {keyCode: 16, code: 'ShiftRight'}],
    [{keyCode: 13}, {keyCode: 13, location: 3}],
  ]) {
    key('keydown', a, 1);
    key('keydown', b, 1);
    key('keydown', {...b, repeat: true}, 1);
    key('keyup', a, 1);
    key('keyup', b, 0);
    key('keydown', a, 1);
    view.dispatch('blur');
    key('keydown', b, 1);
    key('keyup', a, 1);
    key('keyup', b, 0);
  }
  body.dispatch('keydown', {key: 'A', code: 'KeyA'});
  body.dispatch('keyup', {key: 'a', code: 'KeyA'});
  assert.equal(env.web_key_held(65), 0);
  assert.equal(env.web_gamepad_count(), 1);
  const p = 128;
  assert.equal(env.web_gamepad(0, p), 1);
  const dv = new DataView(mem.buffer);
  assert.equal(dv.getFloat64(p + 8, true), .0625);
  assert.equal(dv.getFloat64(p + 136, true), .25);
  assert.equal(env.web_gamepad(1, p), 0);
  assert.equal(env.web_gamepad(0, mem.buffer.byteLength - 199), 0);
  console.log('generated browser input imports PASS');
})().catch(error => { console.error(error); process.exitCode = 1; });
