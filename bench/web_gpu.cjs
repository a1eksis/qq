// Real WebGPU execution complements the Node presenter test double.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const [root, playwright, executablePath] = process.argv.slice(2);
const {chromium} = require(playwright);
const directory = path.resolve(root);
const server = http.createServer((request, response) => {
  const url = new URL(request.url, 'http://localhost');
  if (url.pathname === '/favicon.ico') {
    response.writeHead(204).end();
    return;
  }
  const file = path.resolve(directory, '.' + url.pathname);
  if (!file.startsWith(directory + path.sep)) {
    response.writeHead(403).end();
    return;
  }
  try {
    const body = fs.readFileSync(file);
    response.setHeader('Content-Type', file.endsWith('.wasm') ? 'application/wasm' : file.endsWith('.js') ? 'text/javascript' : 'text/html');
    response.end(body);
  } catch (_) {
    response.writeHead(404).end();
  }
});

async function verifyLayout(page, shader, layout) {
  return page.evaluate(async ({shader, layout}) => {
    const {ready} = await import('./qq_web.js');
    const {state} = await ready;
    const device = state.gpu.dev;
    await device.queue.onSubmittedWorkDone();
    const record = shader.match(/struct SdfRect\s*\{[^}]+\}/)[0];
    const fields = layout.fields;
    if (layout.size !== 64 || fields.length !== 16) throw new Error('SdfRect ABI changed');
    const input = new Uint32Array(16);
    const expected = fields.map((field, index) => {
      if (!['f32', 'word'].includes(field.ty) || field.offset % 4 !== 0) throw new Error('unsupported record field');
      const bits = field.ty === 'f32' ? 0x3f800001 + index : 0x31415900 + index;
      input[field.offset / 4] = bits;
      return bits;
    });
    const values = fields.map((field, index) => {
      const expression = 'r.' + (field.name === '_pad' ? 'pad' : field.name);
      return `out[${index}]=${field.ty === 'f32' ? `bitcast<u32>(${expression})` : expression};`;
    }).join('\n');
    const module = device.createShaderModule({code: `${record}
@group(0) @binding(0) var<storage,read> data: array<SdfRect>;
@group(0) @binding(1) var<storage,read_write> out: array<u32>;
@compute @workgroup_size(1) fn main(){let r=data[0];${values}}`});
    const messages = await module.getCompilationInfo();
    const failures = messages.messages.filter(message => message.type === 'error');
    if (failures.length) throw new Error(JSON.stringify(failures));
    device.pushErrorScope('validation');
    const source = device.createBuffer({size: 64, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST});
    const destination = device.createBuffer({size: 64, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC});
    const readback = device.createBuffer({size: 64, usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ});
    try {
      device.queue.writeBuffer(source, 0, input);
      const pipeline = await device.createComputePipelineAsync({layout: 'auto', compute: {module, entryPoint: 'main'}});
      const group = device.createBindGroup({layout: pipeline.getBindGroupLayout(0), entries: [
        {binding: 0, resource: {buffer: source}}, {binding: 1, resource: {buffer: destination}},
      ]});
      const encoder = device.createCommandEncoder();
      const pass = encoder.beginComputePass();
      pass.setPipeline(pipeline);
      pass.setBindGroup(0, group);
      pass.dispatchWorkgroups(1);
      pass.end();
      encoder.copyBufferToBuffer(destination, 0, readback, 0, 64);
      device.queue.submit([encoder.finish()]);
      await readback.mapAsync(GPUMapMode.READ);
      const actual = Array.from(new Uint32Array(readback.getMappedRange()));
      readback.unmap();
      const error = await device.popErrorScope();
      if (error) throw new Error(error.message);
      if (actual.some((value, index) => value !== expected[index])) throw new Error(`GPU field layout mismatch ${actual}`);
      return {fields: fields.length, stride: layout.size};
    } finally {
      source.destroy();
      destination.destroy();
      readback.destroy();
    }
  }, {shader, layout});
}

const browserArgs = ['--no-sandbox', '--enable-unsafe-webgpu', '--use-angle=swiftshader', '--use-vulkan=swiftshader', '--enable-features=Vulkan', '--disable-vulkan-surface'];

function instrument(mode) {
  const trace = window.gpuTrace = {surfaces: [], buffers: [], bitmaps: 0, closes: 0, configure: 0, pipelines: 0, errors: []};
  const define = (prototype, name, wrap) => {
    const original = prototype[name];
    Object.defineProperty(prototype, name, {configurable: true, value: wrap(original)});
  };
  const NativeSurface = OffscreenCanvas;
  if (mode === 'missing-context-reset') Object.defineProperty(CanvasRenderingContext2D.prototype, 'reset', {value: undefined, configurable: true});
  if (mode === 'throwing-context' || mode === 'null-context') {
    define(HTMLCanvasElement.prototype, 'getContext', original => function(kind, ...args) {
      if (kind === '2d' && this.id === 'probe' && !trace.allowVisibleContext) {
        trace.allowVisibleContext = true;
        if (mode === 'throwing-context') throw Error('injected canvas context failure');
        return null;
      }
      return original.call(this, kind, ...args);
    });
  }
  if (mode === 'missing-offscreen') Object.defineProperty(window, 'OffscreenCanvas', {value: undefined, configurable: true});
  else {
    define(NativeSurface.prototype, 'getContext', original => function(kind, ...args) {
      const result = original.call(this, kind, ...args);
      if (kind === 'webgpu' && mode === 'null-gpu-context') return null;
      if (kind === 'webgpu' && result && !trace.surfaces.includes(result)) trace.surfaces.push(result);
      return result;
    });
    define(NativeSurface.prototype, 'transferToImageBitmap', original => function() {
      if (trace.failSnapshot) throw Error('injected snapshot failure');
      const bitmap = original.call(this);
      trace.bitmaps++;
      return bitmap;
    });
  }
  define(ImageBitmap.prototype, 'close', original => function() { trace.closes++; return original.call(this); });
  define(CanvasRenderingContext2D.prototype, 'drawImage', original => function(...args) {
    if (trace.failDraw) throw Error('injected presentation failure');
    return original.apply(this, args);
  });
  define(GPUCanvasContext.prototype, 'configure', original => function(descriptor) {
    trace.configure++;
    return original.call(this, mode === 'configure-rejection' && trace.configure <= 2 ? {...descriptor, format: 'r8unorm'} : descriptor);
  });
  define(GPUCanvasContext.prototype, 'unconfigure', original => function() {
    if (trace.failUnconfigure) throw Error('injected cleanup failure');
    return original.call(this);
  });
  define(GPUDevice.prototype, 'createRenderPipelineAsync', original => function(descriptor) {
    trace.pipelines++;
    const bad = mode === 'pipeline-rejection' ? {...descriptor, vertex: {...descriptor.vertex, entryPoint: 'missing_gpu_probe'}} : descriptor;
    return original.call(this, bad);
  });
  define(GPUDevice.prototype, 'createBuffer', original => function(descriptor) {
    if (trace.failGrowth && descriptor.size > 16384) throw Error('injected buffer allocation failure');
    const buffer = original.call(this, descriptor);
    trace.buffers.push({buffer, size: descriptor.size, usage: descriptor.usage, destroys: 0});
    return buffer;
  });
  define(GPUBuffer.prototype, 'destroy', original => function() {
    const record = trace.buffers.find(record => record.buffer === this);
    if (record) record.destroys++;
    return original.call(this);
  });
  define(GPUAdapter.prototype, 'requestDevice', original => async function(...args) {
    const device = await original.apply(this, args);
    device.addEventListener('uncapturederror', event => trace.errors.push(event.error.message));
    return device;
  });
}

async function evaluateProbe(page, mode) {
  return page.evaluate(async mode => {
    const {ready} = await import('./qq_web.js');
    const {state, instance} = await ready;
    const E = instance.exports, trace = window.gpuTrace, canvas = document.getElementById('probe');
    const pixel = (x = 5, y = 5, element = canvas) => Array.from(element.getContext('2d').getImageData(x, y, 1, 1).data);
    const equal = (actual, expected, label) => { if (JSON.stringify(actual) !== JSON.stringify(expected)) throw Error(label + ' ' + JSON.stringify(actual)); };
    const red = [221, 37, 19, 255], clear = [11, 23, 47, 255];
    const report = {mode, startedGpu: E.probe_started_gpu()};
    if (['pipeline-rejection', 'missing-offscreen', 'null-gpu-context', 'throwing-context', 'null-context'].includes(mode)) {
      equal(report.startedGpu, 0, 'failed host reported ready');
      equal(E.probe_ready(), 0, 'failed host retained canvas');
      equal(pixel(), red, 'boot fallback pixel');
      equal(E.probe_fallback(16, 16), 1, 'explicit fallback');
      equal(pixel(), red, 'fallback pixel');
      if (mode === 'pipeline-rejection') {
        equal(trace.pipelines, 1, 'async pipeline was not awaited');
        equal(state.gpu, null, 'failed pipeline retained device');
      } else if (mode === 'missing-offscreen') equal(trace.pipelines, 0, 'unsupported surface prepared pipeline');
      else {
        const transient = trace.buffers.filter(buffer => buffer.usage !== 136 || buffer.size !== 768);
        if (transient.some(buffer => buffer.destroys !== 1)) throw Error('context failure leaked buffers');
        if (mode !== 'null-gpu-context') {
          equal(E.probe_init(16, 16), 1, 'visible context retry failed');
          equal(E.probe_present(1, 16, 16), 1, 'visible context retry present');
          equal(pixel(), red, 'visible context retry pixel');
        }
      }
    } else if (mode === 'async-error') {
      equal(report.startedGpu, 1, 'GPU boot did not complete');
      const device = state.gpu.dev;
      const error = new Promise(resolve => device.addEventListener('uncapturederror', resolve, {once: true}));
      device.createBuffer({size: 4, usage: 0});
      device.queue.submit([]);
      try { await device.queue.onSubmittedWorkDone(); } catch (_) {}
      await Promise.race([error, new Promise((_, reject) => setTimeout(() => reject(Error('asynchronous validation event timeout')), 5000))]);
      equal(E.probe_ready(), 0, 'asynchronous error retained ready surface');
      equal(state.gpu, null, 'asynchronous error retained device');
      equal(E.probe_fallback(16, 16), 1, 'asynchronous error fallback');
      equal(pixel(), red, 'asynchronous error fallback pixel');
      equal(trace.errors.length, 1, 'asynchronous validation probe did not report an error');
      report.injectedValidationErrors = trace.errors.length;
      trace.errors = [];
      report.asyncFailure = true;
    } else if (mode === 'configure-rejection') {
      equal(report.startedGpu, 0, 'failed configure reported success');
      equal(E.probe_ready(), 0, 'failed configure cached entry');
      equal(pixel(), red, 'first configure fallback');
      equal(E.probe_init(16, 16), 0, 'same-dimension configure failure reported success');
      equal(E.probe_ready(), 0, 'second failure cached entry');
      equal(E.probe_fallback(16, 16), 1, 'second configure fallback');
      equal(pixel(), red, 'second configure pixel');
      const failedBuffers = trace.buffers.filter(buffer => buffer.usage !== 136 || buffer.size !== 768);
      if (!failedBuffers.length || failedBuffers.some(buffer => buffer.destroys !== 1)) throw Error('configure failure leaked buffers');
      equal(E.probe_init(16, 16), 1, 'configure retry failed');
      equal(E.probe_present(1, 16, 16), 1, 'configure retry present');
      equal(pixel(), red, 'configure retry pixel');
      report.configureAttempts = trace.configure;
    } else {
      equal(report.startedGpu, 1, 'GPU boot did not complete');
      equal(pixel(), red, 'first GPU pixel');
      equal(pixel(14, 14), clear, 'GPU clear pixel');
      const visible = canvas.getContext('2d'), visibleHandle = E.probe_context(16, 16);
      const mutations = [
        context => { context.globalAlpha = 0.5; },
        context => { context.translate(20, 0); },
        context => { context.beginPath(); context.rect(0, 0, 1, 1); context.clip(); },
        context => { context.globalCompositeOperation = 'destination-out'; context.filter = 'opacity(0)'; },
      ];
      for (const mutate of mutations) {
        if (typeof visible.reset === 'function') visible.reset(); else canvas.width = canvas.width;
        mutate(visible);
        equal(E.probe_present(1, 16, 16), 1, 'Canvas2D state reset present');
        equal(pixel(), red, 'Canvas2D state reset geometry');
        equal(pixel(14, 14), clear, 'Canvas2D state reset clear');
        equal(E.probe_context(16, 16), visibleHandle, 'Canvas2D reset changed guest handle');
        equal(canvas.getContext('2d') === visible, true, 'Canvas2D reset replaced context');
      }
      const firstDevice = state.gpu.dev;
      const limits = firstDevice.limits;
      const realLimits = limits;
      const replaceLimits = values => Object.defineProperty(firstDevice, 'limits', {value: {maxTextureDimension2D: realLimits.maxTextureDimension2D, maxBufferSize: realLimits.maxBufferSize, maxStorageBufferBindingSize: realLimits.maxStorageBufferBindingSize, ...values}, configurable: true});
      const restoreLimits = () => { delete firstDevice.limits; };
      const oldStorage = trace.buffers.find(buffer => buffer.size === 16384);
      if (!oldStorage) throw Error('initial GPU storage missing');
      const expectPreserved = label => {
        equal(E.probe_present(1, 16, 16), 1, label + ' present');
        equal(pixel(), red, label + ' pixel');
        equal(oldStorage.destroys, 0, label + ' destroyed live storage');
      };
      let allocated = trace.buffers.length;
      equal(E.probe_raw(0xfffffff0, 1, 16, 16), 0, 'guest overflow accepted');
      equal(E.probe_raw(1, 0xffffffff, 16, 16), 0, 'guest oversized count accepted');
      equal(trace.buffers.length, allocated, 'invalid guest range allocated');
      expectPreserved('guest range');
      equal(E.probe_init(limits.maxTextureDimension2D + 1, 16), 0, 'texture limit accepted');
      equal([canvas.width, canvas.height], [16, 16], 'texture limit resized canvas');
      expectPreserved('texture bound');
      for (const field of ['maxBufferSize', 'maxStorageBufferBindingSize']) {
        replaceLimits({[field]: 256 * 64});
        equal(E.probe_present(257, 16, 16), 0, field + ' accepted');
        restoreLimits();
        equal(trace.buffers.length, allocated, field + ' allocated');
        expectPreserved(field);
      }
      trace.failGrowth = true;
      equal(E.probe_present(257, 16, 16), 0, 'allocation failure accepted');
      trace.failGrowth = false;
      expectPreserved('allocation failure');
      replaceLimits({maxBufferSize: 300 * 64, maxStorageBufferBindingSize: 300 * 64});
      equal(E.probe_present(257, 16, 16), 1, 'capped geometric capacity rejected');
      restoreLimits();
      equal(oldStorage.destroys, 1, 'replaced storage retained');
      if (!trace.buffers.some(buffer => buffer.size === 300 * 64 && buffer.destroys === 0)) throw Error('growth exceeded effective storage limit');
      equal(pixel(), red, 'grown GPU pixel');
      const ctx = E.probe_context(16, 16);
      for (let i = 0; i < 32; i++) equal(E.probe_context(16, 16), ctx, 'repeated Canvas2D handle changed');
      equal(E.probe_present(1, 16, 16), 1, 'draw after context handle calls');
      equal(E.probe_init(32, 24), 1, 'resize init');
      equal(E.probe_present(1, 32, 24), 1, 'resize present');
      equal([canvas.width, canvas.height], [32, 24], 'visible resize');
      equal(pixel(), red, 'resized geometry pixel');
      equal(pixel(30, 22), clear, 'resized clear pixel');
      instance.exports.memory.grow(1);
      equal(E.probe_present(1, 32, 24), 1, 'guest memory growth');
      equal(pixel(), red, 'memory growth pixel');
      const other = document.getElementById('other');
      equal(E.probe_glyphs(), 1, 'fractional glyph present');
      await firstDevice.queue.onSubmittedWorkDone();
      equal(pixel(0, 0), clear, 'glyph starts after first pixel center');
      equal(pixel(1, 0), red, 'first H column');
      const gpu = visible.getImageData(0, 0, 32, 24).data;
      const cpu = other.getContext('2d').getImageData(0, 0, 32, 24).data;
      const diff = gpu.findIndex((value, i) => value !== cpu[i]);
      if (diff >= 0) throw Error(`glyph RGBA byte ${diff} differs, GPU ${gpu[diff]} CPU ${cpu[diff]}`);
      equal(E.probe_other_init(16, 16), 1, 'second canvas init');
      equal(E.probe_other_present(1, 16, 16), 1, 'second canvas present');
      equal(pixel(5, 5, other), red, 'second canvas pixel');
      let nativeClicks = 0;
      canvas.addEventListener('click', () => nativeClicks++);
      canvas.click();
      const liveBuffers = trace.buffers.filter(buffer => buffer.destroys === 0);
      trace.failUnconfigure = true;
      firstDevice.destroy();
      await firstDevice.lost;
      equal(E.probe_ready(), 0, 'lost device ready');
      equal(E.probe_other_ready(), 0, 'second lost canvas ready');
      if (liveBuffers.some(buffer => buffer.destroys !== 1)) throw Error('loss cleanup skipped a buffer');
      trace.failUnconfigure = false;
      equal(E.probe_fallback(32, 24), 1, 'software fallback after loss');
      equal(E.probe_other_fallback(16, 16), 1, 'second fallback after loss');
      equal(pixel(), red, 'loss fallback geometry');
      equal(pixel(30, 22), clear, 'loss fallback clear');
      equal(pixel(5, 5, other), red, 'second loss fallback pixel');
      let current = state.gpu, resolve;
      const initialized = new Promise(done => { resolve = done; });
      Object.defineProperty(state, 'gpu', {configurable: true, get() { return current; }, set(value) { current = value; if (value && value.dev !== firstDevice) resolve(value); }});
      equal(E.probe_init(32, 24), 0, 'reacquisition should be asynchronous');
      const next = await Promise.race([initialized, new Promise((_, reject) => setTimeout(() => reject(Error('GPU reacquisition timeout')), 5000))]);
      equal(next.dev === firstDevice, false, 'old GPU reused');
      equal(E.probe_init(32, 24), 1, 'retry init');
      equal(E.probe_present(1, 32, 24), 1, 'retry present');
      equal(pixel(), red, 'retry geometry');
      equal(pixel(30, 22), clear, 'retry clear');
      canvas.click();
      equal(E.probe_clicks(), 2, 'Wasm listener lost');
      equal(nativeClicks, 2, 'native listener lost');
      equal(document.getElementById('probe') === canvas, true, 'visible canvas replaced');
      for (const failure of ['failSnapshot', 'failDraw']) {
        trace[failure] = true;
        equal(E.probe_present(1, 32, 24), 0, failure + ' accepted');
        trace[failure] = false;
        equal(E.probe_ready(), 0, failure + ' retained ready surface');
        equal(E.probe_fallback(32, 24), 1, failure + ' blocked software fallback');
        equal(pixel(), red, failure + ' fallback pixel');
        equal(E.probe_init(32, 24), 1, failure + ' retry init');
        equal(E.probe_present(1, 32, 24), 1, failure + ' retry present');
      }
      report.lossRetry = true;
      report.domIdentity = true;
      report.resourceBounds = true;
      report.multiCanvas = true;
    }
    equal(trace.bitmaps, trace.closes, 'bitmap lifetime imbalance');
    equal(trace.errors, [], 'unexpected GPU validation error');
    return {...report, bitmaps: trace.bitmaps, closes: trace.closes, errors: trace.errors};
  }, mode);
}

async function verifyIdleRecovery(page) {
  const fallback = await page.evaluate(async () => {
    const {ready} = await import('./qq_web.js');
    const {state} = await ready;
    const original = state.gpu.dev;
    const canvases = [...document.querySelectorAll('#ui canvas')];
    const frames = async (count) => {
      while (count-- > 0) await new Promise(requestAnimationFrame);
    };
    let draws = 0, blits = 0;
    const submit = GPUQueue.prototype.submit;
    GPUQueue.prototype.submit = function(...args) {
      draws++;
      return submit.apply(this, args);
    };
    const put = CanvasRenderingContext2D.prototype.putImageData;
    CanvasRenderingContext2D.prototype.putImageData = function(...args) {
      blits++;
      return put.apply(this, args);
    };
    const request = GPUAdapter.prototype.requestDevice;
    const replacement = new Promise(resolve => { window.resumeGpu = resolve; });
    GPUAdapter.prototype.requestDevice = async function(...args) {
      await replacement;
      return request.apply(this, args);
    };
    window.readGpuFrame = async () => {
      await frames(3);
      return {
        draws, blits, replacement: !!state.gpu && state.gpu.dev !== original,
        status: document.getElementById('status').textContent,
        layers: canvases.map(c => [c.width, getComputedStyle(c).visibility]),
      };
    };
    await frames(3);
    if (draws || blits) throw Error('healthy idle UI rendered a frame');
    original.destroy();
    await original.lost;
    return window.readGpuFrame();
  });
  assert.match(fallback.status, /^live crc=0x[0-9a-f]+$/, 'idle UI did not switch to Canvas2D');
  assert.deepEqual(fallback.layers, [[0, 'hidden'], [320, 'visible']]);
  assert.deepEqual([fallback.draws, fallback.blits, fallback.replacement], [0, 1, false]);
  await page.evaluate(() => window.resumeGpu());
  await page.waitForFunction(() => document.getElementById('status').textContent.startsWith('live mode=webgpu '));
  const recovered = await page.evaluate(() => window.readGpuFrame());
  assert.deepEqual(recovered.layers, [[320, 'visible'], [320, 'hidden']]);
  assert.deepEqual([recovered.draws, recovered.blits, recovered.replacement], [1, 1, true]);
  await page.evaluate(() => {
    const texture = GPUCanvasContext.prototype.getCurrentTexture;
    GPUCanvasContext.prototype.getCurrentTexture = () => { throw Error('cannot acquire a texture'); };
    window.restoreTexture = () => { GPUCanvasContext.prototype.getCurrentTexture = texture; };
    const ui = document.getElementById('ui');
    ui.dispatchEvent(new PointerEvent('pointermove', {clientX: 100, clientY: 100, bubbles: true, isPrimary: true}));
  });
  const failed = await page.evaluate(() => window.readGpuFrame());
  assert.match(failed.status, /^live crc=0x[0-9a-f]+$/);
  assert.deepEqual(failed.layers, [[0, 'hidden'], [320, 'visible']]);
  assert.deepEqual([failed.draws, failed.blits], [1, 2], 'idle retries repainted the software frame');
  await page.evaluate(() => window.restoreTexture());
  await page.waitForFunction(() => document.getElementById('status').textContent.startsWith('live mode=webgpu '));
  const healed = await page.evaluate(() => window.readGpuFrame());
  assert.deepEqual(healed.layers, [[320, 'visible'], [320, 'hidden']]);
  assert.deepEqual([healed.draws, healed.blits], [2, 2]);
}

async function main() {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const browser = await chromium.launch({headless: true, executablePath, args: browserArgs});
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    const url = `http://127.0.0.1:${server.address().port}`;
    await page.goto(url + '/ui/index.html');
    await page.waitForFunction(() => document.getElementById('status')?.textContent.startsWith('WEB_UI_OK mode=webgpu '));
    const layout = await verifyLayout(page, fs.readFileSync(path.join(directory, 'sdf.wgsl'), 'utf8'), JSON.parse(fs.readFileSync(path.join(directory, 'layout.json'), 'utf8')));
    await verifyIdleRecovery(page);
    await page.close();
    const late = await browser.newPage();
    late.on('pageerror', error => errors.push(error.message));
    await late.addInitScript(() => {
      const configure = GPUCanvasContext.prototype.configure;
      GPUCanvasContext.prototype.configure = () => { throw Error('canvas is not ready'); };
      window.openGpu = () => { GPUCanvasContext.prototype.configure = configure; };
    });
    await late.goto(url + '/ui/index.html');
    await late.waitForFunction(() => document.getElementById('status')?.textContent.startsWith('WEB_UI_OK crc1='));
    await late.evaluate(() => {
      window.openGpu();
      document.getElementById('ui').dispatchEvent(new PointerEvent('pointermove', {isPrimary: true}));
    });
    await late.waitForFunction(() => document.getElementById('status').textContent.startsWith('live mode=webgpu '));
    await verifyIdleRecovery(late);
    await late.close();
    const cases = [];
    for (const mode of ['normal', 'pipeline-rejection', 'configure-rejection', 'missing-offscreen', 'async-error', 'missing-context-reset', 'null-gpu-context', 'throwing-context', 'null-context']) {
      const page = await browser.newPage();
      page.on('pageerror', error => errors.push(error.message));
      await page.addInitScript(instrument, mode);
      await page.goto(url + '/probe/index.html');
      cases.push(await evaluateProbe(page, mode));
      await page.close();
    }
    assert.deepEqual(errors, []);
    console.log(JSON.stringify({browser: browser.version(), backend: 'Vulkan SwiftShader', layout, idleRecovery: true, cases}));
  } finally { await browser.close(); }
}
main().catch(error => { console.error(error); process.exitCode = 1; }).finally(() => server.close());
