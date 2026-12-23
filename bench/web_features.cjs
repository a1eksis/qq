// Headless browser checks for the generated first-party host bindings.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {chromium, firefox} = require(process.argv[3] || 'playwright');
const directory = path.resolve(process.argv[2]);
const files = new Set(['index.html', 'app.wasm', 'qq_web.js', 'app.mjs']);
for (const name of [...files]) for (const sub of ['graphics','sound','wave']) files.add(sub+'/'+name);
const server = http.createServer((req, res) => {
  const name = new URL(req.url, 'http://localhost').pathname.slice(1) || 'index.html';
  if (name === 'sound/mix.js') {
    // Compile once. Allocate per processor, before the first quantum.
    const bytes = fs.readFileSync(path.join(directory, 'mix.wasm'));
    res.setHeader('Content-Type', 'text/javascript');
    res.end(`const code = new WebAssembly.Module(new Uint8Array([${bytes.join(',')}]));
      registerProcessor('mix', class extends AudioWorkletProcessor {
        static get parameterDescriptors(){return [{name:'gain', automationRate:'k-rate'}];}
        constructor(){
          super();
          this.api = new WebAssembly.Instance(code, {env:{trap(n){throw Error('trap '+n)}}}).exports;
          this.prepare(globalThis.renderQuantumSize || 128);
        }
        prepare(n){
          const start = this.api.prepare(n) >>> 0;
          const buffer = this.api.memory.buffer;
          this.left = new Float32Array(buffer, start, n);
          this.right = new Float32Array(buffer, start + 4*n, n);
        }
        process(inputs, outputs, params){
          const src = inputs[0], out = outputs[0][0], n = out.length;
          if (src.length !== 2) return true;
          if (n !== this.left.length) this.prepare(n);
          this.left.set(src[0]);
          this.right.set(src[1]);
          this.api.mix(params.gain[0]);
          out.set(this.left);
          return true;
        }
      });`);
    return;
  }
  if (name === 'sound/echo.js') {
    res.setHeader('Content-Type', 'text/javascript');
    res.end(`if(globalThis.port)globalThis.port.onmessage=e=>globalThis.port.postMessage("global "+e.data);
    registerProcessor('echo',class extends AudioWorkletProcessor {
      static get parameterDescriptors(){return [{name:'gain'}];}
      constructor(){super();this.port.onmessage=e=>this.port.postMessage("echo "+e.data);}
      process(){return true;}
    });`);
    return;
  }
  if (!files.has(name)) { res.writeHead(404).end(); return; }
  const mime = name.endsWith('.wasm') ? 'application/wasm' : /\.m?js$/.test(name) ? 'text/javascript' : 'text/html';
  res.setHeader('Content-Type', mime);
  res.end(fs.readFileSync(path.join(directory, name)));
});

async function checkMedia(page, base) {
  for (const name of ['graphics', 'sound']) {
    // Let the no-gesture audio probe run before automation can activate the page.
    await page.goto(base+name+'/index.html', {waitUntil:'networkidle'});
    await page.locator(name === 'graphics' ? '#target' : '#play').waitFor();
    await page.evaluate(async () => { window.api = (await (await import('./qq_web.js')).ready).instance.exports; });
    await page.waitForFunction(() => api.finished() === 1);
    if (name === 'graphics') {
      // Copy in the same task, before the browser discards the drawing buffer.
      const layer = await page.evaluate(() => {
        api.layer(21);
        const layer = document.getElementById('layer');
        layer.style = 'position:fixed;top:0;left:0;border:0;border-radius:0;background:blue';
        const gl = layer.getContext('webgl2');
        const raw = new Uint8Array(8);
        gl.readPixels(0, 0, 2, 1, gl.RGBA, gl.UNSIGNED_BYTE, raw);
        const ctx = document.createElement('canvas').getContext('2d');
        ctx.fillStyle = 'blue';
        ctx.fillRect(0, 0, 2, 1);
        ctx.drawImage(layer, 0, 0);
        return {premultiplied:gl.getContextAttributes().premultipliedAlpha,
                raw:[...raw], overBlue:[...ctx.getImageData(0, 0, 2, 1).data]};
      });
      assert.equal(layer.premultiplied, true);
      assert.deepEqual(layer.raw, [128,0,0,128,0,0,0,0]);
      // Canvas2D readback can vary by one code value under privacy protection.
      const overBlue = [128,0,127,255,0,0,255,255];
      assert(overBlue.every((v,i) => Math.abs(layer.overBlue[i]-v) <= 1), JSON.stringify(layer.overBlue));
      // Losing the context before a resize is painted can break page composition
      // even when the restored WebGL buffer reads back correctly.
      const checkLayer = async () => {
        await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));
        const pixel = await page.screenshot({clip:{x:0,y:0,width:1,height:1}});
        const shown = await page.evaluate(async png => {
          const image = await createImageBitmap(new Blob([new Uint8Array(png)], {type:'image/png'}));
          const ctx = document.createElement('canvas').getContext('2d');
          ctx.drawImage(image,0,0);
          image.close();
          return [...ctx.getImageData(0,0,1,1).data];
        }, [...pixel]);
        assert(shown.every((v,i) => Math.abs(v-overBlue[i]) <= 1), JSON.stringify(shown));
      };
      await checkLayer();
      const cycle = async abandon => {
        const ids = abandon ? ['target','handover','layer'] : ['layer'];
        const canvases = ids.map(id => document.getElementById(id));
        const extensions = canvases.map(e => e.getContext('webgl2').getExtension('WEBGL_lose_context'));
        const events = name => Promise.all(canvases.map(e => new Promise((resolve,reject) => {
          const timer = setTimeout(() => reject(Error('missing '+name)), 10000);
          e.addEventListener(name, ev => {
            clearTimeout(timer);
            // Inspect cancellation after dispatch, since a promise can resume between listeners.
            setTimeout(resolve, 0, ev);
          }, {once:true});
        })));
        const width = abandon ? 37 : 33;
        const lost = events('webglcontextlost');
        api.layer(width);
        for (const ext of extensions) ext.loseContext();
        if (abandon) api.abandon();
        if (!(await lost).every(e => e.defaultPrevented)) throw Error('cannot restore context');
        await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
        const restored = events('webglcontextrestored');
        for (const ext of extensions) ext.restoreContext();
        await restored;
        if (abandon && api.finished() !== 3) throw Error('callback fired after release');
        api.layer(width);
      };
      await page.evaluate(cycle, false);
      await checkLayer();
      assert.deepEqual(await page.evaluate(() => {
        const gl = document.getElementById('handover').getContext('webgl2'), p = new Uint8Array(4);
        gl.readPixels(0,0,1,1,gl.RGBA,gl.UNSIGNED_BYTE,p);
        return [...p,gl.getError()];
      }), [7,24,51,127,0]);
      const readRegion = () => {
        const gl = document.getElementById('handover').getContext('webgl2'), p = new Uint8Array(36);
        gl.readPixels(0,0,3,3,gl.RGBA,gl.UNSIGNED_BYTE,p);
        return [...p, gl.getParameter(gl.UNPACK_ROW_LENGTH), gl.getError()];
      };
      const expected = Array.from({length:9}, () => [7,24,51,127]).flat();
      assert.equal(await page.evaluate(() => api.region(0,1,1,1,2)), 1);
      assert.deepEqual(await page.evaluate(readRegion), [...expected, 0, 0]);
      assert.deepEqual(await page.evaluate(() => {
        const gl = document.getElementById('handover').getContext('webgl2');
        const calls = [], write = gl.texSubImage2D.bind(gl);
        gl.texSubImage2D = (...args) => { calls.push(args.slice(2,6)); write(...args); };
        api.memory.grow(1);
        try {
          if (api.region(1,0,0,0,1) || api.region(1,0xffffffff,0,2,1) || api.region(1,1,2,1,2))
            throw Error('invalid update accepted');
          if (!api.region(1,1,1,1,2)) throw Error('region update failed');
        } finally { delete gl.texSubImage2D; }
        return calls;
      }), [[1,1,1,2]]);
      expected[4] = 183;
      expected[16] = 91;
      assert.deepEqual(await page.evaluate(readRegion), [...expected, 0, 0]);
      assert.deepEqual(await page.evaluate(() => {
        const gl = document.getElementById('target').getContext('webgl2');
        let args;
        gl.copyBufferSubData = (src, dst, ...values) => { args = values; };
        try { api.offsets(); } finally { delete gl.copyBufferSubData; }
        return args;
      }), [0xfffffff8, 0x80000000, 0xffffffff]);
      await page.evaluate(() => {
        const gl = document.getElementById('target').getContext('webgl2');
        window.lose = gl.getExtension('WEBGL_lose_context');
        lose.loseContext();
      });
      await page.waitForFunction(() => api.finished() === 2);
      await page.evaluate(() => lose.restoreContext());
      await page.waitForFunction(() => api.finished() === 3);
      await page.evaluate(cycle, true);
      await checkLayer();
      assert.equal(await page.evaluate(() => api.region(1,1,1,1,2)), 1);
      assert.deepEqual(await page.evaluate(readRegion), [...expected, 0, 0]);
    } else {
      await page.evaluate(() => document.addEventListener('click', () => {
        // The stream is mutable. Release must stop exactly the track the host created.
        const s = document.getElementById('stream').srcObject;
        window.original = s.getAudioTracks()[0];
        window.external = new AudioContext();
        window.extra = external.createMediaStreamDestination().stream.getAudioTracks()[0];
        s.removeTrack(original);
        s.addTrack(extra);
        api.memory.grow(1);
      }, {once:true}));
      await page.locator('#play').click();
      await page.waitForFunction(() => api.finished() >= 2);
      assert.deepEqual(await page.evaluate(async () => {
        const states = [original.readyState,extra.readyState,
          document.getElementById('monitor').srcObject === document.getElementById('stream').srcObject,
          api.finished() === (external.audioWorklet.port ? 3 : 2)];
        extra.stop();
        await external.close();
        return states;
      }), ['ended','live',true,true]);
    }
  }
  await page.goto(base+'wave/index.html');
  await page.waitForFunction(() => document.getElementById('status')?.textContent.startsWith('512'));
  await page.evaluate(() => {
    const gl = document.getElementById('wave').getContext('webgl2');
    const {width, height} = gl.canvas, pixels = new Uint8Array(4 * width * height);
    gl.readPixels(0,0,width,height,gl.RGBA,gl.UNSIGNED_BYTE,pixels);
    // The seven-cycle waveform must cross the midline, with a crest and a trough.
    const hits = y => pixels.subarray(4*y*width,4*(y+1)*width).filter((v,i) => i%4 === 1 && v > 100).length;
    if (hits(height/2) < 12 || !hits(height/4) || !hits(3*height/4) || hits(0) || gl.getError())
      throw Error('unexpected waveform');
  });
}

async function main() {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}/`;
  const browser = await chromium.launch({headless: true,
    ...(process.argv[4] ? {executablePath: process.argv[4]} : {}),
    args: ['--no-sandbox', '--mute-audio', '--use-angle=swiftshader', '--enable-unsafe-swiftshader']});
  try {
    const context = await browser.newContext({acceptDownloads: true, viewport: {width: 500, height: 400}});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(base);
    await page.locator('#probe').waitFor();
    await page.evaluate(async () => {
      window.qq = await (await import('./qq_web.js')).ready;
      window.api = qq.instance.exports;
    });

    await page.locator('#pointer-child').click();
    assert.equal(await page.evaluate(() => api.click_count()), 1,
      'a body pointer listener captured the child button pointer');
    assert.equal(await page.evaluate(() => api.body_kind()), 2);
    const button = await page.locator('#pointer-child').boundingBox();
    await page.mouse.move(button.x + button.width / 2, button.y + button.height / 2);
    await page.mouse.down();
    assert.equal(await page.evaluate(() => api.body_kind()), 1);
    await page.evaluate(() => document.documentElement.append(document.getElementById('pointer-child')));
    await page.mouse.move(470, 350);
    await page.mouse.up();
    assert.equal(await page.evaluate(() => api.body_kind()), 2,
      'reparenting the captured child stranded the parent pointer handler');
    await page.evaluate(() => document.body.append(document.getElementById('pointer-child')));
    const detached = await page.locator('#pointer-child').boundingBox();
    await page.mouse.move(detached.x + detached.width / 2, detached.y + detached.height / 2);
    await page.mouse.down();
    assert.equal(await page.evaluate(() => api.body_kind()), 1);
    await page.evaluate(() => {
      window.detachedButton = document.getElementById('pointer-child');
      window.detachedButton.remove();
    });
    await page.waitForFunction(() => api.body_kind() === 2);
    await page.mouse.move(470, 350);
    await page.mouse.up();
    await page.evaluate(() => {
      document.body.append(window.detachedButton);
      delete window.detachedButton;
    });
    const restored = await page.locator('#pointer-child').boundingBox();
    await page.mouse.move(restored.x + restored.width / 2, restored.y + restored.height / 2);
    await page.mouse.down();
    assert.equal(await page.evaluate(() => api.body_kind()), 1,
      'removing the captured child stranded the parent pointer handler');
    await page.mouse.up();
    assert.equal(await page.evaluate(() => api.body_kind()), 2);

    const pixels = await page.evaluate(() => {
      if (api.frame(0) !== 1) throw Error('WebGL2 unavailable');
      const canvas = document.getElementById('probe'), gl = canvas.getContext('webgl2');
      const read = () => { const p = new Uint8Array(canvas.width * canvas.height * 4); gl.readPixels(0, 0, canvas.width, canvas.height, gl.RGBA, gl.UNSIGNED_BYTE, p); return [...p]; };
      const before = read();
      if (api.frame(2) !== 0 || canvas.width !== 2 || canvas.height !== 2) throw Error('short upload modified canvas');
      let allocations = 0;
      const allocate = gl.texImage2D.bind(gl);
      gl.texImage2D = (...args) => { allocations++; return allocate(...args); };
      if (api.frame(0) !== 1 || allocations !== 0) throw Error('steady upload reallocated texture storage');
      if (!api.frame(3) || !api.frame(0) || allocations !== 0) throw Error('small resize discarded texture');
      if (api.try_2d() !== 0 || canvas.width !== 2 || canvas.height !== 2) throw Error('failed context acquisition resized canvas');
      if (JSON.stringify(read()) !== JSON.stringify(before)) throw Error('failed context acquisition cleared pixels');
      qq.instance.exports.memory.grow(1);
      if (api.frame(1) !== 1 || canvas.width !== 3 || canvas.height !== 1) throw Error('resize after memory growth failed');
      if (allocations !== 1) throw Error('resized upload did not replace texture storage once');
      gl.texImage2D = allocate;
      const after = read();
      gl.texImage2D = (...args) => { args[3] = -1; return allocate(...args); };
      if (api.frame(0) !== 0 || canvas.width !== 3 || canvas.height !== 1) throw Error('failed texture allocation reported success or resized visible canvas');
      gl.texImage2D = allocate;
      if (api.frame(0) !== 1) throw Error('texture allocation retry failed');
      return {before, after};
    });
    assert.deepEqual(pixels.before, [0,0,255,255,255,255,255,255,255,0,0,255,0,255,0,255]);
    assert.deepEqual(pixels.after, [255,0,0,255,0,255,0,255,0,0,255,255]);
    assert.deepEqual(await page.evaluate(async () => {
      const e = document.getElementById('alpha');
      const g = e.getContext('webgl2', {alpha:true, premultipliedAlpha:false});
      const create = g.createTexture;
      const ext = g.getExtension('WEBGL_lose_context');
      g.createTexture = () => { ext.loseContext(); return null; };
      if (api.alpha()) throw Error('loss during initial setup reported success');
      const lost = await new Promise(resolve => e.addEventListener('webglcontextlost', resolve, {once:true}));
      if (!lost.defaultPrevented) throw Error('initial setup failed to enable restoration');
      const restored = new Promise(resolve => e.addEventListener('webglcontextrestored', resolve, {once:true}));
      await new Promise(resolve => setTimeout(resolve, 50));
      ext.restoreContext();
      await restored;
      g.createTexture = () => null;
      if (api.alpha()) throw Error('failed GL initialization reported success');
      g.createTexture = create;
      if (!api.alpha()) throw Error('transparent GL initialization retry failed');
      const p = new Uint8Array(4);
      g.readPixels(0,0,1,1,g.RGBA,g.UNSIGNED_BYTE,p);
      return [...p];
    }), [217,33,0,128]);
    await page.evaluate(async () => {
      const c = document.getElementById('probe'), gl = c.getContext('webgl2'), ext = gl.getExtension('WEBGL_lose_context');
      if (!ext) throw Error('context loss extension unavailable');
      const lost = new Promise(resolve => c.addEventListener('webglcontextlost', resolve, {once:true}));
      ext.loseContext(); await lost;
      if (api.frame(0) !== 0) throw Error('lost context reported success');
      const restored = new Promise(resolve => c.addEventListener('webglcontextrestored', resolve, {once:true}));
      await new Promise(resolve => setTimeout(resolve, 50)); ext.restoreContext(); await restored;
      if (api.frame(0) !== 1) throw Error('restored context failed');
    });

    const box = await page.locator('#probe').boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    assert.equal(await page.evaluate(() => api.kind()), 1);
    await page.mouse.move(box.x + box.width + 60, box.y + box.height + 60);
    await page.mouse.up();
    const pointer = await page.evaluate(() => ({kind: api.kind(), x: api.x(), y: api.y()}));
    assert.equal(pointer.kind, 2);
    assert(pointer.x > 2 && pointer.y > 2, JSON.stringify(pointer));
    await page.evaluate(() => {
      const e = document.getElementById('probe');
      const n = api.pointer_count();
      e.dispatchEvent(new PointerEvent('pointerdown', {pointerId: 9, isPrimary: false, button: 0}));
      e.dispatchEvent(new PointerEvent('pointermove', {pointerId: 9, isPrimary: false}));
      if (api.pointer_count() !== n) throw Error('secondary pointer affected primary drag');
      e.dispatchEvent(new PointerEvent('pointerdown', {pointerId: 8, isPrimary: true, clientX: 50, clientY: 50, button: 0}));
      if (api.kind() !== 1 || api.pointer_count() !== n + 1) throw Error('cancellation probe did not start a drag');
      const x = api.x(), y = api.y();
      e.dispatchEvent(new PointerEvent('pointercancel', {pointerId: 8}));
      if (api.kind() !== 2 || api.pointer_count() !== n + 2 || api.x() !== x || api.y() !== y) throw Error('pointer cancellation lost state or position');
      const originalStyle = e.getAttribute('style');
      for (const sizing of ['content-box', 'border-box']) {
        e.style.cssText = `box-sizing:${sizing};width:200px;height:200px;padding:10px;border:20px solid black;transform:scale(.75,1.25);transform-origin:0 0`;
        const r = e.getBoundingClientRect(), left = r.left + 30 * .75, top = r.top + 30 * 1.25;
        e.dispatchEvent(new PointerEvent('pointerdown', {pointerId: 8, isPrimary: true, clientX: left, clientY: top, button: 0}));
        if (Math.abs(api.x()) > 1e-9 || Math.abs(api.y()) > 1e-9) throw Error('canvas content origin includes border or padding');
        const content = sizing === 'content-box' ? 200 : 140;
        e.dispatchEvent(new PointerEvent('pointermove', {pointerId: 8, isPrimary: true, clientX: left + content * .75 / 2, clientY: top + content * 1.25 / 2}));
        if (Math.abs(api.x() - 1) > 1e-9 || Math.abs(api.y() - 1) > 1e-9) throw Error('scaled canvas content center mapped incorrectly');
        e.dispatchEvent(new PointerEvent('lostpointercapture', {pointerId: 8}));
        if (api.kind() !== 2 || Math.abs(api.x() - 1) > 1e-9 || Math.abs(api.y() - 1) > 1e-9) throw Error('lost capture changed the last position');
      }
      for (const transform of ['rotate(90deg)', 'scale(-.75,1.25)']) {
        e.style.cssText = `box-sizing:content-box;width:200px;height:200px;padding:10px;border:20px solid black;transform:${transform};transform-origin:0 0`;
        const matrix = new DOMMatrix(getComputedStyle(e).transform), center = matrix.transformPoint(new DOMPoint(130, 130));
        e.dispatchEvent(new PointerEvent('pointermove', {isPrimary: true, clientX: e.offsetLeft + center.x, clientY: e.offsetTop + center.y}));
        if (Math.abs(api.x() - 1) > 1e-9 || Math.abs(api.y() - 1) > 1e-9) throw Error('rotated or mirrored canvas content mapped incorrectly');
      }
      e.setAttribute('style', originalStyle);
    });
    await page.evaluate(() => {
      const e = document.getElementById('multi-touch');
      const caps = [], rels = [];
      e.setPointerCapture = id => caps.push(id);
      e.releasePointerCapture = id => rels.push(id);
      const send = (t, type, init) => t.dispatchEvent(new PointerEvent(type, {bubbles: true, pointerType: 'touch', button: 0, ...init}));
      const snap = () => ({n: api.mcount(), k: api.mkind(), id: api.mid(), x: api.mx(), y: api.my(), p: api.mp(), tx: api.mtx(), ty: api.mty()});
      send(e, 'pointerdown', {pointerId: 11, clientX: 10, clientY: 20, pressure: 0.25, tiltX: 7, tiltY: -3});
      const r = e.getBoundingClientRect();
      let s = snap();
      if (s.n !== 1 || s.k !== 1 || s.id !== 11 || Math.abs(s.x - (10 - r.left)) > 1e-9 || s.p !== 0.25 || s.tx !== 7 || s.ty !== -3) throw Error('multi first contact failed ' + JSON.stringify(s));
      send(e, 'pointerdown', {pointerId: 22, isPrimary: false, clientX: 30, clientY: 40, pressure: 0.75, tiltX: -9, tiltY: 12});
      s = snap();
      if (s.n !== 2 || s.k !== 1 || s.id !== 22 || s.p !== 0.75 || s.tx !== -9 || s.ty !== 12) throw Error('multi second contact failed ' + JSON.stringify(s));
      send(e, 'pointermove', {pointerId: 11, clientX: 15, clientY: 25, pressure: 0.5, tiltX: 8, tiltY: -2});
      s = snap();
      if (s.n !== 3 || s.k !== 0 || s.id !== 11 || Math.abs(s.x - (15 - r.left)) > 1e-9 || s.p !== 0.5) throw Error('multi move failed ' + JSON.stringify(s));
      send(document, 'pointercancel', {pointerId: 22, clientX: 0, clientY: 0});
      s = snap();
      if (s.n !== 4 || s.k !== 3 || s.id !== 22 || Math.abs(s.x - (30 - r.left)) > 1e-9 || Math.abs(s.y - (40 - r.top)) > 1e-9) throw Error('multi cancel clobbered state ' + JSON.stringify(s));
      send(document, 'pointerup', {pointerId: 11, clientX: 120, clientY: 130});
      s = snap();
      if (s.n !== 5 || s.k !== 2 || s.id !== 11 || Math.abs(s.x - (120 - r.left)) > 1e-9) throw Error('multi up failed ' + JSON.stringify(s));
      if (caps.join(',') !== '11,22' || rels.join(',') !== '22,11') throw Error('multi capture mismatch ' + JSON.stringify({caps, rels}));
      send(e, 'pointerdown', {pointerId: -1, clientX: 5, clientY: 6, pressure: 0.4});
      if (api.mcount() !== 6 || (api.mid() >>> 0) !== 0xffffffff) throw Error('multi u32 pointerId failed');
      window.dispatchEvent(new Event('blur'));
      if (api.mcount() !== 7 || api.mkind() !== 3 || (api.mid() >>> 0) !== 0xffffffff) throw Error('multi blur cancel failed');
    });

    await page.evaluate(async () => {
      let resolve, reject, text;
      Object.defineProperty(navigator, 'clipboard', {configurable:true, value:{writeText(s) { text=s; return new Promise((a,b) => {resolve=a;reject=b;}); }}});
      api.copy();
      if (api.copy_called() !== 0 || text !== 'copy Ω🦊') throw Error('copy snapshot or completion timing failed');
      qq.instance.exports.memory.grow(1);
      resolve(); await new Promise(r => setTimeout(r));
      if (api.copy_called() !== 1 || api.copy_ok() !== 1) throw Error('copy completion failed');
      api.copy(); reject(Error('denied')); await new Promise(r => setTimeout(r));
      if (api.copy_called() !== 1 || api.copy_ok() !== 0) throw Error('copy refusal failed');
      const sent = [];
      const old = document.getElementById('probe').requestPointerLock;
      document.getElementById('probe').requestPointerLock = () => { sent.push(1); return Promise.reject(Error('denied')); };
      if (api.lock() !== 1 || sent.length !== 1 || api.locked() !== 0) throw Error('pointer lock request failed');
      document.getElementById('probe').requestPointerLock = old;
      api.unlock(); await new Promise(r => setTimeout(r));
      const e = document.getElementById('probe');
      const n = api.motion_count();
      e.dispatchEvent(new PointerEvent('pointermove', {movementX: 7, movementY: -11}));
      if (api.motion_count() !== n) throw Error('unlocked relative motion callback');
      Object.defineProperty(document, 'pointerLockElement', {configurable: true, value: e});
      if (api.locked() !== 1) throw Error('lock ownership query failed');
      e.dispatchEvent(new PointerEvent('pointermove', {movementX: 7, movementY: -11}));
      if (api.motion_count() !== n + 1 || api.dx() !== 7 || api.dy() !== -11) throw Error('relative motion callback ABI failed');
      delete document.pointerLockElement;
    });

    const downloadEvent = page.waitForEvent('download');
    assert.equal(await page.evaluate(() => api.download()), 1);
    const download = await downloadEvent;
    assert.equal(download.suggestedFilename(), 'probe.bin');
    const file = await download.path();
    assert.deepEqual([...fs.readFileSync(file)], [0,1,2,127,128,255]);

    const audio = await page.evaluate(async () => {
      const Original = globalThis.AudioContext, events = [];
      const param = {setValueAtTime(...a) { events.push(['set',...a]); }, linearRampToValueAtTime(...a) { events.push(['ramp',...a]); },
        cancelScheduledValues(t) { events.push(['cancel',t]); }};
      let a;
      globalThis.AudioContext = class {
        constructor() { a=this; this.state='suspended'; this.currentTime=1; this.sampleRate=48000; this.destination={}; }
        resume() { events.push(['resume']); this.state='running'; return Promise.resolve(); }
        createOscillator() { const o={frequency:param,connect(){},disconnect(){events.push(['osc-disconnect']);},start(t){events.push(['start',t]);},stop(t){events.push(['stop',t]);queueMicrotask(()=>o.onended());}}; return o; }
        createGain() { events.push(['gain']); return {gain:param,connect(){},disconnect(){events.push(['gain-disconnect']);}}; }
      };
      delete qq.state.audio;
      const first = api.sound(), second = api.sound(); await new Promise(r => setTimeout(r));
      if (api.tone(23999.9999, 25) || api.tone(Number.MIN_VALUE, 25) || api.tone(440, 1000/a.sampleRate))
        throw Error('accepted an unrepresentable frequency or a one-sample tone');
      if (!api.sound()) throw Error('second note failed');
      await new Promise(r => setTimeout(r));
      globalThis.AudioContext = Original;
      delete qq.state.audio;
      return {first,second,events};
    });
    assert.equal(audio.first, 0);
    assert.equal(audio.second, 1);
    assert(audio.events.some(e => e[0] === 'resume'));
    assert(audio.events.some(e => e[0] === 'osc-disconnect'));
    assert(audio.events.some(e => e[0] === 'gain-disconnect'));
    assert.equal(audio.events.filter(e => e[0] === 'gain').length, 1);
    assert.deepEqual(audio.events.filter(e => e[0] === 'cancel'), [['cancel',0], ['cancel',0]]);
    await page.evaluate(() => {
      document.getElementById('probe').addEventListener('click', () => { window.lockSent = api.lock(); }, {once: true});
    });
    await page.locator('#probe').click();
    await page.waitForFunction(() => api.locked() === 1);
    const motionBefore = await page.evaluate(() => api.motion_count());
    await page.mouse.move(250, 210);
    await page.waitForFunction(n => api.motion_count() > n, motionBefore);
    await page.evaluate(() => api.unlock());
    await page.waitForFunction(() => api.locked() === 0);
    await page.evaluate(() => {
      document.getElementById('probe').addEventListener('click', () => { window.soundResult = api.sound(); }, {once: true});
    });
    await page.locator('#probe').click();
    await page.waitForFunction(() => qq.state.audio && qq.state.audio.state === 'running');
    const realAudio = await page.evaluate(async () => {
      const ctx = qq.state.audio;
      const ok = api.sound();
      api.stop();
      api.stop();
      if (qq.state.audio || ctx.state !== 'closed') throw Error('tone context still active');
      return ok;
    });
    assert.equal(realAudio, 1);
    const wave = await page.evaluate(async () => {
      const ctx = new OfflineAudioContext(1, 1600, 48000);
      // Exercise the real envelopes without audio output or a wall-clock assertion.
      const Original = globalThis.AudioContext;
      globalThis.AudioContext = class { constructor() {
        return {state:'running', sampleRate:48000, currentTime:0, destination:ctx.destination,
          createOscillator:()=>ctx.createOscillator(), createGain:()=>ctx.createGain()};
      }};
      const accepted = Array.from({length:9}, () => api.sound());
      globalThis.AudioContext = Original;
      let resumes = 0;
      qq.state.audio.state = 'suspended';
      qq.state.audio.resume = async () => { resumes++; };
      if (api.sound() || api.sound() || resumes !== 1) throw Error('full voice pool blocked or duplicated resume');
      const samples = (await ctx.startRendering()).getChannelData(0);
      return {accepted, peak:Math.max(...samples), silent:samples.slice(1200).every(v=>v===0)};
    });
    assert.deepEqual(wave.accepted, [1,1,1,1,1,1,1,1,0]);
    assert(wave.peak > 1.59 && wave.peak <= 1.601 && wave.silent, JSON.stringify(wave));
    await page.reload();
    await page.locator('#probe').waitFor();
    await page.evaluate(async () => {
      const {instance} = await (await import('./qq_web.js')).ready;
      document.getElementById('probe').transferControlToOffscreen();
      if (instance.exports.frame(0) !== 0) throw Error('transferred canvas accepted WebGL2 presentation');
    });
    await checkMedia(page, base);
    assert.deepEqual(errors, []);
    console.log('WebGL2 draw, readback and restore, pointer capture and motion, async copy, download, audio scheduling, decoding, rendering and worklet passed');
    await context.close();
  } finally {
    await browser.close();
  }
  if (process.argv.includes('--firefox')) {
    const ff = await firefox.launch({firefoxUserPrefs:{'media.volume_scale':'0.0'}});
    try {
      const page = await ff.newPage(), errors = [];
      page.on('pageerror', e => errors.push(e.message));
      await checkMedia(page, base);
      assert.deepEqual(errors, []);
      console.log('Firefox media lifecycle passed');
    } finally { await ff.close(); }
  }
}

main().catch(e => { console.error(e); process.exitCode = 1; }).finally(() => server.close());
