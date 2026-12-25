// Headless checks for the generated OffscreenCanvas WebGL2 worker handoff.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {chromium} = require(process.argv[3] || 'playwright');
const root = path.resolve(process.argv[2]);
const files = new Set(['index.html', 'blank.html', 'observe.js', 'app.wasm', 'qq_web.js']);
const runtime = fs.readFileSync(path.join(root, 'qq_web.js'), 'utf8');
if (!runtime.includes("typeof e.getAttribute==='function'") || !runtime.includes('e.height=0'))
  throw Error('generated glRepaint is not safe for OffscreenCanvas');
const server = http.createServer((req, res) => {
  const name = new URL(req.url, 'http://localhost').pathname.slice(1) || 'index.html';
  if (!files.has(name)) return res.writeHead(404).end();
  res.setHeader('Content-Type', name.endsWith('.wasm') ? 'application/wasm' : name.endsWith('.js') ? 'text/javascript' : 'text/html');
  if (name === 'observe.js') return res.end(`
    import './qq_web.js';
    self.onmessage = ({data:{canvas}}) => {
      if (!canvas) return;
      let hover, start;
      canvas.addEventListener('pointermove', e => { hover = [e.offsetX, e.offsetY]; });
      canvas.addEventListener('pointerdown', e => {
        start = [e.offsetX, e.offsetY];
        canvas.width = 120; canvas.height = 40;
      });
      canvas.addEventListener('pointerup', e => postMessage({points:[hover, start, [e.offsetX, e.offsetY]]}));
    };
  `);
  res.end(name === 'blank.html' ? '<!doctype html><body></body>' : fs.readFileSync(path.join(root, name)));
});

async function checkDrag(page) {
  const bridge = await page.evaluateHandle(async () => {
    const api = await import('./qq_web.js?manual=1');
    const e = document.createElement('canvas'), events = [];
    e.width = 200; e.height = 100;
    // The content still occupies (0,0) to (100,50), even when the document retargets a drag.
    e.style.cssText = 'position:fixed;left:-20px;top:-5px;width:70px;height:120px;box-sizing:border-box;' +
      'padding:8px;border:2px solid;transform-origin:0 0;transform:scale(2,.5)';
    // The document sees a retargeted move on the host. Forward each move once.
    const host = document.body.appendChild(document.createElement('div'));
    host.attachShadow({mode:'closed'}).append(e);
    const canvas = e.transferControlToOffscreen(), {port1, port2} = new MessageChannel();
    const stop = api.forward_pointer(port1, e), end = api.receive_pointer(canvas, port2);
    for (const type of ['pointerdown','pointermove','pointerup','pointercancel','lostpointercapture'])
      canvas.addEventListener(type, p => events.push([type, p.pointerType || p.pointerId, p.offsetX, p.offsetY]));
    return {e, stop, end, events, port1, port2};
  });
  await page.mouse.move(20, 20);
  await page.mouse.down();
  await page.mouse.move(35, 25);
  await page.mouse.move(140, 80);
  await page.mouse.up();
  await page.mouse.move(145, 85);
  const received = await bridge.evaluate(async ({e, stop, end, events, port1, port2}) => {
    const other = document.body;
    const fire = (target, type, pointerId) => target.dispatchEvent(new PointerEvent(type, {pointerId, clientX:30, clientY:10}));
    fire(e, 'pointerdown', 7); fire(e, 'pointerdown', 8); fire(e, 'pointerdown', 9);
    fire(other, 'pointercancel', 7); fire(other, 'lostpointercapture', 8);
    fire(other, 'pointermove', 7); fire(other, 'pointermove', 9);
    window.dispatchEvent(new Event('blur'));
    fire(other, 'pointerup', 9);
    fire(e, 'pointerdown', 10);
    stop();
    fire(other, 'pointermove', 10); fire(e, 'pointerup', 10);
    window.dispatchEvent(new Event('blur'));
    await new Promise(resolve => { port2.onmessage = ev => { if (ev.data === null) resolve(); }; port1.postMessage(null); });
    end(); port1.close(); port2.close(); e.getRootNode().host.remove();
    return events;
  });
  await bridge.dispose();
  assert.deepEqual(received.slice(0, 5), [['pointermove','mouse',40,40], ['pointerdown','mouse',40,40],
    ['pointermove','mouse',70,50], ['pointermove','mouse',280,160], ['pointerup','mouse',280,160]]);
  assert.deepEqual(received.slice(5).map(e => e.slice(0, 2)), [['pointerdown',7], ['pointerdown',8], ['pointerdown',9],
    ['pointercancel',7], ['lostpointercapture',8], ['pointermove',9], ['pointercancel',9], ['pointerdown',10]]);
}

;(async () => {
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await chromium.launch({headless:true});
const page = await browser.newPage({viewport:{width:320,height:200}, deviceScaleFactor:2});
try {
  await page.goto(`http://127.0.0.1:${server.address().port}/blank.html`, {waitUntil:'networkidle'});
  await checkDrag(page);
  const result = await page.evaluate(async () => {
    const check = (ok, message) => {if (!ok) throw Error(message)};
    const equal = (a, b, message) => check(JSON.stringify(a) === JSON.stringify(b), message || `${JSON.stringify(a)} !== ${JSON.stringify(b)}`);
    const api = await import('./qq_web.js?manual=1');
    equal(api.ready, null, 'manual runtime started automatically');
    const canvas = document.createElement('canvas');
    canvas.width = 200; canvas.height = 100;
    document.body.append(canvas);
    canvas.style.cssText = 'position:fixed;left:10px;top:20px;width:100px;height:50px';
    const records = [];
    const fakeWorker = {postMessage: value => records.push(value)};
    const stopForward = api.forward_pointer(fakeWorker, canvas);
    canvas.dispatchEvent(new PointerEvent('pointerdown', {pointerId:0x100000001, isPrimary:true, pointerType:'mouse', clientX:35, clientY:45, pressure:.5, tiltX:7, tiltY:-3, buttons:1}));
    stopForward();
    equal(records.length, 1);
    equal(records[0].qqPointer, {type:'pointerdown', pointerId:1, isPrimary:true, button:0, buttons:1, x:50, y:50, pressure:.5, tiltX:7, tiltY:-3, width:1, height:1, pointerType:'mouse'});

    const channel = new MessageChannel();
    const received = [];
    canvas.addEventListener('pointercancel', event => received.push([event.pointerId, event.offsetX, event.offsetY, event.pressure]));
    const stopReceive = api.receive_pointer(canvas, channel.port2);
    channel.port1.postMessage({qqPointer:{type:'pointercancel', pointerId:0xffffffff + 2, x:13, y:17, pressure:.25}});
    await new Promise(resolve => setTimeout(resolve, 20));
    stopReceive(); channel.port1.close(); channel.port2.close();
    equal(received, [[1,13,17,.25]]);

    const unsupported = document.createElement('canvas');
    const savedWorker = window.Worker;
    Object.defineProperty(window, 'Worker', {configurable:true, value:undefined});
    const fallback = await api.boot_offscreen('./app.wasm', unsupported, {fallback:() => ({fallback:true})});
    Object.defineProperty(window, 'Worker', {configurable:true, value:savedWorker});
    equal(fallback.mode, 'main'); equal(fallback.value.fallback, true);
    const savedOffscreen = window.OffscreenCanvas;
    Object.defineProperty(window, 'OffscreenCanvas', {configurable:true, value:undefined});
    const noCanvas = await api.boot_offscreen('./app.wasm', document.createElement('canvas'), {fallback:() => ({fallback:true})});
    Object.defineProperty(window, 'OffscreenCanvas', {configurable:true, value:savedOffscreen});
    equal(noCanvas.mode, 'main'); equal(noCanvas.value.fallback, true);

    const fallbackScreen = document.createElement('canvas');
    fallbackScreen.id = 'screen'; fallbackScreen.width = 64; fallbackScreen.height = 48;
    fallbackScreen.transferControlToOffscreen = () => {throw Error('forced fallback')};
    document.body.append(fallbackScreen);
    const fallbackPayload = new Uint8Array([0, 127, 255, 1, 2, 3, 4, 42]).buffer;
    let terminated = false;
    const supplied = {terminate(){terminated = true}};
    const mainFallback = await api.boot_offscreen('./app.wasm', fallbackScreen, {worker:supplied, doc:document, data:fallbackPayload});
    equal(mainFallback.mode, 'main');

    const broken = 'data:application/wasm;base64,AAAA';
    const detached = new OffscreenCanvas(8, 8), port = new EventTarget();
    const owned = globalThis.qqWorkerCanvas;
    let calls = 0;
    detached.addEventListener('pointerdown', () => calls++);
    await api.boot_worker(broken, detached, 'screen', port).then(() => { throw Error('invalid Wasm loaded'); }, () => {});
    const send = () => port.dispatchEvent(new MessageEvent('message', {data:{qqPointer:{type:'pointerdown', pointerId:6}}}));
    send();
    equal([calls, globalThis.qqWorkerCanvas === owned], [0, true], 'failed worker kept its canvas or receiver');

    const retried = await api.boot_worker('./app.wasm', detached, 'screen', port, fallbackPayload);
    send(); retried.stop(); send();
    equal(calls, 1, 'retry must install exactly one receiver');
    equal(terminated, false, 'fallback terminated a caller-owned worker');

    const failed = await api.boot_offscreen(broken, document.createElement('canvas'), {timeout:5000});
    const terminate = failed.worker.terminate.bind(failed.worker);
    let exits = 0;
    failed.worker.terminate = () => { exits++; terminate(); };
    const error = await failed.ready.then(() => '', e => e.message);
    check(error && !error.includes('timeout') && exits === 1, 'failed private worker must terminate once');

    const screen = document.createElement('canvas');
    screen.width = 120; screen.height = 50; document.body.append(screen);
    screen.style.cssText = 'position:fixed;left:0;top:0;width:100px;height:50px';
    const payload = new Uint8Array([99, 0, 127, 255, 1, 2, 3, 4, 42, 88]).subarray(1, 9);
    const handoff = await api.boot_offscreen('./app.wasm', screen, {workerUrl:'./observe.js', timeout:5000, data:payload, transfer:[payload.buffer]});
    equal(payload.byteLength, 0);
    const ready = await handoff.ready;
    equal(handoff.mode, 'worker'); equal(ready.webgl2, true);
    const reply = key => new Promise(resolve => handoff.worker.addEventListener('message', event => {
      if (event.data?.[key]) resolve(event.data[key]);
    }));
    const resized = reply('qqWorkerResized'), points = reply('points');
    const fire = (type, clientX, clientY) => screen.dispatchEvent(new PointerEvent(type, {pointerId:7, clientX, clientY}));
    // Rounding via a fraction or a stale backing size can move a hit one pixel left or up.
    fire('pointermove', 25, 29);
    handoff.resize(100, 60);
    fire('pointerdown', 31, 25);
    fire('pointerup', 25, 25);
    equal(await resized, [100,60]);
    equal(await points, [[30,29],[31,30],[30,20]]);
    handoff.stop(); handoff.worker.terminate();
    return {pointer:records[0].qqPointer, worker:ready.webgl2, fallback:fallback.mode};
  });
  console.log(JSON.stringify(result));
} finally {
  await browser.close();
  server.close();
}
})().catch(error => { console.error(error); process.exitCode = 1; });
