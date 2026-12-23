// Check WebGL source overloads with real local, worker, and iframe canvases.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {chromium} = require(process.argv[3] || 'playwright');
const runtime = fs.readFileSync(path.resolve(process.argv[2]));
const probe = async (url, worker = false) => {
  const {createWebImports} = await import(url);
  const target = worker ? new OffscreenCanvas(1, 1) : document.createElement('canvas');
  const doc = {body:target};
  const {env} = createWebImports(doc, {mem:new WebAssembly.Memory({initial:1})});
  const id = env.webgl_open(env.web_body(), 0, 0);
  if (!id) throw Error('WebGL2 unavailable');
  const gl = target.getContext('webgl2'), texture = gl.createTexture(), fb = gl.createFramebuffer();
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.bindFramebuffer(gl.FRAMEBUFFER, fb);
  gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, texture, 0);
  const native = gl.texImage2D.bind(gl);
  let calls = 0;
  gl.texImage2D = (...args) => { calls++; return native(...args); };
  const results = {};
  function upload(name, source, fill = false) {
    if (fill) {
      const ctx = source.getContext('2d');
      ctx.fillStyle = '#1f8ec2';
      ctx.fillRect(0, 0, 1, 1);
    }
    native(gl.TEXTURE_2D, 0, gl.RGBA8, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array([1,2,3,255]));
    if (gl.getError()) throw Error('texture setup failed');
    calls = 0;
    doc.body = source;
    env.webgl_tex_image_2d_element(id, gl.TEXTURE_2D, 0, gl.RGBA8, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, env.web_body());
    const error = env.webgl_get_error(id), rgba = new Uint8Array(4);
    doc.body = target;
    gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, rgba);
    results[name] = {calls, error, readError:gl.getError(), rgba:[...rgba]};
  }
  const local = new OffscreenCanvas(1, 1);
  upload('local', local, true);
  if (!worker) {
    const frame = document.createElement('iframe');
    document.body.append(frame);
    upload('html', frame.contentDocument.createElement('canvas'), true);
    upload('iframe', new frame.contentWindow.OffscreenCanvas(1, 1), true);
  }
  const tagged = {};
  Object.defineProperty(tagged, Symbol.toStringTag, {value:'OffscreenCanvas'});
  const bytes = new Uint8Array([7,8,9,255]);
  Object.defineProperty(bytes, Symbol.toStringTag, {value:'OffscreenCanvas'});
  upload('tagged', tagged);
  upload('taggedBytes', bytes);
  upload('prototype', Object.create(OffscreenCanvas.prototype));
  upload('proxy', new Proxy(new OffscreenCanvas(1, 1), {}));
  upload('missing', null);
  return results;
};
const server = http.createServer((req, res) => {
  const name = new URL(req.url, 'http://localhost').pathname;
  if (name === '/qq_web.js') { res.setHeader('Content-Type','text/javascript'); res.end(runtime); }
  else if (name === '/probe.js') { res.setHeader('Content-Type','text/javascript'); res.end('window.probe='+probe.toString()); }
  else if (name === '/worker.js') {
    res.setHeader('Content-Type','text/javascript');
    res.end('onmessage=async e=>{try{postMessage(await ('+probe.toString()+')(e.data,true))}catch(x){postMessage({failure:String(x)})}}');
  } else res.end('<script src="/probe.js"></script>');
});
async function main() {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}/`;
  const browser = await chromium.launch({headless:true, ...(process.argv[4] ? {executablePath:process.argv[4]} : {}), args:['--no-sandbox','--use-angle=swiftshader','--enable-unsafe-swiftshader']});
  try {
    const page = await browser.newPage();
    await page.goto(base);
    const result = await page.evaluate(async () => {
      const url = new URL('/qq_web.js', location.href).href;
      const main = await window.probe(url);
      const worker = await new Promise((resolve, reject) => {
        const w = new Worker('/worker.js'), timer = setTimeout(() => reject(Error('worker timeout')), 10000);
        w.onmessage = e => { clearTimeout(timer); w.terminate(); resolve(e.data); };
        w.onerror = e => reject(Error(e.message));
        w.postMessage(url);
      });
      return {main, worker};
    });
    assert.equal(result.worker.failure, undefined);
    for (const set of [result.main, result.worker]) {
      assert.deepEqual(set.local, {calls:1,error:0,readError:0,rgba:[31,142,194,255]});
      for (const name of ['tagged','taggedBytes','prototype','proxy','missing'])
        assert.deepEqual(set[name], {calls:0,error:1282,readError:0,rgba:[1,2,3,255]}, name);
    }
    assert.deepEqual(result.main.html, {calls:1,error:0,readError:0,rgba:[31,142,194,255]});
    assert.deepEqual(result.main.iframe, {calls:1,error:0,readError:0,rgba:[31,142,194,255]});
    console.log('WebGL source overloads accepted local, iframe, and worker canvases and rejected forged objects');
  } finally { await browser.close(); }
}
main().catch(e => { console.error(e); process.exitCode = 1; }).finally(() => server.close());
