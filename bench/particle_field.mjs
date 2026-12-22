// Verify the browser app against a separate gravity integrator and real input events.
// Build with qq build -t web --release -o .local/orbit_lab examples/particle_field.qq.
// Run node bench/particle_field.mjs BUNDLE PLAYWRIGHT_MODULE ARTIFACT_DIRECTORY.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const bundle = resolve(process.argv[2] || '.local/orbit_lab');
const browserModule = process.argv[3];
const artifacts = resolve(process.argv[4] || '.local/orbit_evidence');
const checkLoss = process.argv.includes('--device-loss');
const { chromium } = await import(browserModule ? pathToFileURL(resolve(browserModule)).href : 'playwright');
const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/qq_web.js', ['qq_web.js', 'text/javascript']],
  ['/app.wasm', ['app.wasm', 'application/wasm']],
]);
const server = createServer(async (req, res) => {
  const file = files.get(new URL(req.url, 'http://localhost').pathname);
  if (!file) { res.writeHead(req.url === '/favicon.ico' ? 204 : 404); res.end(); return; }
  try { res.writeHead(200, { 'Content-Type': file[1] }); res.end(await readFile(join(bundle, file[0]))); }
  catch (e) { res.writeHead(500); res.end(String(e)); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const url = `http://127.0.0.1:${server.address().port}/`;
await mkdir(artifacts, { recursive: true });

// The reference recomputes both forces for each step. This catches stale force caches.
function reference(preset) {
  const b = Array.from({ length: 96 }, (_, i) => {
    const group = i < 48 ? 0 : 1, k = preset === 1 ? i % 48 : i;
    const angle = k * 2.399963229728653;
    const r = (32 + Math.sqrt(k) * 19) * (preset === 1 ? .54 : 1);
    const cx = preset === 1 ? 245 + group * 350 : 420;
    const star = preset === 1 ? 100 : 180;
    const speed = k && preset !== 2 ? Math.sqrt(2400 * star * r * r / (Math.pow(r * r + 144, 1.5))) : 0;
    return { x: k ? cx + Math.cos(angle) * r : cx, y: k ? 260 + Math.sin(angle) * r : 260,
      vx: -Math.sin(angle) * speed + (preset === 1 ? (group ? -14 : 14) : 0),
      vy: Math.cos(angle) * speed + (preset === 1 ? (group ? 5 : -5) : 0), m: k ? .45 : star };
  });
  const mass = b.reduce((sum, x) => sum + x.m, 0);
  const px = b.reduce((sum, x) => sum + x.m * x.vx, 0) / mass;
  const py = b.reduce((sum, x) => sum + x.m * x.vy, 0) / mass;
  for (const x of b) { x.vx -= px; x.vy -= py; }
  function force(pointer) {
    return b.map(x => {
      let ax = 0, ay = 0;
      for (const y of b) if (x !== y) {
        const dx = y.x - x.x, dy = y.y - x.y, rr = dx * dx + dy * dy + 144;
        const a = 2400 * y.m / Math.pow(rr, 1.5);
        ax += dx * a; ay += dy * a;
      }
      if (pointer) {
        const dx = pointer.x - x.x, dy = pointer.y - x.y, rr = dx * dx + dy * dy + 900;
        const a = (pointer.repel ? -1 : 1) * 2400 * 90 / Math.pow(rr, 1.5);
        ax += dx * a; ay += dy * a;
      }
      return [ax, ay];
    });
  }
  return { b, ticks: 0, step(n, pointer = null) {
    for (let k = 0; k < n; k++) {
      const a = force(pointer), dt = 1 / 120;
      b.forEach((x, i) => { x.vx += a[i][0] * dt / 2; x.vy += a[i][1] * dt / 2; x.x += x.vx * dt; x.y += x.vy * dt; });
      const c = force(pointer);
      b.forEach((x, i) => { x.vx += c[i][0] * dt / 2; x.vy += c[i][1] * dt / 2; });
      this.ticks++;
    }
  } };
}

let browser;
try {
  browser = await chromium.launch({ headless: true, args: [
    '--no-sandbox', '--enable-unsafe-webgpu', '--use-angle=swiftshader', '--use-vulkan=swiftshader', '--enable-features=Vulkan',
  ] });
  console.log(`Browser ${browser.version()}`);
  for (const gpu of [false, true]) {
    const errors = [], page = await browser.newPage({ viewport: { width: 1024, height: 920 } });
    page.on('pageerror', e => errors.push(String(e)));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.addInitScript(({ gpu }) => {
      if (!gpu) Object.defineProperty(navigator, 'gpu', { value: undefined });
      let frame;
      window.requestAnimationFrame = fn => { frame = fn; return 1; };
      window.__orbitAdvance = ts => { const next = frame; frame = null; if (!next) throw Error('No scheduled frame'); next(ts); };
    }, { gpu });
    await page.goto(url, { waitUntil: 'networkidle' });
    await page.waitForFunction(() => document.querySelector('#orbit-status')?.dataset.backend);
    await page.evaluate(async () => { window.__orbitBoot = await (await import('./qq_web.js')).ready; });
    const mode = gpu ? 'webgpu' : 'canvas2d';
    const status = () => page.locator('#orbit-status').evaluate(e => ({ ...e.dataset }));
    const advance = ts => page.evaluate(t => window.__orbitAdvance(t), ts);
    const stepMs = [], referenceMs = [];
    const clickStep = () => page.locator('#step').evaluate(button => {
      const start = performance.now();
      button.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      return performance.now() - start;
    });
    async function expect(ref) {
      const s = await status();
      assert.equal(Number(s.ticks), ref.ticks, `${mode} fixed-step count`);
      assert(Math.abs(Number(s.bodyX) - Math.trunc(ref.b[1].x * 1000)) <= 1, `${mode} position differs from reference expected=${Math.trunc(ref.b[1].x * 1000)} actual=${JSON.stringify(s)}`);
      assert.equal(s.backend, mode);
      assert(Number.isFinite(Number(s.drift)));
      return s;
    }
    async function steps(ref, n, pointer) {
      for (let i = 0; i < n; i++) {
        stepMs.push(await clickStep());
        const start = performance.now();
        ref.step(1, pointer);
        referenceMs.push(performance.now() - start);
      }
      return expect(ref);
    }
    assert.equal((await status()).backend, mode, `Requested ${mode} was unavailable`);
    let ref = reference(0);
    await expect(ref);
    await page.locator('#pause').click();
    await advance(1000); await advance(1100);
    assert.equal((await status()).paused, '1');
    await expect(ref);
    await steps(ref, 8);
    await page.locator('#reset').click(); ref = reference(0); await expect(ref);
    const canvas = page.locator('#particle-field'), box = await canvas.boundingBox();
    await page.mouse.move(box.x + 400, box.y + 210); await page.mouse.down();
    assert.equal((await status()).down, '1');
    await steps(ref, 8, { x: 400, y: 210 });
    await page.locator('#force').dispatchEvent('click');
    assert.equal((await status()).force, 'repel');
    await steps(ref, 4, { x: 400, y: 210, repel: true });
    await page.mouse.move(box.x + 620, box.y + 200);
    await steps(ref, 4, { x: 620, y: 200, repel: true });
    await page.mouse.move(20, 20); await page.mouse.up();
    assert.equal((await status()).down, '0', 'Pointer released outside canvas stays held');
    await steps(ref, 4);
    await page.locator('#trails').click();
    assert.equal((await status()).trails, '0');
    await canvas.focus(); await page.keyboard.press('3'); ref = reference(2);
    assert.equal((await status()).preset, '2'); await steps(ref, 4);
    await page.locator('#preset').click(); ref = reference(0); await expect(ref);
    await canvas.focus(); await page.keyboard.press('2'); ref = reference(1);
    assert.equal((await status()).preset, '1'); await steps(ref, 4);
    await page.locator('#pause').click();
    await advance(30000); await expect(ref);
    await advance(30100); ref.step(12); await expect(ref);
    await advance(30350); ref.step(12); await expect(ref);
    await advance(30200); await expect(ref);
    await advance(30360); ref.step(1); await expect(ref);
    for (const t of [NaN, Infinity, -1]) { await advance(t); await expect(ref); }
    await advance(30460); ref.step(12); await expect(ref);
    await page.locator('#pause').click();
    await page.locator('#trails').click();
    await page.screenshot({ path: join(artifacts, `orbit-${mode}.png`) });
    if (gpu && checkLoss) {
      await page.evaluate(async () => { const d = window.__orbitBoot.state.gpu.dev; d.destroy(); await d.lost; });
      await advance(30500);
      assert.equal((await status()).backend, 'canvas2d', 'Device loss did not switch to a replacement Canvas2D canvas');
      await clickStep();
      assert.equal(Number((await status()).ticks), ref.ticks + 1, 'Replacement canvas lost app state');
      await page.screenshot({ path: join(artifacts, 'orbit-device-loss.png') });
    }
    assert.deepEqual(errors, [], `${mode} browser errors`);
    assert(stepMs.length >= 30 && stepMs.every(Number.isFinite));
    assert(referenceMs.length === stepMs.length && referenceMs.every(Number.isFinite));
    const median = samples => [...samples].sort((a, b) => a - b)[Math.floor(samples.length / 2)];
    const p95 = samples => [...samples].sort((a, b) => a - b)[Math.floor(samples.length * .95)];
    console.log(`ORBIT_BROWSER_OK mode=${mode} reference=independent_integrator presets=3 input=pointer,release_outside,pause,step,reset,trails,repel frame_delta=clamped app_step_median_ms=${median(stepMs).toFixed(3)} app_step_p95_ms=${p95(stepMs).toFixed(3)} reference_step_median_ms=${median(referenceMs).toFixed(3)} samples=${stepMs.length}`);
    await page.close();
  }
} finally {
  if (browser) await browser.close();
  await new Promise(done => server.close(done));
}
