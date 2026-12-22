// Verify managed WebGPU/Canvas2D ownership, pixels, input and device recovery.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {inflateSync} = require('node:zlib');
const {chromium} = require(process.argv[3] || 'playwright');
const directory = path.resolve(process.argv[2]);
const executablePath = process.argv[4] || undefined;
const args = ['--no-sandbox', '--enable-unsafe-webgpu', '--use-angle=swiftshader', '--use-vulkan=swiftshader', '--enable-features=Vulkan'];
const server = http.createServer((q,r) => {
  const request = new URL(q.url,'http://localhost').pathname.slice(1);
  if (!/^(dev|release)\/(index\.html|app\.wasm|qq_web\.js)$/.test(request)) return r.writeHead(404).end();
  r.setHeader('Content-Type',request.endsWith('.wasm')?'application/wasm':request.endsWith('.js')?'text/javascript':'text/html');
  r.end(fs.readFileSync(path.join(directory,request)));
});
function decodePixel(png) {
  const data=[];let channels;
  for (let at=8;at<png.length;) {
    const length=png.readUInt32BE(at),type=png.toString('ascii',at+4,at+8),chunk=png.subarray(at+8,at+8+length);
    if(type==='IHDR'){assert.equal(chunk.readUInt32BE(0),1);assert.equal(chunk.readUInt32BE(4),1);assert.equal(chunk[8],8);assert([2,6].includes(chunk[9]));channels=chunk[9]===6?4:3;}
    if(type==='IDAT')data.push(chunk);at+=length+12;
  }
  const row=inflateSync(Buffer.concat(data));assert.equal(row.length,channels+1);assert(row[0]>=0&&row[0]<=4);
  const result=[...row.subarray(1)];if(channels===3)result.push(255);return result;
}
async function instrument(page, offscreen) {
  await page.addInitScript(({offscreen})=>{
    window.review={buffers:[],configurations:[],unconfigurations:[],snapshots:0,drawImages:0,bitmapCloses:0,gpuErrors:[],numericArrayPushes:0};
    const arrayPush=Array.prototype.push;Array.prototype.push=function(...items){if(items.length===1&&Number.isInteger(items[0]))review.numericArrayPushes++;return arrayPush.apply(this,items);};
    const bufferEntries=new WeakMap();
    const create=GPUDevice.prototype.createBuffer;
    GPUDevice.prototype.createBuffer=function(d){const buffer=create.call(this,d),entry={buffer,dev:this,size:d.size,destroys:0};review.buffers.push(entry);bufferEntries.set(buffer,entry);return buffer;};
    const destroy=GPUBuffer.prototype.destroy;
    GPUBuffer.prototype.destroy=function(){const e=bufferEntries.get(this);if(e)e.destroys++;return destroy.call(this);};
    const configure=GPUCanvasContext.prototype.configure;
    GPUCanvasContext.prototype.configure=function(d){review.configurations.push({ctx:this,dev:d.device});return configure.call(this,d);};
    const unconfigure=GPUCanvasContext.prototype.unconfigure;
    GPUCanvasContext.prototype.unconfigure=function(){review.unconfigurations.push(this);return unconfigure.call(this);};
    const drawImage=CanvasRenderingContext2D.prototype.drawImage;
    CanvasRenderingContext2D.prototype.drawImage=function(...a){review.drawImages++;return drawImage.apply(this,a);};
    if(typeof OffscreenCanvas==='function'){
      const snapshot=OffscreenCanvas.prototype.transferToImageBitmap;
      OffscreenCanvas.prototype.transferToImageBitmap=function(){review.snapshots++;return snapshot.call(this);};
      const close=ImageBitmap.prototype.close;
      ImageBitmap.prototype.close=function(){review.bitmapCloses++;return close.call(this);};
    }
    if(!offscreen)Object.defineProperty(window,'OffscreenCanvas',{configurable:true,value:undefined});
  },{offscreen});
}
async function run(browser,profile,offscreen) {
  const page=await browser.newPage({viewport:{width:900,height:700},deviceScaleFactor:1});
  const pageErrors=[],failures=[],checks=[];page.on('pageerror',error=>pageErrors.push(error.message));
  const result={profile,offscreen,checks,failures};
  const record=(name,value,expected)=>{try{assert.deepEqual(value,expected);checks.push(name);}catch(e){failures.push({name,value,expected});}};
  const near=(name,value,expected)=>record(name,value.map((v,i)=>Math.abs(v-expected[i])<0.05),[true,true]);
  try {
    await instrument(page,offscreen);
    await page.goto(`http://127.0.0.1:${server.address().port}/${profile}/index.html`);
    await page.evaluate(async()=>{window.qq=await(await import('./qq_web.js')).ready;window.api=qq.instance.exports;window.original=document.getElementById('managed');window.textTarget=document.getElementById('text-surface');window.childrenSaved=[...original.querySelectorAll('*')];window.gpuChild=original.querySelectorAll('canvas')[0];window.cpuChild=original.querySelectorAll('canvas')[1];window.nativeClicks=0;original.addEventListener('click',()=>nativeClicks++);qq.state.gpu.dev.addEventListener('uncapturederror',ev=>review.gpuErrors.push(ev.error.message));});
    const ev=async(f,a)=>page.evaluate(f,a);
    const pixel=async(id,u=.5,v=.5)=>{
      await ev(async()=>{if(qq.state.gpu)await qq.state.gpu.dev.queue.onSubmittedWorkDone();await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));});
      const box=await page.locator(id).boundingBox();
      return decodePixel(await page.screenshot({clip:{x:Math.floor(box.x+box.width*u),y:Math.floor(box.y+box.height*v),width:1,height:1}}));
    };
    const present=async(which,color,w=80,h=40)=>ev(a=>api.present(...a),[which,w,h,color]);
    const counters=()=>ev(()=>({buffers:review.buffers.length,live:review.buffers.filter(x=>x.destroys===0).length,destroys:review.buffers.reduce((a,x)=>a+x.destroys,0),snapshots:review.snapshots,drawImages:review.drawImages,bitmapCloses:review.bitmapCloses,unconfigures:review.unconfigurations.length}));
    record('retained CPU handles initialized',await ev(()=>[api.saved_context(0),api.saved_context(1)]),[1,2]);
    await ev(()=>{api.software(0,0xff1325dd);api.software(1,0xffcbb507);});
    record('managed initial CPU pixel',await pixel('#managed'),[221,37,19,255]);
    record('ordinary initial CPU pixel',await pixel('#plain'),[7,181,203,255]);
    record('mixed GPU initialization',await ev(()=>[api.init(0,80,40),api.init(1,80,40)]),[1,offscreen?1:0]);
    record('managed GPU presentation',await present(0,0xff2f170b),1);
    record('managed direct screenshot pixel',await pixel('#managed'),[11,23,47,255]);
    record('managed direct has no frame copies',await ev(()=>[review.snapshots,review.drawImages]),[0,0]);
    record('ordinary GPU presentation',await present(1,0xff35b461),offscreen?1:0);
    record('ordinary screenshot pixel',await pixel('#plain'),offscreen?[97,180,53,255]:[7,181,203,255]);
    record('managed nonempty SDF draw',await ev(()=>api.draw_rect(0,0xffd547a3)),1);
    record('managed SDF center pixel',await pixel('#managed'),[163,71,213,255]);
    record('managed SDF background pixel',await pixel('#managed',.125,.125),[11,23,47,255]);
    if(offscreen){
      record('ordinary nonempty SDF draw',await ev(()=>api.draw_rect(1,0xffd547a3)),1);
      record('ordinary SDF center pixel',await pixel('#plain'),[163,71,213,255]);
      record('ordinary SDF background pixel',await pixel('#plain',.125,.125),[11,23,47,255]);
    }
    for(let i=0;i<3;i++){
      await ev(()=>api.software(0,0xff1325dd));
      record('retained managed CPU after GPU '+i,await pixel('#managed'),[221,37,19,255]);
      record('managed GPU after retained CPU '+i,await present(0,0xff2f170b),1);
      record('managed GPU visible after retained CPU '+i,await pixel('#managed'),[11,23,47,255]);
    }
    await ev(()=>api.clear_one(0));
    record('retained clear switches to prior CPU layer',await pixel('#managed'),[221,37,19,255]);
    const allocated=await counters();
    for(let i=0;i<6;i++){
      await ev(()=>api.init(0,80,40));await present(0,0xff2f170b);
      if(offscreen){await ev(()=>api.init(1,80,40));await present(1,0xff35b461);}
    }
    record('same-size frames preserve GPU allocation', (await counters()).buffers,allocated.buffers);
    record('initial live GPU buffers', (await counters()).live,offscreen?5:3);
    const beforeFailure=await counters();
    await ev(()=>{
      window.savedGetTexture=GPUCanvasContext.prototype.getCurrentTexture;
      GPUCanvasContext.prototype.getCurrentTexture=function(){
        if(this.canvas===original.querySelectorAll('canvas')[0])throw Error('injected managed-only presentation failure');
        return savedGetTexture.call(this);
      };
    });
    record('managed presentation exception returns fallback',await present(0,0xff2f170b),0);
    record('only failed managed surface loses readiness',await ev(()=>[api.ready(0),api.ready(1)]),[0,offscreen?1:0]);
    record('failed surface destroys its two buffers',(await counters()).destroys-beforeFailure.destroys,2);
    record('failed GPU child is cleared',await ev(()=>[original.querySelectorAll('canvas')[0].width,original.querySelectorAll('canvas')[0].height]),[0,0]);
    await ev(()=>api.software(0,0xff1325dd));
    record('retained CPU renders after per-element failure',await pixel('#managed'),[221,37,19,255]);
    if(offscreen){record('ordinary remains usable after managed failure',await present(1,0xff35b461),1);record('ordinary pixel after managed failure',await pixel('#plain'),[97,180,53,255]);}
    await ev(()=>{GPUCanvasContext.prototype.getCurrentTexture=savedGetTexture;});
    record('managed presentation retries after per-element failure',await present(0,0xff2f170b),1);
    record('retried managed pixel after per-element failure',await pixel('#managed'),[11,23,47,255]);
    record('per-element retry allocates two buffers',(await counters()).buffers-beforeFailure.buffers,2);
    record('per-element retry keeps bounded live buffers',(await counters()).live,offscreen?5:3);
    record('managed resize',await present(0,0xffcbb507,120,60),1);
    record('managed resize screenshot',await pixel('#managed'),[7,181,203,255]);
    record('managed default CSS follows resize',await ev(()=>[original.width,original.height,original.style.width,original.style.height,...[...original.querySelectorAll('canvas')].flatMap(c=>[c.width,c.height])]),[120,60,'120px','60px',120,60,120,60]);
    record('repeated context lookup keeps one handle without per-call retention',await ev(()=>{const before=review.numericArrayPushes;let id=api.saved_context(0);for(let i=0;i<4096;i++)id=api.context(0,120,60);return[id,api.saved_context(0),review.numericArrayPushes-before];}),[1,1,0]);
    await present(0,0xff2f170b,120,60);
    const cssCases=[
      {name:'css-size',style:{width:'240px',height:'120px',padding:'0',border:'0',boxSizing:'content-box',transform:'none'}},
      {name:'css-scale',style:{width:'160px',height:'80px',padding:'0',border:'0',boxSizing:'content-box',transform:'scale(1.25)',transformOrigin:'top left'}},
      {name:'border-content-box',style:{width:'200px',height:'100px',padding:'0',border:'4px solid red',boxSizing:'content-box',transform:'none'}},
      {name:'border-border-box',style:{width:'200px',height:'100px',padding:'0',border:'4px solid red',boxSizing:'border-box',transform:'none'}},
      {name:'padding-content-box',style:{width:'200px',height:'100px',padding:'10px 30px 20px 6px',border:'4px solid red',boxSizing:'content-box',transform:'none'}},
      {name:'padding-border-box',style:{width:'200px',height:'100px',padding:'10px 30px 20px 6px',border:'4px solid red',boxSizing:'border-box',transform:'none'}}
    ];
    result.pointerCases=[];
    for(const item of cssCases){
      await ev(style=>Object.assign(original.style,style),item.style);
      const box=await page.locator('#managed canvas').first().boundingBox();
      await page.mouse.click(box.x+box.width*.25,box.y+box.height*.75);
      const coords=await ev(()=>[api.get_mx(),api.get_my()]);
      result.pointerCases.push({name:item.name,coords,expected:[30,45],canvasBox:box,layout:await ev(()=>({wrapper:original.getBoundingClientRect().toJSON(),cpu:original.querySelectorAll('canvas')[1].getBoundingClientRect().toJSON(),computedWidth:getComputedStyle(original).width,padding:getComputedStyle(original).padding}))});
      near(item.name+' logical coordinates match rendered canvas',coords,[30,45]);
    }
    await ev(()=>Object.assign(original.style,{width:'240px',height:'120px',padding:'0',border:'0',boxSizing:'content-box',transform:'none'}));
    const box=await page.locator('#managed').boundingBox();
    await page.mouse.move(box.x+60,box.y+60);await page.mouse.down();
    await page.mouse.move(box.x+300,box.y+180);
    near('captured pointer outside surface',await ev(()=>[api.get_mx(),api.get_my()]),[150,90]);
    await page.mouse.up();
    record('captured pointer release kind',await ev(()=>api.get_mk()),2);
    record('stable wrapper identity before loss',await ev(()=>original===document.getElementById('managed')&&childrenSaved.every((c,i)=>c===[...original.querySelectorAll('*')][i])),true);
    for(let round=0;round<3;round++){
      await ev(async()=>{window.oldDevice=qq.state.gpu.dev;oldDevice.destroy();await oldDevice.lost;await new Promise(r=>setTimeout(r,0));});
      record('actual loss clears both readiness '+round,await ev(()=>[api.ready(0),api.ready(1)]),[0,0]);
      record('actual loss destroys all buffers '+round,(await counters()).live,0);
      record('buffers destroyed exactly once '+round,await ev(()=>review.buffers.every(x=>x.destroys===1)),true);
      await ev(()=>{api.software(0,0xff1325dd);api.software(1,0xffcbb507);});
      record('retained CPU after loss '+round,await pixel('#managed'),[221,37,19,255]);
      record('ordinary CPU after loss '+round,await pixel('#plain'),[7,181,203,255]);
      record('reacquisition starts asynchronously '+round,await ev(()=>api.init(0,120,60)),0);
      await page.waitForFunction(()=>qq.state.gpu&&qq.state.gpu.dev!==oldDevice);
      record('reacquired managed init '+round,await ev(()=>api.init(0,120,60)),1);
      record('reacquired managed present '+round,await present(0,0xff2f170b,120,60),1);
      record('reacquired managed screenshot '+round,await pixel('#managed'),[11,23,47,255]);
      record('reacquired ordinary init '+round,await ev(()=>api.init(1,80,40)),offscreen?1:0);
      if(offscreen){await present(1,0xff35b461);record('reacquired ordinary screenshot '+round,await pixel('#plain'),[97,180,53,255]);}
      record('same guest CPU handles after loss '+round,await ev(()=>[api.saved_context(0),api.saved_context(1)]),[1,2]);
    }
    result.counters=await counters();
    record('every ordinary bitmap is closed',result.counters.snapshots,result.counters.bitmapCloses);
    record('only ordinary frames copy',result.counters.drawImages,result.counters.snapshots);
    if(!offscreen)record('managed never copies without OffscreenCanvas',result.counters.drawImages,0);
    record('wrapper and child identities survive loss',await ev(()=>original===document.getElementById('managed')&&childrenSaved.every((c,i)=>c===[...original.querySelectorAll('*')][i])),true);
    record('native and Wasm click listeners both survive',await ev(()=>[nativeClicks,api.get_clicks()]),[7,7]);
    const beforeClear=await counters();
    await ev(()=>api.clear_managed());
    const afterClear=await counters();
    record('public clear detaches managed canvases',await ev(()=>[original.querySelectorAll('canvas').length,gpuChild.isConnected,cpuChild.isConnected]),[0,false,false]);
    record('public clear zeros the GPU canvas',await ev(()=>gpuChild.width),0);
    record('public clear releases GPU readiness',await ev(()=>api.ready(0)),0);
    record('public clear unconfigures its GPU context',afterClear.unconfigures-beforeClear.unconfigures,1);
    record('public clear destroys its two GPU buffers',afterClear.destroys-beforeClear.destroys,2);
    record('public clear retires saved Canvas2D handles',await ev(()=>api.context(0,80,40)),0);
    record('saved Canvas2D handle stays inert after clear',await ev(()=>{try{api.software(0,0xff1325dd);return true;}catch(_){return false;}}),true);
    record('stale GPU operations stay disabled',await ev(()=>[api.present(0,80,40,0xff2f170b),api.init(0,80,40)]),[0,0]);
    record('stale GPU operations allocate no buffers',(await counters()).buffers,afterClear.buffers);
    record('second surface initializes for text replacement',await ev(()=>[api.init_text(),api.present_text()]),[1,1]);
    const beforeText=await counters();
    await ev(()=>api.replace_text());
    const afterText=await counters();
    record('set_text detaches managed render targets',await ev(()=>textTarget.querySelectorAll('canvas').length),0);
    record('set_text retires GPU readiness',await ev(()=>api.ready_text()),0);
    record('set_text unconfigures its GPU context',afterText.unconfigures-beforeText.unconfigures,1);
    record('set_text destroys its two GPU buffers',afterText.destroys-beforeText.destroys,2);
    record('set_text prevents stale GPU operations',await ev(()=>[api.present_text(),api.init_text()]),[0,0]);
    record('stale text-surface operations allocate no buffers',(await counters()).buffers,afterText.buffers);
    record('no GPU errors',await ev(()=>review.gpuErrors),[]);
    record('no browser errors',pageErrors,[]);
  } catch(error) {failures.push({name:'harness exception',error:error.stack});}
  finally {await page.close();}
  console.log(`WEB_SURFACE_${failures.length?'FAIL':'OK'} profile=${profile} offscreen=${offscreen} checks=${checks.length} failures=${failures.length}`);if(failures.length)console.error(JSON.stringify(failures));return result;
}
async function main(){
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const browser=await chromium.launch({headless:true,executablePath,args});
  const results=[];
  try{for(const profile of ['dev','release'])for(const offscreen of [true,false])results.push(await run(browser,profile,offscreen));}
  finally{await browser.close();}
  const report={browser:browser.version(),browserArguments:args,results};
  fs.writeFileSync(path.join(directory,'surface_results.json'),JSON.stringify(report,null,2)+'\n');
  if(results.some(x=>x.failures.length))process.exitCode=1;
}
main().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>server.close());
