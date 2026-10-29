'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const os=require('node:os');
const path=require('node:path');
const {downloadSubscription,ANDROID_SOURCES}=require('../desktop/lib/subscription-download.cjs');
const {parseSubscription}=require('../desktop/lib/subscriptions.cjs');
const Service=require('../desktop/lib/service.cjs');
const node='vless://11111111-1111-1111-1111-111111111111@node.example:443?security=tls#Fixture';
const root='https://raw.githubusercontent.com/example/project/main/index';
const url=n=>`https://raw.githubusercontent.com/example/project/main/${n}`;
test('Android URL index resolves profiles instead of importing fake HTTPS proxy nodes',async()=>{
  const seen=[];const result=await downloadSubscription(root,async(target,_redirects,options)=>{seen.push({target,options});return target===root?url(1)+'\n'+url(2):target===url(1)?Buffer.from(node).toString('base64'):'proxies:\n - {name: JSON, type: http, server: proxy.example, port: 8080}';});
  const parsed=parseSubscription(result.text);assert.deepEqual(parsed.proxies.map(p=>p.name),['Fixture','JSON']);assert.deepEqual(parsed.proxies.map(p=>p.server),['node.example','proxy.example']);assert.equal(seen.length,3);assert.equal(seen[1].options.maxBytes,524288);assert.ok(seen[1].options.timeoutMs<=4000);assert.deepEqual(seen[1].options.allowedHosts,['raw.githubusercontent.com']);
});
test('base64 top-level indices resolve; explicit HTTP proxy credentials and direct configs stay intact',async()=>{
  const result=await downloadSubscription(root,async target=>target===root?Buffer.from(url(1)).toString('base64'):node);assert.equal(parseSubscription(result.text).proxies.length,1);
  for(const text of [node,'https://user:fixture-password@proxy.example:8443','http://proxy.example:8080']){let calls=0;const out=await downloadSubscription(root,async()=>{calls++;return text;});assert.equal(out.text,text);assert.equal(calls,1);}
});
test('nested URL policy blocks plaintext, credentials, local endpoints and unapproved hosts before following them',async()=>{
  for(const target of ['http://raw.githubusercontent.com/x/y/file','https://127.0.0.1/private','https://raw.githubusercontent.com.evil.example/x','https://user:pass@raw.githubusercontent.com/x/y/file','https://raw.githubusercontent.com:8443/x/y/file']){
    let calls=0;await assert.rejects(downloadSubscription(root,async()=>{calls++;return target;}),/approved HTTPS/);assert.equal(calls,1);
  }
});
test('nested failures preserve usable profiles, respect first-five limit and never recurse',async()=>{
  const urls=Array.from({length:8},(_,n)=>url(n));const seen=[];const result=await downloadSubscription(root,async target=>{seen.push(target);if(target===root)return urls.join('\n');if(target===urls[1])throw Error('secret fixture token must not appear');if(target===urls[2])return url('deeper');if(target===urls[3])return 'x'.repeat(524289);return node;});
  assert.equal(seen.length,6);assert.ok(!seen.includes(url('deeper')));assert.equal(parseSubscription(result.text).proxies.length,2);assert.ok(result.warnings.length>=4);assert.equal(JSON.stringify(result.warnings).includes('secret fixture'),false);
  await assert.rejects(downloadSubscription(root,async target=>target===root?url(1):'bad data'),/کانفیگ سازگار/);
});
test('Android source refresh replaces one subscription, retains fragment choice and preserves other settings',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'azadnet-android-import-'));let body=node,blocked=false;
  const svc=new Service({dataDir:dir,fragmentsSupported:true,fetchText:async()=>{if(blocked)throw Error('network failed');return body;}});
  try{await svc.init();await assert.rejects(svc.importAndroidSource('bad'),/Invalid Android/);const a=await svc.importAndroidSource('main');assert.equal(a.count,1);assert.equal(svc.subscriptions[0].source,'android-public');assert.equal(svc.subscriptions[0].proxies[0].fragments.length,2);assert.equal(svc.settings.fragmentsEnabled,false);
    body=node.replace('Fixture','Changed');await svc.refreshSubscription(a.id);assert.equal(svc.subscriptions.length,1);assert.equal(svc.subscriptions[0].id,a.id);assert.equal(svc.subscriptions[0].proxies[0].fragments.length,2);
    await svc.importAndroidSource('main',{fragments:false});assert.equal(svc.subscriptions[0].proxies[0].fragments,undefined);assert.equal(svc.subscriptions[0].android.fragments,false);
    blocked=true;await assert.rejects(svc.refreshSubscription(a.id));assert.equal(svc.subscriptions.length,1);assert.equal(svc.subscriptions[0].proxies.length,1);
    const saved=JSON.parse(await fs.readFile(svc.file,'utf8'));assert.deepEqual(saved.subscriptions[0].android,{id:'main',fragments:false});assert.equal(saved.subscriptions[0].url,ANDROID_SOURCES.main.url);
    svc.testing=true;await assert.rejects(svc.importAndroidSource('backup'),/Disconnect/);svc.testing=false;
  }finally{await svc.shutdown();assert.ok(dir.startsWith(os.tmpdir()+path.sep));await fs.rm(dir,{recursive:true,force:true});}
});
test('Android fragment import requires verified custom core without changing existing profiles',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'azadnet-android-core-'));let calls=0;const svc=new Service({dataDir:dir,fetchText:async()=>{calls++;return node;}});
  try{await svc.init();await assert.rejects(svc.importAndroidSource('main'),/هستهٔ سفارشی/);assert.equal(calls,0);await svc.importAndroidSource('main',{fragments:false});assert.equal(calls,1);assert.equal(svc.subscriptions[0].proxies[0].fragments,undefined);}finally{await svc.shutdown();assert.ok(dir.startsWith(os.tmpdir()+path.sep));await fs.rm(dir,{recursive:true,force:true});}
});
