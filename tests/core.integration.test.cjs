const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const http=require('node:http');
const net=require('node:net');
const {FRAGMENT_PRESETS,parseFragments}=require('../desktop/lib/advanced.cjs');
const Service=require('../desktop/lib/service.cjs');
const listen=server=>new Promise(resolve=>server.listen(0,'127.0.0.1',()=>resolve(server.address().port)));
async function freePort(){const server=net.createServer();const port=await listen(server);await new Promise(r=>server.close(r));return port;}
test('real packaged core routes an HTTP request through imported proxy and stops its listeners',{skip:process.env.AZADNET_TEST_REAL_CORE!=='1',timeout:30000},async()=>{
  const root=path.resolve(__dirname,'../.tools/tmp');await fs.mkdir(root,{recursive:true});const dir=await fs.mkdtemp(path.join(root,'core-integration-'));
  const seen=[];const origin=http.createServer((req,res)=>{if(req.url.includes('generate_204')){setTimeout(()=>{res.writeHead(204);res.end();},10);}else{res.writeHead(200,{'content-type':'text/plain'});res.end('azadnet-fixture');}});
  const originPort=await listen(origin);
  const upstream=http.createServer((req,res)=>{seen.push(req.url);if(req.url.includes('generate_204')){setTimeout(()=>{res.writeHead(204);res.end();},10);}else res.end('azadnet-fixture');});
  upstream.on('connect',(req,socket,head)=>{seen.push(req.url);const target=net.connect(originPort,'127.0.0.1',()=>{socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');if(head.length)target.write(head);socket.pipe(target);target.pipe(socket);});target.on('error',()=>socket.destroy());socket.on('error',()=>target.destroy());socket.on('close',()=>target.destroy());});
  let service;
  try{
    const upstreamPort=await listen(upstream),mixedPort=await freePort(),controllerPort=await freePort();
    const core=process.env.AZADNET_TEST_CORE_PATH||path.resolve(__dirname,'../resources/core',process.platform==='win32'?'mihomo.exe':'mihomo');
    service=new Service({dataDir:dir,corePath:core,delayUrl:'http://fixture.azadnet.test/generate_204',locate:async()=>{throw Error('fixture geo disabled');}});await service.init();
    await service.saveSettings({mixedPort,controllerPort,routingMode:'global',mode:'rule'});
    await service.importText(`proxies:\n - name: Local fixture\n   type: http\n   server: 127.0.0.1\n   port: ${upstreamPort}\n`,'Fixture');
    await service.start();assert.equal(service.getState().status,'connected');
    const body=await new Promise((resolve,reject)=>{const req=http.get({host:'127.0.0.1',port:mixedPort,path:'http://fixture.azadnet.test/ping',headers:{Host:'fixture.azadnet.test'}},res=>{let b='';res.on('data',x=>b+=x);res.on('end',()=>resolve(b));});req.setTimeout(5000,()=>req.destroy(new Error('Proxy fixture timeout')));req.on('error',reject);});
    assert.equal(body,'azadnet-fixture');assert.ok(seen.some(x=>x.includes('fixture.azadnet.test')));
    await service.testServers();assert.ok(service.getState().servers[0].delay>=0,JSON.stringify({seen,logs:service.getLogs()}));
    const traffic=await service.traffic();assert.ok(traffic.upload>=0&&traffic.download>=0);
    await service.stop();assert.equal(service.process,null);
    await assert.rejects(new Promise((resolve,reject)=>{const socket=net.connect(mixedPort,'127.0.0.1');socket.once('connect',()=>{socket.destroy();resolve();});socket.once('error',reject);}));
  }finally{if(service)await service.shutdown();await new Promise(r=>upstream.close(r));await new Promise(r=>origin.close(r));const resolved=path.resolve(dir);if(!resolved.startsWith(root+path.sep))throw new Error('Unsafe test cleanup path');await fs.rm(resolved,{recursive:true,force:true});}
});

test('fragmented imported profiles get enough time for a real response beyond three seconds',{skip:process.env.AZADNET_TEST_REAL_CORE!=='1',timeout:30000},async()=>{
  const root=path.resolve(__dirname,'../.tools/tmp');await fs.mkdir(root,{recursive:true});const dir=await fs.mkdtemp(path.join(root,'fragment-delay-'));
  const origin=http.createServer((_req,res)=>{setTimeout(()=>{res.writeHead(204);res.end();},3100);});
  const originPort=await listen(origin),proxy=http.createServer();let service;
  proxy.on('connect',(_req,socket,head)=>{const target=net.connect(originPort,'127.0.0.1',()=>{socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');if(head.length)target.write(head);socket.pipe(target);target.pipe(socket);});socket.on('error',()=>target.destroy());socket.on('close',()=>target.destroy());target.on('error',()=>socket.destroy());});
  try{
    const port=await listen(proxy),corePath=process.env.AZADNET_TEST_CORE_PATH||path.resolve(__dirname,'../resources/core',process.platform==='win32'?'mihomo.exe':'mihomo');
    service=new Service({dataDir:dir,corePath,fragmentsSupported:true,delayUrl:'http://fixture.azadnet.test/generate_204',locate:async()=>{throw Error('No geo for fixture');}});await service.init();
    await service.saveSettings({mixedPort:await freePort(),controllerPort:await freePort(),routingMode:'global'});
    await service.importText(JSON.stringify({proxies:[{name:'Slow fragmented fixture',type:'http',server:'127.0.0.1',port,fragments:parseFragments(JSON.stringify(FRAGMENT_PRESETS[0]))}]}));
    const result=await service.testServers();assert.equal(result.testSummary.responding,1);assert.ok(service.getState().servers[0].delay>=3000);assert.equal(service.status,'disconnected');assert.equal(service.settings.fragmentsEnabled,false);
  }finally{await service?.shutdown();await new Promise(r=>proxy.close(r));await new Promise(r=>origin.close(r));if(!path.resolve(dir).startsWith(root+path.sep))throw Error('Invalid cleanup');await fs.rm(dir,{recursive:true,force:true});}
});

test('real diagnostic listeners isolate concurrent server routes without activating TUN or the saved proxy port',{skip:process.env.AZADNET_TEST_REAL_CORE!=='1',timeout:30000},async()=>{
  const root=path.resolve(__dirname,'../.tools/tmp');await fs.mkdir(root,{recursive:true});const dir=await fs.mkdtemp(path.join(root,'probe-integration-'));
  const seen=[],servers=[];let service;
  try{
    const endpoints=[];
    for(const city of ['Amsterdam','Berlin']){
      const server=http.createServer((req,res)=>{seen.push({city,url:req.url});if(req.url.includes('generate_204'))setTimeout(()=>{res.writeHead(204);res.end();},10);else{res.setHeader('content-type','application/json');res.end(JSON.stringify({country:city==='Berlin'?'Germany':'Netherlands',countryCode:city==='Berlin'?'DE':'NL',city}));}});
      server.on('connect',(_req,socket,head)=>{const target=net.connect(server.address().port,'127.0.0.1',()=>{socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');if(head.length)target.write(head);socket.pipe(target);target.pipe(socket);});target.on('error',()=>socket.destroy());socket.on('error',()=>target.destroy());socket.on('close',()=>target.destroy());});
      servers.push(server);endpoints.push({name:city,type:'http',server:'127.0.0.1',port:await listen(server)});
    }
    const locate=({proxyPort})=>new Promise((resolve,reject)=>{const req=http.get({host:'127.0.0.1',port:proxyPort,path:'http://fixture.azadnet.test/location',headers:{Host:'fixture.azadnet.test'}},res=>{let body='';res.on('data',b=>body+=b);res.on('end',()=>{try{resolve(JSON.parse(body));}catch(e){reject(e);}});});req.setTimeout(5000,()=>req.destroy(Error('Location fixture timeout')));req.on('error',reject);});
    const states=[],core=process.env.AZADNET_TEST_CORE_PATH||path.resolve(__dirname,'../resources/core',process.platform==='win32'?'mihomo.exe':'mihomo');
    service=new Service({dataDir:dir,corePath:core,locate,delayUrl:'http://fixture.azadnet.test/generate_204',tunPermissions:{ensure:async()=>{throw Error('Must never authorize TUN for tests');}},emit:(event,value)=>{if(event==='state')states.push(value);}});await service.init();
    await service.saveSettings({tun:true,allowLan:true,lanPassword:'fixture-password',mode:'direct',iranRemoteRules:true,mixedPort:await freePort(),controllerPort:await freePort()});await service.importText(JSON.stringify({proxies:endpoints}));
    let result;try{result=await service.testServers();}catch(error){error.message+=' '+JSON.stringify({seen,logs:service.getLogs()});throw error;}assert.equal(result.testSummary.located,2);
    for(const s of service.getState().servers){assert.ok(s.delay>0);assert.equal(s.location.city,s.name);}
    assert.equal(states.some(s=>s.status==='connected'||s.activeTun),false);assert.equal(service.process,null);assert.equal(service.settings.allowLan,true);assert.equal(service.settings.tun,true);
    assert.equal(seen.filter(s=>s.url.includes('/location')).length,2);assert.ok(!(await fs.readdir(dir)).some(s=>s.startsWith('probe-')));
    await assert.rejects(new Promise((resolve,reject)=>{const socket=net.connect(service.settings.mixedPort,'127.0.0.1');socket.once('connect',()=>{socket.destroy();resolve();});socket.once('error',reject);}));
  }finally{await service?.shutdown();for(const server of servers)await new Promise(r=>server.close(r));if(!path.resolve(dir).startsWith(root+path.sep))throw Error('Invalid fixture cleanup');await fs.rm(dir,{recursive:true,force:true});}
});
