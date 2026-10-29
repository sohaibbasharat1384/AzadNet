'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {EventEmitter}=require('node:events');
const {locateServer,parseLocation}=require('../desktop/lib/server-location.cjs');
function fixture({status=200,connect=200,body={success:true,ip:'203.0.113.10',country:'Germany',country_code:'DE',city:'Berlin'},stall=false}={}){
  const seen={connect:[],tls:[],https:[],handles:[]};
  const handle=()=>{const h=new EventEmitter();h.destroy=()=>h.destroyed=true;seen.handles.push(h);return h;};
  return {seen,httpRequest:options=>{seen.connect.push(options);const req=handle();req.end=()=>{if(!stall)setImmediate(()=>req.emit('connect',{statusCode:connect},handle(),Buffer.alloc(0)));};return req;},tlsConnect:options=>{seen.tls.push(options);return handle();},httpsRequest:(options,callback)=>{seen.https.push(options);options.agent.createConnection();const req=handle();req.end=()=>setImmediate(()=>{const res=handle();res.statusCode=status;res.headers={};callback(res);if(!res.destroyed){res.emit('data',Buffer.from(typeof body==='string'?body:JSON.stringify(body)));res.emit('end');}});return req;}};
}
test('server country and city come only through the assigned proxy and verified TLS',async()=>{
  const f=fixture(),location=await locateServer({proxyPort:12345,...f});assert.equal(location.countryCode,'DE');assert.equal(location.city,'Berlin');assert.equal(location.ip,undefined);
  assert.equal(f.seen.connect[0].hostname,'127.0.0.1');assert.equal(f.seen.connect[0].port,12345);assert.equal(f.seen.connect[0].path,'ipwho.is:443');assert.equal(f.seen.tls[0].rejectUnauthorized,true);assert.equal(f.seen.tls[0].servername,'ipwho.is');assert.equal(f.seen.tls[0].socket,f.seen.handles[1]);assert.ok(f.seen.handles.every(h=>h.destroyed));
});
test('location rejects rate limits, redirects, oversized, malformed and unsuccessful data',async()=>{
  for(const opts of [{status:429},{status:302},{body:'x'.repeat(16385)},{body:'bad json'},{body:{success:false}}]){const f=fixture(opts);await assert.rejects(locateServer({proxyPort:2080,...f}));assert.equal(f.seen.https.length,1);}
  for(const value of [{success:true,ip:'bad',country_code:'DE',country:'Germany'},{success:true,ip:'1.1.1.1',country_code:'../../bad',country:'x'}])assert.throws(()=>parseLocation(value));
});
test('proxy denial never sends direct HTTPS; cancellation and one total deadline close requests',async()=>{
  const f=fixture({connect:403});await assert.rejects(locateServer({proxyPort:2080,...f}));assert.equal(f.seen.https.length,0);
  const g=fixture({stall:true});await assert.rejects(locateServer({proxyPort:2080,timeoutMs:10,...g}),/timed out/);assert.ok(g.seen.handles.every(h=>h.destroyed));
  const h=fixture({stall:true}),c=new AbortController(),pending=locateServer({proxyPort:2080,signal:c.signal,...h});c.abort();await assert.rejects(pending,/cancelled/);assert.ok(h.seen.handles.every(v=>v.destroyed));
});
