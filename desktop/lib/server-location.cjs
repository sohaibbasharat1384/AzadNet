'use strict';
const http=require('node:http');
const https=require('node:https');
const tls=require('node:tls');
const net=require('node:net');
const HOST='ipwho.is';
function parseLocation(value){
  const clean=v=>typeof v==='string'?v.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g,'').trim().slice(0,100):'';
  if(value?.success!==true||!net.isIP(value.ip)||!(/^[A-Z]{2}$/).test(value.country_code)||!clean(value.country))throw Error('Location unavailable');
  return {country:clean(value.country),countryCode:value.country_code,city:clean(value.city)||null,checkedAt:Date.now()};
}
// Ask for the caller IP through this worker's proxy route only. Never fall back
// to a direct lookup (which would incorrectly locate the user's own connection).
function locateServer({proxyPort,signal,timeoutMs=8000,httpRequest=http.request,httpsRequest=https.request,tlsConnect=tls.connect}={}){
  if(!Number.isInteger(proxyPort)||proxyPort<1||proxyPort>65535)return Promise.reject(Error('Invalid probe port'));
  if(signal?.aborted)return Promise.reject(Error('Probe cancelled'));
  return new Promise((resolve,reject)=>{
    let done=false,request,query,socket,secure,response,agent;
    const finish=(error,value)=>{if(done)return;done=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);for(const h of [response,query,request,secure,socket,agent])try{h?.destroy();}catch{}error?reject(error):resolve(value);};
    const abort=()=>finish(Error('Probe cancelled'));
    const timer=setTimeout(()=>finish(Error('Location timed out')),timeoutMs);signal?.addEventListener('abort',abort,{once:true});
    try{
      request=httpRequest({hostname:'127.0.0.1',port:proxyPort,method:'CONNECT',path:`${HOST}:443`,agent:false,headers:{Host:`${HOST}:443`}});
      request.once('error',()=>finish(Error('Location proxy failed')));
      request.once('connect',(res,tunnel,head)=>{
        socket=tunnel;if(done){socket.destroy();return;}if(res.statusCode!==200||head?.length){finish(Error('Location proxy rejected'));return;}
        try{
          agent=new https.Agent({keepAlive:false,maxSockets:1});
          agent.createConnection=()=>{secure=tlsConnect({socket,servername:HOST,rejectUnauthorized:true,ALPNProtocols:['http/1.1']});secure.once('error',()=>finish(Error('Location TLS failed')));return secure;};
          query=httpsRequest({hostname:HOST,port:443,path:'/?fields=success,ip,country,country_code,city',method:'GET',agent,headers:{Host:HOST,'Accept-Encoding':'identity','Cache-Control':'no-cache'}},res=>{
            response=res;if(done){res.destroy();return;}
            if(res.statusCode!==200||(res.headers['content-encoding']&&res.headers['content-encoding']!=='identity')){finish(Error('Location unavailable'));return;}
            let bytes=0;const chunks=[];
            res.on('data',chunk=>{bytes+=chunk.length;if(bytes>16384){finish(Error('Location response too large'));return;}chunks.push(chunk);});
            res.once('error',()=>finish(Error('Location response failed')));res.once('aborted',()=>finish(Error('Location interrupted')));
            res.once('end',()=>{if(done)return;try{finish(null,parseLocation(JSON.parse(Buffer.concat(chunks).toString('utf8'))));}catch{finish(Error('Location unavailable'));}});
          });query.once('error',()=>finish(Error('Location request failed')));query.end();
        }catch{finish(Error('Location request failed'));}
      });request.end();
    }catch{finish(Error('Location proxy failed'));}
  });
}
module.exports={locateServer,parseLocation};
