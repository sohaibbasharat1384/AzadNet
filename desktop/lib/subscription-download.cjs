'use strict';
// The Android builtin main URL is an index of subscription URLs, not a set of
// HTTPS proxy endpoints. Resolve only the public GitHub hosts used by this APK.
const NESTED_HOSTS=['raw.githubusercontent.com'];
const ANDROID_SOURCES=Object.freeze({
  main:{name:'اندروید · منبع اصلی',url:'https://raw.githubusercontent.com/hiddify/hiddify-app/refs/heads/main/test.configs/mahsa#Mahsa'},
  backup:{name:'اندروید · پشتیبان',url:'https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt'},
});
function decodedText(text){
  const value=text.replace(/^\uFEFF/,'').trim();
  if(!value||!/^[A-Za-z0-9+/_=\s-]+$/.test(value))return value;
  const compact=value.replace(/\s/g,'').replace(/-/g,'+').replace(/_/g,'/');
  const bytes=Buffer.from(compact,'base64'),decoded=bytes.toString('utf8');
  if(bytes.toString('base64').replace(/=+$/,'')!==compact.replace(/=+$/,'')||decoded.includes('\uFFFD'))return value;
  return /:\/\/|^\s*[\[{]|^\s*proxies\s*:/m.test(decoded)?decoded.trim():value;
}
function indexUrls(text){
  if(/^\s*[\[{]|^\s*proxies\s*:/m.test(text))return null;
  const lines=text.split(/\r?\n/).map(s=>s.trim()).filter(s=>s&&!s.startsWith('#'));
  if(!lines.length||!lines.every(s=>/^https?:\/\/\S+$/i.test(s)))return null;
  // Preserve explicitly entered HTTPS proxy endpoints, including authentication.
  if(lines.every(s=>{try{const u=new URL(s);return u.pathname==='/'&&(u.username||u.port);}catch{return false;}}))return null;
  return lines;
}
async function downloadSubscription(url,fetchText){
  const text=decodedText(await fetchText(url)),urls=indexUrls(text);
  if(!urls)return {text,warnings:[]};
  const warnings=[],blocks=[],deadline=Date.now()+10000;
  for(const target of urls.slice(0,5)){
    let parsed;try{parsed=new URL(target);}catch{throw Error('Invalid nested subscription URL');}
    if(parsed.protocol!=='https:'||parsed.username||parsed.password||parsed.port||!NESTED_HOSTS.includes(parsed.hostname))throw Error('Nested subscriptions require an approved HTTPS GitHub source');
    const remaining=deadline-Date.now();if(remaining<500){warnings.push('مهلت دریافت منابع تو‌در‌تو پایان یافت.');break;}
    try{
      const value=decodedText(await fetchText(parsed.href,0,{maxBytes:524288,timeoutMs:Math.min(4000,remaining),allowedHosts:NESTED_HOSTS}));
      if(Buffer.byteLength(value)>524288||indexUrls(value))throw Error('Invalid nested subscription content');
      if(value)blocks.push(value);
    }catch{warnings.push('یکی از منابع تو‌در‌تو قابل دریافت نبود.');}
  }
  if(!blocks.length)throw Error('هیچ کانفیگی از منابع تو‌در‌تو دریافت نشد؛ اتصال اینترنت را بررسی کنید.');
  // Combine parsed profiles, not YAML/JSON documents concatenated as text.
  const {parseSubscription}=require('./subscriptions.cjs');const proxies=[];
  for(const block of blocks){try{const result=parseSubscription(block);proxies.push(...result.proxies);warnings.push(...result.warnings);}catch{warnings.push('یکی از منابع تو‌در‌تو کانفیگ سازگار نداشت.');}}
  if(!proxies.length)throw Error('منابع تو‌در‌تو کانفیگ سازگار نداشتند.');
  if(urls.length>5)warnings.push('مطابق نسخهٔ اندروید، پنج منبع نخست بررسی شدند.');
  return {text:JSON.stringify({proxies}),warnings};
}
module.exports={downloadSubscription,ANDROID_SOURCES,decodedText};
