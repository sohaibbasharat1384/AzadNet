'use strict';
const fs=require('node:fs/promises');
const {execFile}=require('node:child_process');
const CORE='/opt/azadnet/resources/core/mihomo';
const HELPER='/opt/azadnet/enable-tun.sh';
const run=(command,args)=>new Promise((resolve,reject)=>execFile(command,args,{timeout:120000,maxBuffer:8192,windowsHide:true},(error,stdout)=>error?reject(error):resolve(stdout)));
class TunPermissions{
  constructor({platform=process.platform,corePath,stat=fs.lstat,execute=run}={}){this.platform=platform;this.corePath=corePath;this.stat=stat;this.execute=execute;this.pending=null;}
  async installed(){
    if(this.corePath!==CORE)throw new Error('برای مجوز دائمی TUN، بستهٔ deb آزادنت را نصب کنید؛ رابط برنامه را بدون sudo اجرا کنید.');
    for(const file of ['/opt','/opt/azadnet','/opt/azadnet/resources','/opt/azadnet/resources/core',CORE,HELPER]){
      const s=await this.stat(file);
      if(s.isSymbolicLink()||s.uid!==0||(s.mode&0o022)||([CORE,HELPER].includes(file)&&!s.isFile()))throw new Error('مجوزهای نصب آزادنت معتبر نیست؛ بستهٔ deb را دوباره نصب کنید.');
    }
  }
  async ready(){
    const output=await this.execute('/usr/sbin/getcap',[CORE]);
    return /^\/opt\/azadnet\/resources\/core\/mihomo cap_net_admin,cap_net_raw=ep\s*$/.test(output);
  }
  async ensure(){
    if(this.platform!=='linux')return;
    if(this.pending)return this.pending;
    this.pending=this.setup();try{return await this.pending;}finally{this.pending=null;}
  }
  async setup(){
    await this.installed();
    if(await this.ready())return;
    try{await this.execute('/usr/bin/pkexec',[HELPER]);}
    catch{throw new Error('مجوز اولیهٔ TUN داده نشد؛ یک بار دستور sudo /opt/azadnet/enable-tun.sh را اجرا کنید.');}
    if(!await this.ready())throw new Error('مجوز دائمی TUN روی این فایل‌سیستم ثبت نشد؛ بسته را روی فایل‌سیستم محلی اوبونتو نصب کنید.');
  }
}
module.exports={TunPermissions};
