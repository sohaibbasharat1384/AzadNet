'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {TunPermissions}=require('../desktop/lib/tun-permissions.cjs');
const corePath='/opt/azadnet/resources/core/mihomo';
const stat=async()=>({uid:0,mode:0o100755,isSymbolicLink:()=>false,isFile:()=>true});
test('persistent TUN capabilities skip authorization on every later connection and process restart',async()=>{
  let grants=0,ready=false;
  const execute=async(command,args)=>{if(command.endsWith('pkexec')){assert.deepEqual(args,['/opt/azadnet/enable-tun.sh']);grants++;ready=true;return '';}assert.deepEqual(args,[corePath]);return ready?`${corePath} cap_net_admin,cap_net_raw=ep\n`:'';};
  const p=new TunPermissions({platform:'linux',corePath,stat,execute});await Promise.all([p.ensure(),p.ensure()]);await p.ensure();
  await new TunPermissions({platform:'linux',corePath,stat,execute}).ensure();assert.equal(grants,1);
});
test('TUN setup rejects writable, symlinked and portable cores before privileged execution',async()=>{
  for(const options of [{corePath:'/home/user/mihomo'},{stat:async()=>({...await stat(),uid:1000})},{stat:async()=>({...await stat(),mode:0o100777})},{stat:async()=>({...await stat(),isSymbolicLink:()=>true})}]){
    let executed=false;const p=new TunPermissions({platform:'linux',corePath,stat,execute:async()=>{executed=true;},...options});await assert.rejects(p.ensure());assert.equal(executed,false);
  }
});
test('cancelled authorization and unsupported filesystem fail without repeated prompts',async()=>{
  let prompts=0;const p=new TunPermissions({platform:'linux',corePath,stat,execute:async command=>{if(command.endsWith('pkexec')){prompts++;throw Error('cancelled');}return '';}});
  await assert.rejects(p.ensure(),/مجوز اولیه/);assert.equal(prompts,1);
  const q=new TunPermissions({platform:'linux',corePath,stat,execute:async()=>''});await assert.rejects(q.ensure(),/فایل‌سیستم/);
});
