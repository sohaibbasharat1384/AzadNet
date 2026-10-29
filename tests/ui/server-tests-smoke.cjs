// Synthetic UI data only: no user profiles, authentication or network connections.
'use strict';
const {app,BrowserWindow,ipcMain}=require('electron');
const fs=require('node:fs/promises');
const path=require('node:path');
const assert=require('node:assert/strict');
const {DEFAULT_SETTINGS}=require('../../desktop/lib/config.cjs');
const root=path.resolve(__dirname,'../..'),output=path.join(root,'analysis/server-tests-ui');
app.setPath('userData',path.join(root,'.tools/server-tests-ui-user'));
let window;
const pause=ms=>new Promise(r=>setTimeout(r,ms));
app.whenReady().then(async()=>{
  await fs.mkdir(output,{recursive:true});
  let state={settings:DEFAULT_SETTINGS,subscriptions:[],status:'disconnected',testing:false,capabilities:{platform:'linux',fragmentsSupported:true},selectedServer:'Fixture NL',servers:[{name:'Fixture NL',type:'http',delay:42,location:{country:'Netherlands',countryCode:'NL',city:'Amsterdam'}},{name:'Fixture DE <script>',type:'vless',delay:80,location:{country:'Germany',countryCode:'DE',city:'Berlin'}},{name:'Unavailable',type:'ss',delay:-1,location:null}]};
  const imports=[];ipcMain.handle('azadnet',(_event,action,...args)=>{if(action==='state')return state;if(action==='androidImport'){imports.push(args);return {count:2,warnings:[]};}return {__error:'Unexpected synthetic operation'};});
  const errors=[];window=new BrowserWindow({width:1180,height:900,show:false,webPreferences:{preload:path.join(root,'desktop/preload.cjs'),contextIsolation:true,nodeIntegration:false,sandbox:true,backgroundThrottling:false}});window.webContents.on('console-message',e=>{if(e.level==='error')errors.push(e.message);});
  await window.loadFile(path.join(root,'desktop/renderer/index.html'));await pause(200);const js=s=>window.webContents.executeJavaScript(s);
  await js(`document.querySelector('[data-page="servers"]').click()`);await pause(100);
  assert.equal(await js(`document.querySelectorAll('.server-row').length`),3);assert.equal(await js(`document.querySelectorAll('.country-flag').length`),2);assert.equal(await js(`Array.from(document.querySelectorAll('.country-flag')).every(x=>x.complete&&x.naturalWidth>0)`),true);
  assert.equal(await js(`document.querySelectorAll('.server-row script').length`),0);
  await fs.writeFile(path.join(output,'wide.png'),(await window.webContents.capturePage()).toPNG());
  await js(`const search=document.querySelector('#search');search.value='Berlin';search.dispatchEvent(new Event('input'))`);assert.equal(await js(`document.querySelectorAll('.server-row').length`),1);
  await js(`document.querySelector('#search').value='';document.querySelector('#search').dispatchEvent(new Event('input'))`);
  window.setSize(900,670);await pause(200);assert.equal(await js(`document.documentElement.scrollWidth<=innerWidth`),true);assert.equal(await js(`document.querySelector('.server-row').scrollWidth<=document.querySelector('.server-row').clientWidth`),true);await fs.writeFile(path.join(output,'compact.png'),(await window.webContents.capturePage()).toPNG());
  state={...state,testing:true};window.webContents.send('azadnet-event','state',state);await pause(100);
  assert.equal(await js(`document.querySelector('#connect').disabled`),true);assert.equal(await js(`document.querySelector('#orb-label').textContent`),'در حال سنجش');assert.equal(await js(`Array.from(document.querySelectorAll('.server-row button')).every(x=>x.disabled)`),true);assert.equal(await js(`document.querySelector('#connection-status').textContent`),'در حال سنجش؛ VPN خاموش است');
  state={...state,testing:false};window.webContents.send('azadnet-event','state',state);await pause(100);await js(`document.querySelector('#android-main-import').click()`);await pause(150);assert.deepEqual(imports,[['main',{fragments:true}]]);await js(`document.querySelector('#android-fragments').checked=false;document.querySelector('#android-backup-import').click()`);await pause(150);assert.deepEqual(imports[1],['backup',{fragments:false}]);assert.equal(await js(`document.querySelector('#android-import-status').textContent.includes('۲')`),true);assert.deepEqual(errors,[]);await fs.writeFile(path.join(output,'result.json'),JSON.stringify({passed:true,localFlags:true,countryCity:true,search:true,compact:true,connectionBlockedDuringTests:true,androidSources:true,consoleErrors:errors},null,2));console.log('Server table smoke passed: country/city, local flags, filtering, compact layout and test state.');
}).then(()=>{window?.destroy();app.exit(0);}).catch(error=>{console.error(error);window?.destroy();app.exit(1);});
