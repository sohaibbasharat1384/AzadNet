'use strict';
const $=s=>document.querySelector(s);
const api=window.azadnet;
let state=null,startingAt=0,busy=false,androidImporting=false,toastTimer,lastTraffic=null,windscribeAccountState=null;
const fa=n=>Number(n).toLocaleString('fa-IR');
const titles={home:'اتصال امن',servers:'سرورها و اشتراک‌ها',settings:'تنظیمات اتصال',sharing:'اشتراک‌گذاری وی‌پی‌ان',license:'اشتراک و انتقال آفلاین',windscribe:'Windscribe · شش پروتکل',logs:'گزارش اتصال'};
const presets={mahsa:'https://raw.githubusercontent.com/hiddify/hiddify-app/refs/heads/main/test.configs/mahsa#Mahsa',backup:'https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt'};
function notify(message,error=false){const translations={'Import a subscription or server first':'ابتدا یک اشتراک یا کانفیگ وارد کنید.','Disconnect before changing configuration':'برای تغییر تنظیمات ابتدا اتصال را قطع کنید.','Connection operation in progress':'عملیات اتصال در حال انجام است.','Server tests already running':'سنجش سرورها در حال انجام است.','Core controller did not become ready':'هسته آماده نشد؛ گزارش اتصال را بررسی کنید.'};const t=$('#toast');t.textContent=translations[String(message)]||String(message);t.classList.toggle('error',error);t.classList.add('visible');clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.classList.remove('visible'),6000);}
async function call(action,...args){const result=await api.call(action,...args);if(result?.__error)throw new Error(result.__error);return result;}
async function run(fn){try{return await fn();}catch(e){notify(e.message,true);return null;}}
function page(name){document.querySelectorAll('.page').forEach(x=>x.classList.toggle('active',x.id===`page-${name}`));document.querySelectorAll('.nav').forEach(x=>x.classList.toggle('active',x.dataset.page===name));$('#page-title').textContent=titles[name];if(name==='settings')fillSettings();if(name==='sharing')run(()=>refreshSharing(true));if(name==='license')run(async()=>{await refreshOfficialLicense();await refreshOffline();});if(name==='logs')run(refreshLogs);if(name==='windscribe'){windscribeProtocolChanged();run(refreshWindscribeInfo);run(refreshWindscribeAccount);}}
document.querySelectorAll('[data-page]').forEach(b=>b.addEventListener('click',()=>page(b.dataset.page)));
function openImport(){ $('#import-error').textContent='';$('#import-dialog').showModal();$('#import-content').focus(); }
['home-import','add-subscription','empty-import'].forEach(id=>$('#'+id).addEventListener('click',openImport));
$('.close-dialog').addEventListener('click',()=>$('#import-dialog').close());
document.querySelectorAll('[data-preset]').forEach(b=>b.addEventListener('click',()=>{$('#import-content').value=presets[b.dataset.preset];$('#import-name').value=b.dataset.preset==='mahsa'?'اینترنت آزاد · منبع اصلی':'اینترنت آزاد · پشتیبان';}));
$('#import-form').addEventListener('submit',async e=>{e.preventDefault();const button=$('#import-submit');button.disabled=true;$('#import-error').textContent='';try{const text=$('#import-content').value.trim(),name=$('#import-name').value.trim()||'اتصال جدید';let imported;if(/^https:\/\/\S+$/.test(text))imported=await call('importUrl',text,name);else imported=await call('importText',text,name);showImportWarnings(imported);$('#import-dialog').close();$('#import-content').value='';await refresh();page('servers');notify('اتصال‌ها وارد شدند.');}catch(error){$('#import-error').textContent=error.message;}finally{button.disabled=false;}});
$('#import-file').addEventListener('click',()=>run(async()=>{const result=await call('openFile');if(result){showImportWarnings(result);await refresh();notify('فایل وارد شد.');}}));
$('#connect').addEventListener('click',()=>run(async()=>{if(busy)return;busy=true;$('#connect').disabled=true;try{await call(['connected','cleanup-required'].includes(state?.status)?'stop':'start');await refresh();}finally{busy=false;$('#connect').disabled=false;}}));
$('#server-select').addEventListener('change',()=>run(async()=>{await call('select',$('#server-select').value);await refresh();}));
async function testServers(button){button.disabled=true;const text=button.textContent;button.textContent='در حال سنجش…';try{const result=await call('test');await refresh();notify(result?.testSummary?.skipped?'سنجش تمام شد؛ '+fa(result.testSummary.skipped)+' پروفایل ویژه برای سنجش به اتصال جداگانه نیاز دارند.':result?.testSummary?.selectedResponsive===false?'سنجش تمام شد؛ سرور انتخاب‌شده پاسخ نداد.':'سنجش تمام شد؛ سرور انتخاب‌شده پاسخ‌گو است.');}finally{button.disabled=false;button.textContent=text;}}
['quick-test','test-all'].forEach(id=>$('#'+id).addEventListener('click',()=>run(()=>testServers($('#'+id)))));
for(const [id,source] of [['android-main-import','main'],['android-backup-import','backup']])$('#'+id).addEventListener('click',()=>run(async()=>{
  if(androidImporting)return;androidImporting=true;renderAndroidSources();$('#android-import-status').textContent='در حال دریافت و بازکردن منابع اشتراک…';
  try{const result=await call('androidImport',source,{fragments:$('#android-fragments').checked});showImportWarnings(result);await refresh();$('#android-import-status').textContent=fa(result.count)+' کانفیگ دریافت شد. تست بگیرید و سرور پاسخ‌گو را برای اتصال انتخاب کنید.';notify('سرورهای منبع اندروید وارد شدند.');}
  catch(error){$('#android-import-status').textContent='دریافت انجام نشد؛ اتصال اینترنت را بررسی کنید یا فایل کانفیگ را با «ورود از فایل» اضافه کنید.';throw error;}
  finally{androidImporting=false;renderAndroidSources();}
}));
function renderAndroidSources(){if(!state)return;const locked=androidImporting||state.testing||state.status!=='disconnected';for(const id of ['android-main-import','android-backup-import'])$('#'+id).disabled=locked;$('#android-fragments').disabled=locked||!state.capabilities?.fragmentsSupported;if(!state.capabilities?.fragmentsSupported)$('#android-fragments').checked=false;}
$('#search').addEventListener('input',renderServers);
$('#proxy-mode').addEventListener('click',()=>setTun(false));$('#tun-mode').addEventListener('click',()=>setTun(true));
function setTun(tun){run(async()=>{if(tun&&state?.capabilities?.platform==='win32'&&!confirm('حالت TUN به دسترسی مدیر نیاز دارد و در اتصال بعدی مسیر شبکهٔ دستگاه را تغییر می‌دهد. فعال شود؟'))return;await call('settings',{tun});await refresh();notify('روش اتصال ذخیره شد؛ در اتصال بعدی اعمال می‌شود.');});}
function fillSettings(){if(!state)return; const fragmentsSupported=!!state.capabilities?.fragmentsSupported; $("#fragment-enabled").disabled=!fragmentsSupported&&!state.settings.fragmentsEnabled; $("#fragment-support").textContent=fragmentsSupported?"هستهٔ سفارشی سازگار شناسایی شد. Fragment قابل فعال‌سازی است.":"این هسته از Fragment اندروید پشتیبانی نمی‌کند؛ برای اتصال آن را غیرفعال کنید.";const f=$('#settings-form');for(const [name,value]of Object.entries(state.settings)){const input=f.elements.namedItem(name);if(!input)continue;if(input.type==='checkbox')input.checked=!!value;else input.value=Array.isArray(value)?value.join('\n'):String(value??'');}}
$('#settings-form').addEventListener('submit',e=>{e.preventDefault();run(async()=>{const f=e.currentTarget;const values={};for(const input of f.elements){if(!input.name)continue;values[input.name]=input.type==='checkbox'?input.checked:input.type==='number'?Number(input.value):['dnsServers','directDomains','frontingEndpoints'].includes(input.name)?input.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean):input.value.trim();}await call('settings',values);await refresh();notify('تنظیمات ذخیره شد.');});});
$('#settings-form').elements.dnsTransport.addEventListener('change',e=>{$('#settings-form').elements.dnsServers.value=e.target.value==='dot'?'tls://1.1.1.1:853\ntls://8.8.8.8:853':'https://1.1.1.1/dns-query\nhttps://8.8.8.8/dns-query';});
$('#export-logs').addEventListener('click',()=>run(async()=>{if(await call('saveLogs'))notify('گزارش ذخیره شد.');}));
function bytes(n){n=Number(n)||0;const units=['B','KB','MB','GB'];let i=0;while(n>=1024&&i<3){n/=1024;i++;}return `${n.toFixed(i?1:0)} ${units[i]}`;}
function renderTraffic(t){if(!t)return;const now=Date.now(),down=Number(t.download??0),up=Number(t.upload??0);if(!lastTraffic){lastTraffic={time:now,down,up};return;}const seconds=(now-lastTraffic.time)/1000;if(seconds<0.5)return;$('#traffic-down').textContent=bytes(Math.max(0,down-lastTraffic.down)/seconds)+'/s';$('#traffic-up').textContent=bytes(Math.max(0,up-lastTraffic.up)/seconds)+'/s';lastTraffic={time:now,down,up};}
async function refreshLogs(){const logs=await call('logs');$('#logs').textContent=(Array.isArray(logs)?logs.map(x=>typeof x==='string'?x:`${x.time||x.timestamp||''} ${x.message||JSON.stringify(x)}`).join('\n'):String(logs||''))||'هنوز رویدادی ثبت نشده است.';$('#logs').scrollTop=$('#logs').scrollHeight;}
function render(){if(!state)return;const s=state,connected=s.status==='connected',pending=['connecting','disconnecting'].includes(s.status),count=s.servers?.length||0;$('#connect').disabled=busy||s.testing;for(const id of ['quick-test','test-all','windscribe-test'])$('#'+id).disabled=s.testing||pending;$('#server-test-note').textContent=s.testing?'در حال سنجش؛ VPN جدید فعال نمی‌شود و اتصال فعلی تغییر نمی‌کند.':'پینگ، زمان پاسخ HTTPS است. کشور و شهرِ تقریبی IP خروجی از سرویس ipwho.is و از مسیر همان سرور دریافت می‌شود.';$('#nav-count').textContent=fa(count);$('#server-number').textContent=fa(count)+' سرور';$('#orb-label').textContent=s.testing&&!connected?'در حال سنجش':s.status==='cleanup-required'?'تلاش برای قطع':connected?'قطع اتصال':pending?'لطفاً صبر کنید':'اتصال';$('#orb-help').textContent=connected?(s.testing?'در حال سنجش سرورها':s.nativeVpn?'IKEv2 سیستم فعال است':s.activeTun?'رابط TUN فعال است':'پروکسی محلی فعال است'):pending?'در حال آماده‌سازی هسته':'برای شروع کلیک کنید';$('#connect').classList.toggle('connected',connected);$('#connect').classList.toggle('busy',pending);$('#connect').setAttribute('aria-label',connected?'قطع اتصال':'اتصال');$('#connection-status').textContent=s.testing&&!connected?'در حال سنجش؛ VPN خاموش است':connected?(s.testing?'در حال سنجش؛ مسیر سیستم تغییر نمی‌کند':s.nativeVpn?'VPN · IKEv2 فعال است':s.activeTun?'VPN · TUN فعال است':'پروکسی محلی فعال است'):pending?'در حال انجام…':s.error?'اتصال ناموفق':'آمادهٔ اتصال';$('#status-dot').style.background=connected?'#3fbe90':s.error?'#ef8d83':'#9ba8a2';$('#core-label').textContent=s.coreVersion?`Mihomo ${String(s.coreVersion).split('\n')[0].slice(0,38)}`:'هسته آمادهٔ بررسی';$('#core-dot').style.background=s.coreVersion?'#3fbe90':'#e8aa4e';if(connected&&!startingAt)startingAt=Date.now();if(!connected)startingAt=0;
  const select=$('#server-select');select.replaceChildren();if(!count){const opt=document.createElement('option');opt.textContent='هنوز سروری وارد نشده';opt.value='';select.append(opt);}for(const server of s.servers||[]){const opt=document.createElement('option');opt.textContent=server.name;opt.value=server.name;select.append(opt);}select.value=s.selectedServer||'';const current=s.servers?.find(x=>x.name===s.selectedServer);$('#selected-type').textContent=current?.protocol||current?.type||'—';$('#selected-delay').textContent=current?.delay>0?fa(current.delay)+' میلی‌ثانیه':'تأخیر اندازه‌گیری نشده';$('#connection-info').textContent=s.error||current?.name||'یک سرور اضافه کنید و متصل شوید';$('#mode-badge').textContent=current?.type==='ikev2'?'VPN · IKEv2':s.settings.tun?'VPN · TUN':'پروکسی محلی';$('#proxy-mode').classList.toggle('selected',!s.settings.tun);$('#tun-mode').classList.toggle('selected',!!s.settings.tun);$('#proxy-mode').disabled=$('#tun-mode').disabled=current?.type==='ikev2';$('#mode-description').textContent=current?.type==='ikev2'?'این پروفایل با VPN سیستم متصل می‌شود؛ گزینهٔ پروکسی/TUN برای آن استفاده نمی‌شود.':s.settings.tun?'ترافیک دستگاه از رابط مجازی TUN عبور می‌کند. این حالت به دسترسی مدیر نیاز دارد.':`پروکسی HTTP و SOCKS5 روی 127.0.0.1:${s.settings.mixedPort} در دسترس برنامه‌های شما قرار می‌گیرد.`;$('#mode-note').textContent=current?.type==='ikev2'?'در IKEv2، قواعد تفکیک دامنه‌های برنامه روی ترافیک سیستم اعمال نمی‌شوند. آمار این صفحه فقط ترافیک پروکسی محلی را نشان می‌دهد.':s.settings.tun?(s.capabilities?.platform==='win32'?'ابتدا برنامه را کامل ببندید، سپس AzadNet.exe را با Run as administrator اجرا کنید.':'مجوز TUN هنگام نصب تنظیم می‌شود؛ اگر لازم باشد فقط برای راه‌اندازی اولیه پنجرهٔ مجوز باز می‌شود. برنامه را بدون sudo اجرا کنید.'):'این حالت تنظیم پروکسی سیستم را تغییر نمی‌دهد. در مرورگر، HTTP و HTTPS یا SOCKS5 را روی 127.0.0.1 و پورت '+s.settings.mixedPort+' تنظیم کنید.';renderServers();renderSubscriptions();renderAndroidSources();renderWindscribe();
}
function renderServers(){
  if(!state)return;const list=$('#server-list');list.replaceChildren();const search=$('#search').value.toLocaleLowerCase();
  for(const server of state.servers||[]){
    const location=server.location;
    if(![server.name,server.type,location?.country,location?.city,location?.countryCode].join(' ').toLocaleLowerCase().includes(search))continue;
    const row=document.createElement('div');row.className='server-row'+(state.selectedServer===server.name?' active':'');
    const name=document.createElement('span');name.textContent=server.name;name.title=server.name;
    const type=document.createElement('span');type.className='type';type.textContent=server.protocol||server.type;
    const delay=document.createElement('span');delay.className='latency';delay.textContent=server.delay>0?server.delay+' ms':server.delay===-1?'ناموفق':'—';
    const country=document.createElement('span');country.className='server-country';
    if(location&&/^[A-Z]{2}$/.test(location.countryCode)){
      const flag=document.createElement('img');flag.className='country-flag';flag.alt='پرچم '+location.country;flag.src='flags/'+location.countryCode.toLowerCase()+'.svg';flag.addEventListener('error',()=>{flag.hidden=true;},{once:true});country.append(flag);
    }
    const label=document.createElement('span');label.textContent=location?.country||'نامشخص';country.append(label);country.title=label.textContent;
    const city=document.createElement('span');city.className='server-city';city.textContent=location?.city||'نامشخص';city.title=city.textContent;
    const button=document.createElement('button');button.textContent=state.selectedServer===server.name?'منتخب':'انتخاب';button.disabled=state.testing;button.addEventListener('click',()=>run(async()=>{await call('select',server.name);await refresh();}));
    row.append(name,type,delay,country,city,button);list.append(row);
  }
  $('#server-empty').hidden=!!state.servers?.length;$('.server-table').hidden=!state.servers?.length;
}
function renderSubscriptions(){const list=$('#subscriptions');list.replaceChildren();for(const sub of state.subscriptions||[]){const row=document.createElement('div');row.className='subscription-item';const info=document.createElement('div');info.className='sub-info';const title=document.createElement('strong');title.textContent=sub.name;const caption=document.createElement('small');caption.textContent=fa(sub.count)+' اتصال · '+(sub.updatedAt?new Date(sub.updatedAt).toLocaleDateString('fa-IR'):'ذخیره‌شده');info.append(title,caption);row.append(info);if(sub.url||sub.source==='official-windows'){const update=document.createElement('button');update.textContent='↻ به‌روزرسانی';update.addEventListener('click',()=>run(async()=>{update.disabled=true;try{await call('refresh',sub.id);await refresh();notify('اشتراک به‌روزرسانی شد.');}finally{update.disabled=false;}}));row.append(update);}const remove=document.createElement('button');remove.textContent='حذف';remove.className='remove';remove.addEventListener('click',()=>run(async()=>{if(confirm(`اشتراک «${sub.name}» حذف شود؟`)){await call('remove',sub.id);await refresh();}}));row.append(remove);list.append(row);}}
function showImportWarnings(result){const box=$("#import-warnings");box.textContent=result?.warnings?.length?"برخی بخش‌های ورودی وارد نشدند: "+result.warnings.join("؛ "):"";box.hidden=!box.textContent;}
async function refreshSharing(fill=false){
  const info=await call('sharing'),form=$('#sharing-form');
  $('#sharing-status').textContent=info.active?'اشتراک‌گذاری فعال':info.enabled?'منتظر اتصال وی‌پی‌ان':'خاموش';
  $('#sharing-local').textContent=info.localEndpoint;
  $('#sharing-fields').disabled=info.updating;
  $('#sharing-copy').disabled=!info.enabled||!info.addresses.length||info.updating;
  $('#sharing-active-help').textContent=info.active?'دستگاه‌های شبکه می‌توانند از مسیر اتصال فعلی شما استفاده کنند.':info.enabled?'تنظیمات ذخیره شده؛ برای فعال‌شدن اشتراک‌گذاری، وی‌پی‌ان را متصل کنید.':'اشتراک‌گذاری خاموش است؛ پروکسی فقط برای همین کامپیوتر در دسترس است.';
  const addresses=$('#sharing-addresses');addresses.replaceChildren();
  for(const endpoint of info.addresses){const row=document.createElement('div');row.className='sharing-endpoint';const name=document.createElement('small');name.textContent=endpoint.interfaceName+' · HTTP / SOCKS5';const address=document.createElement('code');address.dir='ltr';address.textContent=endpoint.endpoint;const port=document.createElement('small');port.textContent=`میزبان: ${endpoint.address} · پورت: ${endpoint.port}`;row.append(name,address,port);addresses.append(row);}
  if(!info.addresses.length){const text=document.createElement('p');text.textContent='آدرس خصوصی شبکه پیدا نشد. به وای‌فای وصل شوید یا هات‌اسپات سیستم را روشن کنید.';addresses.append(text);}
  if(fill){for(const name of ['allowLan','lanPasswordRequired','lanUsername','lanPassword']){const field=form.elements.namedItem(name);const value=name==='allowLan'?info.enabled:name==='lanPasswordRequired'?info.requiresPassword:name==='lanUsername'?info.username:info.password;if(field.type==='checkbox')field.checked=value;else field.value=value;}}
}
async function refreshOfficialLicense(){
  $('#official-status').textContent='در حال بررسی فعال‌سازی نسخهٔ رسمی…';$('#official-import').disabled=true;
  const info=await call('officialStatus');$('#official-card').hidden=info.reason==='windows_only';$('#offline-export').disabled=!info.active;
  $('#official-status').textContent=info.active?'لایسنس نسخهٔ رسمی فعال است':info.available?'فعال‌سازی معتبر پیدا نشد':info.reason==='windows_only'?'این قابلیت برای نسخهٔ رسمی ویندوز است':'نسخهٔ رسمی اینترنت آزاد روی این کامپیوتر پیدا نشد';
  $('#official-plan').textContent=info.active?`${info.planName} · ${fa(info.daysLeft)} روز باقی‌مانده`:'برای استفاده، لایسنس را در نسخهٔ رسمی روی همین کامپیوتر فعال کنید.';
  $('#official-expiry').textContent=info.active?`پایان اعتبار: ${new Date(info.expiresAt*1000).toLocaleString('fa-IR')}`:'';
  $('#official-import').disabled=!info.active;
}
$('#official-check').addEventListener('click',()=>run(refreshOfficialLicense));
$('#official-import').addEventListener('click',()=>run(async()=>{const button=$('#official-import');button.disabled=true;try{const result=await call('officialImport');showImportWarnings(result);await refresh();page('servers');notify(`${fa(result.count)} سرور از نسخهٔ رسمی وارد شد.`);}finally{button.disabled=false;}}));
async function refreshOffline(){const info=await call('offlineStatus');$('#offline-status').textContent=info.active?`بستهٔ آفلاین فعال · ${fa(info.daysLeft)} روز باقی‌مانده`:'بستهٔ آفلاین معتبر وارد نشده است';$('#offline-validity').textContent=info.active?`پایان اعتبار: ${new Date(info.expiresAt*1000).toLocaleString('fa-IR')}`:'';}
$('#offline-request').addEventListener('click',()=>run(async()=>{if(await call('offlineRequest'))notify('درخواست این نصب ذخیره شد؛ آن را به ویندوز ببرید.');}));
$('#offline-export').addEventListener('click',()=>run(async()=>{const button=$('#offline-export');button.disabled=true;try{const info=await call('offlineExport');if(info){$('#offline-export-fingerprint').textContent=info.issuerFingerprint;notify(`بستهٔ رمزگذاری‌شده با ${fa(info.count)} سرور ساخته شد؛ آن را به اوبونتو ببرید.`);}}finally{button.disabled=false;}}));
$('#offline-import').addEventListener('click',()=>run(async()=>{const result=await call('offlineImport');if(result){showImportWarnings(result);await refresh();await refreshOffline();page('servers');notify(`${fa(result.count)} سرور برای استفادهٔ مستقل وارد شد.`);}}));
$('#settings-sharing').addEventListener('click',()=>page('sharing'));
$('#sharing-show-password').addEventListener('change',e=>{$('#sharing-password').type=e.target.checked?'text':'password';});
$('#sharing-refresh').addEventListener('click',()=>run(()=>refreshSharing(false)));
$('#sharing-copy').addEventListener('click',()=>run(async()=>{await call('copySharing');notify('آدرس و اطلاعات ورود شبکه کپی شد.');}));
$('#sharing-form').addEventListener('submit',e=>{e.preventDefault();const form=e.currentTarget;const patch={allowLan:form.elements.allowLan.checked,lanPasswordRequired:form.elements.lanPasswordRequired.checked,lanUsername:form.elements.lanUsername.value.trim(),lanPassword:form.elements.lanPassword.value};run(async()=>{$('#sharing-fields').disabled=true;try{await call('setSharing',patch);await refresh();await refreshSharing(true);notify('تنظیمات اشتراک‌گذاری اعمال شد.');}finally{$('#sharing-fields').disabled=false;}});});
$('#sharing-regenerate').addEventListener('click',()=>run(async()=>{$('#sharing-fields').disabled=true;try{await call('regenerateSharing');await refresh();await refreshSharing(true);notify('رمز جدید ساخته و اعمال شد.');}finally{$('#sharing-fields').disabled=false;}}));

let windscribeImporting=false;
const windscribeLabels={wireguard:'WireGuard',udp:'OpenVPN UDP',tcp:'OpenVPN TCP',ikev2:'IKEv2',stealth:'Stealth',wstunnel:'WStunnel'};
function windscribeProtocolChanged(){
  const f=$('#windscribe-form'),mode=f.elements.protocol.value,ike=mode==='ikev2',wrapped=['stealth','wstunnel'].includes(mode),wg=mode==='wireguard',fromAccount=!!windscribeAccountState?.loggedIn&&f.elements.useAccount.checked&&!wg;
  $('#windscribe-account-use-row').hidden=wg||!windscribeAccountState?.loggedIn;f.elements.useAccount.disabled=wg||!windscribeAccountState?.loggedIn;
  $('#windscribe-ike-fields').hidden=!ike;$('#windscribe-credentials').hidden=wg||fromAccount;$('#windscribe-outer-fields').hidden=!wrapped;$('#windscribe-padding').hidden=mode!=='stealth';
  for(const name of ['name','server']){f.elements[name].required=ike;f.elements[name].disabled=!ike;}
  for(const name of ['username','password']){f.elements[name].required=!wg&&!fromAccount;f.elements[name].disabled=wg||fromAccount;}
  for(const name of ['outerServer','outerPort','outerSni','outerPadding'])f.elements[name].disabled=!wrapped;
  $('#windscribe-import').textContent=ike?'ذخیرهٔ پروفایل IKEv2':wg?'واردکردن فایل‌های .conf':'واردکردن فایل‌های .ovpn';
  $('#windscribe-protocol-help').textContent=ike?'میزبان و مشخصات IKEv2 را از Config Generator وارد کنید. هنگام اتصال، VPN سیستم فعال می‌شود.':wg?'فایل WireGuard با پسوند .conf را از حساب خود دریافت کنید. برای این فایل، نام کاربری و رمز جدا لازم نیست.':wrapped?'از فایل OpenVPN TCP استفاده کنید. میزبان تونل به‌صورت پیش‌فرض از همان فایل گرفته می‌شود؛ پورت و SNI را مطابق تنظیمات سرویس انتخاب کنید.':'فایل OpenVPN با پروتکل انتخاب‌شده را از Config Generator دریافت کنید و مشخصات همان کانفیگ را وارد کنید.';
}
async function refreshWindscribeInfo(){
  $('#windscribe-readiness').textContent='در حال بررسی پیش‌نیازها…';
  const info=await call('windscribeInfo');
  const core=state?.capabilities?.openvpnIdentitySupported?'آماده':'برای بررسی نام گواهی، هستهٔ جدید لازم است';
  $('#windscribe-readiness').textContent='WireGuard: آماده\nOpenVPN UDP/TCP: '+core+'\nStealth/WStunnel: '+(info.stealth&&info.wstunnel?'ابزار تونل تأیید شد':'ابزار تونل تأییدشده پیدا نشد')+'\nIKEv2: '+(info.ikev2?'پیش‌نیاز سیستم آماده است':'پیش‌نیاز سیستم آماده نیست');
}
function renderWindscribe(){
  if(!state)return;
  const subs=state.subscriptions.filter(s=>s.source==='windscribe'),servers=state.servers.filter(s=>s.source==='windscribe');
  const pending=['connecting','disconnecting'].includes(state.status);
  if(!windscribeAccountState?.loggedIn)$('#windscribe-count').textContent=fa(servers.length)+' سرور';
  $('#windscribe-import').disabled=windscribeImporting||state.status!=='disconnected'||state.testing;
  $('#windscribe-test').disabled=windscribeImporting||!servers.length||pending||state.testing||state.speedTesting;
  $('#windscribe-empty').hidden=servers.length>0;
  const list=$('#windscribe-profiles');list.replaceChildren();
  for(const sub of subs){
    const row=document.createElement('div');row.className='subscription-item';
    const info=document.createElement('div');info.className='sub-info';
    const heading=document.createElement('strong');heading.textContent=sub.name;info.append(heading);
    for(const server of servers.filter(s=>s.subscriptionId===sub.id)){
      const line=document.createElement('div');line.className='windscribe-server';
      const text=document.createElement('small');text.textContent=(windscribeLabels[server.protocol]||server.type)+' · '+server.server+':'+server.port+' · '+(server.delay>0?fa(server.delay)+' ms':server.delay===-1?'پاسخ نداد':'سنجیده نشده');
      const choose=document.createElement('button');choose.textContent=server.name===state.selectedServer?'صفحهٔ اتصال':'انتخاب';choose.disabled=pending||state.testing||state.speedTesting;
      choose.addEventListener('click',()=>run(async()=>{if(server.name!==state.selectedServer){await call('select',server.name);await refresh();}page('home');}));line.append(text,choose);info.append(line);
    }
    const remove=document.createElement('button');remove.className='remove';remove.textContent='حذف';remove.disabled=state.status!=='disconnected'||state.testing||windscribeImporting;
    remove.addEventListener('click',()=>run(async()=>{if(confirm('پروفایل «'+sub.name+'» حذف شود؟')){await call('remove',sub.id);await refresh();}}));
    row.append(info,remove);list.append(row);
  }
}

const windscribeCaptcha=new window.WindscribeCaptcha({
  submit:input=>run(async()=>{try{await call('windscribeLoginContinue',input);}finally{await refreshWindscribeAccount();}}),
  refresh:type=>run(async()=>{const pending=windscribeAccountState?.challenge;if(!pending)return;try{await call('windscribeCaptchaRefresh',{id:pending.id,type});}finally{await refreshWindscribeAccount();}})
});
const windscribeLocations=new window.WindscribeLocations({call,getState:()=>state,onConnected:async()=>{await refresh();page('home');notify('اتصال Windscribe برقرار شد.');}});
function setWindscribeAccount(info){
  const wasLoggedIn=!!windscribeAccountState?.loggedIn;windscribeAccountState=info;
  if(!wasLoggedIn&&info.loggedIn)$('#windscribe-use-account').checked=true;
  if(!info.loggedIn)$('#windscribe-use-account').checked=false;
  const pending=info.challenge,logged=info.loggedIn,f=$('#windscribe-login-form');
  $('#windscribe-account-status').textContent=info.busy?'در حال انجام…':logged?'وارد شده‌اید':info.restoring?'نشست نیاز به بررسی دارد':pending?'تأیید ورود':'وارد نشده‌اید';
  f.hidden=logged;f.closest('.windscribe-account-card').classList.toggle('logged-in',logged);
  for(const name of ['accountUsername','accountPassword']){f.elements[name].disabled=!!pending||info.busy;f.elements[name].required=!pending;}
  f.elements.code2fa.disabled=info.busy||pending?.phase==='captcha';f.elements.code2fa.required=pending?.phase==='2fa';
  $('#windscribe-account-captcha').hidden=!['captcha','captcha-retry'].includes(pending?.phase);
  windscribeCaptcha.render(pending,info.busy);
  f.elements.remember.disabled=info.busy||!!pending||!info.canRemember;
  if(!info.canRemember)f.elements.remember.checked=false;
  $('#windscribe-account-storage').textContent=info.canRemember?'نشست با ذخیره‌ساز امن سیستم رمزگذاری می‌شود.':'ذخیره‌ساز امن آماده نیست؛ ورود فقط تا زمان بستن برنامه حفظ می‌شود.';
  $('#windscribe-account-submit').disabled=info.busy||info.restoring;
  $('#windscribe-account-submit').textContent=pending?'تأیید و ادامهٔ ورود':'ورود به حساب';
  $('#windscribe-account-cancel').hidden=!pending&&!info.busy;
  $('#windscribe-account-challenge').textContent=pending?.message||'';
  $('#windscribe-account-refresh').disabled=info.busy||!(logged||info.restoring);
  $('#windscribe-account-logout').disabled=info.busy||!(logged||info.restoring);
  const p=info.profile;
  $('#windscribe-account-summary').textContent=p?('حساب: '+p.username+'\nپلن: '+(p.isPremium?'اشتراک پولی':'رایگان')+'\n'+(p.status===1?'حساب فعال است':'محدودیت حساب را در سایت بررسی کنید.')+'\nمصرف: '+(p.trafficUsed==null?'نامشخص':bytes(p.trafficUsed))+' از '+(p.unlimited?'نامحدود':p.trafficMax==null?'نامشخص':bytes(p.trafficMax))+(p.expiresAt?'\nپایان اشتراک: '+p.expiresAt:'')):info.restoring?'برای بررسی نشست، «تازه‌سازی حساب» را بزنید یا از حساب خارج شوید.':'با حساب خود وارد شوید تا وضعیت اشتراک را ببینید و مشخصات اتصال را مستقیم از Windscribe دریافت کنید.';
  $('#windscribe-account-error').textContent=info.error||'';
  windscribeLocations.updateAccount(info);
  windscribeProtocolChanged();
}
async function refreshWindscribeAccount(){setWindscribeAccount(await call('windscribeAccount'));}
const latinDigits=value=>value.replace(/[۰-۹]/g,c=>String(c.charCodeAt(0)-1776)).replace(/[٠-٩]/g,c=>String(c.charCodeAt(0)-1632));
$('#windscribe-login-form').addEventListener('submit',event=>{
  event.preventDefault();const f=event.currentTarget,pending=windscribeAccountState?.challenge;
  if(['captcha','captcha-retry'].includes(pending?.phase)){windscribeCaptcha.open();return;}
  const input=pending?{id:pending.id,code2fa:latinDigits(f.elements.code2fa.value.trim()) }:{username:f.elements.accountUsername.value.trim(),password:f.elements.accountPassword.value,code2fa:latinDigits(f.elements.code2fa.value.trim()),remember:f.elements.remember.checked};
  f.elements.accountPassword.value='';f.elements.code2fa.value='';
  run(async()=>{try{await call(pending?'windscribeLoginContinue':'windscribeLogin',input);}finally{await refreshWindscribeAccount();}});
});
$('#windscribe-account-cancel').addEventListener('click',()=>run(async()=>{await call('windscribeLoginCancel');await refreshWindscribeAccount();}));
$('#windscribe-account-refresh').addEventListener('click',()=>run(async()=>{try{await call('windscribeAccountRefresh');}finally{await refreshWindscribeAccount();}}));
$('#windscribe-account-logout').addEventListener('click',()=>run(async()=>{await call('windscribeLogout');$('#windscribe-login-form').reset();await refreshWindscribeAccount();}));
$('#windscribe-use-account').addEventListener('change',windscribeProtocolChanged);

$('#windscribe-protocol').addEventListener('change',windscribeProtocolChanged);
$('#windscribe-generator').addEventListener('click',()=>run(()=>call('windscribeGenerator',$('#windscribe-form').elements.protocol.value)));
$('#windscribe-check').addEventListener('click',()=>run(refreshWindscribeInfo));
$('#windscribe-test').addEventListener('click',()=>run(async()=>{const result=await call('windscribeTest');await refresh();notify(result.testSummary?.skipped?'سنجش انجام شد؛ پروفایل‌های ویژه را با انتخاب و اتصال جداگانه آزمایش کنید.':'سنجش Windscribe تمام شد.');}));
$('#windscribe-form').addEventListener('submit',event=>{
  event.preventDefault();const f=event.currentTarget;
  run(async()=>{
    windscribeImporting=true;renderWindscribe();$('#windscribe-import-error').textContent='';$('#windscribe-import-result').textContent='';
    try{
      const protocol=f.elements.protocol.value;
      const options={protocol,name:f.elements.name.value.trim(),server:f.elements.server.value.trim()};
      options.useAccount=!!windscribeAccountState?.loggedIn&&f.elements.useAccount.checked&&protocol!=='wireguard';
      if(protocol!=='wireguard'&&!options.useAccount){options.username=f.elements.username.value.trim();options.password=f.elements.password.value;}
      if(['stealth','wstunnel'].includes(protocol)){options.outerServer=f.elements.outerServer.value.trim();options.outerPort=Number(f.elements.outerPort.value);options.outerSni=f.elements.outerSni.value.trim();options.outerPadding=f.elements.outerPadding.checked;}
      const result=await call(protocol==='ikev2'?'windscribeIKEAdd':'windscribeImport',options);
      if(result){await refresh();$('#windscribe-import-result').textContent=fa(result.count)+' سرور وارد شد؛ '+fa(result.added)+' پروفایل تازه و '+fa(result.updated)+' به‌روزرسانی.'+(result.warnings?.length?'\n'+result.warnings.join('\n'):'');notify('پروفایل‌های Windscribe ذخیره شدند.');}
    }catch(error){$('#windscribe-import-error').textContent=error.message;}
    finally{f.elements.password.value='';f.elements.username.value='';windscribeImporting=false;renderWindscribe();}
  });
});
windscribeProtocolChanged();

setInterval(()=>{if($('#page-sharing').classList.contains('active'))run(()=>refreshSharing(false));},5000);
async function refresh(){state=await call('state');render();}
api.on((event,payload)=>{if(event==='state'){state=payload;render();}else if(event==='windscribe-account'){setWindscribeAccount(payload);}else if(event==='traffic')renderTraffic(payload);else if(event==='log'&&$('#page-logs').classList.contains('active'))run(refreshLogs);});
setInterval(()=>{const elapsed=startingAt?Math.floor((Date.now()-startingAt)/1000):0;$('#elapsed').textContent=[Math.floor(elapsed/3600),Math.floor(elapsed/60)%60,elapsed%60].map(x=>String(x).padStart(2,'0')).join(':');if(state?.status==='connected')run(async()=>renderTraffic(await call('traffic')));},1000);
run(refresh);
