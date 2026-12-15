'use strict';
const $=id=>document.getElementById(id);
const {invoke,Channel}=window.__TAURI__.core;
const icons={
 scan:'M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6M2 12h20',
 plus:'M12 4v16M4 12h16',file:'M5 3h10l4 4v14H5zM14 3v5h5m-10 4h6m-6 4h6',
 folder:'M2 19V5h8l2 3h10v11z',back:'M19 12H5l6-6m-6 6 6 6',stop:'M5 5h14v14H5z',
 down:'M6 9l6 6 6-6',snapshot:'M3 7h5l2-3h4l2 3h5v13H3zM16 13a4 4 0 1 1-8 0 4 4 0 0 1 8 0',
 save:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5'
};
const icon=(k,n=16)=>'<i><svg aria-hidden="true" width="'+n+'" height="'+n+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="'+icons[k]+'"/></svg></i>';
document.querySelectorAll('[data-i]').forEach(e=>e.outerHTML=icon(e.dataset.i));
const esc=s=>String(s).replace(/[\u202a-\u202e\u2066-\u2069]/g,'�').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const num=n=>n.toLocaleString('ru-RU');
const date=t=>new Date(t*1000).toLocaleString('ru-RU');
const kinds={windows:'Windows',logs:'Логи',mods:'Моды',external:'Внешний JAR',config:'Конфиг',crash:'Сбой'};
const settings=['deep','external','traces','history','online'];
let paths=[],report=null,busy='',ran=false,page=0,timer,generation=0,mode='all';
function notify(s){$('toast').textContent=String(s);$('toast').hidden=false;clearTimeout(timer);timer=setTimeout(()=>$('toast').hidden=true,5000)}
function tab(show){
 const current=show==='jvm'?'jvm':show?'report':'home';
 for(const name of ['home','jvm','report']){
  $(name).hidden=current!==name;
  $(name+'Tab').classList.toggle('selected',current===name);
 }
 window.scrollTo(0,0);
}
const isJvm=()=>report?.items[0]?.kind==='jvm';
$('homeTab').onclick=()=>tab(false);$('reportTab').onclick=()=>tab(true);
$('back').onclick=()=>isJvm()?showJvm():tab(false);
$('jvmTab').onclick=showJvm;
let jvmBusy=false;
function showJvm(){
 tab('jvm');
 if(!$('jvmTab').classList.contains('recording'))$('jvmDownloads').checked=$('external').checked;
 handleJvm('refresh');
}
function renderJvm(info){
 const {active,processes,sessions,jdk}=info;
 const pid=active?active.split('_')[1]:$('pid').value;
 $('pid').innerHTML=processes.map(([id,n])=>'<option value="'+id+'">'+esc(n)+' · PID '+id+'</option>').join('')||'<option value="">Нет процессов Java</option>';
 if(processes.some(([id])=>String(id)===pid))$('pid').value=pid;
 $('jvmTab').classList.toggle('recording',!!active);
 $('quick').hidden=$('record').hidden=!!active;
 $('finish').hidden=!active;
 $('pid').disabled=$('jvmDownloads').disabled=!!active||!jdk;
 $('quick').disabled=$('record').disabled=!jdk||!processes.length;
 $('finish').disabled=$('importJfr').disabled=!jdk;
 $('jvmStatus').textContent=!jdk?'Установите JDK 21 или новее в Program Files.':active?
  'Идёт запись · PID '+pid+' · с '+new Date(Number(active.split('_')[2].split('.')[0])).toLocaleTimeString('ru-RU'):
  !processes.length?'Запустите Minecraft и нажмите «Обновить».':'Проверяются классы и недавние события текущего запуска. История JVM ограничена.';
 $('sessions').innerHTML=sessions.map(file=>{
  const m=/^WFC_(\d+)_(\d+)\.jfr$/.exec(file);
  const label=m?new Date(Number(m[2])).toLocaleString('ru-RU')+' · PID '+m[1]:file;
  return '<div class="entry">'+icon('file')+'<div title="'+esc(file)+'">'+esc(label)+'</div><button data-session="'+esc(file)+'" '+(jdk?'':'disabled')+'>Проверить</button></div>';
 }).join('')||'<div class="empty">Сохранённых записей пока нет</div>';
}
async function handleJvm(action,file=''){
 if(jvmBusy||busy)return;
 jvmBusy=true;
 $('homeTab').disabled=$('reportTab').disabled=$('jvmTab').disabled=true;
 $('jvm').inert=true;
 $('jvmStatus').textContent=({refresh:'Поиск процессов…',start:'Запуск записи…',quick:'Проверка JVM…',finish:'Завершение записи…'})[action]||'Чтение записи…';
 let error='';
 try{
  if(action!=='refresh'){
   const r=await invoke('jvm_action',{action,pid:Number($('pid').value),file,downloads:$('jvmDownloads').checked});
   if(r){if(action==='finish')$('moreJvm').open=true;report=r;summary();changeView('all');tab(true)}
  }
 }catch(e){error=String(e)}
 try{renderJvm(await invoke('jvm_info'))}
 catch(e){error=error||String(e)}
 finally{
  if(error)$('jvmStatus').textContent=error;
  jvmBusy=false;$('jvm').inert=false;
  $('homeTab').disabled=$('jvmTab').disabled=false;$('reportTab').disabled=!report;
 }
}
for(const [id,action] of Object.entries({refreshJvm:'refresh',quick:'quick',record:'start',finish:'finish',importJfr:'import'})){
 $(id).onclick=()=>handleJvm(action);
}
$('sessions').onclick=e=>{
 const b=e.target.closest('[data-session]');
 if(b&&!b.disabled)handleJvm('open',b.dataset.session);
};
for(const id of settings){
 const key='wfc.'+id;
 if(localStorage.getItem(key)!=null)$(id).checked=localStorage.getItem(key)==='true';
 $(id).onchange=()=>localStorage.setItem(key,$(id).checked);
}
function renderPaths(){
 $('count').textContent=paths.length||'';
 $('paths').innerHTML=paths.length?paths.map((path,i)=>'<div class="entry">'+icon('folder',20)+'<div><strong>'+esc(path.split(/[\\/]/).pop()||path)+'</strong><small title="'+esc(path)+'">'+esc(path)+'</small></div><button data-path="'+i+'" '+(busy==='scan'?'disabled':'')+'>Проверить</button></div>').join(''):
 '<div class="empty"><strong>'+(busy==='search'?'Поиск клиентов…':ran?'Клиенты не найдены':'Нет выбранных папок')+'</strong>'+(busy==='search'?'':ran?'Добавьте папку клиента вручную.':'Нажмите «Старт» или добавьте папку вручную.')+'</div>';
}
function setMode(m){
 busy=m;
 $('start').innerHTML=busy?icon('stop')+'Стоп':icon('scan')+(ran?'Повторить':'Старт');
 $('state').textContent=m==='search'?'Поиск клиентов':'Проверка';
 $('lead').textContent=m==='search'?'':'Чтение файлов…';
 $('reportTab').disabled=!report||!!m;
 $('jvmTab').disabled=!!m;
 for(let id of [...settings,'jar','add'])$(id).disabled=!!m;
 $('process').hidden=!m;$('progress').removeAttribute('value');
 renderPaths();
}
renderPaths();
function updateSearch(out){
 const before=paths.length;
 for(let p of out.paths)if(!paths.some(x=>x.toLowerCase()===p.toLowerCase()))paths.push(p);
 if(before!==paths.length)renderPaths();
 $('searchInfo').textContent=(out.stopped?'Остановлено · ':'')+'Каталогов просмотрено '+num(out.visited)+(out.skipped?' · пропущено '+num(out.skipped):'');
}
$('start').onclick=async()=>{
 if(busy){await invoke('cancel',{search:busy==='search'}).catch(notify);return}
 const id=++generation;ran=true;paths=[];setMode('search');
 const chan=new Channel();chan.onmessage=out=>{if(id===generation)updateSearch(out)};
 try{let out=await invoke('discover',{deep:$('deep').checked,onEvent:chan});if(id===generation)updateSearch(out)}
 catch(e){notify(e)}finally{if(id===generation)setMode('')}
};
$('add').onclick=async()=>{
 try{let p=await invoke('select_folder');if(p){paths=[p,...paths.filter(x=>x!==p)];renderPaths()}}
 catch(e){notify(e)}
};
$('jar').onclick=()=>run(null);
$('paths').onclick=e=>{
 const b=e.target.closest('button');
 if(b&&!b.disabled)run(paths[Number(b.dataset.path)]);
};
async function run(root){
 const id=++generation;
 const searching=busy==='search';
 setMode('scan');window.scrollTo(0,0);
 if(searching){await invoke('cancel',{search:true}).catch(notify);$('searchInfo').textContent='Поиск остановлен'}
 const chan=new Channel();
 chan.onmessage=([i,n,name])=>{
 if(busy!=='scan'||id!==generation)return;
 $('lead').textContent=name;
 if(n){$('state').textContent='Файлы · '+num(i)+' / '+num(n);$('progress').max=n;$('progress').value=i}
 };
 try{
 const r=root?await invoke('check',{root,online:$('online').checked,history:$('history').checked,external:$('external').checked,traces:$('traces').checked,onEvent:chan}):await invoke('check_jar',{traces:$('traces').checked});
 if(!r)return;
 if(r.stopped){notify('Проверка остановлена');return}
 report=r;summary();changeView(r.items.some(direct)?'signals':'all');tab(true);
 }catch(e){notify(e)}finally{setMode('')}
}
const direct=i=>i.hits.some(h=>['process_link','prior_launch','deleted_sample','past_classes','file','runtime','feature','attach','detach','launch','access'].includes(h.category)&&h.level>=2);
const groups={signals:'Совпадения',agents:'JVM',review:'Замечания',chat:'Чат',past:'История',all:'Все файлы'};
function list(key){
 if(key==='past')return report.history.map(p=>({path:p.path,date:p.date,description:date(p.date),kind:'past',hits:[{...p,level:1,positions:p.line?[p.line]:[],count:1}],level:1}));
 return report.items.filter(i=>key==='signals'?direct(i):key==='agents'?i.hits.some(h=>['agent','launch','access','attach','detach','process_link','deleted_sample','prior_launch','name_only','past_classes'].includes(h.category)):key==='review'?i.hits.some(h=>h.category==='other'&&h.level>=2)&&!direct(i):key==='chat'?i.hits.some(h=>h.category==='chat'):true)
}
function changeView(key){
 mode=key;page=0;for(let id of ['category','severity','query'])$(id).value='';
 for(const node of document.querySelectorAll('#tabs,.filters,#hint,.pages'))node.hidden=isJvm();
 if(isJvm()){
  $('results').innerHTML='<div class="details">'+report.items[0].hits.map(h=>'<div class="hit l'+h.level+'">'+esc(h.message)+'</div>').join('')+'</div>';
  return;
 }
 $('tabs').innerHTML=Object.entries(groups).filter(([k])=>!report.standalone||!['chat','past'].includes(k)).map(([k,name])=>'<button data-group="'+k+'" class="'+(k===key?'selected':'')+'">'+name+' <span>'+num(list(k).length)+'</span></button>').join('');
 $('hint').textContent=({signals:'Совпадение JAR не доказывает запуск.',agents:'Запуск архива, обращение к файлу и подключение к игре учитываются отдельно.',chat:'Упоминания в чате не подтверждают запуск.',past:'Совпадения прошлых проверок, которых нет в текущем отчёте.',review:'Изменения файлов, ошибки чтения и сбои игры.'})[key]||'';
 $('category').hidden=key==='past'||report.standalone;$('severity').hidden=key!=='all';
 results();
}
$('tabs').onclick=e=>{let b=e.target.closest('button');if(b)changeView(b.dataset.group)};
function summary(){
 const a=report.items;
 $('back').setAttribute('aria-label',isJvm()?'К проверке JVM':'К сканеру');
 if(isJvm()){
  $('snapshot').hidden=true;
  const events=a[0].hits.map(h=>h.category);
  const classes=events.includes('class_set')||events.includes('past_classes');
  const strong=events.includes('dd_link')||events.includes('dd_stack');
  const title=strong?'Есть признаки связи с Doomsday':events.includes('dynamic')?'Динамический агент · связь с Doomsday не установлена':classes?'Совпадение с классами Doomsday · нужна проверка':a[0].partial?'Недостаточно данных для вывода':'Инжект Doomsday не подтверждён';
  $('summary').innerHTML='<div class="verdict l'+(strong?3:events.includes('dynamic')||classes||a[0].partial?2:1)+'">'+title+'</div>'+
   '<div class="sessionInfo">'+esc(report.root)+'<div>'+esc(report.trace_status.join(' / '))+'</div>'+
   (a[0].partial?'<div class="l2">Запись проверена не полностью</div>':'')+report.warnings.map(x=>'<div class="l2">'+esc(x)+'</div>').join('')+'</div>';
  return;
 }
 let info=[date(report.date),'Файлы · '+num(a.filter(x=>x.hash&&(!report.external_count||x.kind!=='external')).length)];
 const lines=a.reduce((n,x)=>n+x.lines,0);if(lines)info.push('Строки · '+num(lines));
 if(report.external_count)info.push('JAR в загрузках · '+report.external_count);
 const events=a.flatMap(x=>x.hits.map(h=>h.category));
 const traceInfo=report.trace_status.length?'<div>'+esc(report.trace_status.join(' / '))+'</div>':'';
 let activity=events.includes('process_link')?'Связь с процессом Minecraft · проверьте детали':events.includes('detach')?'Есть запись о выгрузке':events.includes('attach')?'Есть запись о подключении':events.includes('past_classes')?'В журнале JVM совпала группа классов':events.includes('prior_launch')?'Найден запуск по пути удалённого образца · инжект не подтверждён':events.includes('deleted_sample')?'Зафиксировано удаление образца Doomsday · инжект не подтверждён':events.includes('launch')?'Найден запуск JAR по пути. Инжект не подтверждён.':events.includes('access')?'Java обращалась к пути JAR. Инжект не подтверждён.':report.standalone?'Запуск не установлен':'Прямых записей об инжекте не найдено';
 if(!report.trace_status.length&&report.standalone)activity='Проверено содержимое JAR';
 info.push(activity);
 if(!report.standalone)info.push(report.previous?'Снимок от '+date(report.previous):'Без снимка');
 const partial=a.filter(x=>x.partial).length;
 $('summary').innerHTML='<div id="rootPath" title="'+esc(report.root)+'">'+esc(report.root)+'</div>'+info.join(' &nbsp; / &nbsp; ')+traceInfo+
 (partial?'<div class="l2">Проверены не полностью · '+partial+'</div>':'')+report.warnings.map(x=>'<div class="l2">'+esc(x)+'</div>').join('');
 $('snapshot').hidden=report.standalone;
 $('snapshot').disabled=a.some(i=>i.kind!=='external'&&i.partial)||!a.some(i=>i.kind!=='external'&&i.hash)||report.warnings.some(w=>w.startsWith('Не прочитано'));
}
function detail(i){
 const base=i.path.split(/[\\/]/).pop();
 const sorted=i.hits.slice().sort((a,b)=>b.level-a.level);
 const top=mode==='chat'?sorted.find(h=>h.category==='chat'):mode==='agents'?sorted.find(h=>['access','launch','attach','detach','agent','process_link','deleted_sample','prior_launch','name_only','past_classes'].includes(h.category)):sorted.find(h=>h.category!=='other'&&h.level>=2)||sorted[0];
 const tag=mode==='past'?'Ранее':mode==='chat'?'Чат':i.partial?'Неполный анализ':({process_link:'Связь процессов',deleted_sample:'Удаление',name_only:'Только имя',prior_launch:'Запуск до удаления',past_classes:'Классы JVM',file:'JAR',access:'Обращение',launch:'Запуск JAR',attach:'Подключение',detach:'Выгрузка',runtime:'Событие',agent:'Агент JVM',feature:'Модуль',chat:'Чат',mention:'Упоминание'})[top?.category]||(['Без замечаний','Сведения',i.kind==='crash'?'Сбой':'Замечание','Высокий риск'][i.level]);
 const caption=[kinds[i.kind],i.description&&top?.message?.startsWith(i.description)?'':i.description,top?.message||i.origin||'',top?.line?'стр. '+num(top.line):''].filter(Boolean).join(' · ');
 return '<details><summary><div class="file"><strong title="'+esc(i.path)+'">'+esc(base)+'</strong><small title="'+esc(caption)+'">'+esc(caption)+'</small></div><span class="tag l'+(mode==='chat'?1:i.level)+'">'+tag+'</span>'+icon('down')+'</summary><div class="details">'+
 sorted.map(h=>'<div class="hit l'+h.level+'">'+esc(h.message)+(h.count>1?' (×'+num(h.count)+')':'')+(h.positions.length?'<small>Стр. '+h.positions.map(num).join(', ')+(h.count>h.positions.length?' …':'')+'</small>':'')+'</div>').join('')+
 '<p>'+esc(i.path)+(i.hash?' · '+num(i.size)+' байт':'')+(i.lines?' · строк '+num(i.lines):'')+(i.classes?' · классов '+num(i.classes):'')+'</p>'+
 (i.origin?'<p>'+esc(i.origin)+'</p>':'')+(i.hash?'<p>SHA-512 &nbsp; <code>'+esc(i.hash)+'</code></p>':'')+'</div></details>';
}
function results(){
 const q=$('query').value.toLowerCase().trim(),cat=$('category').value,sev=$('severity').value;
 const all=list(mode).filter(i=>(!cat||cat===i.kind)&&(!sev||(sev==='review'?i.level>=2:sev==='partial'?i.partial:i.hits.some(h=>h.category===sev)))&&(!q||[i.path,i.description,i.hash,i.origin,...i.hits.map(h=>h.message)].some(s=>s?.toLowerCase().includes(q))));
 let first=page*60;
 $('results').innerHTML=all.slice(first,first+60).map(detail).join('')||'<div class="empty">'+(!report.items.length&&mode==='all'?'Нет файлов для проверки':'Нет совпадений')+'</div>';
 $('range').textContent=all.length?(first+1)+'–'+Math.min(first+60,all.length)+' из '+num(all.length):'';
 $('prev').hidden=$('next').hidden=all.length<=60;
 $('prev').disabled=!page;$('next').disabled=first+60>=all.length;
}
for(let id of ['category','severity','query'])$(id).oninput=()=>{page=0;results()};
for(let id of ['prev','next'])$(id).onclick=()=>{page+=id==='prev'?-1:1;results();$('tabs').scrollIntoView()};
$('snapshot').onclick=()=>$('confirm').showModal();$('no').onclick=()=>$('confirm').close();
$('yes').onclick=async()=>{
 $('confirm').close();
 try{await invoke('save_snapshot');$('snapshot').disabled=true;notify('Снимок сохранён')}catch(e){notify(e)}
};
$('export').onclick=async()=>{try{if(await invoke('export_report'))notify('Отчёт сохранён')}catch(e){notify(e)}};
