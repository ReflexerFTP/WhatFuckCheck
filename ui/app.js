'use strict';
const $=id=>document.getElementById(id);
const {invoke,Channel}=window.__TAURI__.core;
const icons={
 scan:'M3 9V5a2 2 0 0 1 2-2h4m6 0h4a2 2 0 0 1 2 2v4M3 15v4a2 2 0 0 0 2 2h4m6 0h4a2 2 0 0 0 2-2v-4M2 12h20',
 doc:'M5 3h10l4 4v14H5zM14 3v5h5M9 12h6m-6 4h6',
 gear:'M9 4l1-2h4l1 2 2 1 2-.3 2 3.5-1.6 1.6v4.4l1.6 1.6-2 3.5-2-.3-2 1-1 2h-4l-1-2-2-1-2 .3-2-3.5 1.6-1.6V9.8L3 8.2l2-3.5 2 .3z M15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0',
 folderPlus:'M3 19V5h7l2 3h9v11z M12 11v5m-2.5-2.5h5',
 folder:'M2 18V5h8l2 3h10v11H2z',
 play:'M7 4.5a1 1 0 0 1 1.5-.85l12 7.5a1 1 0 0 1 0 1.7l-12 7.5A1 1 0 0 1 7 19.5z',
 stop:'M5 5h14v14H5z',
 search:'M18 10.5A7.5 7.5 0 1 1 3 10.5a7.5 7.5 0 0 1 15 0M16 16l5 5',
 cube:'M12 2l9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5',
 crash:'M11 4a1.2 1.2 0 0 1 2 0l9 15a1 1 0 0 1-1 1.5H3A1 1 0 0 1 2 19zM12 9v5m0 3v.2',
 config:'M4 5h4m4 0h8M4 12h10m4 0h2M4 19h2m4 0h10M8 3h4v4H8zM14 10h4v4h-4zM6 17h4v4H6z',
 shield:'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 12l3 3 5-6',
 close:'M6 6l12 12M6 18L18 6',
 cloud:'M6 18h12a4 4 0 0 0 .4-8 6.5 6.5 0 0 0-12.6-.6A4.4 4.4 0 0 0 6 18',
 next:'M5 12h14m-6-6 6 6-6 6',down:'M6 9l6 6 6-6',
 camera:'M3 7h5l2-3h4l2 3h5v13H3zM16 13a4 4 0 1 1-8 0 4 4 0 0 1 8 0',
 save:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
};
const icon=(k,n=18)=>'<i><svg aria-hidden="true" width="'+n+'" height="'+n+'" viewBox="0 0 24 24" fill="'+(['play','stop'].includes(k)?'currentColor':'none')+'" stroke="currentColor" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"><path d="'+icons[k]+'"/></svg></i>';
document.querySelectorAll('[data-i]').forEach(e=>e.outerHTML=icon(e.dataset.i,e.closest('footer')?15:18));
const esc=s=>String(s).replace(/[\u202a-\u202e\u2066-\u2069]/g,'�').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const num=n=>n.toLocaleString('ru-RU');
const date=t=>new Date(t*1000).toLocaleString('ru-RU');
const card=(i,title,note)=>'<div class="module"><span class="badge">'+icon(i,22)+'</span><div><strong>'+title+'</strong><small>'+note+'</small></div></div>';
const modules={logs:['doc','Логи','Строки и архивы'],mods:['cube','Моды','Классы и сигнатуры'],config:['config','Конфиги','Настройки игры'],crash:['crash','Краш-логи','Причины сбоев']};
$('modules').innerHTML=Object.values(modules).map(m=>card(...m)).join('');
let paths=[],report=null,busy='',ran=false,page=0,timer,generation=0;
function notify(s){$('toast').textContent=String(s);$('toast').hidden=false;clearTimeout(timer);timer=setTimeout(()=>$('toast').hidden=true,5000)}
function tab(showReport){
 $('report').hidden=!showReport;$('home').hidden=showReport;
 $('reportTab').classList.toggle('selected',showReport);$('homeTab').classList.toggle('selected',!showReport);
 window.scrollTo(0,0);
}
$('homeTab').onclick=()=>tab(false);$('reportTab').onclick=()=>tab(true);
$('prefs').onclick=$('network').onclick=()=>$('settings').showModal();
document.querySelectorAll('.close').forEach(e=>e.onclick=()=>e.closest('dialog').close());
function options(){
 const on=$('online').checked;
 $('network').innerHTML=icon('cloud',17)+'Modrinth · '+(on?'включён':'выключен');
 $('network').classList.toggle('on',on);
}
for(const id of ['deep','online']){
 const key='wfc.'+id;
 if(localStorage.getItem(key)!=null)$(id).checked=localStorage.getItem(key)==='true';
 $(id).onchange=()=>{localStorage.setItem(key,$(id).checked);options()};
}
options();
function renderPaths(){
 $('count').textContent=paths.length;
 $('paths').innerHTML=paths.length?paths.map((path,i)=>'<div class="entry"><span class="badge">'+icon('folder',22)+'</span><div><strong>'+esc(path.split(/[\\/]/).pop()||path)+'</strong><small title="'+esc(path)+'">'+esc(path)+'</small></div><button data-path="'+i+'" '+(busy==='scan'?'disabled':'')+'>Проверить'+icon('next',16)+'</button></div>').join(''):
 '<div class="empty"><span class="badge">'+icon('search',23)+'</span><div><strong>'+(busy==='search'?'Ищем папки игры…':ran?'Папок пока нет':'Поиск ещё не запущен')+'</strong>'+(ran?'Если сборка не найдена, выберите её папку вручную.':'Нажмите «Старт», чтобы найти установленные сборки.')+'</div></div>';
}
function setMode(mode){
 busy=mode;const search=busy==='search',scan=busy==='scan';
 document.querySelector('.hero').classList.toggle('active',!!busy);
 $('start').innerHTML=busy?icon('stop',15)+'Остановить':icon('play',16)+(ran?'Повторить':'Старт');
 $('title').textContent=scan?'Проверка файлов':search?'Ищем Minecraft':'Проверка Minecraft';
 $('state').textContent=scan?'Анализ сборки':search?'Поиск папок':'Готов к работе';
 $('lead').textContent=scan?'Составляем список файлов…':search?'Проверку сборки можно запустить, как только она появится в списке.':paths.length?'Выберите нужную сборку в списке ниже. Для каждой папки создаётся отдельный отчёт.':'Найдите сборки на компьютере и проверьте журналы игры, моды и настройки.';
 $('reportTab').disabled=!report||scan;
 for(let id of ['prefs','network','add'])$(id).disabled=!!busy;
 $('progress').hidden=!busy;$('progress').removeAttribute('value');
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
 try{let p=await invoke('select_folder');if(p){paths=[p,...paths.filter(x=>x!==p)];renderPaths();$('paths').scrollTop=0}}
 catch(e){notify(e)}
};
$('paths').onclick=async e=>{
 const button=e.target.closest('button');if(!button||busy==='scan')return;
 const root=paths[Number(button.dataset.path)];
 ++generation;
 if(busy==='search'){await invoke('cancel',{search:true}).catch(notify);$('searchInfo').textContent='Поиск остановлен для проверки'}
 setMode('scan');window.scrollTo(0,0);
 const chan=new Channel();
 chan.onmessage=([i,n,name])=>{
 if(busy!=='scan')return;
 $('lead').textContent=name;
 if(n){$('state').textContent='Файлы · '+num(i)+' из '+num(n);$('progress').max=n;$('progress').value=i}
 };
 try{
 const r=await invoke('check',{root,online:$('online').checked,onEvent:chan});
 if(r.stopped){notify('Проверка остановлена. Снимок не изменён.');return}
 report=r;page=0;for(let id of ['category','severity','query'])$(id).value='';
 summary();results();tab(true);
 }catch(e){notify(e)}finally{setMode('')}
};
function summary(){
 const a=report.items;
 const partial=a.filter(x=>x.partial).length;
 $('summary').innerHTML='<div id="rootPath" title="'+esc(report.root)+'">'+esc(report.root)+'</div>'+date(report.date)+' &nbsp; · &nbsp; '+(report.previous?'Снимок от '+date(report.previous):'Без снимка · подлинность исходных логов не подтверждена')+' &nbsp; · &nbsp; Modrinth '+(report.online?'включён':'выключен')+
 '<div>Сигнатуры и аномалии требуют проверки контекста. Совпадение не доказывает использование чита.</div>'+
 (partial?'<div class="l2">Проверены не полностью · '+partial+'</div>':'')+report.warnings.map(x=>'<div class="l2">'+esc(x)+'</div>').join('');
 $('stats').innerHTML=card('folder',num(a.filter(x=>x.hash).length),'Файлов прочитано')+card('doc',num(a.reduce((n,x)=>n+x.lines,0)),'Строк текста')+card('cube',num(a.filter(x=>x.origin).length),'Архивов модов')+card('crash',num(a.filter(x=>x.level>=2).length),'Требуют внимания');
 $('snapshot').disabled=partial>0||!a.some(x=>x.hash)||report.warnings.some(w=>w.startsWith('Не прочитано'));
}
const levels=['Без замечаний','Сведения','Проверить','Высокий риск'];
function detail(i){
 const parts=i.path.split('/'),base=parts.pop();
 const kind=modules[i.kind];
 return '<details><summary><span class="badge">'+icon(kind[0],21)+'</span><div class="file"><strong title="'+esc(i.path)+'">'+esc(base)+'</strong><small>'+esc([kind[1],i.description,i.origin,i.lines?num(i.lines)+' стр.':'',i.classes?num(i.classes)+' кл.':''].filter(Boolean).join(' · '))+'</small></div><span class="tag l'+i.level+'">'+(i.partial?'Неполная проверка':levels[i.level])+'</span>'+icon('down')+'</summary><div class="details">'+
 i.hits.slice().sort((a,b)=>b.level-a.level).map(h=>'<p class="hit l'+h.level+'">'+(h.line?'<b>Стр. '+num(h.line)+'</b> · ':'')+esc(h.message)+(h.count>1?' (×'+num(h.count)+')':'')+'</p>').join('')+
 '<p>'+esc(i.path)+(i.hash?' · '+num(i.size)+' байт':'')+'</p>'+(i.origin?'<p>'+esc(i.origin)+'</p>':'')+(i.hash?'<p>SHA-512 &nbsp; <code>'+esc(i.hash)+'</code></p>':'')+'</div></details>';
}
function results(){
 const q=$('query').value.toLowerCase().trim(),cat=$('category').value,sev=$('severity').value;
 const all=report.items.filter(i=>(!cat||cat===i.kind)&&(!sev||(sev==='review'?i.level>=2:sev==='partial'?i.partial:i.level===Number(sev)))&&(!q||[i.path,i.description,i.hash,i.origin,...i.hits.map(h=>h.message)].some(s=>s.toLowerCase().includes(q))));
 let first=page*60;
 $('results').innerHTML=all.slice(first,first+60).map(detail).join('')||'<div class="empty">'+(report.items.length?'По выбранным условиям ничего не найдено':'В папке нет файлов для проверки. Убедитесь, что выбрана папка сборки.')+'</div>';
 $('range').textContent=all.length?(first+1)+'–'+Math.min(first+60,all.length)+' из '+num(all.length):'';
 $('prev').disabled=!page;$('next').disabled=first+60>=all.length;
}
for(let id of ['category','severity','query'])$(id).oninput=()=>{page=0;results()};
for(let id of ['prev','next'])$(id).onclick=()=>{page+=id==='prev'?-1:1;results();$('category').scrollIntoView()};
$('snapshot').onclick=()=>$('confirm').showModal();
$('yes').onclick=async()=>{
 $('confirm').close();
 try{await invoke('save_snapshot');$('snapshot').disabled=true;notify('Снимок сохранён. Следующая проверка сравнит файлы с ним.')}catch(e){notify(e)}
};
$('export').onclick=async()=>{try{if(await invoke('export_report'))notify('Отчёт сохранён')}catch(e){notify(e)}};
