// Time and network membership are independent. An IP match never links a
// requester to a particular site or turns a DNS result into an active ban.
(() => {
    'use strict';
    const stamp = new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'medium'});
    const date = at => at ? stamp.format(new Date(at)) : 'Время неизвестно';
    const recent = at => Date.parse(at) || 0;
    const ban = e => e.kind==='manual' || e.kind==='auto';
    const report = e => e.kind==='dns' || e.kind==='check';
    const category = g => g.countryCode || (g.kind==='public' ? 'unknown' : g.kind);
    const country = g => g.country || ({local:'Локальная сеть',reserved:'Служебные адреса'})[g.kind] || 'Без страны';

    function index(data, days) {
        const all = days===data.days;
        const cutoff = recent(data.now)-days*86400000;
        const rows = new Map(), starts = [];
        for (const [ip,g] of Object.entries(data.networks)){
            const state = data.current[ip] || {};
            const traffic=data.traffic?.[ip] || {};
            const hits=data.listings?.[ip] || [];
            const last = Math.max(recent(state.last), recent(state.since),recent(state.ssh?.since),recent(traffic.last));
            rows.set(ip,{ip, g, code:category(g), state, traffic, hits, events:[], names:new Set(), last,
                visible:!!traffic.count || !!state.ssh || !!state.banned || (state.hits>0 && (all || last>=cutoff))});
        }
        for (const e of data.events) {
            if (!all && recent(e.at)<cutoff) continue;
            if (!e.ip && e.kind==='started') { starts.push(e); continue; }
            const row = rows.get(e.ip);
            if (!row) continue;
            row.visible=true;
            row.events.push(e);
            row.last=Math.max(row.last,recent(e.at));
            if (report(e) && e.domain) row.names.add(e.domain);
        }
        const items = [...rows.values()].filter(r=>r.visible);
        for (const r of items) {
            r.match=[r.ip,country(r.g),r.g.countryCode,r.g.org,r.g.asn && 'AS'+r.g.asn,...r.names,...(r.traffic.targets || []),...r.hits.map(h=>h.name)].join(' ').toLowerCase();
        }
        items.sort((a,b)=>Number(!!b.state.banned)-Number(!!a.state.banned)||b.last-a.last||a.ip.localeCompare(b.ip));
        return {items,starts};
    }

    function match(row, filter, search) {
        if (!row.match.includes(search)) return false;
        switch(filter){
            case 'banned': return !!row.state.banned;
            case 'ssh': return !!row.state.ssh;
            case 'traffic': return row.traffic.count>0;
            case 'listed': return row.hits.length>0;
            case 'trigger': return row.traffic.triggers>0;
            case 'flagged': return row.traffic.suspicious>0 || row.state.hits>0 || row.events.some(e=>e.hits>0);
            case 'past': return row.events.some(ban);
            case 'check': return row.events.some(report);
            default: return true;
        }
    }

    // traffic.targets contains only routed hosts. DNS records, aliases and
    // partial name matches are never evidence that this IP visited a site.
    function siteScope(items, domain) {
        const targets=new Set(items.flatMap(r=>r.traffic.targets || []));
        if (!domain) return {items,targets};
        // Keep the option selected even if the period or a filter excludes
        // every visit. Never silently fall back to another site's traffic.
        targets.add(domain);
        return {items:items.filter(r=>r.traffic.targets?.includes(domain)),targets};
    }

    function regions(items) {
        const byCode = new Map();
        for (const row of items) {
            if (!byCode.has(row.code)) byCode.set(row.code,{code:row.code,name:country(row.g),count:0,banned:0});
            const entry=byCode.get(row.code);
            entry.count++;
            if (row.state.banned) entry.banned++;
        }
        return [...byCode.values()].sort((a,b)=>b.count-a.count || a.name.localeCompare(b.name,'ru'));
    }

    if (typeof document==='undefined') {
        globalThis.RouterHistoryModel={index,match,regions,siteScope};
        return;
    }
    const $ = id=>document.getElementById('geo-'+id);
    const section=document.getElementById('audit-history');
    const heading=document.querySelector('.diagnostics-page h1');
    const initial=heading.textContent;
    let pendingScroll=false, missingIP='';
    const node=(tag,text,cls)=>{
        const el=document.createElement(tag);
        if (text!==undefined) el.textContent=text;
        if (cls) el.className=cls;
        return el;
    };
    const btn=(text,action,cls='audit-link')=>{
        const el=node('button',text,cls);
        el.type='button';
        el.onclick=action;
        return el;
    };
    const timeLabel={manual:'Ручная блокировка',auto:'Автоблокировка',unban:'Блокировка снята',expired:'Срок блокировки истёк',
        check:'Проверка IP',dns:'Адрес в ответе DNS',started:'Запуск без сохранённого результата'};
    const reasons={'unknown host':'Неизвестный домен','suspicious path probe':'Подозрительный запрос','too many suspicious requests':'Частые подозрительные запросы'};
    const paths=new Map();
    const map=$('map');
    const svg='http://www.w3.org/2000/svg';
    let data, model, selected='', region='', page=0, busy=false, deepLink='', site='';
    const scope=node('div',undefined,'geo-site');
    const scopeLabel=node('strong');
    const clearSite=btn('Все сайты',()=>{
        setSite('');
        if (section.classList.contains('geo-switching')) return load();
        render();
        $('search').focus();
    });
    scope.hidden=true;
    scope.append(scopeLabel,btn('Карточка сайта',()=>RouterVisits.openSite(site)),clearSite);
    section.prepend(scope);
    let zoom=1, centerX=500, centerY=250, drag, moved=false;
    const clamp=(n,lo,hi)=>Math.max(lo,Math.min(n,hi));
    function view(z, x=centerX, y=centerY) {
        zoom=clamp(z,1,16);
        const w=1000/zoom,h=500/zoom;
        centerX=clamp(x,w/2,1000-w/2);
        centerY=clamp(y,h/2,500-h/2);
        map.setAttribute('viewBox',[centerX-w/2,centerY-h/2,w,h].join(' '));
        map.classList.toggle('zoom',zoom>1);
        $('minus').disabled=zoom===1;
        $('plus').disabled=zoom===16;
    }
    $('plus').onclick=()=>view(zoom*2);
    $('minus').onclick=()=>view(zoom/2);
    $('home').onclick=()=>{ view(1);choose(''); };
    map.onpointerdown=e=>{
        moved=false;
        if (zoom>1 && e.button===0) drag={id:e.pointerId,x:e.clientX,y:e.clientY,cx:centerX,cy:centerY};
    };
    map.onpointermove=e=>{
        if (!drag || drag.id!==e.pointerId) return;
        const dx=e.clientX-drag.x,dy=e.clientY-drag.y;
        if (!moved && Math.abs(dx)+Math.abs(dy)<5) return;
        moved=true;
        map.setPointerCapture(e.pointerId);
        const unit=1000/(map.clientWidth*zoom);
        view(zoom,drag.cx-dx*unit,drag.cy-dy*unit);
    };
    map.onpointerup=map.onpointercancel=map.onlostpointercapture=()=>{drag=null;};
    function draw(list) {
        if (!paths.size) {
            for (const [code,d] of Object.entries(RouterWorld)){
                const p=document.createElementNS(svg,'path');
                p.setAttribute('d',d);
                p.dataset.code=code;
                p.append(document.createElementNS(svg,'title'));
                p.onclick=()=>{ if(!moved && p.classList.contains('known')) choose(code); };
                paths.set(code,p);
                map.append(p);
            }
        }
        const max=list[0]?.count || 1;
        const byCode=new Map(list.map(c=>[c.code,c]));
        for (const [code,p] of paths){
            const r=byCode.get(code);
            p.classList.toggle('known',!!r);
            p.classList.toggle('selected',region===code);
            p.firstChild.textContent=r ? r.name+' · IP '+r.count+' · в бане '+r.banned : '';
            if (r) p.style.setProperty('--weight',Math.round(20+80*Math.log1p(r.count)/Math.log1p(max))+'%');
        }
        const rank=$('countries');
        const offset=rank.scrollTop;
        rank.replaceChildren();
        const all={code:'',name:'Все страны',count:0,banned:0};
        for (const c of list){all.count+=c.count;all.banned+=c.banned;}
        for (const r of [all,...list]) {
            const b=btn(undefined,()=>choose(r.code),'geo-rank');
            b.append(node('span',r.name),node('span',r.count),node('span',r.banned || '—'));
            b.setAttribute('aria-pressed',String(region===r.code));
            rank.append(b);
        }
        $('title').textContent=byCode.get(region)?.name || 'Все страны';
        rank.scrollTop=offset;
    }
    function choose(code) {
        region=code===region?'':code;
        resetList();
        if (!model) return;
        render();
        const b=$('countries').querySelector('[aria-pressed=true]');
        if (b) $('countries').scrollTop=b.offsetTop-46;
        if (region && innerWidth<=760) $('list-title').scrollIntoView({block:'start'});
    }

    function options(el, label, values, old=el.value) {
        el.replaceChildren(new Option(label,''));
        for (const v of [...values].sort()) el.add(new Option(v,v));
        el.value=values.has(old) ? old : '';
    }

    let reloadGraph=false;
    const sourceState={ready:'Обновлён',error:'Ошибка обновления',loading:'Загружается',stale:'Устарел'};
    function sourceList() {
        const sources=data.sources || [];
        $('sources-toggle').textContent='Источники · '+sources.filter(s=>s.state==='ready').length+' из '+sources.length;
        const rows=$('source-rows');
        rows.replaceChildren();
        for(const s of sources) {
            const row=node('div');
            row.append(node('strong',s.name),node('span',sourceState[s.state] || 'Нет данных'),
                node('span',s.count ? s.count.toLocaleString('ru-RU')+' записей' : '—'),
                node('time',recent(s.updated)>0 ? date(s.updated) : 'Нет снимка'));
            rows.append(row);
        }
        if(!sources.length) rows.append(node('p','Источники недоступны.','audit-muted'));
    }
    function listing(row) {
        const panel=$('intel');
        panel.replaceChildren();
        panel.hidden=!row;
        if(!row)return;
        const sources=data.sources || [];
        const ready=sources.filter(s=>s.state==='ready').length;
        panel.append(node('strong',row.ip),node('span',RouterAssets.describe(row.g),'audit-muted'));
        const labels=node('div',undefined,'geo-badges');
        if (row.g.kind!=='public') labels.append(node('span','Служебные и локальные IP не сверяются'));
        else if(row.hits.length) {
            for(const hit of row.hits) {
                const source=sources.find(s=>s.id===hit.id);
                const badge=node('span',hit.name+' · '+(hit.network?'сеть '+hit.network:'точный IP'),'geo-hit');
                if(recent(source?.updated)>0)badge.title='Список обновлён '+date(source.updated);
                labels.append(badge);
            }
        } else labels.append(node('span',ready ? 'Совпадений в доступных списках нет' : 'Нет актуальных списков'));
        if(row.g.kind==='public' && ready<sources.length) labels.append(node('span','Доступны не все списки'));
        panel.append(labels);
    }
    function detail(row) {
        const box=$('focus');
        box.replaceChildren();
        listing(row);
        RouterVisits.show(row?.ip || '',Number($('days').value),reloadGraph,site);
        reloadGraph=false;
        if (!row) {
            if (!site) box.append(node('p','Выберите адрес из списка.','audit-muted'));
            return;
        }
        const s=row.state;
        box.append(node('h3',row.ip),node('p',RouterAssets.describe(row.g),'audit-muted'));
        if (s.ssh) {
            const range=[s.ssh.since && 'с '+date(s.ssh.since),s.ssh.until && 'до '+date(s.ssh.until)].filter(Boolean);
            box.append(node('p','Автобан SSH · Fail2ban '+range.join(' '),'geo-blocked'));
        }
        const badge=s.banned ? (s.auto ? 'Автоблокировка' : 'Заблокирован вручную') : 'В Router не заблокирован';
        box.append(node('strong',badge+(s.until?' до '+date(s.until):''),s.banned?'geo-blocked':'geo-open'));
        if (s.banned && s.since) box.append(node('div','Начало блокировки · '+date(s.since),'audit-muted'));
        if (s.hits) {
            box.append(node('p','Подозрительных запросов в журнале · '+s.hits));
            if(s.first) box.append(node('div','Первое наблюдение · '+date(s.first),'audit-muted'));
            if(s.last) box.append(node('div','Последнее наблюдение · '+date(s.last),'audit-muted'));
        }
        if(row.names.size) {
            const names=node('div',undefined,'geo-tags');
            for (const name of row.names) names.append(btn(name,()=>{
                $('root').value=data.roots[name];
                render();
                $('name').value=name;
                page=0;
                render();
            }));
            box.append(names);
        }
        if(row.traffic.count) {
            box.append(btn(site ? 'Запросы к '+site : 'Открыть граф запросов · '+row.traffic.count,()=>$('intel').scrollIntoView({block:'start'})));
        }
        box.append(node('h4','События IP за период · '+row.events.length));
        if (!row.events.length) box.append(node('p','За этот период событий нет. Текущее состояние взято из журнала Router.','audit-muted'));
        const log=node('ol');
        let offset=0;
        const more=btn('Показать ещё',add);
        function add(){
            for(const e of row.events.slice(offset,offset+12)){
                const li=node('li');
                const title=timeLabel[e.kind] || 'Событие';
                li.append(node('time',date(e.at)),node('strong',title));
                const details=[e.domain,reasons[e.reason],ban(e)&&e.hits?'Запросов к этому моменту · '+e.hits:'',
                    e.until?'Плановый срок до '+date(e.until):'',
                    e.imported ? (report(e)?'Из файла':e.kind==='started'?'Из системного журнала':'Из сохранённых блокировок'):''];
                for (const text of details.filter(Boolean)) li.append(node('div',text,'audit-muted'));
                log.append(li);
            }
            offset+=12;
            more.hidden=offset>=row.events.length;
        }
        add();
        box.append(log,more);
    }

    const size=8;
    function results(rows) {
        if (deepLink) {
            const n=rows.findIndex(r=>r.ip===deepLink);
            if (n>=0) {selected=deepLink;page=Math.floor(n/size);}
            else {
                missingIP=deepLink;
                $('search').value=deepLink;
                deepLink='';
                render();
                return;
            }
            deepLink='';
        }
        page=clamp(page,0,Math.max(0,Math.ceil(rows.length/size)-1));
        const first=page*size;
        const visible=rows.slice(first,first+size);
        const active=visible.find(r=>r.ip===selected) || visible[0];
        selected=active?.ip || '';
        const list=$('ips');
        list.replaceChildren();
        if (!rows.length) {
            const empty=data.trafficUnavailable || data.unavailable ? 'Журнал запросов недоступен.' :
                'За выбранный период с учётом фильтров нет запросов к '+site+'.';
            const message=node('div',site ? empty : 'Адресов по этим условиям нет.','audit-blank');
            if (site) message.append(node('br'),btn('Вернуться к сайту',()=>RouterVisits.openSite(site)));
            list.append(message);
        }
        for (const row of visible){
            const button=btn(undefined,()=>{
                selected=row.ip;
                results(rows);
                list.querySelector('[aria-pressed=true]').focus({preventScroll:true});
                $('intel').scrollIntoView({block:'start'});
            },'geo-row');
            const left=node('span');
            left.append(node('strong',row.ip),node('small',[country(row.g),row.g.org || (row.g.asn?'AS'+row.g.asn:'')].filter(Boolean).join(' · ')));
            if(row.hits.length) left.append(node('small',row.hits.map(h=>h.name).join(' · '),'geo-hit-text'));
            if(site) left.append(node('small','→ '+site,'geo-domain'));
            else if(row.traffic.targets?.length) left.append(node('small','→ '+row.traffic.targets.slice(0,2).join(' · ')+(row.traffic.targets.length>2?' +'+(row.traffic.targets.length-2):''),'geo-domain'));
            if(row.names.size) left.append(node('small','DNS · '+[...row.names].slice(0,2).join(' · ')+(row.names.size>2?' +'+(row.names.size-2):''),'geo-domain'));
            const right=node('span');
            const status=row.state.ssh?(row.state.banned?'SSH + Router':'Бан SSH'):row.state.banned?'Бан Router':row.events.some(ban)?'Был бан':site?'Активность IP':row.traffic.count?'Запросов · '+row.traffic.count:row.state.hits?'Отмечено · '+row.state.hits:row.events.some(report)?'Проверка / DNS':'События';
            right.append(node('b',status,row.state.banned||row.state.ssh?'geo-blocked':''),node('small',date(row.last)));
            button.append(left,right);
            button.setAttribute('aria-pressed',String(selected===row.ip));
            list.append(button);
        }
        const prev=btn('Назад',()=>{page--;results(rows);});
        const next=btn('Далее',()=>{page++;results(rows);});
        prev.disabled=!page;
        next.disabled=first+size>=rows.length;
        $('pager').hidden=rows.length<=size;
        $('pager').replaceChildren(node('span',(first+1)+'–'+(first+visible.length)+' из '+rows.length),prev,next);
        detail(active);
    }

    function render() {
        if (!model || section.hidden || section.classList.contains('geo-switching')) return;
        const query=$('search').value.trim().toLowerCase();
        const filter=$('filter').value;
        const filtered=model.items.filter(r=>missingIP ? r.ip===missingIP : match(r,filter,query));
        const {items,targets}=siteScope(filtered,site);
        options($('target'),'Все наши сайты',targets,site);
        $('target').hidden=!targets.size;
        const list=regions(items);
        if (!list.some(c=>c.code===region)) region='';
        draw(list);
        let rows=region ? items.filter(r=>r.code===region) : items;
        const roots=new Set(), names=new Set();
        for (const row of rows) {
            for(const name of row.names) {
                roots.add(data.roots[name]);
                names.add(name);
            }
        }
        options($('root'),'Все имена DNS',roots);
        $('root').hidden=!roots.size;
        const root=$('root').value;
        $('root').disabled=!roots.size;
        const branch=new Set([...names].filter(n=>data.roots[n]===root));
        options($('name'),'Вся ветвь',branch);
        $('name').hidden=!root;
        if (root) rows=rows.filter(r=>$('name').value ? r.names.has($('name').value) : [...r.names].some(n=>branch.has(n)));
        $('list-title').textContent='Адреса · '+rows.length;
        // The summary provides only an IP-wide count. The filtered total is
        // supplied separately by the selected IP's request journal.
        $('traffic-count').hidden=!!site;
        if (!site) $('traffic-count').textContent='Входящие запросы · '+items.reduce((sum,r)=>sum+(r.traffic.count||0),0).toLocaleString('ru-RU');
        $('listed-count').textContent='IP в списках угроз · '+items.filter(r=>r.hits.length).length.toLocaleString('ru-RU');
        const metrics=[
            ['Уникальные IP',items.length],
            ['Страны',list.filter(c=>c.code.length===2).length],
            ['Имена DNS',new Set(items.flatMap(r=>[...r.names])).size],
            ['Бан Router',items.filter(r=>r.state.banned).length]
        ];
        $('counts').replaceChildren(...metrics.map(([label,count])=>{
            const el=node('div');
            el.append(node('span',label),node('strong',count.toLocaleString('ru-RU')));
            return el;
        }));
        const starts=model.starts.filter(e=>e.domain?.includes(query));
        $('starts').hidden=!starts.length || !!site || !!region || !['all','check'].includes(filter) || !!root;
        $('starts').querySelector('summary').textContent='Запуски без сохранённого результата · '+starts.length;
        $('starts').querySelector('ul').replaceChildren(...starts.map(e=>node('li',date(e.at)+' · '+e.domain)));
        results(rows);
    }
    function resetList() {
        page=0;
        missingIP='';
        selected='';
        $('root').value=$('name').value='';
    }
    function setSite(domain) {
        resetList();
        site=domain;
        scope.hidden=!site;
        scopeLabel.textContent=site ? 'IP, обращавшиеся к '+site : '';
    }
    function reset(domain='') {
        setSite(domain);
        region=deepLink=$('search').value='';
        $('filter').value='all';
        view(1);
        if (!domain) {
            $('days').value='90';
            if (data) model=index(data,90);
        }
    }
    $('reset').onclick=()=>{reset();if(data?.trafficDays!==90) load();else render();};
    $('days').onchange=()=>{
        page=0;
        load();
    };
    $('search').oninput=$('filter').onchange=()=>{ resetList();render(); };
    $('target').onchange=()=>{setSite($('target').value);render();};
    $('root').onchange=$('name').onchange=()=>{page=0;render();};
    $('sources-toggle').onclick=()=>{
        $('sources').hidden=!$('sources').hidden;
        $('sources-toggle').setAttribute('aria-expanded',String(!$('sources').hidden));
    };
    for(const [id,value] of [['listed-count','listed'],['traffic-count','traffic']]) {
        $(id).onclick=()=>{ $('filter').value=$('filter').value===value?'all':value;resetList();render(); };
    }
    function warn(message='') {
        $('warning').textContent=message;
        $('warning').hidden=!message;
    }
    async function request(report) {
        const suffix=report || $('days').value==='90'?'':'?days='+$('days').value;
        const res=await fetch('/diagnostics/history'+suffix,{method:report?'POST':'GET',cache:'no-store',redirect:'error',
            headers:{Accept:'application/json','Content-Type':'application/json','X-Router-Request':'1'},
            body:report?JSON.stringify(report):undefined,signal:AbortSignal.timeout(15000)});
        if (res.status===401) throw new Error('Войдите в панель снова.');
        if (!res.ok) throw new Error(res.status===400?'Проверьте формат и дату отчёта.':'История недоступна. Код HTTP '+res.status);
        return res.json();
    }
    async function load() {
        if (busy) return;
        const period=$('days').value;
        busy=$('days').disabled=$('refresh').disabled=$('import').disabled=$('reset').disabled=true;
        $('status').textContent='Загружаем историю…';
        try {
            const fresh=await request();
            if (section.hidden || period!==$('days').value) return;
            data=fresh;
            const alerts=[];
            if(data.unavailable) alerts.push('База истории недоступна. Показан текущий журнал Router.');
            else if(data.trafficUnavailable) alerts.push('Журнал входящих запросов сейчас недоступен.');
            if(data.missed) alerts.push('Пропущено событий за время работы Router — '+data.missed+'.');
            if(data.dropped) alerts.push('Пропущено запросов при записи — '+data.dropped+'.');
            warn(alerts.join(' '));
            sourceList();
            reloadGraph=true;
            model=index(data,Number($('days').value));
            section.classList.remove('geo-switching');
            render();
            $('status').textContent='Данные на '+date(data.now);
            if (pendingScroll && !section.hidden) {
                pendingScroll=false;
                const target=!site && selected ? $('intel') : $('list-title');
                requestAnimationFrame(()=>{
                    if (section.hidden || busy) return;
                    if (site) $('target').focus({preventScroll:true});
                    target.scrollIntoView({block:'start'});
                });
            }
        } catch(e) {
            if (section.hidden || period!==$('days').value) return;
            warn(RouterUI.errorMessage(e));
            $('status').textContent=data?'Последнее обновление · '+date(data.now):'Нет данных';
        } finally {
            busy=$('days').disabled=$('refresh').disabled=$('reset').disabled=false;
            clearSite.disabled=false;
            $('import').disabled=!!data?.unavailable;
            if (!section.hidden && period!==$('days').value) load();
        }
    }
    $('refresh').onclick=load;
    $('import').onclick=()=>$('file').click();
    $('file').onchange=async()=>{
        const file=$('file').files[0];
        if (!file) return;
        $('file').value='';
        const status=$('import-result');
        $('import').disabled=true;
        try {
            if (file.size>10*1024*1024) throw new Error('Файл больше 10 МБ.');
            let job;
            try { job=JSON.parse(await file.text()); } catch {}
            const r=job?.report;
            if (job?.state!=='done'||!r?.host||!Array.isArray(r.addresses)||!Array.isArray(r.testedAddresses)||!r.finishedAt){
                throw new Error('Выберите JSON завершённой проверки Router.');
            }
            const result=await request({host:r.host,addresses:r.addresses,testedAddresses:r.testedAddresses,finishedAt:r.finishedAt});
            status.textContent=result.addresses?'Добавлено записей · '+result.addresses:'Отчёт уже есть в истории.';
            reset();
            await load();
        } catch(err){ status.textContent=RouterUI.errorMessage(err); }
        finally { $('import').disabled=!!data?.unavailable; }
    };
    function openLink() {
        if (!/^#history(?:\?|$)/.test(location.hash) || document.getElementById('tab-history').hidden) return;
        reset();
        const params=new URLSearchParams(location.hash.split('?')[1]);
        document.getElementById('protection').open=params.get('protection')==='1';
        deepLink=RouterAssets.normalize(params.get('ip') || '');
        pendingScroll=!!deepLink;
        document.getElementById('tab-history').click();

    }
    // The tab switch starts loading the current period before this event.
    // Apply the newest selection to that request, never to the previous IP.
    window.addEventListener('router-site-traffic',event=>{
        const domain=RouterZone.normalizeHost(event.detail?.domain);
        if (!domain || section.hidden) return;
        reset(domain);
        pendingScroll=true;
        RouterVisits.show('',Number($('days').value));
        section.classList.add('geo-switching');
        clearSite.disabled=true;
        warn();
        if (!busy) load();
    });
    window.addEventListener('router-audit-mode',()=>{
        $('actions').hidden=$('status').hidden=section.hidden;
        if(section.hidden) {
            pendingScroll=false;
            RouterVisits.show('',90);
        }
        heading.textContent=section.hidden ? initial : 'География и история';
        if (!section.hidden) {
            if (!location.hash.startsWith('#history')) history.replaceState(null,'','#history');
            load();
        } else if (location.hash.startsWith('#history')) history.replaceState(null,'',location.pathname+location.search);
    });
    window.addEventListener('hashchange',openLink);
    view(1);
    openLink();
})();
