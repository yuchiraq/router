// Inbound connections are independent of DNS history. A Host header alone
// cannot establish a route, and a nearby ban timestamp cannot prove causality.
(() => {
    'use strict';
    const pageSize = 5;
    const time = new Intl.DateTimeFormat('ru-RU', {dateStyle:'short',timeStyle:'medium'});
    const stamp = at => at && Number.isFinite(Date.parse(at)) ? time.format(new Date(at)) : 'Время неизвестно';
    const reason = {
        'unknown host':'Неизвестный Host',
        'suspicious path probe':'Подозрительный путь',
        'too many suspicious requests':'Много подозрительных запросов'
    };
    const types = {manual:'Ручная блокировка',auto:'Автоблокировка',unban:'Блокировка снята',expired:'Срок блокировки истёк'};
    const outcomes = {
        served:'Ответ сервиса', probe:'Подозрительный путь', unknown:'Неизвестный Host',
        blocked:'Уже заблокирован', maintenance:'Обслуживание', failed:'Ошибка сервиса', cancelled:'Запрос прерван'
    };
    const host = item => item.domain || 'Host не распознан';
    const hostType = item => item.known ? 'Наш домен' : 'Вне маршрутов';
    const key = item => Number(!!item.known)+'/'+item.domain;
    const request = item => item.method+' '+item.path;
    const code = item => item.status ? 'HTTP '+item.status : 'Код неизвестен';
    const outcome = item => item.banAt ? 'Автоблокировка' : item.imported && item.outcome==='served' ? 'Передан сервису' : outcomes[item.outcome] || 'Нет данных';
    const marked = item => !!item.banAt || item.outcome==='blocked';
    const sameHost = (item, match) => !!match && key(item)===key(match);
    // Unknown Host headers must never acquire navigation to our inventory.
    const routedSite = item => item.known===true && item.domain ? item.domain : '';

    function explain(item,bans) {
        const notes = [];
        if (item.banAt) {
            const ban = bans.find(e=>e.kind==='auto' && e.at===item.banAt);
            const cause = reason[ban?.reason] || ({unknown:outcomes.unknown,probe:outcomes.probe})[item.outcome];
            notes.push('Этот запрос вызвал автоблокировку · '+stamp(item.banAt));
            if (cause) notes.push(cause);
            if (item.windowHits && item.windowSec) notes.push('Запросов за '+item.windowSec+' с · '+item.windowHits);
            if (ban?.until) notes.push('Срок до '+stamp(ban.until));
        } else if (item.outcome==='blocked') {
            notes.push('На момент запроса IP уже был заблокирован.');
        } else notes.push(outcome(item));
        if (item.imported) notes.push('Из системного журнала');
        return notes;
    }

    function query(ip,days,offset,filter,domain) {
        const params = new URLSearchParams({ip,days,offset,filter});
        if (domain) {
            params.set('domain',domain.domain);
            params.set('known',domain.known?'1':'0');
        }
        return '/diagnostics/visits?'+params;
    }

    function groups(visits, offset) {
        const rows = new Map();
        visits.slice(offset,offset+pageSize).forEach((v,i)=>{
            const k = key(v);
            if (!rows.has(k)) rows.set(k,[]);
            rows.get(k).push(i+offset);
        });
        return rows;
    }
    if (typeof document==='undefined') {
        globalThis.RouterVisitModel={groups,explain,query,hostType,routedSite};
        return;
    }

    const root = document.getElementById('geo-visits');
    const ns = 'http://www.w3.org/2000/svg';
    const el = (tag,text,cls) => {
        const n = document.createElement(tag);
        if (cls) n.className=cls;
        if (text!==undefined) n.textContent=text;
        return n;
    };
    const box = cls => el('div',undefined,cls);
    const button = (text,fn,cls='audit-link') => {
        const b=el('button',text,cls);
        b.type='button';
        b.onclick=fn;
        return b;
    };
    function openSite(domain,fixes=false) {
        window.dispatchEvent(new CustomEvent('router-open-site',{detail:{domain,fixes}}));
    }
    function select(id,title,onchange) {
        const s=el('select',undefined,'form-control');
        s.id=id;
        s.setAttribute('aria-label',title);
        s.onchange=()=>onchange(s.value);
        return s;
    }

    let ip='',days,filter='all',domain=null,controller,data,active=0,selectedSite='';
    let diagram,edges,layer,journal,detail,graphPager;
    const resize = new ResizeObserver(draw);
    function draw() {
        if (!diagram?.clientWidth || !layer.clientWidth) return;
        const bounds=diagram.getBoundingClientRect();
        const paths=document.createDocumentFragment();
        for (const [from,to,cls] of edges) {
            const a=from.getBoundingClientRect(), b=to.getBoundingClientRect();
            const x1=a.right-bounds.left, x2=b.left-bounds.left;
            const y1=a.top+a.height/2-bounds.top, y2=b.top+b.height/2-bounds.top;
            const mid=(x1+x2)/2;
            const line=document.createElementNS(ns,'path');
            line.setAttribute('d',['M',x1,y1,'C',mid,y1,mid,y2,x2,y2].join(' '));
            line.setAttribute('class',cls);
            paths.append(line);
        }
        layer.replaceChildren(paths);
    }

    function node(cls,label,hint,action) {
        const item=action ? button(undefined,action) : box('');
        item.className='visit-node '+cls;
        const name=el('strong',label);
        name.title=label;
        item.append(name,el('small',hint));
        return item;
    }

    function pager(offset,count,size,total,go) {
        const bar=box('audit-pager visit-pager');
        const prev=button('Назад',()=>go(offset-size));
        const next=button('Далее',()=>go(offset+size));
        prev.disabled=offset<=0;
        next.disabled=offset+count>=total;
        bar.append(el('span',(offset+1)+'–'+(offset+count)+' из '+total),prev,next);
        return bar;
    }

    // Draw only the selected five rows. Every connection comes from the
    // individual request record, keeping repeated Host headers in one branch.
    function graph() {
        const {visits,bans,domains,offset,total,limit}=data;
        const first=Math.floor(active/pageSize)*pageSize;
        const sample=visits[active];
        edges=[];
        layer=document.createElementNS(ns,'svg');
        layer.setAttribute('aria-hidden','true');
        diagram.replaceChildren(layer);
        for (const label of ['Источник','Домены и Host','Запросы','Результат']) {
            diagram.append(el('span',label,'visit-axis'));
        }
        const source=node('visit-source',ip,'Наших доменов · '+domains.filter(d=>d.known).length+(document.querySelector('#geo-intel .geo-hit')?' · В списках угроз':''));
        source.style.gridRow='2 / span '+Math.min(pageSize,visits.length-first);
        diagram.append(source);
        let row=2;
        for (const [k,indexes] of groups(visits,first)){
            const firstVisit=visits[indexes[0]];
            const summary=domains.find(d=>key(d)===k);
            const caption=hostType(firstVisit)+(summary ? ' · '+summary.count : '');
            const group=box('visit-branch');
            const selected=sameHost(firstVisit,sample);
            const target=node('visit-domain',host(firstVisit),caption,()=>{
                if (selectedSite) return openSite(selectedSite);
                domain=sameHost(firstVisit,domain) ? null : firstVisit;
                load(0,'visit-host');
            });
            if (selectedSite) target.title='Карточка сайта · '+selectedSite;
            else {
                target.setAttribute('aria-pressed',String(sameHost(firstVisit,domain)));
                target.title=(sameHost(firstVisit,domain)?'Снять фильтр · ':'Выбрать · ')+host(firstVisit);
            }
            target.classList.toggle('outside',!firstVisit.known);
            target.classList.toggle('linked',selected);
            target.style.gridRow=row+' / span '+indexes.length;
            group.append(target);
            edges.push([source,target,selected?'linked':'']);
            for (const i of indexes) {
                const v=visits[i];
                const leaf=box('visit-leaf');
                const req=node('visit-request',request(v),stamp(v.at),()=>choose(i));
                req.setAttribute('aria-pressed',String(i===active));
                req.dataset.index=String(i);
                const result=node('visit-result',outcome(v),[code(v),v.imported?'Из журнала':''].filter(Boolean).join(' · '));
                if (marked(v)) result.classList.add('danger');
                if (i===active) result.classList.add('linked');
                req.style.gridRow=result.style.gridRow=String(row++);
                edges.push([target,req,i===active?'linked':''],[req,result,marked(v)?'danger':i===active?'linked':'']);
                leaf.append(req,result);
                group.append(leaf);
            }
            diagram.append(group);
        }
        graphPager.replaceChildren();
        if (total>pageSize) {
            const count=Math.min(pageSize,visits.length-first);
            graphPager.append(pager(offset+first,count,pageSize,total,n=>{
                if (n>=offset && n<offset+visits.length) choose(n-offset);
                else load(Math.floor(n/limit)*limit,'graph',n%limit);
            }));
        }
        detail.replaceChildren();
        detail.classList.toggle('danger',marked(sample));
        detail.append(el('span',stamp(sample.at)+' · '+hostType(sample)+' · '+host(sample)),
            el('strong',request(sample)+' · '+code(sample)),el('span',explain(sample,bans).join(' · ')));
        const site=routedSite(sample);
        if (site) {
            const links=box('visit-links');
            links.append(button('Карточка сайта',()=>openSite(site)),button('Исправления',()=>openSite(site,true)));
            detail.append(links);
        }
        draw();
    }

    function choose(index,fromLog=false) {
        active=index;
        graph();
        for (const [i,row] of [...journal.children].entries()) row.setAttribute('aria-pressed',String(i===active));
        const selection=journal.children[active];
        journal.scrollTop=selection.offsetTop;
        const selected=diagram.querySelector('.visit-request[aria-pressed=true]');
        selected.focus({preventScroll:true});
        if (fromLog) detail.scrollIntoView({block:'center'});
        else selected.scrollIntoView({block:'nearest'});
    }

    function log() {
        const {visits,offset,limit,total}=data;
        const section=box('visit-log');
        const heading=box('audit-bar');
        heading.append(el('h3','Журнал запросов · '+total));
        if (total>limit) heading.append(pager(offset,visits.length,limit,total,n=>load(n,'journal')));
        const labels=box('visit-columns visit-labels');
        for (const text of ['Время','Домен','Запрос','HTTP','Результат']) labels.append(el('span',text));
        journal=box('visit-records');
        for (const [i,v] of visits.entries()) {
            const entry=button(undefined,()=>choose(i,true),'visit-columns visit-row');
            entry.setAttribute('aria-pressed',String(i===active));
            entry.append(el('time',stamp(v.at)),el('span',host(v),'visit-hostname'),el('code',request(v)),
                el('b',v.status || '—'),el('span',outcome(v)+(v.imported?' · Из журнала':''),marked(v)?'danger':''));
            if (!v.known) entry.querySelector('.visit-hostname').append(el('small','Вне маршрутов'));
            journal.append(entry);
        }
        section.append(heading,labels,journal);
        return section;
    }

    function hostSelector() {
        const selector=select('visit-host','Фильтр по домену',value=>{
            domain=value==='' ? null : data.domains[Number(value)];
            load(0,'visit-host');
        });
        selector.add(new Option('Все домены и Host',''));
        for (const known of [true,false]){
            const group=el('optgroup');
            group.label=known?'Наши домены':'Вне маршрутов';
            for (const [i,d] of data.domains.entries()) {
                if (!!d.known!==known) continue;
                group.append(new Option(host(d)+' · '+d.count,String(i),false,sameHost(d,domain)));
            }
            if (group.children.length) selector.append(group);
        }
        return selector;
    }

    function filters() {
        const tools=box('visit-tools');
        const type=select('visit-filter','Фильтр запросов',value=>{
            filter=value;
            load(0,'visit-filter');
        });
        const choices={all:'Все запросы',suspicious:'Подозрительные',trigger:'Вызвали автобан',blocked:'После блокировки'};
        for (const [value,name] of Object.entries(choices)) type.add(new Option(name,value));
        type.value=filter;
        tools.append(selectedSite ? el('strong',selectedSite,'visit-site') : hostSelector(),type);
        const hasTrigger=data.domains.some(d=>d.triggers>0 && (!selectedSite || sameHost(d,domain)));
        const localHost=domain && !selectedSite;
        if (hasTrigger && (filter!=='trigger' || localHost)) {
            tools.append(button('Причина автобана',()=>{
                if (!selectedSite) domain=null;
                filter='trigger';
                load(0,'graph');
            },'visit-trigger'));
        }
        if (filter!=='all' || localHost) tools.append(button('Сбросить',()=>{
            if (!selectedSite) domain=null;
            filter='all';
            load(0,'visit-host');
        }));
        return tools;
    }

    function targetLinks() {
        const bar=box('visit-targets');
        const sites=data.domains.filter(d=>d.known);
        if (!sites.length) return bar;
        bar.append(el('span','Наши сайты · '+sites.length));
        for (const site of sites) {
            const b=button(site.domain+' · '+site.count,()=>{
                domain=sameHost(site,domain) ? null : site;
                filter='all';
                load(0,'visit-host');
            },'visit-target');
            b.setAttribute('aria-pressed',String(sameHost(site,domain)));
            bar.append(b);
        }
        return bar;
    }

    function banSummary() {
        const {bans}=data;
        const summary=box('visit-bans');
        const latest=bans.find(e=>e.kind==='auto' || e.kind==='manual');
        if (latest) {
            const manual=latest.kind==='manual';
            const why=manual ? 'Решение администратора' : reason[latest.reason] || 'Причина не сохранена';
            summary.append(el('strong',types[latest.kind]+' IP · '+stamp(latest.at)),el('span',why));
            if (latest.until) summary.append(el('span','Плановый срок до '+stamp(latest.until)));
        }
        const history=button('Все события IP',()=>document.getElementById('geo-focus').scrollIntoView({block:'start'}));
        summary.append(history);
        return summary;
    }

    const signalNames = {
        'wp-login':'Вход WordPress', 'wp-admin':'Панель WordPress',
        'wp-plugins':'Файлы плагинов WordPress', 'wp-xmlrpc':'XML-RPC',
        env:'Файлы окружения',git:'Репозиторий Git','db-admin':'Панели баз данных',
        system:'Системные файлы','other-probe':'Другие отметки Router'
    };
    function signalIndex(signal, page) {
        const index=signal.firstIndex-page.offset;
        return page.visits[index]?.at===signal.last ? index : -1;
    }
    function showSignal(signal) {
        const index=signalIndex(signal,data);
        if (index>=0) choose(index,true);
        else load(Math.floor(signal.firstIndex/data.limit)*data.limit,'signal',0,signal.kind);
    }
    function signalPanel(signals) {
        const panel=box('visit-signals');
        const total=signals.reduce((count,r)=>count+r.count,0);
        const title=box('audit-bar');
        title.append(el('h3','Группы путей · '+signals.length),el('span','Запросов во всех группах · '+total,'audit-muted'));
        panel.append(title);
        for (const signal of signals) {
            const row=button(undefined,()=>showSignal(signal),'visit-signal');
            const label=el('span');
            label.append(el('strong',signalNames[signal.kind] || 'Прочие запросы'),
                el('small','Последний · '+stamp(signal.last)));
            const decisions=el('span',undefined,'signal-stats');
            for (const [field,text] of [['suspicious','Отмечено'],['blocked','После бана'],['triggers','Вызвали бан'],
                ['clientErrors','4xx'],['serverErrors','5xx']]) {
                if (signal[field]) decisions.append(el('span',text+' · '+signal[field],field==='triggers'?'danger':''));
            }
            row.append(label,decisions,el('b',signal.count+' →'));
            row.title='Открыть последнее обращение в этой группе';
            panel.append(row);
        }
        panel.append(el('p','Только наши маршруты. Запрошенный путь не подтверждает наличие WordPress или плагина. Коды ответов и решения Router могут относиться к одному запросу.','audit-muted'));
        return panel;
    }

    function render() {
        const {domains,visits,missed,bans}=data;
        const body=box('visit-body');
        if (missed) body.append(el('p','Пропущено запросов при записи · '+missed,'audit-alert'));
        if (domains.length || domain || filter!=='all') body.append(filters());
        if (!selectedSite && domains.some(d=>d.known)) body.append(targetLinks());
        if (bans.length) body.append(banSummary());
        if (data.signals?.length) body.append(signalPanel(data.signals));
        if (!visits.length) {
            const message=domain || filter!=='all' ? 'Под условия отбора не попало ни одного запроса.' :
                'Входящих запросов за выбранный период в журнале нет.';
            body.append(el('p',message,'visit-empty'));
        } else {
            diagram=box('visit-graph');
            graphPager=box('visit-window');
            detail=box('visit-selection');
            detail.setAttribute('role','status');
            body.append(diagram,graphPager,detail,log());
        }
        root.replaceChildren(header(),body);
        if (visits.length) {
            graph();
            resize.observe(diagram);
        }
    }

    function header() {
        const bar=box('audit-bar visit-header');
        const back=button('К списку IP',()=>{
            const list=document.getElementById('geo-ips');
            list.querySelector('[aria-pressed=true]')?.focus({preventScroll:true});
            list.scrollIntoView({block:'start'});
        });
        bar.append(el('h3','Входящие запросы · '+ip),back);
        return bar;
    }

    async function load(offset=0, focus='',index=0,kind='') {
        controller?.abort();
        const own=new AbortController();
        controller=own;
        const timer=setTimeout(()=>own.abort(),15000);
        root.setAttribute('aria-busy','true');
        try {
            const response=await fetch(query(ip,days,offset,filter,domain),{
                cache:'no-store',redirect:'error',headers:{Accept:'application/json'},signal:own.signal
            });
            if (!response.ok) throw new Error(response.status===401 ? 'Войдите в панель снова.' : 'Журнал запросов недоступен.');
            const fresh=await response.json();
            if (controller!==own) return;
            if (fresh.ip!==ip) throw new Error('Обновите историю запросов.');
            data=fresh;
            data.bans??=[];
            data.domains??=[];
            data.visits??=[];
            if (offset>0 && !data.visits.length) return load(0,focus,0,kind);
            if (kind) {
                const signal=data.signals?.find(s=>s.kind===kind);
                index=signal ? signalIndex(signal,data) : -1;
                if (index===-1) {
                    RouterUI.announce('Журнал изменился. Выберите группу ещё раз.');
                    index=0;
                    focus='';
                }
            }
            active=Math.min(index,Math.max(0,data.visits.length-1));
            resize.disconnect();
            render();
            if (focus==='signal' && data.visits.length) choose(active,true);
            else if (focus==='graph' && data.visits.length) choose(active);
            else if (focus==='journal' && data.visits.length) {
                journal.children[0].focus({preventScroll:true});
                journal.parentElement.scrollIntoView({block:'start'});
            } else if (focus) document.getElementById(focus)?.focus({preventScroll:true});
        } catch (error) {
            if (controller!==own) return;
            resize.disconnect();
            const failure=box('visit-empty');
            failure.setAttribute('role','alert');
            failure.append(el('span',error.message==='Войдите в панель снова.' ? error.message :
                'Не удалось прочитать журнал запросов. '),button('Повторить',()=>load()));
            root.replaceChildren(header(),failure);
        } finally {
            clearTimeout(timer);
            if (controller===own) root.removeAttribute('aria-busy');
        }
    }

    async function show(next,period,force=false,site='') {
        if (next===ip && period===days && site===selectedSite && !force) return;
        controller?.abort();
        controller=null;
        resize.disconnect();
        if (ip!==next || period!==days || selectedSite!==site) {
            filter='all';
            selectedSite=site;
            domain=site ? {domain:site,known:true} : null;
        }
        ip=next;
        days=period;
        root.hidden=!ip;
        root.replaceChildren();
        if (!ip) {
            root.removeAttribute('aria-busy');
            return;
        }
        root.append(header(),el('p','Читаем журнал Router…','visit-empty'));
        await load();
    }
    globalThis.RouterVisits={show,openSite};
})();
