// The only source of software versions is the operator's host inventory.
(() => {
    'use strict';
    const normalize = raw => {
        const ip = RouterZone.normalizeHost(raw);
        const mapped = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(ip);
        if (mapped) return mapped.slice(1).flatMap(x => [parseInt(x,16)>>8,parseInt(x,16)&255]).join('.');
        return ip.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip : '';
    };
    const time = new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'short'});
    const stamp = at => time.format(new Date(at));
    const describe = info => {
        if (!info) return '';
        if (info.kind === 'local') return 'Локальная сеть';
        if (info.kind === 'reserved') return 'Служебный диапазон';
        return [info.country || info.countryCode || 'Страна неизвестна',info.org || 'Оператор неизвестен',
            info.asn ? 'AS'+info.asn : ''].filter(Boolean).join(' · ');
    };
    const warning = info => {
        const m = info?.match;
        const listed=(info?.lists || []).map(hit=>hit.name+(hit.network?' · '+hit.network:'')).join(', ');
        if (!m) return listed ? 'Списки угроз · '+listed : '';
        return [listed?'Списки угроз · '+listed:'',m.hits > 0 ? 'Подозрительных запросов от этого IP — '+m.hits : '',
            m.hits > 0 && m.lastSeen && Number.isFinite(Date.parse(m.lastSeen)) ? 'Последний '+stamp(m.lastSeen) : '',
            m.banned ? (m.autoBanned ? 'Автоблокировка' : 'Заблокирован вручную') : ''].filter(Boolean).join(' · ');
    };
    const fresh = h => Date.now()-Date.parse(h.at) <= 1800000 && Date.parse(h.at)-Date.now() <= 60000;
    let active = null, files = [], book = {}, extra = {}, zones = [], revision = 0;
    const hosts = () => active ? [active,...files] : files;
    const info = raw => {
        const ip = normalize(raw);
        return book[ip] || extra[ip];
    };
    function parse(host,source) {
        const check = valid => { if (!valid) throw new Error('Проверьте формат отчёта Linux и время сбора.'); };
        const text = (value,max=256) => typeof value === 'string' && value.length <= max && !/[\p{C}]/u.test(value);
        check(host?.version===1 && typeof host.at==='string' && Number.isFinite(Date.parse(host.at)) && Date.parse(host.at) <= Date.now()+60000);
        check(text(host.os) && text(host.kernel,128) && Array.isArray(host.packages) && host.packages.length<=256 &&
            Array.isArray(host.addresses) && host.addresses.length<=512 && Array.isArray(host.listeners) && host.listeners.length<=4096);
        const packages = new Map(), bindings = new Map(), addresses = new Set(host.addresses.map(normalize));
        check(!addresses.has('') && !addresses.has('0.0.0.0') && !addresses.has('::'));
        for (const p of host.packages) {
            check(text(p?.name) && p.name && text(p.product) && p.product && text(p.installed) && p.installed &&
                text(p.candidate) && text(p.difference,1024) && !packages.has(p.name) &&
                ['current','update','unknown'].includes(p.status));
            if (p.status==='current') check(p.installed===p.candidate);
            if (p.status==='update') check(p.candidate && p.installed!==p.candidate);
            packages.set(p.name,{...p,source,listeners:[]});
        }
        for (const l of host.listeners) {
            const ip = normalize(l?.ip);
            check(ip && ip!=='0.0.0.0' && ip!=='::' && packages.has(l.package) && Number.isInteger(l.port) && l.port>0 && l.port<=65535);
            const key = ip+'|'+l.port, p = packages.get(l.package);
            addresses.add(ip);
            p.listeners.push({ip,port:l.port});
            if (l.replaced===true) p.replaced=true;
            if (!bindings.has(key)) bindings.set(key,p);
            else if (bindings.get(key)!==p) bindings.set(key,null);
        }
        return {source,at:host.at,os:host.os,kernel:host.kernel,addresses,bindings,packages:[...packages.values()],packagesUnavailable:host.packagesUnavailable===true};
    }
    function owner(raw) {
        const ip = normalize(raw);
        const available = hosts().filter(h => fresh(h) && h.addresses.has(ip));
        return available.length===1 ? available[0] : null;
    }
    function software(raw,port) {
        return owner(raw)?.bindings.get(normalize(raw)+'|'+port) || null;
    }
    const os = ip => owner(ip)?.os || '';
    function setHost(host,addresses) {
        if (addresses) book=addresses;
        try { active=host ? parse(host,'Router') : null; } catch { active=null; }
        if (typeof document !== 'undefined') render();
    }
    function setFileIPs(ips) {
        if (JSON.stringify(zones)!==JSON.stringify(ips)) {
            zones=ips;
            resetComparison();
        }
    }
    globalThis.RouterAssets = {describe,warning,parse,normalize,software,os,info,setHost,setFileIPs,
        addresses:() => [...new Set(hosts().flatMap(h=>[...h.addresses]))]};
    if (typeof document==='undefined') return;

    const $ = id => document.getElementById(id);
    const node = (tag, text, cls) => {
        const el = document.createElement(tag);
        if (cls) el.className=cls;
        if (text) el.textContent=text;
        return el;
    };
    function announce() { window.dispatchEvent(new Event('router-inventory-changed')); }
    function resetComparison() {
        revision++;
        extra={};
        $('ip-compare-text').textContent='Для сверки адресов из файлов на ваш Router будут переданы только IP. Внешних запросов нет.';
        $('ip-compare').hidden=!files.length && !zones.length;
    }
    function render() {
        const list=$('host-list'), query=$('host-query').value.toLowerCase().trim(), filter=$('host-filter').value;
        list.replaceChildren();
        const all=hosts();
        let total=0,updates=0;
        if (!active) list.append(node('p','Нет свежих данных сервера. Дождитесь самопроверки или запустите её на вкладке «Карта».','audit-muted host-empty'));
        for (const h of all) {
            const group=node('section',null,'host-server');
            const head=node('div',null,'audit-bar');
            const title=node('div');
            title.append(node('h3',h.os || 'ОС неизвестна'),node('p',[h.source,h.kernel && 'Ядро '+h.kernel,stamp(h.at)].filter(Boolean).join(' · '),'asset-meta'));
            head.append(title);
            if (h!==active) {
                const remove=node('button','Убрать отчёт','audit-link');
                remove.type='button';
                remove.onclick=()=>{files=files.filter(f=>f!==h);resetComparison();render();announce();};
                head.append(remove);
            }
            group.append(head);
            if (h.packagesUnavailable) group.append(node('p','Локальная база пакетов dpkg недоступна.','audit-muted'));
            if (!fresh(h)) group.append(node('p','Архивный отчёт. Для сопоставления с портами нужен свежий снимок.','asset-update'));
            const shown = new Set();
            for (const ip of h.addresses) {
                const display=info(ip), note=warning(display);
                if (shown.size>=16 && !note) continue;
                shown.add(ip);
                const row=node('div',null,'host-ip');
                row.append(node('strong',ip),node('span',describe(display),'asset-meta'));
                if (note) row.append(node('strong',note,'ip-warning'));
                group.append(row);
            }
            if (h.addresses.size>shown.size) group.append(node('p','Ещё адресов — '+(h.addresses.size-shown.size),'asset-meta'));
            const ps=h.packages.slice().sort((a,b)=>Number(b.status==='update')-Number(a.status==='update') || a.product.localeCompare(b.product));
            let count=0;
            for (const p of ps) {
                total++;
                if (p.status==='update') updates++;
                if (filter==='bound' ? !p.listeners.length : filter!=='all' && p.status!==filter) continue;
                const keys=[p.product,p.name,p.installed,p.candidate,h.os,h.source,...p.listeners.flatMap(l=>[l.ip,l.port])];
                if (query && !keys.join(' ').toLowerCase().includes(query)) continue;
                count++;
                const row=node('div',null,'host-package');
                const product=node('div'), installed=node('div'), result=node('div');
                product.append(node('strong',p.product),node('div',p.name,'asset-meta'));
                if (p.replaced) installed.append(node('div','Файл работающего процесса заменён. Версия процесса неизвестна.','asset-update'));
                const ports=[...new Set(p.listeners.map(l=>l.port))].sort((a,b)=>a-b);
                installed.append(node('strong',p.installed),node('div',ports.length ? 'TCP '+ports.join(', ') : 'Нет привязки к порту','asset-meta'));
                const label=p.status==='update' ? 'Доступно обновление' : p.status==='current' ? 'Совпадает с APT' : 'Без сравнения';
                result.append(node('strong',label,'asset-'+p.status),node('div',p.difference,'asset-meta'));
                if (p.listeners.length) {
                    const d=node('details');
                    d.append(node('summary','Адреса и порты · '+p.listeners.length));
                    for (const l of p.listeners) d.append(node('div',(l.ip.includes(':') ? '['+l.ip+']' : l.ip)+':'+l.port,'asset-meta'));
                    installed.append(d);
                }
                row.append(product,installed,result);
                group.append(row);
            }
            if (!count) group.append(node('p','Подходящих пакетов нет.','audit-muted host-empty'));
            list.append(group);
        }
        $('host-status').textContent='Серверов '+all.length+' · Пакетов '+total+' · Доступно обновлений '+updates;
    }
    $('host-query').oninput=$('host-filter').onchange=render;
    $('host-add').onclick=()=>$('host-file').click();
    $('host-file').onchange=async e=>{
        const incoming=[...e.target.files];
        e.target.value='';
        if (!incoming.length) return;
        try {
            if (incoming.length>10 || incoming.some(f=>f.size>1048576)) throw new Error('Можно загрузить до 10 файлов по 1 МБ.');
            const next=new Map(files.map(f=>[f.source,f]));
            for (const file of incoming) {
                const source='Файл '+file.name;
                next.set(source,parse(JSON.parse(await file.text()),source));
            }
            if (next.size>10) throw new Error('Сначала уберите один из десяти отчётов.');
            files=[...next.values()];
            resetComparison();
            render();
            announce();
        } catch(error) { RouterUI.announce(error instanceof SyntaxError ? 'В файле нет корректного JSON.' : error.message,true); }
    };
    $('ip-compare-run').onclick=async () => {
        const ips=[...new Set([...zones,...files.flatMap(h=>[...h.addresses])].map(normalize).filter(Boolean))];
        if (!ips.length) return;
        const id=revision;
        const status=$('ip-compare-text'),btn=$('ip-compare-run');
        btn.disabled=true;
        const updated=Object.create(null);
        try {
            if (ips.length>5000) throw new Error('Разделите файлы на группы до 5 000 адресов.');
            for (let i=0;i<ips.length;i+=500) {
                status.textContent='Сверка с базами Router · '+i+' из '+ips.length;
                const res=await fetch('/diagnostics/addresses',{method:'POST',cache:'no-store',redirect:'error',
                    headers:{'Content-Type':'application/json',Accept:'application/json','X-Router-Request':'1'},
                    signal:AbortSignal.timeout(8000),body:JSON.stringify(ips.slice(i,i+500))});
                if (!res.ok) throw new Error('Сверка недоступна. HTTP '+res.status);
                const data=await res.json();
                if (revision!==id) return;
                Object.assign(updated,data);
            }
            extra=updated;
            status.textContent='Сверено IP '+ips.length+' · В журнале Router '+Object.values(updated).filter(v=>v.match).length+' · '+stamp(new Date());
            render();
            announce();
        } catch (e) {
            if (id===revision) status.textContent=e.message;
        } finally {btn.disabled=false;}
    };
    window.addEventListener('router-audit-mode',()=>{
        $('ip-compare').hidden=(!$('archive-bar').hidden || (!files.length && !zones.length));
        if (!$('audit-hosts').hidden) render();
    });
})();
