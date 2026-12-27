// Only the Router host's own inventory supplies software versions.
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
    let active = null, book = {}, extra = {}, zones = [], revision = 0;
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
        return active && fresh(active) && active.addresses.has(ip) ? active : null;
    }
    function software(raw,port) {
        return owner(raw)?.bindings.get(normalize(raw)+'|'+port) || null;
    }
    const os = ip => owner(ip)?.os || '';
    function setHost(host,addresses) {
        if (addresses) book=addresses;
        try { active=host ? parse(host,'Router') : null; } catch { active=null; }
    }
    function setFileIPs(ips) {
        if (JSON.stringify(zones)!==JSON.stringify(ips)) {
            zones=ips;
            revision++;
            extra={};
            if (typeof document!=='undefined') {
                $('ip-compare-text').textContent='Для сверки адресов из файлов на ваш Router будут переданы только IP. Внешних запросов нет.';
                syncComparison();
            }
        }
    }
    globalThis.RouterAssets = {describe,warning,parse,normalize,software,os,info,setHost,setFileIPs,
        addresses:() => active ? [...active.addresses] : []};
    if (typeof document==='undefined') return;

    const $ = id => document.getElementById(id);
    function syncComparison() {
        $('ip-compare').hidden=!$('archive-bar').hidden || !zones.length;
    }
    $('ip-compare-run').onclick=async () => {
        const ips=[...new Set(zones.map(normalize).filter(Boolean))];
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
            window.dispatchEvent(new Event('router-inventory-changed'));
        } catch (e) {
            if (id===revision) status.textContent=e.message;
        } finally {btn.disabled=false;}
    };
    window.addEventListener('router-audit-mode',syncComparison);
})();
