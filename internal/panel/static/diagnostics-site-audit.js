// IPs are navigation keys. A report stays on its chosen site even when
// several names resolve to that IP or share the same upstream.
(() => {
    'use strict';
    const sources = ['WPProbe','WP-CLI','Wapiti'];
    const types = {ingress:'Вход Router',zone:'DNS-зона',report:'История DNS'};
    const totals = rows => ({
        count:rows.length,
        issues:rows.filter(RouterInventory.actionable).length,
        urgent:rows.filter(r=>r.level==='critical'||r.level==='high').length
    });
    function summarize(site, files) {
        const reports = [];
        for (const source of sources) {
            const rows = site.checks.filter(row=>row.source===source);
            if (rows.length || files.some(f=>f.domain===site.name && f.source===source)) {
                reports.push({source,...totals(rows)});
            }
        }
        return reports;
    }

    function roles(site,ip) {
        const names = new Set();
        if (site.name===ip) names.add(site.routes.length ? 'Адрес маршрута' : 'Отчёт по IP');
        for (const a of site.addresses) if (a.ip===ip) names.add(types[a.kind]);
        for (const service of site.services) {
            if (RouterZone.normalizeHost(new URL(service).hostname)===ip) names.add('Внутренний сервис');
        }
        return [...names];
    }

    // One run is self-contained. Group repeated messages from its HTTP
    // responses without requiring a map, a route, or a file. The indexes
    // point into this run only. Never copy raw request or response fields.
    function reportSummary(job) {
        const report=job?.report;
        if (!report) return null;
        const web=report.web || [], ports=report.ports || [];
        const warnings=new Map(), notices=new Map();
        for (const [index,item] of web.entries()) {
            for (const finding of item.findings || []) {
                const groups=finding.level==='warning' ? warnings : finding.level==='info' ? notices : null;
                if (!groups || !finding.title) continue;
                if (!groups.has(finding.title)) groups.set(finding.title,{title:finding.title,indexes:[]});
                const group=groups.get(finding.title);
                if (group.indexes.at(-1)!==index) group.indexes.push(index);
            }
        }
        return {
            host:report.host || job.target, state:job.state,
            dns:report.addresses?.length || 0, tested:report.testedAddresses?.length || 0,
            connections:ports.length, open:ports.filter(p=>p.state==='open').length,
            web:web.length, responses:web.filter(w=>w.status).length,
            errors:web.filter(w=>w.error || !w.status).length,
            warnings:[...warnings.values()], notices:[...notices.values()]
        };
    }

    // Only the additional proxy data requires a configured route.
    // A domain is an exact key. IP matches can have several distinct owners.
    function matchingSites(sites,target) {
        const name = RouterZone.normalizeHost(target);
        if (!name || name.includes('*')) return [];
        const ip = RouterAssets.normalize(name);
        return sites.filter(site => site.routes.length && !site.name.includes('*') &&
            (ip ? RouterAssets.normalize(site.name) === ip ||
                site.addresses.some(a => a.kind !== 'zone' && RouterAssets.normalize(a.ip) === ip) ||
                site.services.some(url => RouterAssets.normalize(new URL(url).hostname) === ip)
                : site.name === name));
    }

    function automatic(site) {
        const rows = site.checks.filter(row => ['Router','Сервис','HTML','TLS'].includes(row.source));
        const markup = rows.find(row=>row.id === 'markup.sample');
        const wordpress = rows.find(row=>row.id === 'markup.wp-generator');
        const issues = rows.filter(RouterInventory.actionable);
        const order = ['critical','high','medium','low'];
        issues.sort((a,b)=>order.indexOf(a.level)-order.indexOf(b.level));
        return {rows,issues,markup,wordpress};
    }

    const signalNames = {
        'wp-login':'Вход WordPress', 'wp-admin':'Панель WordPress',
        'wp-plugins':'Файлы плагинов WordPress', 'wp-xmlrpc':'XML-RPC',
        env:'Файлы окружения',git:'Репозиторий Git','db-admin':'Панели баз данных',
        system:'Системные файлы','other-probe':'Другие отметки Router'
    };

    function mount({node, button, showResults, selectSite, openSite, traffic, stamp, checkFacts}) {
        const networkPanel = document.getElementById('network-audit');
        const panel = document.getElementById('ip-review');
        let lastTarget='', networkSite='';

        function coverage(box,info) {
            const sample=info.markup;
            const coverage = sample?.level === 'info' ? 'Router проверил формы, скрипты, стили и метатег generator в начале HTML сервиса (до 4 КБ)' :
                sample ? 'Не удалось прочитать разметку в начале HTML' : 'Нет свежего HTML главной страницы для проверки разметки';
            box.append(node('p',coverage+(sample?.at ? ' · '+stamp(sample.at) : ''),'audit-muted sample-coverage'));
            if (info.wordpress) {
                const note=node('details',undefined,'auto-note');
                note.append(node('summary','В разметке опубликована версия WordPress'),checkFacts(info.wordpress));
                box.append(note);
            }
        }

        function activity(box,site) {
            const area=node('div',undefined,'site-activity');
            const data=site.activity;
            box.append(area);
            if (!data) {
                area.append(node('p','Сводка входящих запросов за 24 часа недоступна.','audit-muted'));
                return;
            }
            const head=node('div',undefined,'audit-bar');
            head.append(node('strong','Входящие за 24 часа'),node('small',site.activityAt ? 'На '+stamp(site.activityAt) : '','audit-muted'));
            area.append(head);
            const stats=node('div',undefined,'daily-counts');
            for (const [field,label] of [['count','Запросы'],['suspicious','Подозрительные'],['triggers','Вызвали бан'],
                ['blocked','После бана'],['clientErrors','4xx'],['serverErrors','5xx']]) {
                const item=node('span',label);
                item.prepend(node('b',data[field]));
                stats.append(item);
            }
            area.append(stats);
            if (!data.signals?.length) return;
            const signals=node('details',undefined,'auto-note signal-breakdown');
            const wp=data.signals.filter(s=>s.kind.startsWith('wp-')).reduce((n,s)=>n+s.count,0);
            signals.append(node('summary','Группы запросов · '+data.signals.length+(wp?' / К путям WordPress · '+wp:'')));
            for (const s of data.signals) {
                const row=node('div',undefined,'daily-group');
                row.append(node('strong',signalNames[s.kind]+' · '+s.count));
                const details=[['triggers','Вызвали бан'],['blocked','После бана'],['clientErrors','4xx'],['serverErrors','5xx']]
                    .filter(([key])=>s[key]).map(([key,label])=>label+' · '+s[key]);
                row.append(node('span',[...details,'Последний · '+stamp(s.last)].join(' / '),'audit-muted'));
                signals.append(row);
            }
            if (wp) signals.append(node('p','Запрошенный путь сам по себе не подтверждает установку WordPress или плагина.','audit-muted'));
            area.append(signals);
        }

        function network(target,sites,at,error) {
            const box=networkPanel;
            const expanded=new Set([...box.querySelectorAll('details[open]')].map(d=>d.dataset.key));
            box.replaceChildren();
            const matches=at && target ? matchingSites(sites,target) : [];
            box.hidden=!matches.length;
            if (box.hidden) { lastTarget=networkSite=''; return; }
            const head=node('div',undefined,'audit-bar');
            head.append(node('h3','Мониторинг маршрута'));
            if (at) head.append(node('small','Текущие данные · '+stamp(at),'audit-muted'));
            box.append(head);
            if (error) box.append(node('p','Не удалось обновить данные Router.','audit-muted'));
            if (lastTarget!==target) networkSite='';
            lastTarget=target;
            const site=matches.find(s=>s.name===networkSite) || matches[0];
            const restore=site.name===networkSite;
            networkSite=site.name;
            const title=node('div',undefined,'auto-site');
            if (matches.length>1) {
                const picker=node('select',undefined,'form-control');
                picker.setAttribute('aria-label','Маршруты на этом IP');
                for (const s of matches) picker.add(new Option(s.name,s.name,false,s===site));
                picker.onchange=()=>{
                    networkSite=picker.value;
                    box.querySelectorAll('details[open]').forEach(d=>d.open=false);
                    network(target,sites,at,error);
                    box.querySelector('select')?.focus({preventScroll:true});
                };
                title.append(picker,node('span','Сайтов на IP · '+matches.length,'audit-muted'));
            } else title.append(node('strong',site.name));
            const ip=RouterAssets.normalize(target);
            if (ip) title.append(node('span',roles(site,ip).filter(t=>t!==types.zone).join(' · '),'audit-muted'));
            title.append(button('На карту',()=>openSite(site.name)),button('Входящие запросы',()=>traffic(site.name)));
            box.append(title);
            const info=automatic(site);
            const counts=node('div',undefined,'auto-counts');
            const unknown=info.rows.filter(c=>c.level==='unknown').length;
            counts.append(node('strong','Замечаний · '+info.issues.length));
            if (unknown) counts.append(node('span','Мало данных · '+unknown,'audit-muted'));
            if (site.checks.length) counts.append(button('Все результаты сайта · '+site.checks.length+' →',()=>showResults(site.name)));
            box.append(counts);
            for (const finding of info.issues.slice(0,3)) {
                const detail=node('details',undefined,'auto-note');
                const summary=node('summary',finding.title);
                summary.append(node('small',finding.source,'audit-muted'));
                detail.append(summary,checkFacts(finding));
                if (finding.at || finding.scope) detail.append(node('p',
                    [finding.scope,finding.at && stamp(finding.at)].filter(Boolean).join(' · '),'audit-muted'));
                detail.dataset.key=JSON.stringify([site.name,finding.source,finding.scope,finding.id]);
                box.append(detail);
            }
            coverage(box,info);
            activity(box,site);
            for (const d of box.querySelectorAll('details')) {
                if (!d.dataset.key) d.dataset.key=d.classList.contains('signal-breakdown')?'requests':'wordpress';
                if (restore && expanded.has(d.dataset.key)) d.open=true;
            }
        }

        function review(ip, sites, selected, archive, files) {
            panel.replaceChildren();
            panel.hidden = !ip;
            if (!ip) return;
            const head = node('div',undefined,'audit-bar');
            const intro = node('div');
            intro.append(node('h3','Веб-аудит · ' + ip));
            head.append(intro);
            if (!archive) {
                const history = node('a','Входящие с этого IP →','audit-link');
                history.href='#history?ip='+encodeURIComponent(ip);
                head.append(history);
            }
            panel.append(head);
            if (!sites.length) {
                intro.append(node('p',archive ? 'В этой выборке снимка нет сайтов по адресу.' :
                    'В выборке нет сайтов с подтверждённой связью с этим IP.','audit-muted'));
                return;
            }
            const summary = totals(sites.flatMap(s=>s.checks));
            const covered = sites.filter(s=>s.routes.length).length;
            const stats = node('div',undefined,'ip-audit-stats');
            for (const [label,n] of [['Сайтов',sites.length],['С маршрутом',covered],['Замечаний',summary.issues],
                ['Высокий и критический приоритет',summary.urgent]]) {
                const item = node('span',label);
                item.prepend(node('strong',n));
                stats.append(item);
            }
            panel.append(stats);
            const choices = node('div',undefined,'ip-audit-sites');
            const picker = node('select',undefined,'form-control');
            picker.setAttribute('aria-label','Выбранный сайт на IP');
            const options = document.createDocumentFragment();
            for (const site of sites) options.append(new Option(site.name,site.name,false,site.name===selected));
            picker.replaceChildren(options);
            picker.onchange=()=>selectSite(picker.value);
            choices.append(picker);
            const site=sites.find(s=>s.name===selected);
            if (site) {
                choices.append(node('span',roles(site,ip).join(' · '),'audit-muted'));
                if (site.checks.length) choices.append(button('Все результаты · '+site.checks.length,()=>showResults(site.name)));
                for (const r of summarize(site,files)) {
                    if (r.count) choices.append(button(r.source+' · '+r.count,()=>showResults(site.name,r.source),'ip-audit-chip'));
                }

                if (!archive && site.routes.length) {
                    choices.append(button('Автопроверка сайта ↓',()=>{
                        const section=document.querySelector('#map-detail .site-audit');
                        section?.focus({preventScroll:true});
                        section?.scrollIntoView({block:'center'});
                    }),
                        button('Входящие запросы',()=>traffic(site.name)));
                }
            }
            panel.append(choices);
            if (sites.length>1) panel.append(node('p','Счётчики относятся ко всей выборке. Подробности ниже показаны для выбранного сайта.','audit-muted'));
        }

        function siteReports(box,site,archive,files) {
            const reports = summarize(site,files);
            if (!reports.length && (archive || !site.routes.length)) return;
            const section = node('div',undefined,'site-audit');
            if (!archive && site.routes.length) {
                section.tabIndex=-1;
                section.append(node('strong','Автопроверка Router'));
                coverage(section,automatic(site));
                activity(section,site);
            }
            if (reports.length) section.append(node('strong','Дополнительные отчёты'));
            for (const r of reports) {
                const row = node('div',undefined,'audit-bar');
                if (r.count) {
                    row.append(button(r.source+' · '+r.count,()=>showResults(site.name,r.source),'ip-audit-chip'));
                    row.append(node('span','Замечаний '+r.issues,'audit-muted'));
                } else row.append(node('span',r.source+' · нет записей в файле','audit-muted'));
                section.append(row);
            }
            box.append(section);
        }
        return {review,siteReports,network};
    }
    globalThis.RouterSiteAudit=Object.freeze({mount,summarize,roles,matchingSites,automatic,signalNames,reportSummary});
})();
