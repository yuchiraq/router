(() => {
    'use strict';
    const $ = id => document.getElementById(id);
    const inventory = RouterInventory;
    const assets = RouterAssets;
    const serviceIP = value => {
        try { return assets.normalize(new URL(value).hostname); } catch { return ''; }
    };
    const ipInfo = ip => archive ? null : assets.info(ip);
    const flagged = ip => !!ipInfo(ip)?.match;
    function captionFor(ip) {
        if (archive) return '';
        const info=ipInfo(ip);
        const hit=info?.match;
        const short=hit?.hits ? 'Подозрительных запросов ' + hit.hits : hit?.banned ? 'Заблокирован' : '';
        return [assets.describe(info),assets.os(ip),short].filter(Boolean).join(' · ');
    }
    function ipFacts(dl,ip,reported=false) {
        if (archive || !ip) return;
        const info=ipInfo(ip), note=assets.warning(info), os=assets.os(ip);
        if (info) dl.append(node('dt','Сеть'),node('dd',assets.describe(info)));
        if (os) dl.append(node('dt','ОС сервера'),node('dd',os));
        if (note) dl.append(node('dt','Журнал Router'),node('dd',note,'ip-warning'));
        if (!info?.match && !reported && !info?.lists?.length) return;
        const link=node('a','Запросы и история IP','audit-link');
        link.href='#history?ip='+encodeURIComponent(ip);
        const row=node('dd');
        row.append(link);
        dl.append(node('dt','События'),row);
    }
    const time = new Intl.DateTimeFormat('ru-RU', {dateStyle:'short', timeStyle:'short'});
    const stamp = at => time.format(new Date(at));
    const states = {online:'Отвечает', down:'Сбой сервиса', paused:'Обслуживание', pending:'Ждём подтверждения'};
    const sources = {zone:'Зона DNS', report:'История DNS', ingress:'Вход Router'};
    const levels = {critical:'Критический', high:'Высокий', medium:'Средний', low:'Низкий', unknown:'Мало данных', info:'Сведения', ok:'В порядке'};
    const tabs = [...$('audit-modes').querySelectorAll('button')];
    const map = $('map-graph');
    const compact = matchMedia('(max-width:800px)');
    const pageSize = () => compact.matches ? 4 : 8;
    let list = false, mapPage = 0, fixPage = 0, selected = '', fixDomain = '';
    let live, baseline, archive, records = [], references = [], origins = [], reports = [], model = inventory.build({});
    const view = () => archive || model;
    let renderedAt, current = 'map', pending = false;
    let treeOpen = location.hash==='#domains', exactSite='', returnToTree=null, branchFixes=false;
    const resetFilters=()=>{
        exactSite='';
        $('map-search').value='';
        $('map-filter').value='all';
        mapPage=0;
    };
    const domainTree=RouterDomains.mount({node,button,showFixes,captionFor,flagged,resetFilters,redraw:renderMap,
        openGraph:(value,name)=>{
            returnToTree={query:$('map-search').value, filter:$('map-filter').value};
            treeOpen=false;
            list=compact.matches;
            resetFilters();
            $('map-search').value=value || name;
            if (!value) exactSite=name;
            selected=name;
            const found=inventory.search(view().sites,value).findIndex(s=>s.name===name);
            mapPage=value ? Math.max(0,Math.floor(found/pageSize())) : 0;
            renderMap();
            $('map-links').scrollIntoView({block:'nearest'});
        }
    });
    function node(tag, text, cls) {
        const el = document.createElement(tag);
        if (text !== undefined) el.textContent = text;
        if (cls) el.className = cls;
        return el;
    }
    function button(label, action, cls = 'audit-link') {
        const el = node('button', label, cls);
        el.type = 'button';
        el.onclick = action;
        return el;
    }
    function icon(name) {
        const el = node('span', undefined, 'icon');
        el.style.setProperty('--icon', 'url(/static/icons/' + name + '.svg)');
        el.setAttribute('aria-hidden', 'true');
        return el;
    }
    function mode(next) {
        if (resultsDialog.open) resultsDialog.close();
        current = next;
        if (next==='data' && !archive) offerAddress();
        for (const tab of tabs) {
            const active = tab.id === 'tab-' + next;
            tab.tabIndex = active ? 0 : -1;
            tab.setAttribute('aria-selected', String(active));
            $(tab.getAttribute('aria-controls')).hidden = !active;
        }
        $('audit-refresh').parentElement.hidden = !!archive || next==='history';
        $('audit-time').hidden = !!archive || next==='history';
        $('review-console').hidden = !!archive || next!=='map';
        window.dispatchEvent(new Event('router-tabs-change'));
        window.dispatchEvent(new Event('router-audit-mode'));
        if (next==='map') renderNetwork();
    }
    tabs.forEach(tab => {
        tab.onclick = () => mode(tab.id.slice(4));
        tab.onkeydown = event => {
            const visible = tabs.filter(t => !t.hidden);
            const i = visible.indexOf(tab);
            const next = {ArrowRight:i+1, ArrowLeft:i-1, Home:0, End:visible.length-1}[event.key];
            if (next === undefined) return;
            event.preventDefault();
            const t = visible[(next + visible.length) % visible.length];
            t.click();
            t.focus();
        };
    });
    function jump(tab) {
        mode(tab);
        $('tab-' + tab).focus();
        $('audit-modes').scrollIntoView({block:'start'});
    }
    function paginate(el, page, size, total, go) {
        const first = page * size;
        const prev = button('Назад', () => go(page - 1));
        const next = button('Далее', () => go(page + 1));
        prev.disabled = page === 0;
        next.disabled = first + size >= total;
        el.hidden = !total;
        el.replaceChildren(node('span', (first + 1) + '–' + Math.min(total, first + size) + ' из ' + total));
        if (total > size) el.append(prev, next);
    }

    const graph = RouterGraph.mount({node, button, icon, captionFor, flagged, serviceIP,
        select:selectSite, filter:searchFor, sources, states, issuesFor, openIssue});
    function selectSite(site) {
        selected = site.name;
        renderMap();
        const focus = map.querySelector('[aria-pressed=true]');
        if (focus) focus.focus({preventScroll:true});
        if (matchMedia('(max-width:950px)').matches) {
            $('map-detail').focus({preventScroll:true});
            $('map-detail').scrollIntoView({block:'start'});
        }
    }
    function searchFor(value, keepSite=false) {
        exactSite='';
        $('map-search').value = value;
        $('map-filter').value = 'all';
        mapPage = 0;
        renderMap(keepSite);
        $('map-search').focus();
    }
    function showResults(domain,source='') {
        showFixes(domain);
        $('fix-filter').value = 'all';
        $('fix-source').value = source;
        renderFixes();
    }
    // Optional file associations are confined to the Data tab.
    function offerAddress() {
        const scope=$('report-scope');
        const ip=assets.normalize($('map-search').value);
        const previous=scope.querySelector('[data-address]');
        if (previous?.value===ip) return;
        previous?.remove();
        if (ip && !model.sites.some(s=>s.name===ip)) {
            const option = new Option('Только IP · '+ip,ip);
            option.dataset.address='1';
            scope.append(option);
        }
    }
    const webAudit = RouterSiteAudit.mount({node,button,showResults,openSite,traffic,stamp,checkFacts,selectSite(name) {
        selected=name;
        renderMap(true);
        $('ip-review').querySelector('select')?.focus({preventScroll:true});
    }});
    function openIP(value) {
        if (archive || !assets.normalize(value)) return;
        window.dispatchEvent(new Event('router-network-collapse'));
        treeOpen=false;
        jump('map');
        selected=RouterZone.normalizeHost(value);
        searchFor(value,true);
        $('ip-review').focus({preventScroll:true});
        $('ip-review').scrollIntoView({block:'start'});
    }
    window.addEventListener('router-ip-review',({detail})=>openIP(detail?.ip));
    let networkKey='', networkTarget='', refreshAfterJob=false, updateFailed=false;
    function renderNetwork() {
        if (current==='map' && !archive && !$('check-output').hidden) {
            webAudit.network(networkTarget,model.sites,live?.at,updateFailed);
        }
    }
    window.addEventListener('router-network-result',({detail})=>{
        if (archive || current!=='map' || networkKey===detail.key) return;
        networkKey=detail.key;
        networkTarget=detail.target;
        renderNetwork();
        if (!networkTarget || !detail.complete) return;
        // A report may finish while the previous map request is still in flight.
        if (pending) refreshAfterJob=true;
        else refresh();
    });
    window.addEventListener('router-network-view',renderNetwork);
    compact.onchange = () => renderMap(true);
    function renderMap(keepSite = false) {
        const text = $('map-search').value, filter = $('map-filter').value;
        const sites = inventory.search(view().sites, text, filter).filter(s => (!exactSite || s.name===exactSite) &&
            (filter!=='flagged' || [...s.ips,s.name,...s.services.map(serviceIP)].some(flagged)));
        $('map-reset').hidden = !text && filter === 'all';
        $('map-links').setAttribute('aria-pressed',String(!treeOpen && !list));
        $('map-domains').setAttribute('aria-pressed',String(treeOpen));
        $('map-format').setAttribute('aria-pressed',String(!treeOpen && list));
        $('domain-panel').hidden=$('domains-head').hidden=!treeOpen;
        $('map-workspace').hidden=$('audit-map').querySelector('.audit-caption').hidden=treeOpen;
        $('domain-back').hidden=treeOpen || !returnToTree;
        if (treeOpen) {
            webAudit.review('');
            graph.draw([]);
            domainTree.render(view().sites,sites,text,filter);
            return;
        }
        const size = pageSize();
        if (keepSite && selected) mapPage = Math.floor(sites.findIndex(s=>s.name === selected) / size);
        mapPage = Math.max(0, Math.min(mapPage, Math.ceil(sites.length / size) - 1));
        const shown = sites.slice(mapPage * size, (mapPage + 1) * size);
        const site = shown.find(s => s.name === selected) || shown[0];
        selected = site?.name || '';

        webAudit.review(assets.normalize(text) && RouterZone.normalizeHost(text),sites,selected,!!archive,archive ? [] : reports);
        $('map-empty').hidden = !!site;
        $('map-viewport').hidden = !site;
        $('map-empty').textContent = view().sites.length ? 'В источниках нет совпадений. Проверьте запрос и фильтр.' :
            archive ? 'В этом снимке нет данных о доменах.' : 'Нет данных о доменах. Загрузите DNS-зону или настройте маршруты в Router.';
        paginate($('map-pager'), mapPage, size, sites.length, i => { mapPage = i; renderMap(); });
        map.replaceChildren();
        map.classList.toggle('map-list', list);
        $('map-detail').hidden = !site;
        $('map-workspace').classList.toggle('is-list',list);
        if (list) {
            graph.draw([]);
            for (const s of shown) {
                const row = button(undefined, () => selectSite(s), 'map-list-row');
                row.setAttribute('aria-pressed', String(selected === s.name));
                row.append(node('strong',s.name),node('span',s.ips.map(ip=>[ip,captionFor(ip)].filter(Boolean).join(' · ')).join(' / ') || 'Нет IP'),
                    node('span',s.services.map(s=>[s,captionFor(serviceIP(s))].filter(Boolean).join(' · ')).join(' / ') || 'Нет сервиса'),node('small','Замечаний ' + s.issues));
                map.append(row);
            }
        } else graph.draw(shown,selected);
        renderDetail(site);
    }
    function openSite(name) {
        window.dispatchEvent(new Event('router-network-collapse'));
        const site = view().sites.find(s => s.name === name);
        if (!site) {
            RouterUI.announce('Этот сайт отсутствует в текущей карте Router.',true);
            return;
        }
        // Keep the search, page and selection when returning from this site.
        if (selected !== name || treeOpen) {
            if (treeOpen) returnToTree = {query:$('map-search').value, filter:$('map-filter').value};
            treeOpen = false;
            resetFilters();
            selected = name;
            mapPage = Math.floor(view().sites.indexOf(site) / pageSize());
        }
        jump('map');
        renderMap();
        const dest = matchMedia('(max-width:950px)').matches ? $('map-detail') : $('map-workspace');
        dest.scrollIntoView({block:'start'});
        $('map-detail').focus({preventScroll:true});
    }
    function traffic(domain) {
        jump('history');
        window.dispatchEvent(new CustomEvent('router-site-traffic',{detail:{domain}}));
    }
    window.addEventListener('router-open-site',({detail}) => {
        if (archive || !detail?.domain) return;
        if (detail.fixes && view().sites.some(s => s.name === detail.domain)) showFixes(detail.domain);
        else openSite(detail.domain);
    });
    function issuesFor(site) {
        const priorities = ['critical','high','medium','low'];
        return site.checks.filter(inventory.actionable).sort((a,b) => priorities.indexOf(a.level) - priorities.indexOf(b.level));
    }
    function openIssue(index) {
        const issue = $('map-detail').querySelectorAll('.site-issue')[index];
        if (!issue) return;
        issue.open = true;
        issue.querySelector('summary').focus({preventScroll:true});
        issue.scrollIntoView({block:'nearest'});
    }
    function checkFacts(row) {
        const facts = node('dl',undefined,'map-facts');
        for (const [label, value] of [['Основание',row.evidence],['Что изменить',row.fix],['Как проверить',row.verify]]) {
            if (value) facts.append(node('dt',label),node('dd',value));
        }
        return facts;
    }
    function renderDetail(site) {
        const box = $('map-detail');
        box.replaceChildren();
        if (!site) return;
        const head = node('div',undefined,'site-heading');
        const status = site.routes.length ? states[site.routes[0].state] : 'Без маршрута';
        const tag = node('span',status,'site-state');
        tag.dataset.state = site.routes[0]?.state || '';
        head.append(node('span',archive ? 'Из снимка' : 'Выбранный сайт'),tag);
        box.append(head,node('h2',site.name));
        const actions = node('div',undefined,'site-actions');
        if (site.checks.length) actions.append(button('Результаты · ' + site.checks.length, () => showFixes(site.name), 'btn btn-secondary'));
        if (!archive && site.routes.length) actions.append(button('Входящие запросы',() => traffic(site.name),'btn site-traffic'));
        if (actions.childElementCount) box.append(actions);
        const issues = issuesFor(site);
        if (issues.length) {
            box.append(node('h3','Требуют действий · ' + issues.length));
            for (const row of issues.slice(0,3)) {
                const item = node('details',undefined,'site-issue');
                const title = node('summary',row.title);
                const level = node('small',levels[row.level] + ' · ' + row.source);
                level.dataset.level = row.level;
                title.append(level);
                item.append(title,checkFacts(row));
                if (row.at || row.scope) item.append(node('p',[row.scope,row.at && stamp(row.at)].filter(Boolean).join(' · '),'audit-muted'));
                box.append(item);
            }
            if (issues.length > 3) box.append(button('Все замечания · ' + issues.length, () => showFixes(site.name,false,true)));
        } else {
            const unknown = site.checks.filter(r => r.level === 'unknown').length;
            box.append(node('p',!site.checks.length ? 'Проверок пока нет' : unknown ?
                'Недостаточно данных по ' + unknown + ' из ' + site.checks.length + ' проверок' :
                'В доступных результатах нет замечаний','site-clear'));
        }
        webAudit.siteReports(box,site,!!archive,archive ? [] : reports);
        box.append(node('h3','Связи и источники'));
        const dl = node('dl',undefined,'map-facts');
        const fact = (key, value) => dl.append(node('dt',key),node('dd',value));
        const evidence=RouterDomains.sources(site);
        if (evidence.length) fact('Источники',evidence.join(' · '));
        if (site.aliases.length) fact('CNAME', [site.name,...site.aliases].join(' → '));
        if (assets.normalize(site.name)) ipFacts(dl,site.name);
        for (const a of site.addresses) {
            fact(sources[a.kind],[a.ip, a.at && stamp(a.at), a.checkedAt && 'HTML от ' + stamp(a.checkedAt)].filter(Boolean).join(' · '));
            ipFacts(dl,a.ip,a.kind==='report');
        }
        if (!site.addresses.length) fact('IP-адреса',assets.normalize(site.name) || 'Нет данных о привязке');
        for (const route of site.routes) {
            fact(route.panel ? 'Панель Router' : 'Маршрут',[route.service || 'Адрес не распознан', states[route.state],
                route.healthAt && stamp(route.healthAt)].filter(Boolean).join(' · '));
            const ip=serviceIP(route.service);
            ipFacts(dl,ip);
            if (ip && !archive) {
                const url=new URL(route.service);
                const p=assets.software(ip,Number(url.port || (url.protocol==='https:' ? 443 : 80)));
                if (p) fact('Программа',[p.product,p.installed,p.replaced ? 'Файл процесса заменён' : '',p.status==='update' ? p.difference : '',p.source].filter(Boolean).join(' · '));
            }
        }
        if (!site.routes.length) fact('Маршрут','Для этого имени в Router нет правила');
        if (site.routes.length && !site.addresses.some(a => a.checkedAt)) fact('HTML через прокси','Нет подходящего ответа за последние сутки');
        box.append(dl);
        box.append(button(list ? '↑ К списку' : '↑ К графу',() => {
            $('map-workspace').scrollIntoView({block:'start'});
            map.querySelector('[aria-pressed=true]')?.focus({preventScroll:true});
        },'audit-link site-back'));
        box.scrollTop = 0;
    }
    $('map-search').oninput = $('map-filter').onchange = () => {
        exactSite='';
        mapPage = 0;
        selected = RouterZone.normalizeHost($('map-search').value);
        renderMap(true);
    };
    $('map-format').onclick = () => { treeOpen=false; list=true; renderMap(); };
    $('map-links').onclick = () => { treeOpen=false; list=false; renderMap(); };
    $('map-domains').onclick = () => {
        if (treeOpen) return;
        if (returnToTree) { $('domain-back').click();return; }
        domainTree.start(view().sites,$('map-search').value,selected);
        treeOpen=true;
        resetFilters();
        renderMap();
    };
    $('domain-back').onclick = () => {
        if (!returnToTree) return;
        $('map-search').value=returnToTree.query;
        $('map-filter').value=returnToTree.filter;
        returnToTree=null;
        exactSite='';
        treeOpen=true;
        renderMap();
    };
    window.addEventListener('hashchange',()=>{
        if (location.hash==='#domains') { jump('map'); $('map-domains').click(); }
    });
    $('map-reset').onclick = () => searchFor('');
    $('map-import').onclick = () => jump('data');


    const resultsDialog=$('results-dialog');
    $('results-close').onclick=()=>resultsDialog.close();
    resultsDialog.addEventListener('click',event=>{
        if (event.target!==resultsDialog) return;
        const bounds=resultsDialog.getBoundingClientRect();
        if (event.clientX<bounds.left || event.clientX>bounds.right ||
            event.clientY<bounds.top || event.clientY>bounds.bottom) resultsDialog.close();
    });
    function showFixes(domain = '', subtree = false, issuesOnly = false) {
        fixDomain = domain;
        branchFixes = subtree;
        $('fix-query').value = '';
        $('fix-source').value = '';
        $('fix-filter').value = domain && !issuesOnly ? 'all' : 'issues';
        fixPage = 0;
        renderFixes();
        if (!resultsDialog.open) resultsDialog.showModal();
        resultsDialog.scrollTop=0;
    }
    function renderFixes() {
        const container = $('fix-results');
        const text = $('fix-query').value.trim().toLowerCase();
        const priority = $('fix-filter').value;
        const source = $('fix-source').value;
        const scoped = view().checks.filter(row => {
            if (fixDomain && (branchFixes ? !RouterDomains.inside(row.domain,fixDomain) : row.domain!==fixDomain)) return false;
            if (source === 'review' ? !row.review : source && source !== row.source) return false;
            return !text || [row.domain,row.title,row.scope,row.evidence,row.source,row.fix].join(' ').toLowerCase().includes(text);
        });
        const rows = scoped.filter(row => priority === 'issues' ? inventory.actionable(row) :
            priority === 'urgent' ? ['critical','high'].includes(row.level) : priority === 'all' || priority === row.level);
        $('fix-totals').textContent = ['Всего ' + scoped.length, 'Требуют действий ' + scoped.filter(inventory.actionable).length,
            ...['unknown','info','ok'].map(level => levels[level] + ' ' + scoped.filter(r => r.level === level).length)].join('  ·  ');
        container.replaceChildren();
        if (fixDomain) container.append(button((branchFixes?'Ветвь ':'') + fixDomain + '  ×  Снять фильтр', () => {fixDomain=''; branchFixes=false;fixPage=0; renderFixes();}));
        if (fixDomain && !branchFixes) container.append(button('На карту сайта',() => openSite(fixDomain),'audit-link fix-back'));
        if (!rows.length) container.append(node('p','Нет результатов по выбранным условиям. Проверьте охват в фильтре «Все результаты».','audit-blank'));
        const size = 25;
        fixPage = Math.max(0, Math.min(fixPage, Math.ceil(rows.length/size)-1));
        for (const row of rows.slice(fixPage * size,(fixPage + 1) * size)) {
            const details = node('details', undefined, 'fix-row');
            const title = node('summary');
            const level = node('span', levels[row.level], 'fix-level');
            level.dataset.level = row.level;
            const subject = node('span');
            const change = row.change === 'fixed' ? 'Исправлено' : row.change === 'new' ? 'Ухудшение' : '';
            subject.append(node('strong',row.title), node('small',[change, row.domain, row.scope, row.at && stamp(row.at)].filter(Boolean).join(' · ')));
            title.append(level,subject,node('span',row.source,'audit-muted'));
            details.append(title,checkFacts(row));
            if (row.domain) details.append(button('На карту · ' + row.domain,() => openSite(row.domain)));
            container.append(details);
        }
        paginate($('fix-pager'),fixPage,size,rows.length,i => {
            fixPage=i; renderFixes(); container.scrollIntoView({block:'start'});
        });
    }
    $('fix-query').oninput = $('fix-filter').onchange = $('fix-source').onchange = () => {fixPage=0; renderFixes();};

    function renderChanges() {
        const box = $('audit-changes');
        box.replaceChildren();
        $('archive-view').hidden = $('snapshot-clear').hidden = !baseline;
        $('snapshot-status').textContent = '';
        if (!baseline) return;
        const notes = inventory.changes(model, baseline);
        $('snapshot-status').textContent = 'Снимок от ' + stamp(baseline.at) + ' · Изменений ' + notes.length;
        if (!notes.length) return;
        box.append(node('h3','Изменения с ' + stamp(baseline.at)));
        const entries = node('div');
        const pager = node('div', undefined, 'audit-pager');
        box.append(entries,pager);
        function page(i) {
            entries.replaceChildren();
            for (const note of notes.slice(i*25,i*25+25)) {
                const row = node('div',undefined,'map-change');
                const detail = node('div');
                detail.append(node('strong',note.subject));
                if (note.detail) detail.append(node('p',note.detail,'audit-muted'));
                row.append(node('span',note.label),detail);
                entries.append(row);
            }
            paginate(pager,i,25,notes.length,page);
        }
        page(0);
    }
    function renderReports() {
        const el = $('report-files');
        el.replaceChildren();
        for (const report of reports) {
            const row = node('div',undefined,'report-entry');
            const count = report.checks.length;
            row.append(node('p',report.source + ' · ' + (report.domain || report.target) + (count ? ' · Записей ' + count :
                ' · Нет записей. Охват зависит от исходного отчёта.')));
            if (count) row.append(button('Результаты', () => showResults(report.domain,report.source)));
            if (report.domain) row.append(button('На карту сайта',()=> {
                if (assets.normalize(report.domain)) openIP(report.domain);
                else openSite(report.domain);
            }));
            row.append(button('Убрать', () => {
                rebuild({reports:reports.filter(r => r !== report)});
                $('report-message').textContent = '';
            }));
            el.append(row);
        }
    }
    function render() {
        const {sites, checks} = view();
        const counts = $('audit-counts');
        counts.replaceChildren();
        const total = field => new Set(sites.flatMap(s => field==='ips' && assets.normalize(s.name) ? [s.name,...s.ips] : s[field])).size;
        for (const [name,n] of [['IP-адреса',total('ips')],['Домены',sites.length],['Сервисы',total('services')],
            ['Требуют действий',checks.filter(inventory.actionable).length]]) {
            const item = name === 'Требуют действий' ? button(undefined, () => showFixes(), 'audit-fix-count') : node('div');
            item.append(node('span',name),node('strong',n));
            if (item.tagName === 'BUTTON') item.append(icon('arrow-right'));
            counts.append(item);
        }
        renderMap();
        renderChanges();
        renderReports();
        renderReview();
        const select = $('report-scope');
        const old = select.value;
        const options = document.createDocumentFragment();
        options.append(new Option('Без привязки',''));
        for (const site of sites) options.append(new Option(site.name,site.name));
        select.replaceChildren(options);
        if (!archive) offerAddress();
        if (sites.some(site => site.name === old) || (old && old===assets.normalize($('map-search').value))) select.value = old;
        $('zone-clear').hidden = !records.length && !references.length;
        $('audit-export').disabled = !live && !records.length && !references.length && !reports.length;
    }
    // Build before committing inputs so a malformed file cannot destroy a valid project.
    function rebuild(next = {}) {
        const source = {live, records, references, origins, reports, ...next};
        const updated = inventory.build({...source.live, records:source.records, references:source.references, origins:source.origins, reports:source.reports});
        ({live, records, references, origins, reports} = source);
        model = updated;
        assets.setFileIPs(records.filter(r=>r.type==='A' || r.type==='AAAA').map(r=>r.value));
        renderedAt = new Date().toISOString();
        render();
    }

    async function readFiles(input) {
        const files = Array.from(input.files);
        input.value = '';
        if (!files.length) return;
        const mib = 1024 * 1024;
        const max = {'zone-file':2,'report-file':10,'snapshot-file':32}[input.id];
        if (files.length > 32 || files.reduce((n,f) => n + f.size, 0) > max * mib) {
            throw new Error('Допустимо до 32 файлов общим размером до ' + max + ' МБ.');
        }
        if (input.id === 'zone-file') {
            const origin = $('zone-origin').value.trim();
            const distinct = new Map(), refs = new Map(), roots = new Set();
            let serviceCount=0;
            let ignored = 0;
            for (const file of files) {
                const zone = RouterZone.parse(await file.text(), origin);
                ignored += zone.ignored;
                if (zone.origin) roots.add(zone.origin);
                for (const ref of zone.references) {
                    const key=[ref.owner,ref.type,ref.name].join(' ');
                    if (ref.type!=='CNAME') {
                        if (refs.has(key)) ignored++;
                        else serviceCount++;
                    }
                    refs.set(key,ref);
                }
                for (const rr of zone.records) {
                    const key = [rr.name,rr.type,rr.value].join(' ');
                    if (distinct.has(key)) ignored++;
                    distinct.set(key,rr);
                    if (distinct.size > 5000) throw new Error('В выгрузке больше 5 000 записей DNS.');
                }
            }
            const count=distinct.size+serviceCount;
            if (count>5000 || refs.size>5000) throw new Error('В выгрузке больше 5 000 записей DNS.');
            domainTree.reset();
            returnToTree=null;
            rebuild({records:[...distinct.values()],references:[...refs.values()],origins:[...roots]});
            $('zone-status').textContent = 'Принято записей ' + count + ' · Пропущено ' + ignored;
            searchFor('');
            jump('map');
            RouterUI.announce('Карта обновлена. Записей DNS — ' + count);
        } else if (input.id === 'report-file') {
            const domain = $('report-scope').value;
            const additions = [];
            for (const file of files) additions.push(RouterAuditImport.parse(await file.text(),domain));
            if (archive || domain !== $('report-scope').value || (domain && !assets.normalize(domain) && !model.sites.some(s=>s.name===domain))) {
                throw new Error('Выбранный сайт изменился. Выберите его и добавьте файлы ещё раз.');
            }
            const next = RouterAuditImport.merge(reports,additions,domain);
            rebuild({reports:next});
            const imported = new Set(additions.map(r=>r.source));
            const issues = model.checks.filter(row=>row.domain===domain && imported.has(row.source) && inventory.actionable(row)).length;
            const summary = 'Файлов добавлено — ' + files.length + '. Замечаний по отчётам — ' + issues + '.';
            $('report-message').textContent = summary + (domain ? ' Сайт · ' + domain : '');
            $('report-message').classList.remove('report-error');
            if (current!=='data') RouterUI.announce(summary);
        } else {
            let previous;
            try { previous = JSON.parse(await files[0].text()); }
            catch { throw new Error('Не удалось прочитать JSON-снимок Router.'); }
            inventory.openSnapshot(previous);
            inventory.changes(model,previous);
            baseline = previous;
            renderChanges();
        }
    }
    for (const control of document.querySelectorAll('[data-file]')) {
        const input = $(control.dataset.file);
        control.onclick = () => input.click();
        input.onchange = async () => {
            control.disabled = true;
            try { await readFiles(input); }
            catch (err) {
                if (input.id==='report-file') {
                    $('report-message').textContent = err.message;
                    $('report-message').classList.add('report-error');
                }
                if (input.id!=='report-file' || current!=='data') RouterUI.announce(err.message, true);
            }
            finally { control.disabled = false; }
        };
    }
    $('zone-clear').onclick = () => {
        domainTree.reset();
        returnToTree=null;
        resetFilters();
        rebuild({records:[],references:[],origins:[]});
        $('zone-status').textContent = '';
    };
    function toggleArchive(open) {
        archive = open ? inventory.openSnapshot(baseline) : null;
        returnToTree=null;
        exactSite='';
        domainTree.reset();
        $('archive-bar').hidden = !open;
        $('archive-label').textContent = open ? 'Снимок из файла · ' + stamp(baseline.at) : '';
        $('map-filter').querySelector('[value=flagged]').hidden=open;
        $('tab-history').hidden=$('tab-data').hidden=$('map-import').hidden=$('map-checks').hidden=open;
        $('map-search').value = $('fix-query').value = $('fix-source').value = fixDomain = selected = '';
        $('map-filter').value = 'all';
        $('fix-filter').value = 'issues';
        mapPage = fixPage = 0;
        jump('map');
        render();
    }
    $('archive-view').onclick = () => toggleArchive(true);
    $('archive-close').onclick = () => toggleArchive(false);
    $('snapshot-clear').onclick = () => { baseline = null; renderChanges(); };
    $('audit-export').onclick = () => {
        const snapshot = inventory.snapshot(model,renderedAt);
        const blob = new Blob([JSON.stringify(snapshot)],{type:'application/json'});
        if (blob.size > 32 * 1024 * 1024) {
            RouterUI.announce('Снимок больше 32 МБ. Уменьшите объём загруженных данных.',true);
            return;
        }
        const link = node('a');
        link.href = URL.createObjectURL(blob);
        link.download = 'router-map-' + renderedAt.slice(0,19).replaceAll(':','-') + 'Z.json';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href),1000);
    };

    function renderReview() {
        const history = live?.review?.history || [];
        const latest = history[0];
        $('review-results').hidden = $('review-log').hidden = !latest;
        $('review-status').textContent = latest ?
            stamp(latest.at) + ' · Проверок ' + latest.total + ' · Замечаний ' + latest.issues + ' · Каждые 15 минут' :
            'Ожидание первой проверки · Затем каждые 15 минут';
        $('review-changes').textContent = !latest ? '' :
            (latest.comparable ? 'Ухудшений ' + latest.new + ' · Исправлено ' + latest.fixed + '. ' :
                'Первый запуск после старта. ') +
            'Для сравнения нужен однозначный результат по той же настройке. На графике показано число замечаний по времени.' +
            (live.review.saveError ? ' Не удалось записать историю на диск.' : '');
        const bars = $('review-chart'), rows = $('review-rows');
        bars.replaceChildren();
        rows.replaceChildren();
        bars.hidden = history.length < 2;
        const max = Math.max(1,...history.map(r => r.issues));
        for (const r of history) {
            const bar = node('span');
            bar.style.height = Math.max(4,100*r.issues/max) + '%';
            bar.title = stamp(r.at) + ' · ' + r.issues;
            bar.classList.toggle('clear',!r.issues);
            bars.prepend(bar);
            const tr = node('tr');
            for (const field of [stamp(r.at), r.manual ? 'Вручную' : 'Авто', r.total, r.issues, r.unknown,
                r.comparable ? r.new : '—', r.comparable ? r.fixed : '—']) tr.append(node('td',field));
            rows.append(tr);
        }
    }
    $('review-results').onclick = () => {
        showFixes();
        $('fix-filter').value = 'all';
        $('fix-source').value = 'review';
        renderFixes();
    };
    $('review-run').onclick = () => refresh(true);
    async function read(endpoint, method = 'GET') {
        const res = await fetch('/diagnostics/' + endpoint, {method,cache:'no-store', redirect:'error',
            headers:{Accept:'application/json','X-Router-Request':'1'}, signal:AbortSignal.timeout(15000)});
        if (res.status === 429) throw new Error('Проверка уже запущена или завершилась менее 10 секунд назад. Повторите чуть позже.');
        if (res.status === 401) throw new Error('Сеанс завершён. Войдите в панель снова.');
        if (!res.ok) throw new Error('Не удалось прочитать данные Router. Код HTTP ' + res.status);
        return res.json();
    }
    async function refresh(recheck = false) {
        if (pending || archive) return;
        pending = true;
        $('review-run').disabled = $('audit-refresh').disabled = true;
        $('audit-time').textContent = 'Читаем данные Router…';
        $('audit-error').hidden = true;
        try {
            if (recheck) await read('recheck','POST');
            const [topology, audit] = await Promise.all([read('map'),read('local')]);
            assets.setHost(topology.host,topology.addressBook || {});
            rebuild({live:{routes:topology.routes, local:audit.checks, audits:audit.audits, review:audit.review, jobs:topology.jobs, at:topology.checkedAt,
                domainRoots:topology.domainRoots, certificateNames:topology.certificateNames,
                activity:topology.activity, activityAt:topology.activityAt}});
            if (recheck) RouterUI.announce('Самопроверка завершена. Замечаний — ' + audit.review.history[0].issues);
            if (!audit.review && !recheck) setTimeout(() => {
                if (!archive && !live?.review && current==='map' && !document.hidden) refresh();
            }, 7000);
            updateFailed=false;
            $('audit-time').textContent = 'Данные Router · ' + stamp(topology.checkedAt);
            if (topology.skipped) {
                $('audit-error').textContent = 'Не удалось распознать имена маршрутов — ' + topology.skipped;
                $('audit-error').hidden = false;
            }
        } catch (error) {
            updateFailed=true;
            $('audit-time').textContent = live ? 'Сохранены данные от ' + stamp(live.at) : 'Нет связи с Router';
            $('audit-error').textContent = RouterUI.errorMessage(error);
            $('audit-error').hidden = false;
        } finally {
            pending = false;
            renderNetwork();
            if (refreshAfterJob) {
                refreshAfterJob=false;
                if (!archive) queueMicrotask(()=>refresh());
            }
            $('review-run').disabled = $('audit-refresh').disabled = false;
        }
    }
    window.addEventListener('router-inventory-changed',()=>{if (!archive) renderMap();});
    $('audit-refresh').onclick = () => refresh();
    // Keep an open map current when a new observation arrives. This only
    // refreshes the admin data, and stops when the tab isn't visible.
    setInterval(() => {
        if (archive || document.hidden || current!=='map' || resultsDialog.open ||
            $('map-checks').contains(document.activeElement)) return;
        if (current === 'map' && ($('domain-root').matches(':focus') || $('domain-panel').contains(document.activeElement) ||
            $('map-workspace').contains(document.activeElement) || $('ip-review').contains(document.activeElement) ||
            document.querySelector('.site-issue[open],.site-audit details[open]'))) return;
        refresh();
    }, 60000);
    refresh();
})();
