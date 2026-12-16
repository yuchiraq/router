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
    const small = matchMedia('(max-width:680px)');
    let list = small.matches, mapPage = 0, fixPage = 0, selected = '', fixDomain = '';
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
            list=small.matches;
            resetFilters();
            $('map-search').value=value || name;
            if (!value) exactSite=name;
            selected=name;
            const found=inventory.search(view().sites,value).findIndex(s=>s.name===name);
            mapPage=value ? Math.max(0,Math.floor(found/8)) : 0;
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
        const wasNetwork = current === 'network';
        current = next;
        for (const tab of tabs) {
            const active = tab.id === 'tab-' + next;
            tab.tabIndex = active ? 0 : -1;
            tab.setAttribute('aria-selected', String(active));
            $(tab.getAttribute('aria-controls')).hidden = !active;
        }
        $('audit-refresh').parentElement.hidden = !!archive || ['network','history'].includes(next);
        $('audit-time').hidden = !!archive || ['network','history'].includes(next);
        $('review-console').hidden = !!archive || !['map','fixes'].includes(next);
        window.dispatchEvent(new Event('router-tabs-change'));
        window.dispatchEvent(new Event('router-audit-mode'));
        if (wasNetwork && next !== 'network') refresh();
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

    // Nodes are real buttons. SVG is a presentation layer laid out from the
    // rendered boxes so the links track zoom, wrapping and theme changes.
    let edges = [], drawing;
    const svgNS = 'http://www.w3.org/2000/svg';
    function drawEdges() {
        if (!drawing || !map.clientWidth) return;
        const bounds = map.getBoundingClientRect();
        const fragment = document.createDocumentFragment();
        for (const {from, to, kind, active} of edges) {
            const a = from.getBoundingClientRect(), b = to.getBoundingClientRect();
            const x1 = a.right - bounds.left, x2 = b.left - bounds.left;
            const y1 = a.top + a.height/2 - bounds.top, y2 = b.top + b.height/2 - bounds.top;
            const mid = (x1 + x2) / 2;
            const path = document.createElementNS(svgNS, 'path');
            path.setAttribute('d', ['M',x1,y1,'C',mid,y1,mid,y2,x2,y2].join(' '));
            path.setAttribute('class', kind + (active ? ' active' : ''));
            fragment.append(path);
        }
        drawing.replaceChildren(fragment);
    }
    new ResizeObserver(drawEdges).observe(map);
    function mapNode(label, caption, symbol, action, cls) {
        const el = button(undefined, action, 'map-node ' + cls);
        el.title = label;
        const text = node('span');
        text.append(node('strong', label), node('small', caption));
        el.append(icon(symbol), text);
        return el;
    }
    function selectSite(site) {
        selected = site.name;
        renderMap();
        const focus = map.querySelector('[aria-pressed=true]');
        if (focus) focus.focus({preventScroll:true});
        $('map-detail').scrollIntoView({block:'nearest'});
    }
    function searchFor(value) {
        exactSite='';
        $('map-search').value = value;
        $('map-filter').value = 'all';
        mapPage = 0;
        renderMap();
        $('map-search').focus();
    }
    function graph(sites) {
        drawing = document.createElementNS(svgNS,'svg');
        drawing.setAttribute('aria-hidden','true');
        const groups = ['IP-адреса','Домены','Сервисы Router'].map(title => {
            const col = node('div', undefined, 'map-column');
            const stack = node('div', undefined, 'map-stack');
            col.append(node('h3', title), stack);
            return {col, stack};
        });
        map.append(drawing, ...groups.map(g => g.col));
        const addresses = new Map(), services = new Map();
        const limited = new Set();
        for (const site of sites) {
            const active = selected === site.name;
            const caption = [site.aliases.length ? 'CNAME' : '', site.issues ? 'Замечаний ' + site.issues :
                site.routes.length ? states[site.routes[0].state] : 'Без маршрута'].filter(Boolean).join(' · ');
            const middle = mapNode(site.name, caption, 'route', () => selectSite(site), 'map-host');
            middle.setAttribute('aria-pressed', String(active));
            middle.classList.toggle('has-issues', site.issues > 0);
            groups[1].stack.append(middle);
            const connected = new Set();
            for (const item of site.addresses) {
                const key = item.kind + '|' + item.ip;
                if (connected.has(key)) continue;
                connected.add(key);
                if (!addresses.has(key)) {
                    if (addresses.size >= 16) { limited.add(0); continue; }
                    const ip = mapNode(item.ip, [sources[item.kind],captionFor(item.ip)].filter(Boolean).join(' · '), 'network', () => searchFor(item.ip), 'map-' + item.kind);
                    ip.classList.toggle('ip-hit',flagged(item.ip));
                    addresses.set(key, ip);
                    groups[0].stack.append(ip);
                }
                const from = addresses.get(key);
                if (active) from.classList.add('related');
                edges.push({from, to:middle, kind:item.kind, active});
            }
            for (const value of site.services) {
                if (!services.has(value)) {
                    if (services.size >= 16) { limited.add(2); continue; }
                    const service = mapNode(value.split('://')[1], value.split(':')[0].toUpperCase() + ' · Маршрут', 'server', () => searchFor(value), 'map-service');
                    const endpoint=serviceIP(value);
                    if (endpoint) {
                        const caption=captionFor(endpoint);
                        if (caption) service.querySelector('small').textContent+=' · '+caption;
                        service.classList.toggle('ip-hit',flagged(endpoint));
                    }
                    service.title = value;
                    services.set(value, service);
                    groups[2].stack.append(service);
                }
                const to = services.get(value);
                if (active) to.classList.add('related');
                edges.push({from:middle, to, kind:'service', active});
            }
        }
        if (!addresses.size) groups[0].stack.append(node('p','Нет IP в источниках. Добавьте DNS-зону или дождитесь трафика.','audit-muted'));
        if (!services.size) groups[2].stack.append(node('p','Нет маршрутов для этих имён','audit-muted'));
        for (const i of limited) groups[i].stack.append(node('p','Первые 16 узлов. Полные связи в карточке домена.','audit-muted'));
        edges.sort((a,b) => Number(a.active) - Number(b.active));
        drawEdges();
    }
    function renderMap() {
        const text = $('map-search').value, filter = $('map-filter').value;
        const sites = inventory.search(view().sites, text, filter).filter(s => (!exactSite || s.name===exactSite) &&
            (filter!=='flagged' || [...s.ips,s.name,...s.services.map(serviceIP)].some(flagged)));
        $('map-reset').hidden = !text && filter === 'all';
        $('map-links').setAttribute('aria-pressed',String(!treeOpen && !list));
        $('map-domains').setAttribute('aria-pressed',String(treeOpen));
        $('map-format').setAttribute('aria-pressed',String(!treeOpen && list));
        $('domain-panel').hidden=$('domains-head').hidden=!treeOpen;
        $('map-frame').hidden=$('map-detail').hidden=$('audit-map').querySelector('.audit-caption').hidden=treeOpen;
        $('domain-back').hidden=treeOpen || !returnToTree;
        if (treeOpen) {
            drawing=null;
            edges=[];
            domainTree.render(view().sites,sites,text,filter);
            return;
        }
        const size = 8;
        mapPage = Math.max(0, Math.min(mapPage, Math.ceil(sites.length / size) - 1));
        const shown = sites.slice(mapPage * size, (mapPage + 1) * size);
        const site = shown.find(s => s.name === selected) || shown[0];
        selected = site?.name || '';

        $('map-empty').hidden = !!site;
        $('map-viewport').hidden = !site;
        $('map-empty').textContent = view().sites.length ? 'В источниках нет совпадений. Проверьте запрос и фильтр.' :
            archive ? 'В этом снимке нет данных о доменах.' : 'Нет данных о доменах. Загрузите DNS-зону или настройте маршруты в Router.';
        paginate($('map-pager'), mapPage, size, sites.length, i => { mapPage = i; renderMap(); });
        map.replaceChildren();
        map.classList.toggle('map-list', list);
        drawing = null;
        edges = [];
        if (list) {
            for (const s of shown) {
                const row = button(undefined, () => selectSite(s), 'map-list-row');
                row.setAttribute('aria-pressed', String(selected === s.name));
                row.append(node('strong',s.name),node('span',s.ips.map(ip=>[ip,captionFor(ip)].filter(Boolean).join(' · ')).join(' / ') || 'Нет IP'),
                    node('span',s.services.map(s=>[s,captionFor(serviceIP(s))].filter(Boolean).join(' · ')).join(' / ') || 'Нет сервиса'),node('small','Замечаний ' + s.issues));
                map.append(row);
            }
        } else if (site) graph(shown);
        renderDetail(site);
    }
    function renderDetail(site) {
        const box = $('map-detail');
        box.replaceChildren();
        if (!site) return;
        const head = node('div',undefined,'audit-bar');
        head.append(node('h2',site.name));
        if (site.checks.length) head.append(button('Результаты · ' + site.checks.length, () => showFixes(site.name), 'btn btn-secondary'));
        box.append(head);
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
        if (!site.addresses.length) fact('IP-адреса','Нет данных о привязке');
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
        if (site.routes.length && !site.addresses.some(a => a.checkedAt)) fact('Проверка HTML','Нет подходящего ответа за последние сутки');
        box.append(dl);
    }
    $('map-search').oninput = $('map-filter').onchange = () => { exactSite=''; mapPage = 0; renderMap(); };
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
    small.onchange = () => { list = small.matches; renderMap(); };

    function showFixes(domain = '', subtree = false) {
        fixDomain = domain;
        branchFixes = subtree;
        $('fix-query').value = '';
        $('fix-source').value = '';
        $('fix-filter').value = domain ? 'all' : 'issues';
        fixPage = 0;
        renderFixes();
        jump('fixes');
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
            const facts = node('dl',undefined,'map-facts');
            for (const [label, value] of [['Основание',row.evidence],['Что изменить',row.fix],['Как проверить',row.verify]]) {
                if (value) facts.append(node('dt',label),node('dd',value));
            }
            details.append(title,facts);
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
                ' · Нет записей об уязвимостях пакетов. Охват зависит от исходного отчёта.')));
            if (count) row.append(button('Результаты', () => {
                showFixes(report.domain);
                $('fix-source').value = report.source;
                $('fix-filter').value = 'all';
                renderFixes();
            }));
            row.append(button('Убрать', () => rebuild({reports:reports.filter(r => r !== report)})));
            el.append(row);
        }
    }
    function render() {
        const {sites, checks} = view();
        const counts = $('audit-counts');
        counts.replaceChildren();
        const total = field => new Set(sites.flatMap(s => s[field])).size;
        for (const [name,n] of [['IP-адреса',total('ips')],['Домены',sites.length],['Сервисы',total('services')],
            ['Требуют действий',checks.filter(inventory.actionable).length]]) {
            const item = name === 'Требуют действий' ? button(undefined, () => showFixes(), 'audit-fix-count') : node('div');
            item.append(node('span',name),node('strong',n));
            if (item.tagName === 'BUTTON') item.append(icon('arrow-right'));
            counts.append(item);
        }
        renderMap();
        renderFixes();
        renderChanges();
        renderReports();
        renderReview();
        const select = $('report-scope');
        const old = select.value;
        const options = document.createDocumentFragment();
        options.append(new Option('Без привязки',''));
        for (const site of sites) options.append(new Option(site.name,site.name));
        select.replaceChildren(options);
        if (sites.some(site => site.name === old)) select.value = old;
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
            const item = {...RouterAuditImport.parse(await files[0].text()), domain};
            const next = reports.filter(r => r.source !== item.source || r.domain !== domain);
            next.push(item);
            if (next.length > 32 || next.reduce((n,r) => n + r.checks.length,0) > 5000) {
                throw new Error('Допустимо до 32 отчётов и 5 000 записей о пакетах в сумме.');
            }
            rebuild({reports:next});
            RouterUI.announce('Отчёт добавлен. Записей — ' + item.checks.length);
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
            catch (err) { RouterUI.announce(err.message, true); }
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
        $('tab-history').hidden=$('tab-hosts').hidden=$('tab-network').hidden = $('tab-data').hidden = $('map-import').hidden = open;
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
            rebuild({live:{routes:topology.routes, local:audit.checks, review:audit.review, jobs:topology.jobs, at:topology.checkedAt,
                domainRoots:topology.domainRoots, certificateNames:topology.certificateNames}});
            if (recheck) RouterUI.announce('Самопроверка завершена. Замечаний — ' + audit.review.history[0].issues);
            if (!audit.review && !recheck) setTimeout(() => {
                if (!archive && !live?.review && ['map','fixes','hosts'].includes(current) && !document.hidden) refresh();
            }, 7000);
            $('audit-time').textContent = 'Данные Router · ' + stamp(topology.checkedAt);
            if (topology.skipped) {
                $('audit-error').textContent = 'Не удалось распознать имена маршрутов — ' + topology.skipped;
                $('audit-error').hidden = false;
            }
        } catch (error) {
            $('audit-time').textContent = live ? 'Сохранены данные от ' + stamp(live.at) : 'Нет связи с Router';
            $('audit-error').textContent = RouterUI.errorMessage(error);
            $('audit-error').hidden = false;
        } finally {
            pending = false;
            $('review-run').disabled = $('audit-refresh').disabled = false;
        }
    }
    window.addEventListener('router-inventory-changed',()=>{if (!archive) renderMap();});
    $('audit-refresh').onclick = () => refresh();
    // Keep an open map current when a new observation arrives. This only
    // refreshes the admin data, and stops when the tab isn't visible.
    setInterval(() => {
        if (['map','hosts'].includes(current) && !document.hidden && !$('host-list').contains(document.activeElement) && !archive && !$('domain-root').matches(':focus') && !$('domain-panel').contains(document.activeElement) && !$('map-graph').contains(document.activeElement) &&
            !$('map-detail').contains(document.activeElement)) refresh();
    }, 60000);
    refresh();
})();
