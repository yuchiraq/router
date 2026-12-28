(() => {
    'use strict';
    const $ = id => document.getElementById('protection-' + id);
    const panel = document.getElementById('protection');
    const historyPanel = document.getElementById('audit-history');
    const visible = () => panel.open && !historyPanel.hidden && !document.hidden;
    const names = {
        'openssh-server':'OpenSSH', fail2ban:'Fail2ban', crowdsec:'CrowdSec', ufw:'UFW',
        'crowdsec-firewall-bouncer-iptables':'CrowdSec · iptables',
        'crowdsec-firewall-bouncer-nftables':'CrowdSec · nftables',
        apparmor:'AppArmor', 'unattended-upgrades':'Автообновления',
        lynis:'Lynis', rkhunter:'Rootkit Hunter', 'clamav-daemon':'ClamAV', auditd:'Auditd', sshguard:'SSHGuard', suricata:'Suricata'
    };
    const states = {active:'Активно', inactive:'Остановлено', failed:'Ошибка', activating:'Запуск', installed:'Установлено'};
    const date = new Intl.DateTimeFormat('ru-RU', {dateStyle:'short', timeStyle:'medium'});
    const stamp = at => date.format(new Date(at));
    const duration = seconds => {
        if (seconds === -1) return 'бессрочно';
        if (seconds === 0) return '0 с';
        if (seconds % 3600 === 0) return seconds / 3600 + ' ч';
        if (seconds % 60 === 0) return seconds / 60 + ' мин';
        return seconds + ' с';
    };
    function node(tag, value, cls) {
        const el = document.createElement(tag);
        if (value !== undefined) el.textContent = value;
        if (cls) el.className = cls;
        return el;
    }
    function toolCard(t) {
        const card = node('article');
        const title = node('div', undefined, 'audit-bar');
        const state = node('span', states[t.state] || 'Нет данных', 'protection-state');
        state.dataset.state = t.state;
        title.append(node('strong', names[t.package] || t.package), state);
        card.append(title, node('small', t.version));
        const lines = [];
        if (t.incoming) lines.push('Входящие по умолчанию · ' + ({allow:'разрешать',deny:'запрещать',reject:'отклонять'}[t.incoming] || 'неизвестно'));
        if (t.enforced != null) lines.push('Профилей в режиме защиты · ' + t.enforced);
        if (t.timer) lines.push('Таймер обновлений · ' + (states[t.timer] || 'Нет данных').toLowerCase());
        if (t.since) lines.push('С ' + stamp(t.since));
        if (t.restarts != null && !['ufw','apparmor'].includes(t.package)) lines.push('Автоперезапусков · ' + t.restarts);
        if (t.logUpdated) lines.push('Журнал обновлён ' + stamp(t.logUpdated));
        else if (t.package === 'rkhunter') lines.push('Нет данных о запусках');
        for (const line of lines) card.append(node('p', line));
        return card;
    }
    function renderSSH(ssh) {
        const box = $('ssh');
        box.replaceChildren(node('h3','Автобан SSH · Fail2ban'));
        if (!ssh) {
            box.append(node('p', 'Состояние правила sshd недоступно.', 'audit-muted'));
            return;
        }
        if ([ssh.maxretry, ssh.findtime, ssh.bantime].every(Number.isInteger)) {
            const ban = ssh.bantime === -1 ? 'бессрочно' : 'на ' + duration(ssh.bantime);
            box.append(node('p', 'Лимит ошибок входа — ' + ssh.maxretry + ' за ' + duration(ssh.findtime) + '. Блокировка ' + ban + '.', 'audit-muted'));
        }
        const metrics = node('dl');
        for (const [label, n] of [['Заблокировано сейчас',ssh.active], ['Банов с запуска',ssh.total],
            ['Ошибок сейчас',ssh.failed], ['Ошибок с запуска',ssh.totalFailed]]) {
            const group = node('div');
            group.append(node('dt',label),node('dd',String(n)));
            metrics.append(group);
        }
        box.append(metrics);
        if (!ssh.complete) box.append(node('p','Список IP неполный или изменился после сбора данных.', 'audit-alert'));
    }
    const ports = [[80, 'HTTP'], [443, 'HTTPS']];
    const hasOpen = b => ports.some(([key]) => b.ports?.[key]?.state === 'open');
    function banRow(b) {
        const row = node('div', undefined, 'protection-row');
        const addr = node('div');
        const link=node('a',b.ip,'protection-ip');
        link.href='#history?ip='+encodeURIComponent(b.ip);
        link.setAttribute('aria-label','Открыть историю IP '+b.ip);
        link.onclick=()=>{panel.open=false;};
        addr.append(link);
        if (b.network) addr.append(node('small',RouterAssets.describe(b.network)));
        if (b.network?.lists?.length) {
            row.classList.add('protection-listed');
            for (const hit of b.network.lists) {
                const text=hit.name+' · '+(hit.network?'сеть '+hit.network:'точный IP');
                addr.append(node('span',text,'geo-hit'));
            }
        }
        const scope = node('div');
        for (const [label, item] of [['SSH · Fail2ban',b.ssh], [b.web?.auto ? 'Router · Автобан' : 'Router · Вручную',b.web]]) {
            if (!item) continue;
            const line = node('div');
            line.append(node('b',label));
            const end = item.until ? 'до ' + stamp(item.until) : item === b.ssh ? 'срок неизвестен' : 'бессрочно';
            line.append(node('small', (item.since ? 'С ' + stamp(item.since) + ' · ' : '') + end));
            scope.append(line);
        }
        const evidence = node('div');
        for (const [port, label] of ports) {
            const result = b.ports?.[port];
            if (!result) continue;
            const open = result.state === 'open';
            const text = open ? label + ' · ' + port + ' открыт' : port + (result.state === 'closed' ? ' закрыт' : ' · нет ответа');
            const line = node('div');
            line.append(node(open ? 'mark':'span',text), node('small',stamp(result.at)));
            evidence.append(line);
        }
        if (!evidence.childElementCount) evidence.append(node('small','Нет данных о портах'));
        row.append(addr, scope, evidence);
        return row;
    }
    let page = 0, bans = [], busy = false, timer;
    function renderBans() {
        const query = $('search').value.toLowerCase().trim();
        const scope = $('scope').value;
        const base = bans.filter(b => {
            if (scope === 'both' ? !b.ssh || !b.web : scope !== 'all' && !b[scope]) return false;
            const g=b.network || {}, hits=g.lists || [];
            if ($('listed').checked && !hits.length) return false;
            if (!query) return true;
            return [b.ip,RouterAssets.describe(g),g.countryCode,...hits.flatMap(h=>[h.name,h.network])].join(' ').toLowerCase().includes(query);
        });
        const rows = $('ports').checked ? base.filter(hasOpen) : base;
        const known = base.filter(b=>ports.some(([port])=>b.ports?.[port])).length;
        const size = 15, pages = Math.ceil(rows.length / size);
        page = Math.max(0, Math.min(page, pages - 1));
        $('count').textContent = 'IP · ' + rows.length + ' из ' + bans.length + '   /   В списках · ' + base.filter(b=>b.network?.lists?.length).length +
            '   /   Данные о портах · ' + known + ' из ' + base.length + '   /   Открыто · ' + base.filter(hasOpen).length;
        $('bans').replaceChildren(...rows.slice(page * size, (page + 1) * size).map(banRow));
        if (!rows.length) $('bans').append(node('p', base.length && !known && $('ports').checked ? 'Для этих IP пока нет данных о портах.' : bans.length ? 'Совпадений нет.' : 'Нет записей в доступных источниках.', 'audit-blank'));
        $('pager').hidden = pages <= 1;
        $('page').textContent = (page + 1) + ' / ' + pages;
        $('prev').disabled = page === 0;
        $('next').disabled = page >= pages - 1;
    }
    for (const key of ['search','scope','ports','listed']) $(key).oninput = () => { page = 0; renderBans(); };
    for (const [id,delta] of [['prev',-1],['next',1]]) $(id).onclick = () => {
        page += delta;
        renderBans();
        $('search').scrollIntoView({block:'center'});
    };
    // These local views share the existing authenticated refresh. Keep their
    // controls mounted so timer updates do not reset filters or steal focus.
    const muted = text => node('p', text, 'audit-muted');
    const warning = text => node('p', text, 'protection-error');
    const when = at => Number.isFinite(Date.parse(at)) ? stamp(at) : 'время неизвестно';
    const modes = {source:'Исходники', binary:'Бинарник'};
    const evidence = {reachable:'Достижимо из кода', symbol:'Символ в бинарнике',
        imported:'Импорт пакета', package:'Пакет в бинарнике', module:'Совпадение модуля'};
    const groups = {ports:'Слушающие порты TCP', services:'Работающие службы', certificates:'Сертификаты',
        ssh:'Настройки SSH', firewall:'Настройки UFW', ubuntu:'Бюллетени Ubuntu'};
    const errors = {
        config_missing:'Нет списка проектов', config_invalid:'Проверьте список проектов и права доступа',
        path_unsafe:'Небезопасный путь', source_missing:'Исходники недоступны',
        binary_missing:'Бинарник недоступен', go_mod_missing:'Нет go.mod', cache_missing:'Кеш недоступен',
        tool_missing:'govulncheck недоступен', db_unavailable:'База Go недоступна', timeout:'Истекло время проверки',
        output_limit:'Превышен лимит отчёта', go_version:'Нужна более новая версия Go',
        module_missing:'В локальном кеше нет зависимостей', invalid_output:'Не удалось разобрать результат',
        source_error:'Не удалось проверить исходники', binary_error:'Не удалось проверить бинарник'
    };
    function section(id, title, size, renderRow) {
        const box = node('details', undefined, 'protection-section');
        box.id = 'protection-' + id;
        const summary = node('summary'), caption = node('span', undefined, 'audit-muted');
        summary.append(node('strong', title), caption);
        const info = node('div', undefined, 'protection-info');
        const controls = node('div', undefined, 'protection-filters');
        const status = muted('');
        status.setAttribute('role','status');
        const list = node('div', undefined, 'protection-list');
        const pager = node('div', undefined, 'audit-pager');
        const prev = node('button','← Назад','audit-link'), next = node('button','Далее →','audit-link');
        const number = node('span');
        prev.type = next.type = 'button';
        prev.setAttribute('aria-label', title + ' · предыдущая страница');
        next.setAttribute('aria-label', title + ' · следующая страница');
        pager.append(prev, number, next);
        box.append(summary, info, controls, status, list, pager);
        $('ssh').before(box);

        let page = 0, items = [];
        function draw() {
            const pages = Math.ceil(items.length / size);
            page = Math.max(0, Math.min(page, pages - 1));
            const offset = page * size;
            const visible = items.slice(offset, offset + size);
            list.replaceChildren(...visible.map(renderRow));
            status.textContent = items.length ? 'Показано ' + (offset + 1) + '–' + (offset + visible.length) + ' из ' + items.length : '';
            pager.hidden = pages < 2;
            number.textContent = (page + 1) + ' / ' + pages;
            prev.disabled = page === 0;
            next.disabled = page >= pages - 1;
        }
        for (const [button, step] of [[prev,-1],[next,1]]) button.onclick = () => {
            page += step;
            draw();
            status.tabIndex = -1;
            status.focus({preventScroll:true});
            status.scrollIntoView({block:'start'});
        };
        return {info, controls, caption, rows(data, empty, reset = false) {
            items = data;
            if (reset) page = 0;
            draw();
            if (!items.length) status.textContent = empty;
        }};
    }
    function identifiers(values, query) {
        const ids = node('div', undefined, 'protection-ids');
        if (!values.length) return ids;
        const first = query ? values.find(id => id.toLowerCase().includes(query)) : null;
        const ordered = first ? [first, ...values.filter(id => id !== first)] : values;
        ids.append(node('span',ordered.slice(0,3).join(' · ')));
        if (ordered.length > 3) {
            const more = node('details');
            more.append(node('summary','Ещё ' + (ordered.length - 3)),node('span',ordered.slice(3).join(' · ')));
            ids.append(more);
        }
        return ids;
    }
    const percent = new Intl.NumberFormat('ru-RU', {style:'percent',maximumFractionDigits:3});
    function findingRow({name, finding:f, ids}) {
        const row = node('article',undefined,'protection-entry');
        const component = node('div'), versions = node('div'), priority = node('div');
        component.append(muted(name),node('strong',f.component || 'Компонент не указан'));
        if (f.package && f.package !== f.component) component.append(muted(f.package));
        component.append(identifiers(ids, query.value.trim().toLowerCase()));
        versions.append(muted('Найдена версия'), node('code',f.version || 'Не указана'),
            muted('Исправлено в версии'), node('code',f.fixed || 'Не указана'));
        priority.append(node('b',evidence[f.level] || 'Версия пакета'));
        if (f.kev) priority.append(node('strong','CISA KEV','protection-kev'));
        if (Number.isFinite(f.epss)) priority.append(muted('EPSS · ' + percent.format(f.epss)));
        row.append(component, versions, priority);
        return row;
    }
    const healthView = section('health','Зависимости Go и пакеты Ubuntu',6,findingRow);
    const query = node('input',undefined,'form-control');
    query.type = 'search';
    query.id = 'protection-cve-search';
    query.spellcheck = false;
    query.autocomplete = 'off';
    query.maxLength = 128;
    query.placeholder = 'CVE, GO, USN или пакет';
    query.setAttribute('aria-label',query.placeholder);
    const project = node('select',undefined,'form-control');
    project.setAttribute('aria-label','Проект или система');
    const kev = node('input'), label = node('label');
    kev.type = 'checkbox';
    label.append(kev, 'Только CISA KEV');
    healthView.controls.append(query, project, label);
    let matches = [];
    function applyFilters(reset) {
        const term = query.value.trim().toLowerCase();
        const filtered = matches.filter(row => (!project.value || project.value === row.scope) &&
            (!kev.checked || row.finding.kev) && (!term || row.text.includes(term)));
        healthView.rows(filtered, matches.length ? 'По этим фильтрам совпадений нет.' : '', reset);
    }
    for (const control of [query,project,kev]) control.oninput = () => applyFilters(true);
    function addFindings(scope, name, findings) {
        for (const f of findings || []) {
            const ids = [f.id, ...(f.notices || []), ...(f.cves || [])].filter(Boolean);
            const text = [name, f.component, f.package, ...ids].join(' ').toLowerCase();
            matches.push({scope, name, finding:f, ids, text});
        }
    }
    function renderHealth(health,feed) {
        matches = [];
        const {info,caption,controls} = healthView;
        const prior = project.value;
        project.replaceChildren(new Option('Все проекты и Ubuntu',''));
        info.replaceChildren();
        const projects = health?.projects || [];
        const packages = feed?.packages || [], sources = feed?.sources || {};
        let complete = 0, failed = 0;
        if (!health) info.append(warning('Нет актуального результата govulncheck.'));
        else if (health.error) info.append(warning(errors[health.error] || 'Проверка Go завершилась ошибкой.'));
        else if (!projects.length) info.append(muted('Нет настроенных проектов Go.'));
        else info.append(muted('govulncheck · ' + when(health.takenAt)));
        const cards = node('div',undefined,'protection-grid');
        for (const p of projects) {
            const card = node('article');
            card.append(node('strong',p.name));
            const scope = 'go:' + p.id;
            project.add(new Option(p.name,scope));
            if (!p.checks?.length) card.append(warning('Нет результатов проверки.'));
            for (const check of p.checks || []) {
                const mode = modes[check.mode] || 'Go';
                if (check.state !== 'ok') {
                    failed++;
                    card.append(warning(mode + ' · ' + (errors[check.error] || 'Ошибка проверки')));
                    continue;
                }
                complete++;
                const count = check.findings?.length || 0;
                card.append(node('p', [mode,check.goVersion,count ? 'Совпадений ' + count : 'Нет совпадений'].filter(Boolean).join(' · ')));
                if (check.dbModified) card.append(muted('База Go · ' + when(check.dbModified)));
                addFindings(scope,p.name + ' · ' + mode,check.findings);
            }
            cards.append(card);
        }
        if (sources.ubuntu) {
            project.add(new Option('Ubuntu','ubuntu'));
            const card = node('article');
            card.append(node('strong','Ubuntu'),node('p',packages.length ? 'Пакетов с обновлениями · ' + packages.length : 'Совпадений с бюллетенями нет'));
            if (feed.skipped) card.append(muted('Пропущено правил · ' + feed.skipped));
            cards.append(card);
            addFindings('ubuntu','Ubuntu',packages);
            complete++;
        }
        info.append(cards);
        const rank = {reachable:3, symbol:2, package:1, imported:1, module:0};
        matches.sort(({finding:a},{finding:b}) => Number(!!b.kev)-Number(!!a.kev) ||
            (rank[b.level] ?? 3)-(rank[a.level] ?? 3) || (b.epss ?? -1)-(a.epss ?? -1));
        if (!feed) info.append(warning('Нет актуальных данных Ubuntu, CISA KEV и EPSS.'));
        else {
            const unavailable = Object.entries({go:'Go',ubuntu:'Ubuntu',kev:'CISA KEV',epss:'EPSS'})
                .filter(([id]) => !sources[id]).map(([,name]) => name);
            info.append(muted('Обновление баз · ' + when(feed.takenAt)));
            if (unavailable.length) info.append(warning('Не обновились базы · ' + unavailable.join(', ')));
        }
        caption.textContent = [complete ? 'Совпадений · ' + matches.length : 'Нет результатов',
            failed && 'Ошибок · ' + failed, matches.some(r => r.finding.kev) && 'Есть CISA KEV'].filter(Boolean).join('   /   ');
        if (matches.length) {
            info.append(muted('Достижимость проверяется по исходникам с локальной версией Go. Сборка может использовать другую версию Go. Наличие символа в бинарнике не подтверждает вызов.'));
            info.append(muted('Метка KEV и максимальный EPSS по связанным CVE помогают расставить приоритеты. Они не подтверждают возможность эксплуатации на этом сервере.'));
        }
        if ([...project.options].some(o => o.value === prior)) project.value = prior;
        kev.disabled = !sources.kev;
        if (kev.disabled) kev.checked = false;
        controls.hidden = !matches.length;
        applyFilters(false);
    }
    const tools = {lynis:'Lynis', 'ssh-audit':'SSH Audit', testssl:'testssl.sh'};
    const reportErrors = {unavailable:'Нет файла отчёта', invalid:'Неподдерживаемый или неполный отчёт',
        unreadable:'Не удалось прочитать файл', too_large:'Превышен размер файла'};
    const levels = {low:'Низкий', medium:'Средний', high:'Высокий'};
    const auditView = section('audit','Отчёты Linux, SSH и TLS',6,({name,item}) => {
        const row = node('article',undefined,'protection-entry protection-report');
        const origin = node('div');
        origin.append(node('strong',item.component),muted(name + ' · ' + item.id));
        const level = node('span','Приоритет · ' + (levels[item.level] || 'не указан'));
        if (item.level === 'high') level.className = 'protection-error';
        row.append(origin, node('p',item.advice), level);
        return row;
    });
    function renderReports(audit) {
        const {info,controls,caption} = auditView;
        const cards = node('div',undefined,'protection-grid');
        const findings = [];
        let available = 0;
        controls.hidden = true;
        info.replaceChildren();
        if (audit) {
            for (const [tool,name] of Object.entries(tools)) {
                const report = audit.reports?.find(r => r.tool === tool);
                const card = node('article');
                card.append(node('strong',name));
                if (report?.state === 'ok') {
                    available++;
                    const count = report.findings?.length || 0;
                    card.append(node('p', count ? 'Рекомендаций · ' + count + (report.truncated ? '+' : '') : 'Нет замечаний по настройкам'));
                    if (Number.isFinite(report.score)) card.append(node('p','Индекс защиты · ' + report.score + ' / 100'));
                    if (report.truncated) card.append(warning('Показана часть отчёта.'));
                    for (const item of report.findings || []) findings.push({name,item});
                } else {
                    const state = report?.state || 'unavailable';
                    card.append((state === 'unavailable' ? muted : warning)(reportErrors[state] || 'Ошибка чтения'));
                }
                if (report?.updatedAt) card.append(muted('Файл · ' + when(report.updatedAt)));
                cards.append(card);
            }
            info.append(cards, muted('Сводка по готовым локальным отчётам. Дата файла может отличаться от времени проверки.'));
        } else info.append(warning('Нет актуального снимка локального аудита.'));
        caption.textContent = audit ? 'Доступно · ' + available + ' из 3' + (available ? '   /   Рекомендаций · ' + findings.length : '') : 'Нет данных';
        const rank = {high:0,medium:1,low:2};
        findings.sort((a,b) => rank[a.item.level] - rank[b.item.level]);
        auditView.rows(findings,'');
    }
    const changeNames = {added:'Добавлено', changed:'Изменено', removed:'Удалено'};
    const changeView = section('changes','История изменений',8,({at,title,key,kind}) => {
        const row = node('article',undefined,'protection-entry protection-change');
        const subject = node('div');
        subject.append(node('strong',title),muted(key));
        row.append(muted(when(at)), subject, node('b',changeNames[kind] || 'Изменение'));
        return row;
    });
    function renderChanges({audit,health,changes}) {
        const {info,controls,caption} = changeView;
        info.replaceChildren();
        controls.hidden = true;
        if (audit) {
            info.append(muted('Локальные настройки · ' + when(audit.takenAt)));
            if (audit.missing?.length) info.append(warning('Нет данных · ' + audit.missing.map(id => groups[id] || id).join(', ')));
        } else info.append(warning('Нет актуальных сведений о локальных настройках.'));
        const rows = (changes || []).map(({group,key,kind,at}) => {
            let title = groups[group] || group;
            if (group.startsWith('go:')) {
                const [,id,mode] = group.split(':');
                const name = health?.projects?.find(p => p.id === id)?.name || id;
                title = 'Go · ' + name + ' · ' + (modes[mode] || 'Зависимости');
            }
            return {at, kind, title, key:/^[a-f0-9]{64}$/i.test(key) ? '' : key};
        });
        caption.textContent = Array.isArray(changes) ? 'Последние события · ' + rows.length : 'Нет данных';
        changeView.rows(rows, Array.isArray(changes)
            ? 'Изменений пока не зафиксировано. Первый снимок служит начальной точкой.'
            : 'История изменений недоступна.');
    }

    function render(data) {
        const ok = data.source === 'ok';
        const tools = data.tools || [];
        $('status').className = ok && tools.length ? 'audit-muted' : 'audit-alert';
        $('status').textContent = ok
            ? (tools.length ? 'Установлено · ' + tools.length : 'Список пакетов недоступен') + '   /   Снимок ' + stamp(data.takenAt) + '   /   Обновление раз в минуту'
            : (data.source === 'stale' ? 'Снимок устарел (' + stamp(data.takenAt) + ').' : 'Нет снимка защиты сервера.') + ' Сведения о службах и блокировках SSH недоступны.';
        $('tools').replaceChildren(...tools.map(toolCard));
        renderHealth(data.health,data.feed);
        renderReports(data.audit);
        renderChanges(data);
        $('ssh').hidden = !ok;
        if (ok) renderSSH(data.ssh);
        const sources=data.sources || [];
        const ready=sources.filter(src=>src.state==='ready').length;
        $('sources').textContent = 'Сверка с локальными базами · ' + (ready ? 'списков угроз доступно '+ready+' из '+sources.length : 'нет полностью обновлённых списков') + '. Нажмите IP, чтобы открыть его историю.';
        bans = data.bans || [];
        renderBans();
        $('data').hidden = false;
    }
    async function refresh() {
        clearTimeout(timer);
        if (!visible()) { $('data').hidden = true; return; }
        if (busy) return;
        busy = $('refresh').disabled = true;
        if ($('data').hidden) $('status').textContent = 'Читаем состояние защиты…';
        try {
            const res = await fetch('/diagnostics/protection', {cache:'no-store',redirect:'error',
                headers:{Accept:'application/json'}, signal:AbortSignal.timeout(8000)});
            if (!res.ok) throw new Error();
            const data = await res.json();
            if (visible()) render(data);
        } catch {
            $('data').hidden = true;
            $('status').className = 'audit-alert';
            $('status').textContent = 'Не удалось получить состояние защиты. Проверьте подключение и вход в панель.';
        } finally {
            busy = $('refresh').disabled = false;
            if (visible()) timer = setTimeout(refresh, 60000);
        }
    }
    $('refresh').onclick = refresh;
    $('open').onclick = () => {
        document.getElementById('tab-history').click();
        panel.open = true;
        panel.querySelector('summary').focus();
        panel.scrollIntoView({block:'start'});
    };
    panel.addEventListener('toggle', () => {
        if (!historyPanel.hidden) {
            if (panel.open) history.replaceState(null, '', '#history?protection=1');
            else if (location.hash === '#history?protection=1') history.replaceState(null, '', '#history');
        }
        refresh();
    });
    window.addEventListener('router-audit-mode', () => {
        if (historyPanel.hidden) panel.open = false;
        refresh();
    });
    document.addEventListener('visibilitychange', refresh);
})();
