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
        rkhunter:'Rootkit Hunter', 'clamav-daemon':'ClamAV', auditd:'Auditd', sshguard:'SSHGuard', suricata:'Suricata'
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
        addr.append(node('strong', b.ip));
        if (b.web) {
            const link = node('a','История запросов','audit-link');
            link.href = '#history?ip=' + encodeURIComponent(b.ip);
            link.onclick = () => { panel.open = false; };
            addr.append(link);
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
        const rows = bans.filter(b => b.ip.includes(query) && (!$('ports').checked || hasOpen(b)) &&
            (scope === 'all' || (scope === 'both' ? b.ssh && b.web : b[scope])));
        const size = 15, pages = Math.ceil(rows.length / size);
        page = Math.max(0, Math.min(page, pages - 1));
        $('count').textContent = 'IP · ' + rows.length + ' из ' + bans.length + '    /    С открытым портом · ' + rows.filter(hasOpen).length;
        $('bans').replaceChildren(...rows.slice(page * size, (page + 1) * size).map(banRow));
        if (!rows.length) $('bans').append(node('p', bans.length ? 'Совпадений нет.' : 'Нет записей в доступных источниках.', 'audit-blank'));
        $('pager').hidden = pages <= 1;
        $('page').textContent = (page + 1) + ' / ' + pages;
        $('prev').disabled = page === 0;
        $('next').disabled = page >= pages - 1;
    }
    for (const key of ['search','scope','ports']) $(key).oninput = () => { page = 0; renderBans(); };
    for (const [id,delta] of [['prev',-1],['next',1]]) $(id).onclick = () => {
        page += delta;
        renderBans();
        $('search').scrollIntoView({block:'center'});
    };
    function render(data) {
        const ok = data.source === 'ok';
        const tools = data.tools || [];
        $('status').className = ok && tools.length ? 'audit-muted' : 'audit-alert';
        $('status').textContent = ok
            ? (tools.length ? 'Установлено · ' + tools.length : 'Список пакетов недоступен') + '   /   Снимок ' + stamp(data.takenAt) + '   /   Обновление раз в минуту'
            : (data.source === 'stale' ? 'Снимок устарел (' + stamp(data.takenAt) + ').' : 'Нет снимка защиты сервера.') + ' Показаны только блокировки Router.';
        $('tools').replaceChildren(...tools.map(toolCard));
        $('ssh').hidden = !ok;
        if (ok) renderSSH(data.ssh);
        bans = data.bans;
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
