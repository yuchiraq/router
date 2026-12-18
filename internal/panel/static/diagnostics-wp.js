// Read completed WPProbe and WP-CLI exports locally. Never keep target URLs,
// publisher-supplied descriptions, package links, headers or authentication data.
(() => {
    'use strict';
    const record = v => v !== null && typeof v === 'object' && !Array.isArray(v);
    const isProbe = row => record(row) && Object.hasOwn(row,'url') && Object.hasOwn(row,'plugins');
    const isCLI = row => record(row) && ['name','status','version','update'].every(k => Object.hasOwn(row,k));
    const matches = data => Array.isArray(data) && (isProbe(data[0]) || isCLI(data[0]));
    const version = v => typeof v === 'string' && /^v?\d[\da-z._+~-]{0,62}$/i.test(v) ? v : '';
    const levels = ['unknown','info','low','medium','high','critical'];
    const priorities = ['не указан','сведения','низкий','средний','высокий','критический'];
    const statuses = new Map([
        ['active','Активен'], ['inactive','Выключен'], ['active-network','Активен в сети'],
        ['must-use','Обязательный'], ['dropin','Системный']
    ]);
    const verify = 'Сверьте версию в панели WordPress и проверьте работу сайта после изменений. Загрузите свежий отчёт для того же домена.';

    function limit(n) {
        if (n > 5000) throw new Error('В отчёте WordPress больше 5 000 записей. Разделите его по компонентам.');
    }
    function invalid() {
        throw new Error('Проверьте структуру JSON и записи компонентов WordPress.');
    }
    function rows(v) {
        if (!Array.isArray(v) || !v.length) invalid();
        limit(v.length);
        return v;
    }
    function component(name) {
        if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9_.-]{0,139}$/i.test(name)) invalid();
        return name;
    }
    function targetHost(value) {
        if (typeof value !== 'string' || value.length > 4096 || /[\s\\\p{C}]/u.test(value)) return '';
        const match = /^https?:\/\/(\[[\da-f:.]+\]|[^/:@?#%]+)(?::\d{1,5})?(?:[/?#]|$)/i.exec(value);
        if (!match) return '';
        // Check the original spelling too. URL alone accepts abbreviated IPv4.
        try {
            const url = new URL(value);
            const host = RouterZone.normalizeHost(match[1]);
            return host && host === RouterZone.normalizeHost(url.hostname) ? host : '';
        } catch { return ''; }
    }
    function checkSite(row, domain) {
        if (!record(row) || row.error || row.Error) invalid();
        if ((Object.hasOwn(row,'url') && targetHost(row.url) !== domain) ||
            ['domain','host'].some(k => Object.hasOwn(row,k) && RouterZone.normalizeHost(row[k]) !== domain)) {
            throw new Error('Адрес в отчёте WordPress не совпадает с выбранным сайтом. Выберите выгрузку для одного домена.');
        }
    }

    function wpCLI(data, domain) {
        const plugins = new Map();
        for (const row of data) {
            checkSite(row,domain);
            if (!isCLI(row) || isProbe(row) || !statuses.has(row.status)) invalid();
            const name = component(row.name);
            const installed = version(row.version);
            const next = version(row.update_version);
            const status = statuses.get(row.status);
            const available = row.update === 'available' && (!next || next !== installed);
            const known = row.update === 'none' && !next;
            const key = [installed,next,status,available,known].join('|');
            const prior = plugins.get(name);
            if (prior) {
                if (prior.key !== key) {
                    prior.release = '';
                    prior.check.level = 'unknown';
                    prior.check.title = 'Разные данные о плагине';
                    prior.check.evidence = 'Записи WP-CLI об одном плагине расходятся.';
                    prior.check.fix = 'Сверьте сайт и версии в исходной выгрузке, затем обновите отчёт.';
                }
                continue;
            }
            const details = [status,installed ? 'Установлено ' + installed : 'Версия не определена'];
            if (available) details.push(next ? 'Доступно ' + next : 'Есть обновление без номера версии');
            else if (known) details.push('В выгрузке нет сведений о доступном обновлении');
            else details.push('Статус обновления требует уточнения');
            plugins.set(name,{key,release:installed,check:{
                id:'wpcli|' + name, scope:'Плагин · ' + name,
                level:available ? 'low' : installed && known ? 'info' : 'unknown',
                title:available ? 'Доступно обновление плагина' : 'Плагин WordPress',
                evidence:details.join(' · '),
                fix: available ? 'Проверьте совместимость и резервную копию. Согласуйте обновление плагина с владельцем сайта.' :
                    'Сверьте поддержку плагина и доступность обновлений у поставщика.',
                verify
            }});
        }
        return {source:'WP-CLI', target:'Плагины WordPress', checks:[...plugins.values()].map(item => item.check),
            releases:new Map([...plugins].map(([slug,p])=>[slug,p.release]))};
    }

    function addAdvisories(item, groups, totals) {
        if (groups === undefined) return;
        if (!Array.isArray(groups)) invalid();
        limit(groups.length);
        for (const group of groups) {
            if (!record(group) || Object.keys(group).length !== 1) invalid();
            const [severity] = Object.keys(group);
            const priority = Math.max(0,levels.indexOf(severity.toLowerCase()));
            for (const auth of rows(group[severity])) {
                if (!record(auth)) invalid();
                for (const vuln of rows(auth.vulnerabilities)) {
                    limit(++totals.findings);
                    if (!record(vuln) || typeof vuln.cve !== 'string') invalid();
                    const cve = /^CVE-\d{4}-\d{4,19}$/i.test(vuln.cve) ? vuln.cve.toUpperCase() : '';
                    const finding = item.findings.get(cve) || {priority:0, score:0, count:0};
                    finding.count++;
                    finding.priority = Math.max(finding.priority,priority);
                    const score = vuln.cvss_score;
                    if (Number.isFinite(score) && score > 0 && score <= 10) finding.score = Math.max(finding.score,score);
                    item.findings.set(cve,finding);
                }
            }
        }
    }

    function wpProbe(data, domain) {
        const components = new Map(), totals = {versions:0,findings:0};
        for (const row of data) {
            checkSite(row,domain);
            if (!isProbe(row) || isCLI(row)) invalid();
            for (const kind of ['plugins','themes']) {
                if (kind === 'themes' && row.themes === undefined) continue;
                if (!record(row[kind])) invalid();
                for (const [name, versions] of Object.entries(row[kind])) {
                    const id = 'wpprobe|' + kind + '|' + component(name);
                    const scope = (kind === 'themes' ? 'Тема' : 'Плагин') + ' · ' + name;
                    const item = components.get(id) || {id,scope,versions:new Set(),findings:new Map()};
                    for (const group of rows(versions)) {
                        limit(++totals.versions);
                        if (!record(group) || typeof group.version !== 'string') invalid();
                        item.versions.add(version(group.version));
                        addAdvisories(item,group.severities,totals);
                    }
                    components.set(id,item);
                }
            }
        }
        const checks = [], releases = new Map();
        for (const {id,scope,versions,findings} of components.values()) {
            const single = versions.size === 1 && !versions.has('');
            if (single && id.startsWith('wpprobe|plugins|')) releases.set(id.split('|')[2],versions.values().next().value);
            const evidence = single ? 'Версия по отчёту ' + versions.values().next().value :
                versions.size > 1 ? 'Для компонента указаны разные версии' : 'Версия не определена';
            if (!findings.size) {
                checks.push({id,scope,title:'Компонент WordPress по отчёту',level:single ? 'info' : 'unknown',
                    evidence:evidence + '. В этой записи нет замечаний. Наличие компонента требует сверки.',
                    fix:'Сопоставьте данные отчёта со списком установленных компонентов.',verify});
            }
            for (const [cve, finding] of findings) {
                const details = [evidence,'Приоритет в отчёте — ' + priorities[finding.priority]];
                if (!cve) details.push('Записей без распознанного CVE — ' + finding.count);
                if (finding.score) details.push('Максимальный CVSS по отчёту ' + finding.score.toFixed(1));
                checks.push({id:id + '|' + (cve || 'unassigned'),scope,
                    title:cve ? 'Возможное совпадение · ' + cve : 'Замечания WPProbe без номера CVE',
                    level:single && cve ? levels[finding.priority] : 'unknown',
                    evidence:details.join(' · ') + '. Применимость требует подтверждения.',
                    fix:'Сверьте установленную версию и бюллетень разработчика. При подтверждении подберите исправленную версию или замену.',
                    verify});
            }
            limit(checks.length);
        }
        if (!checks.length) throw new Error('В отчёте WPProbe нет записей о компонентах WordPress.');
        return {source:'WPProbe',target:'Компоненты WordPress',checks,releases};
    }

    function parse(data, domain) {
        rows(data);
        if (!domain || domain !== RouterZone.normalizeHost(domain) || domain.startsWith('*.')) {
            throw new Error('Выберите конкретный сайт для отчёта WordPress.');
        }
        if (isProbe(data[0])) return wpProbe(data,domain);
        if (domain.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(domain)) {
            throw new Error('В WP-CLI нет адреса сайта. Выберите конкретный домен WordPress.');
        }
        return wpCLI(data,domain);
    }
    // Compare exact plugin identifiers only within one operator-selected site.
    // These are two reports, not a chronology or proof of exploitability.
    function compare(reports) {
        const inventories = new Map(reports.filter(r=>r.source==='WP-CLI' && r.domain).map(r=>[r.domain,r.releases]));
        return reports.map(report=>{
            const installed = inventories.get(report.domain);
            if (report.source!=='WPProbe' || !installed || !report.releases) return report;
            const checks = report.checks.map(check=>{
                if (!check.id.startsWith('wpprobe|plugins|')) return check;
                const slug = check.id.split('|')[2];
                const expected = report.releases.get(slug), actual = installed.get(slug);
                if (!actual || !expected) return check;
                if (actual===expected) {
                    return {...check,evidence:check.evidence+' Версия совпадает с выгрузкой WP-CLI.'};
                }
                return {...check,level:'unknown',title:'Расхождение версий · '+slug,
                    evidence:'WP-CLI содержит версию '+actual+'. '+check.title+'. '+check.evidence,
                    fix:'Проверьте даты двух выгрузок и версию в панели WordPress. Обновите отчёты для той же установки.'};
            });
            return {...report,checks};
        });
    }
    globalThis.RouterWP = Object.freeze({matches,parse,compare});
})();
