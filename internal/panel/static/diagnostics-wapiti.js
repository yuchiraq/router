// Read the JSON report locally. Project only fixed labels, counts and severities.
// Never retain descriptions, request/response data, paths or supplied remediation.
(() => {
    'use strict';
    const limit = 5000;
    const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    const levels = ['info','low','medium','high','critical'];
    const issueTypes = new Map();
    function define(id, title, fix, categories) {
        const rule = {id, title, fix};
        for (const category of categories) issueTypes.set(category, rule);
    }
    define('xss', 'Вывод данных на странице (XSS)',
        'Проверьте экранирование для каждого места вывода и очистку разрешённой HTML-разметки.',
        ['Reflected Cross Site Scripting', 'Stored Cross Site Scripting', 'Cross Site Scripting', 'HTML Injection', 'Stored HTML Injection']);
    define('sql', 'Обработка данных в SQL-запросах',
        'Применяйте параметризованные запросы. Проверьте права учётной записи приложения в базе данных.',
        ['SQL Injection', 'Blind SQL Injection']);
    define('csrf', 'Защита изменений от сторонних запросов (CSRF)',
        'Сверяйте CSRF-токены на сервере для действий с изменением данных. Проверьте настройки SameSite.',
        ['Cross Site Request Forgery']);
    define('secret', 'Защита учётных данных',
        'Проверьте политику паролей и шифрование формы входа. При подтверждённой утечке замените затронутые учётные данные.',
        ['Cleartext Submission of Password', 'Weak credentials']);
    define('headers', 'Защитные заголовки страницы',
        'Сверьте CSP, ограничения встраивания и X-Content-Type-Options в ответе сервиса и после прокси.',
        ['Content Security Policy Configuration', 'Clickjacking Protection', 'MIME Type Confusion']);
    define('cookie', 'Атрибуты cookie',
        'Уточните назначение cookie. Для сеансовых cookie проверьте Secure, HttpOnly и подходящий режим SameSite.',
        ['HttpOnly Flag cookie', 'Secure Flag cookie']);
    define('tls', 'Защита соединения',
        'Проверьте настройки TLS, срок действия сертификата, переход на HTTPS и политику HSTS.',
        ['HTTP Strict Transport Security (HSTS)', 'TLS/SSL misconfigurations', 'Unencrypted Channels']);
    define('software', 'Обновление компонентов',
        'Сопоставьте версию установленного компонента с бюллетенем его поставщика. Учитывайте исправления в своей ветке.',
        ['Vulnerable software', 'Log4Shell', 'Spring4Shell']);
    define('redirect', 'Перенаправления сайта',
        'Ограничьте перенаправления относительными путями или списком доверенных адресов.',
        ['Open Redirect', 'Inconsistent Redirection']);
    define('files', 'Доступ к файлам',
        'Ограничьте доступ разрешённым каталогом. Перенесите копии и конфигурацию за пределы публичного каталога.',
        ['Path Traversal', 'Backup file', 'Potentially dangerous file', 'Htaccess Bypass']);
    define('upload', 'Обработка загружаемых файлов',
        'Ограничьте допустимые форматы и размеры. Храните загруженные файлы вне исполняемых каталогов.',
        ['Unrestricted File Upload']);
    define('details', 'Служебные сведения в ответах',
        'Отключите отладочный вывод и оставьте технические подробности только в закрытых журналах приложения.',
        ['Stack Trace Disclosure', 'Information Disclosure - Full Path', 'Fingerprint web application framework', 'Fingerprint web server']);
    define('egress', 'Ограничения исходящих соединений (SSRF)',
        'Согласуйте разрешённые назначения запросов сервиса, включая переходы по перенаправлениям.',
        ['Server Side Request Forgery']);
    define('dns', 'Состояние DNS и связанных сервисов',
        'Сверьте записи DNS с действующими назначениями и правами владельца. Удалите устаревшие назначения после проверки.',
        ['NS takeover', 'Subdomain takeover']);
    define('data', 'Обработка внешних данных',
        'Проверьте раздельную передачу команд и данных. Используйте типизированные параметры и ограничения ввода.',
        ['LDAP Injection', 'Command execution', 'CRLF Injection']);
    const other = {id:'other', title:'Другие замечания Wapiti',
        fix:'Сверьте категории в исходном отчёте с кодом и настройками сайта. Подтвердите применимость каждого замечания.'};

    function ruleFor(name) {
        if (/^CVE-\d{4}-\d{4,10}$/i.test(name)) {
            const cve = name.toUpperCase();
            return {id:cve, title:'Упоминание ' + cve, fix:issueTypes.get('Vulnerable software').fix};
        }
        return issueTypes.get(name) || other;
    }

    function invalid() { throw new Error('В JSON Wapiti повреждена структура отчёта или запись о проверке.'); }
    function bounded(count) {
        if (count > limit) throw new Error('В отчёте Wapiti превышен лимит в 5 000 записей.');
    }
    function mismatch() { throw new Error('Домен в отчёте Wapiti не совпадает с выбранным сайтом.'); }

    function checkURL(value, domain) {
        if (typeof value !== 'string' || value.length > 16384 || /[\s\p{C}\\]/u.test(value)) mismatch();
        const match = /^https?:\/\/(\[[\da-f:.]+\]|[^/:@?#%]+)(?::\d{1,5})?(?:[/?#]|$)/i.exec(value);
        if (!match) mismatch();
        let url;
        try { url = new URL(value); } catch { mismatch(); }
        // Check the original spelling too. URL would silently turn short or
        // octal IPv4 addresses into different, apparently canonical addresses.
        if (RouterZone.normalizeHost(match[1]) !== domain || RouterZone.normalizeHost(url.hostname) !== domain) mismatch();
    }

    function checkNames(item, domain) {
        for (const key of ['host','domain']) {
            if (Object.hasOwn(item,key) && RouterZone.normalizeHost(item[key]) !== domain) mismatch();
        }
        if (Object.hasOwn(item,'url')) checkURL(item.url, domain);
    }

    function checkSite(infos, domain) {
        if (!domain || RouterZone.normalizeHost(domain) !== domain || domain.includes('*')) {
            throw new Error('Выберите конкретный сайт Router для отчёта Wapiti.');
        }
        checkURL(infos.target, domain);
        checkNames(infos, domain);
        // Wapiti usually provides only relative paths for the findings. In
        // a report spanning several sites their individual owner is ambiguous.
        if (infos.scope !== undefined && !['url','page','folder','subdomain'].includes(infos.scope)) {
            throw new Error('Для привязки к одному сайту нужен отчёт Wapiti с областью проверки одного хоста.');
        }
        if (infos.crawled_pages !== undefined) {
            if (!Array.isArray(infos.crawled_pages)) invalid();
            bounded(infos.crawled_pages.length);
            for (const page of infos.crawled_pages) {
                checkURL(typeof page === 'string' ? page : page?.request?.url, domain);
            }
        }
    }

    function matches(value) {
        return record(value) && record(value.infos) && Object.hasOwn(value.infos, 'target') &&
            Object.hasOwn(value, 'vulnerabilities');
    }

    function parse(report, domain) {
        if (!matches(report) || !record(report.vulnerabilities) || report.error || report.Error ||
            Object.hasOwn(report,'SchemaVersion') || Object.hasOwn(report,'auditReportVersion')) invalid();
        checkSite(report.infos, domain);
        if (report.classifications !== undefined) {
            if (!record(report.classifications)) invalid();
            bounded(Object.keys(report.classifications).length);
        }

        const groups = new Map();
        let total = 0, categories = 0, extra = 0, anomalies = 0;
        for (const section of ['vulnerabilities','anomalies','additionals']) {
            const data = report[section];
            if (data === undefined) continue;
            if (!record(data)) invalid();
            const names = Object.keys(data);
            bounded(categories += names.length);
            for (const name of names) {
                const rows = data[name];
                if (!name || !Array.isArray(rows)) invalid();
                bounded(total += rows.length);
                if (!rows.length) continue;
                let highest = 0;
                for (const row of rows) {
                    if (!record(row)) invalid();
                    // A normal file_path starts with a single slash. Check any
                    // explicit host instead of assuming it belongs to the target.
                    if (row.path !== undefined) {
                        if (typeof row.path !== 'string' || row.path.includes('\\') || row.path.startsWith('//')) invalid();
                        if (!row.path.startsWith('/')) checkURL(row.path, domain);
                    }
                    checkNames(row, domain);
                    if (section !== 'vulnerabilities') continue;
                    const rank = row.level;
                    if (!['number','string'].includes(typeof rank) || !/^[0-4]$/.test(String(rank))) invalid();
                    highest = Math.max(highest, Number(rank));
                }
                if (section === 'anomalies') anomalies += rows.length;
                else if (section === 'additionals') extra += rows.length;
                else {
                    const rule = ruleFor(name);
                    const group = groups.get(rule.id) || {rule, count:0, rank:0};
                    group.rank = Math.max(group.rank, highest);
                    group.count += rows.length;
                    groups.set(rule.id, group);
                }
            }
        }

        const checks = [];
        for (const {rule, count, rank} of groups.values()) {
            checks.push({
                id:'wapiti|' + rule.id, scope:'Веб-приложение', title:rule.title, level:levels[rank],
                evidence:'Записей в отчёте Wapiti — ' + count + '. Показан наивысший приоритет группы. Требуется подтверждение.',
                fix:rule.fix,
                verify:'Сверьте исправление с результатами тестов сайта и новым отчётом с тем же охватом.'
            });
        }
        // Timeouts, extra information and suppressed duplicates are not new
        // vulnerabilities. Never use an empty report as proof of a fix.
        let suppressed = 0;
        if (report.suppressed_findings !== undefined) {
            if (!record(report.suppressed_findings)) invalid();
            const values = Object.values(report.suppressed_findings);
            bounded(categories + values.length);
            for (const value of values) {
                if (!Number.isSafeInteger(value) || value < 0 || !Number.isSafeInteger(suppressed + value)) invalid();
                suppressed += value;
            }
        }
        if (anomalies || extra || suppressed) {
            checks.push({
                id:'wapiti|coverage', scope:'Охват отчёта', title:'Дополнительные данные Wapiti', level:'info',
                evidence:'Аномалий — ' + anomalies + '. Справочных записей — ' + extra + '. Скрытых повторов — ' + suppressed + '.',
                fix:'', verify:'Проверьте полноту отчёта. При наличии аномалий сравните их время с журналом ошибок сервиса.'
            });
        }
        return {source:'Wapiti', target:domain, checks};
    }

    globalThis.RouterWapiti = Object.freeze({matches, parse});
})();
