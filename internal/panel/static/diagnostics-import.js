// Read untrusted reports locally. Only normalized findings enter the UI and exports.
(() => {
    'use strict';
    const maxBytes = 10 * 1024 * 1024;
    const maxEntries = 5000;
    const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    const isToken = (value, pattern) => typeof value === 'string' && pattern.test(value);
    const npmName = /^(?:@[a-z0-9_~-][a-z0-9._~-]*\/)?[a-z0-9_~-][a-z0-9._~-]*$/i;
    const version = /^[a-z0-9][a-z0-9._+~:-]{0,95}$/i;

    function level(value) {
        const name = typeof value === 'string' ? value.toLowerCase() : '';
        if (name === 'moderate') return 'medium';
        return ['critical', 'high', 'medium', 'low', 'info'].includes(name) ? name : 'unknown';
    }

    function limit(count) {
        if (count > maxEntries) throw new Error('В отчёте больше 5 000 записей. Разделите его по проектам или компонентам.');
    }

    function list(values) {
        const items = [...values].sort();
        return items.slice(0, 5).join(', ') + (items.length > 5 ? ' и ещё ' + (items.length - 5) : '');
    }

    function packageName(name, type) {
        if (typeof name !== 'string' || name.length > 256) return false;
        if (npmName.test(name) || /^[a-z0-9_+~-][a-z0-9._+~-]*(?::[a-z0-9_+~-][a-z0-9._+~-]*)?$/i.test(name)) return true;
        // Ecosystems whose package identifiers may have multiple components.
        if (['gobinary', 'gomod', 'golang'].includes(type)) {
            return /^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[a-z0-9_~-][a-z0-9._~-]*)+$/i.test(name);
        }
        return type === 'composer' && /^[a-z0-9_-][a-z0-9._-]*\/[a-z0-9_-][a-z0-9._-]*$/i.test(name);
    }

    function trivy(report) {
        if (!Array.isArray(report.Results)) throw new Error('В JSON Trivy нет списка результатов проверки.');
        const issues = new Map();
        let count = 0;
        for (const result of report.Results) {
            if (!isRecord(result)) throw new Error('Повреждён раздел отчёта Trivy.');
            if (result.Class && !['os-pkgs', 'lang-pkgs'].includes(result.Class)) continue;
            if (!Object.hasOwn(result, 'Vulnerabilities') && ['os-pkgs', 'lang-pkgs'].includes(result.Class)) continue;
            if (!Array.isArray(result.Vulnerabilities)) throw new Error('Некорректный список уязвимостей в отчёте Trivy.');
            const type = isToken(result.Type, /^[a-z0-9][a-z0-9._-]{0,31}$/i) ? result.Type : 'Trivy';
            count += result.Vulnerabilities.length;
            limit(count);
            for (const row of result.Vulnerabilities) {
                if (!isRecord(row) || !packageName(row.PkgName, type) ||
                    !isToken(row.VulnerabilityID, /^[a-z0-9][a-z0-9:_.-]{1,95}$/i)) {
                    throw new Error('В отчёте Trivy некорректное имя пакета или идентификатор уязвимости.');
                }
                const id = ['trivy', type, row.PkgName, row.VulnerabilityID].join('|');
                const issue = issues.get(id) || {
                    id, scope: row.PkgName + ' · ' + type, title: row.VulnerabilityID,
                    level: 'unknown', installed: new Set(), fixed: new Set(), incomplete: false
                };
                const ranks = ['unknown', 'info', 'low', 'medium', 'high', 'critical'];
                const severity = level(row.Severity);
                if (ranks.indexOf(severity) > ranks.indexOf(issue.level)) issue.level = severity;
                issue.installed.add(isToken(row.InstalledVersion, version) ? row.InstalledVersion : 'версия не определена');
                const fixes = typeof row.FixedVersion === 'string' && row.FixedVersion.length <= 512
                    ? row.FixedVersion.split(',').map(s => s.trim()) : [];
                if (!fixes.length || !fixes.every(s => version.test(s))) issue.incomplete = true;
                else for (const v of fixes) issue.fixed.add(v);
                issues.set(id, issue);
            }
        }
        const checks = [];
        for (const {id, scope, title, level, installed, fixed, incomplete} of issues.values()) {
            let fix = 'В отчёте нет подходящей версии. Сверьте бюллетень поставщика и оцените замену пакета.';
            if (fixed.size) {
                fix = 'Обновите пакет в своей ветке. Версии с исправлением по отчёту — ' + list(fixed) + '.';
                if (incomplete) fix += ' Для части записей версию нужно уточнить у поставщика.';
            }
            checks.push({
                id, scope, title, level, evidence: 'Установлено по данным Trivy — ' + list(installed) + '.', fix,
                verify: 'Проверьте сборку и повторите аудит того же объекта. Сверьте версии пакета и идентификатор в новом отчёте.'
            });
        }
        const target = isToken(report.ArtifactName, /^[a-z0-9_][a-z0-9._-]{0,79}(?::[a-z0-9_][a-z0-9._-]{0,39})?$/i)
            ? report.ArtifactName : 'Пакеты Trivy';
        return {source: 'Trivy', target, checks};
    }

    function npmFix(row) {
        const fix = row.fixAvailable;
        if (isRecord(fix) && isToken(fix.name, npmName) && fix.name.length <= 214 && isToken(fix.version, version)) {
            const caution = fix.isSemVerMajor ? ' Проверьте несовместимые изменения перед переходом.' : '';
            return 'Проверьте предложенный npm вариант ' + fix.name + '@' + fix.version + ' в отдельной сборке.' + caution;
        }
        if (row.fixBlockedByReleaseAge === true) return 'Проверьте, когда исправленная версия станет доступна по правилам проекта.';
        if (fix === true) return 'По отчёту npm доступно исправление. Обновите зависимости и проверьте изменения в файле блокировки версий.';
        return 'Автоматическое исправление не указано. Проверьте обновления родительского пакета или подберите замену.';
    }

    function npm(report) {
        if (!isRecord(report.vulnerabilities)) throw new Error('В JSON npm audit нет списка уязвимостей.');
        const names = Object.keys(report.vulnerabilities);
        limit(names.length);
        const total = report.metadata?.vulnerabilities?.total;
        if (total !== undefined && total !== names.length) throw new Error('Число записей npm audit не совпадает с итогом отчёта.');
        const checks = [];
        for (const name of names) {
            const row = report.vulnerabilities[name];
            if (name.length > 214 || !npmName.test(name) || !isRecord(row) ||
                (row.name !== undefined && row.name !== name) || !Array.isArray(row.via)) {
                throw new Error('В отчёте npm audit повреждена запись о зависимости.');
            }
            const details = [];
            if (typeof row.isDirect === 'boolean') details.push(row.isDirect ? 'Прямая зависимость' : 'Косвенная зависимость');
            if (isToken(row.range, /^[0-9a-z.*^~| +<>=-]{1,160}$/i)) details.push('Затронутые версии ' + row.range);
            const causes = new Set();
            for (const via of row.via) {
                if (isRecord(via)) {
                    const advisory = typeof via.url === 'string' && via.url.match(/^https:\/\/github\.com\/advisories\/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i);
                    if (advisory) causes.add(advisory[1]);
                    else if (Number.isSafeInteger(via.source) && via.source > 0) causes.add('npm #' + via.source);
                } else if (isToken(via, npmName) && via.length <= 214) causes.add('через ' + via);
                else throw new Error('Неверные данные о связанных пакетах в отчёте npm audit.');
            }
            if (causes.size) details.push(list(causes));
            checks.push({
                id: 'npm|' + name, scope: name, level: level(row.severity), title: 'Пакет отмечен в npm audit',
                evidence: details.join(' · ') || 'Сведения о затронутых версиях уточните в исходном отчёте.',
                fix: npmFix(row),
                verify: 'Проверьте сборку и тесты. Повторите npm audit для того же проекта с обновлённым файлом блокировки версий.'
            });
        }
        return {source: 'npm audit', target: 'Зависимости npm', checks};
    }

    function parse(raw, domain = '') {
        if (typeof raw !== 'string' || !raw.length) throw new Error('Выберите непустой JSON-отчёт.');
        if (raw.length > maxBytes || new TextEncoder().encode(raw).length > maxBytes) {
            throw new Error('Размер отчёта превышает 10 МБ.');
        }
        let report;
        try {
            report = JSON.parse(raw.replace(/^\uFEFF/, ''));
        } catch {
            throw new Error('Не удалось прочитать JSON. Проверьте формат файла и кодировку UTF-8.');
        }
        const formatError = () => new Error('Ожидается один отчёт WPProbe, Wapiti, WP-CLI, Trivy 2 или npm audit 2 в формате JSON.');
        if (isRecord(report) && (report.error || report.Error)) throw formatError();
        const readers = [globalThis.RouterWP,globalThis.RouterWapiti].filter(reader => reader?.matches(report));
        if (isRecord(report) && (Object.hasOwn(report,'SchemaVersion') || Object.hasOwn(report,'auditReportVersion'))) {
            if (readers.length) throw formatError();
            if (report.SchemaVersion === 2 && !Object.hasOwn(report, 'auditReportVersion')) return trivy(report);
            if (report.auditReportVersion === 2 && !Object.hasOwn(report, 'SchemaVersion')) return npm(report);
        }
        if (readers.length !== 1) throw formatError();
        if (!domain || domain.includes('*') || RouterZone.normalizeHost(domain) !== domain) {
            throw new Error('Для веб-отчёта выберите конкретный сайт на карте.');
        }
        return readers[0].parse(report,domain);
    }

    // Replace only the explicitly imported formats after validating the whole batch.
    function merge(previous, additions, domain) {
        const sources = new Set(additions.map(r => r.source));
        if (sources.size !== additions.length) throw new Error('Выберите один файл каждого формата для одного сайта.');
        const next = previous.filter(r => r.domain !== domain || !sources.has(r.source));
        for (const report of additions) next.push({...report, domain});
        if (next.length > 32 || next.reduce((n,r) => n + r.checks.length,0) > maxEntries) {
            throw new Error('Допустимо до 32 отчётов и 5 000 записей в сумме.');
        }
        return next;
    }

    globalThis.RouterAuditImport = Object.freeze({parse,merge});
})();
