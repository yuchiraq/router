// Join only the operator's data. No DNS queries, HTTP requests or inferred virtual hosts.
(() => {
    'use strict';
    const levels = ['critical', 'high', 'medium', 'low', 'unknown', 'info', 'ok'];
    const actionable = row => levels.indexOf(row.level) >= 0 && levels.indexOf(row.level) < 4;
    const host = RouterZone.normalizeHost;
    const isIP = value => value.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(value);
    const unique = values => [...new Set(values)].sort();
    const identity = row => JSON.stringify([row.source, row.domain, row.scope, row.id]);

    function build({routes = [], records = [], jobs = [], local = [], reports = [], audits = [], review, activity, activityAt,
        certificateNames = [], domainRoots = {}, references = [], origins = [], at}) {
        const domains = new Map(), checks = [], zone = new Map();
        const get = name => {
            if (!domains.has(name)) domains.set(name, {name, routes:[], addresses:[], aliases:[], checks:[]});
            return domains.get(name);
        };
        function add(domain, source, check) {
            const row = {...check, domain, source};
            checks.push(row);
            if (domain) get(domain).checks.push(row);
        }
        // Project the aggregate transport check onto the applicable routes.
        const detailed = routes.length && routes.every(r => r.transport);
        const scheduled = review?.rows || [];
        const current = new Map(local.map(c => [c.id, c]));
        const hosts = new Set(routes.map(route => route.host));
        const activeTransports = new Map();
        // An explicit null means that the last health check had no usable
        // HTML. Don't carry an older observation into a changed route.
        const liveServices = new Set(routes.filter(r => Object.hasOwn(r,'serviceChecks')).map(r => r.host));
        const reviewedServices = new Map();
        for (const row of scheduled) {
            if (row.domain && !hosts.has(row.domain)) continue;
            if (row.source === 'Сервис' && liveServices.has(row.domain)) {
                reviewedServices.set(identity(row),row);
                continue;
            }
            if (row.id === 'routes.transport' && row.domain) {
                activeTransports.set(row.domain,row);
                continue;
            }
            const latest = !row.domain && current.get(row.id);
            if (latest) current.delete(row.id);
            if (row.id === 'routes.transport' && detailed) continue;
            const fresh = latest && latest.level !== row.level;
            add(row.domain, row.source, {...row, ...latest, review:true, change:fresh ? '' : row.change, at:fresh ? undefined : row.at});
        }
        for (const check of current.values()) {
            if (check.id !== 'routes.transport' || !detailed) add('', 'Router', check);
        }
        for (const {domain, source, checks} of audits) {
            if (domain && !hosts.has(domain)) continue;
            for (const check of checks) add(domain, source, check);
        }
        for (const {domain, source, checks} of globalThis.RouterWP?.compare(reports) ?? reports) {
            if (domain) get(domain);
            for (const check of checks) add(domain, source, check);
        }
        for (const route of routes) {
            const site = get(route.host);
            site.routes.push({service:route.service || '', state:route.state, panel:!!route.panel, healthAt:route.healthAt});
            if (activity && Object.hasOwn(activity,route.host)) {
                site.activity = activity[route.host];
                site.activityAt = activityAt;
            }
            for (const check of route.serviceChecks || []) {
                const earlier = reviewedServices.get(identity({...check,domain:site.name,source:'Сервис'}));
                const same = earlier && earlier.level === check.level && earlier.evidence === check.evidence;
                add(site.name,'Сервис',{...check,at:route.healthAt,...(same ? {review:true,change:earlier.change} : {})});
            }
            if (route.transport) {
                const previous = activeTransports.get(route.host);
                const same = previous && previous.level === route.transport.level && previous.evidence === route.transport.evidence;
                add(site.name, 'Router', same ? {...previous,review:true} : route.transport);
            }
            if (route.state === 'down' || route.state === 'online') {
                const down = route.state === 'down';
                add(site.name, 'Router', {
                    id:'availability', scope:route.service || 'Сервис', level:down ? 'medium' : 'ok',
                    title:'Доступность сервиса', evidence:down ? 'Router зафиксировал сбой сервиса.' : 'Сервис отвечает по данным Router.',
                    fix:down ? 'Сверьте назначение маршрута, состояние службы и журнал приложения.' : '',
                    verify:'После очередной штатной проверки обновите карту и сверьте статус.'
                });
            }
            for (const sample of route.observations || []) {
                site.addresses.push({ip:sample.ip, kind:'ingress', at:sample.seenAt, checkedAt:sample.checkedAt});
                for (const check of sample.checks || []) {
                    add(site.name, 'HTML', {...check, scope:sample.ip + ' → ' + (route.service || 'Сервис'), at:sample.checkedAt});
                }
            }
        }
        // Jobs arrive newest first. An IP-only report cannot establish a domain binding.
        const seen = new Set();
        for (const job of jobs) {
            const name = host(job.report?.host);
            if (!name || isIP(name) || job.state !== 'done' || seen.has(name)) continue;
            seen.add(name);
            const site = get(name);
            for (const ip of job.report.addresses) {
                site.addresses.push({ip, kind:'report', at:job.finishedAt || job.startedAt});
            }
            for (const item of job.report.web) {
                const cert = item.certificate;
                if (!cert) continue;
                const end = Date.parse(cert.notAfter);
                const days = Math.floor((end - Date.parse(job.startedAt)) / 86400000);
                const level = !cert.valid ? (cert.protocol ? 'high' : 'unknown') : days < 30 ? 'medium' : 'ok';
                add(name, 'TLS', {
                    id:'certificate', level, scope:item.url + ' · ' + item.ip, at:job.startedAt, title:'Сертификат HTTPS',
                    evidence:cert.valid ? 'На дату проверки оставалось полных дней до истечения — ' + days + '.' : cert.error || 'Нет данных о сертификате.',
                    fix:level === 'ok' ? '' : 'Сверьте имя, срок и цепочку сертификата на этом адресе. Проверьте автоматическое продление.',
                    verify:'Сверьте новый сертификат и дату проверки для того же адреса.'
                });
            }
        }
        for (const record of records) {
            get(record.name);
            if (!zone.has(record.name)) zone.set(record.name, {aliases:[], addresses:[]});
            const rr = zone.get(record.name);
            if (record.type === 'CNAME') rr.aliases.push(record.value);
            else rr.addresses.push(record.value);
        }
        // Bound both chain depth and total work for large alias fan-outs.
        let links = 0;
        for (const name of zone.keys()) {
            const site = get(name);
            let current = name;
            const visited = new Set();
            let problem = '', unknown = false;
            while (zone.has(current)) {
                if (visited.has(current)) { problem = 'Цикл CNAME'; break; }
                if (visited.size >= 16) { unknown = true; problem = 'Цепочка длиннее лимита в 16 имён'; break; }
                visited.add(current);
                const rr = zone.get(current);
                if (rr.aliases.length > 1 || (rr.aliases.length && rr.addresses.length)) {
                    problem = 'Конфликт записей CNAME для ' + current + '. Значения — ' +
                        [...rr.aliases, ...rr.addresses].slice(0, 5).join(', ') + '.';
                    break;
                }
                if (!rr.aliases.length) {
                    links += rr.addresses.length;
                    if (links > 30000) throw new Error('В зоне больше 30 000 связей с IP. Разделите выгрузку.');
                    for (const ip of rr.addresses) site.addresses.push({ip, kind:'zone'});
                    break;
                }
                current = rr.aliases[0];
                site.aliases.push(current);
            }
            if (problem || site.aliases.length) {
                const resolved = site.addresses.some(a => a.kind === 'zone');
                const missing = !resolved && (!problem || unknown);
                add(name, 'DNS', {
                    id:'alias', scope:'CNAME', title:'Цепочка CNAME',
                    level:missing ? 'unknown' : problem ? 'medium' : 'ok',
                    evidence:problem || (resolved ? 'В файле есть конечный адрес.' : 'В загруженной зоне нет адреса для ' + current + '. Запись может быть внешней.'),
                    fix:resolved ? '' : missing ? 'Сверьте конечную запись в авторитетной зоне.' : 'Проверьте конфликтующие записи. Оставьте одну цель CNAME без параллельных A или AAAA и без возврата к тому же имени.',
                    verify:'Загрузите свежую выгрузку и проверьте весь путь до A или AAAA.'
                });
            }
            const values = kind => unique(site.addresses.filter(a => a.kind === kind).map(a => a.ip));
            const declared = values('zone'), observed = values('report');
            if (declared.length && observed.length) {
                const same = declared.join() === observed.join();
                add(name, 'DNS', {
                    id:'difference', scope:'Зона и история', title:'Состав IP в двух источниках',
                    level:same ? 'ok' : 'info',
                    evidence:same ? 'Адреса совпадают.' : 'Выгрузка и последний отчёт дают разные наборы IP. Это возможно при CDN, ротации или смене DNS.',
                    fix:same ? '' : 'Сверьте даты и политику балансировки до изменения записей.',
                    verify:'Сравните данные одного периода.'
                });
            }
        }
        // A DNS target does not inherit the owner's service, IP, or availability.
        for (const {name,type,owner} of references) {
            const target = get(name);
            const address = target.addresses.some(a => a.kind==='zone');
            const maybeAlias = target.aliases.length && ['MX','NS','SRV'].includes(type);
            add(name,'DNS',{
                id:'target.'+type, scope:owner, title:'Цель записи '+type,
                level:maybeAlias ? 'low' : address ? 'ok' : 'unknown',
                evidence:owner+' → '+name+'. '+(maybeAlias ? 'Цель ведёт на псевдоним CNAME.' :
                    address ? 'В загруженной зоне найден адрес.' : 'В загруженных записях нет конечного адреса. Выгрузка может быть неполной.'),
                fix:maybeAlias ? 'Проверьте, можно ли заменить псевдоним прямым именем сервера с A или AAAA.' :
                    address ? '' : 'Сверьте назначение записи с полной зоной.',
                verify:'Повторно загрузите выгрузку и проверьте связь имени с адресом.'
            });
        }
        // A local SAN only establishes a name on a certificate. No DNS, TCP or
        // response details from another hostname should be copied to this site.
        for (const cert of certificateNames) {
            if (!hosts.has(cert.route) || !host(cert.name) || !Number.isFinite(Date.parse(cert.until))) continue;
            const observedAt = review?.history?.[0]?.at || at;
            const days = Math.floor((Date.parse(cert.until)-Date.parse(observedAt))/86400000);
            const expiry = new Date(cert.until).toISOString().slice(0,10);
            const duplicate = hosts.has(cert.name);
            add(cert.name,'TLS',{
                id:'san',scope:cert.route,title:'Имя в сертификате Router',
                level:duplicate ? 'info' : !cert.valid ? 'unknown' : days<14 ? 'low' : 'info',
                evidence:'Сертификат маршрута '+cert.route+' содержит '+cert.name+'. '+(cert.valid ?
                    'Срок действия до '+expiry+'.' : 'На момент сверки сертификат вне срока действия.'),
                fix:!duplicate && (!cert.valid || days<14) ? 'Уточните, используется ли этот сертификат, и проверьте его продление.' : '',
                verify:'Запись SAN подтверждает только наличие имени в локальном сертификате.', at:observedAt
            });
        }
        // Prefer the explicit zone supplied by the administrator. The server
        // knows registrable domains for its routes and previous local reports.
        const zones = unique(origins.filter(Boolean)).sort((a,b)=>a.length-b.length);
        for (const site of domains.values()) {
            const name=site.name;
            const root = zones.find(z=>name===z || name.endsWith('.'+z)) ||
                (Object.hasOwn(domainRoots,name) ? domainRoots[name] : '');
            if (root && (name===root || name.endsWith('.'+root))) site.root=root;
            if (site.routes.length || isIP(name) || !(zone.has(name) || site.checks.some(c=>c.id==='san' || c.id.startsWith('target.')))) continue;
            // Lack of a Router rule can be intentional (e.g. a mail server).
            add(name,'Router',{
                id:'coverage',scope:'Карта',level:'info',title:'Покрытие мониторингом',
                evidence:name.startsWith('*.') ? 'Шаблон DNS или сертификата. Конкретные имена по нему не создаются.' :
                    'Нет отдельного маршрута Router. Штатный мониторинг сервиса для этого имени недоступен.',
                fix:'', verify:'Сверьте назначение имени с DNS и правилами Router. Для почтовых и других внешних сервисов отсутствие маршрута может быть штатным.'
            });
        }
        return summarize(domains, checks);
    }

    function summarize(domains, checks) {
        checks.sort((a,b) => levels.indexOf(a.level) - levels.indexOf(b.level) || a.domain.localeCompare(b.domain));
        const sites = [...domains.values()].sort((a,b) => a.name.localeCompare(b.name));
        for (const site of sites) {
            site.ips = unique(site.addresses.map(a => a.ip));
            site.services = unique(site.routes.map(r => r.service).filter(Boolean));
            site.issues = site.checks.filter(actionable).length;
        }
        return {sites, checks};
    }

    function search(sites, query, filter = 'all') {
        const text = query.trim().toLowerCase();
        const canonical = host(text);
        const exactIP = isIP(canonical);
        return sites.filter(site => {
            if (filter === 'issues' && !site.issues) return false;
            if (filter === 'no-route' && site.routes.length) return false;
            if (filter === 'no-ip' && site.ips.length) return false;
            if (filter === 'observed' && !site.addresses.some(a => a.kind === 'ingress')) return false;
            if (!text) return true;
            if (text.startsWith('http://') || text.startsWith('https://')) return site.services.includes(text);
            const serviceHosts = site.services.map(s => host(new URL(s).hostname));
            if (exactIP) return site.ips.includes(canonical) || serviceHosts.includes(canonical) || site.name === canonical;
            return [site.name, ...site.ips, ...site.aliases, ...site.services].some(value =>
                value.includes(text) || (canonical && value.includes(canonical)));
        });
    }

    function snapshot(model, at) {
        const sites = model.sites.map(({name, addresses, aliases, routes, root}) => ({name, addresses, aliases, routes, ...(root ? {root} : {})}));
        return {format:'router-inventory/1', at, sites, checks:model.checks};
    }

    // Never use archived rows as live evidence or as arguments for a request.
    // Reconstruct derived data from plain, bounded fields for viewing only.
    function openSnapshot(data) {
        const invalid = () => { throw new Error('Файл не является корректным снимком карты Router версии 1.'); };
        const validDate = s => typeof s === 'string' && s.length <= 40 && Number.isFinite(Date.parse(s));
        const optionalDate = s => s === undefined || validDate(s);
        const canonical = x => typeof x === 'string' && x.length && host(x) === x;
        const service = value => {
            if (value === '') return true;
            if (typeof value !== 'string' || value.length > 512) return false;
            const parts = value.match(/^https?:\/\/(\[[a-f0-9:.]+\]|[a-z0-9.-]+):([1-9]\d{0,4})$/);
            if (!parts || +parts[2] > 65535) return false;
            try { return !!host(new URL(value).hostname); } catch { return false; }
        };
        if (data?.format !== 'router-inventory/1' || !validDate(data.at) || !Array.isArray(data.sites) ||
            !Array.isArray(data.checks) || data.sites.length > 20000 || data.checks.length > 60000) invalid();
        const domains = new Map(), checks = [];
        for (const site of data.sites) {
            if (!site || !canonical(site.name) || domains.has(site.name) || !Array.isArray(site.routes) ||
                !Array.isArray(site.addresses) || !Array.isArray(site.aliases) || site.aliases.length > 16 ||
                site.aliases.some(a => !canonical(a)) ||
                site.routes.some(r => !r || !service(r.service) || !optionalDate(r.healthAt) ||
                    !['online','paused','down','pending'].includes(r.state) || typeof r.panel !== 'boolean') ||
                site.addresses.some(a => !a || !canonical(a.ip) || !isIP(a.ip) || !optionalDate(a.at) ||
                    !optionalDate(a.checkedAt) || !['ingress','zone','report'].includes(a.kind))) invalid();
            if (site.root !== undefined && (!canonical(site.root) || isIP(site.root) || site.root.startsWith('*.') ||
                (site.name!==site.root && !site.name.endsWith('.'+site.root)))) invalid();
            domains.set(site.name, {name:site.name, addresses:site.addresses, aliases:site.aliases, routes:site.routes, checks:[],root:site.root});
        }
        for (const row of data.checks) {
            if (!row || !levels.includes(row.level) || !optionalDate(row.at) ||
                !['Router','Сервис','HTML','DNS','TLS','npm audit','Trivy','WPProbe','WP-CLI','Wapiti','govulncheck','lynis','ssh-audit','testssl','Ubuntu USN'].includes(row.source) ||
                !['domain','scope','id','title','fix','verify','evidence'].every(k => typeof row[k] === 'string' && row[k].length <= 4096) ||
                row.domain && !domains.has(row.domain)) invalid();
            checks.push(row);
            if (row.domain) domains.get(row.domain).checks.push(row);
        }
        return summarize(domains, checks);
    }

    // Treat missing data as a change in coverage. Only an explicit pass for
    // the same control and scope can confirm a correction.
    // Several route keys may normalize to one host. A pass cannot override
    // a simultaneous failure for the same endpoint.
    function byIdentity(checks) {
        const rows = new Map();
        for (const row of checks) {
            const key = identity(row), old = rows.get(key);
            if (!old || levels.indexOf(row.level) < levels.indexOf(old.level)) rows.set(key, row);
        }
        return rows;
    }
    function changes(model, previous) {
        const invalid = () => { throw new Error('Выберите JSON-снимок карты Router, версия 1.'); };
        if (previous?.format !== 'router-inventory/1' || !Number.isFinite(Date.parse(previous.at)) ||
            !Array.isArray(previous.sites) || !Array.isArray(previous.checks)) invalid();
        const notes = [];
        for (const row of previous.checks) {
            if (!row || !levels.includes(row.level) ||
                !['domain','source','scope','id','title'].every(k => typeof row[k] === 'string' && row[k].length <= 1024)) invalid();
        }
        const old = byIdentity(previous.checks);
        for (const row of byIdentity(model.checks).values()) {
            const id = identity(row), before = old.get(id);
            old.delete(id);
            if (actionable(row) && !actionable(before || {})) {
                notes.push({label:before?.level === 'ok' ? 'Ухудшение' : 'Впервые в отчёте', ...describe(row)});
            } else if (actionable(before || {}) && !actionable(row)) {
                notes.push({label:row.level === 'ok' ? 'Исправлено' : 'Нет подтверждения', ...describe(row)});
            } else if (before && actionable(row) && before.level !== row.level) {
                notes.push({label:'Сменился приоритет', ...describe(row)});
            }
        }
        for (const row of old.values()) {
            if (actionable(row)) notes.push({label:'Нет подтверждения', ...describe(row)});
        }
        const earlier = new Map();
        for (const site of previous.sites) {
            if (!site || !host(site.name) || !Array.isArray(site.routes) || !Array.isArray(site.addresses) ||
                !Array.isArray(site.aliases) || site.routes.some(r => typeof r?.service !== 'string' || r.service.length > 512) ||
                site.addresses.some(a => !host(a?.ip) || !isIP(a.ip) || !['ingress','zone','report'].includes(a.kind)) ||
                site.aliases.some(a => !host(a))) invalid();
            earlier.set(site.name, site);
        }
        for (const site of model.sites) {
            const before = earlier.get(site.name);
            if (!before) notes.push({label:'Новое имя', subject:site.name});
            else {
                for (const [label, values] of [
                    ['Сервис', s => unique(s.routes.map(r => r.service))],
                    ['DNS-зона', s => [...s.aliases, ...unique(s.addresses.filter(a => a.kind === 'zone').map(a => a.ip))]],
                    ['Вход Router', s => unique(s.addresses.filter(a => a.kind === 'ingress').map(a => a.ip))],
                    ['DNS из истории', s => unique(s.addresses.filter(a => a.kind === 'report').map(a => a.ip))]
                ]) {
                    const a = values(before).join(', '), b = values(site).join(', ');
                    if (a !== b) notes.push({label, subject:site.name, detail:(a || 'нет данных') + ' → ' + (b || 'нет данных')});
                }
            }
            earlier.delete(site.name);
        }
        for (const name of earlier.keys()) notes.push({label:'Нет в текущих данных', subject:name});
        return notes;
    }

    function describe(row) {
        return {subject:[row.domain, row.title].filter(Boolean).join(' · '), detail:row.source + ' · ' + row.scope};
    }

    globalThis.RouterInventory = Object.freeze({build, search, actionable, snapshot, openSnapshot, changes});
})();
