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

    function mount({node, button, showResults, addReport, selectSite}) {
        const panel = document.getElementById('ip-review');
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
                const actions=node('div',undefined,'audit-actions');
                if (!sites.some(s=>s.name===ip)) actions.append(button('Отчёт на сам IP',()=>addReport(ip),'audit-link report-for-ip'));
                actions.append(history);
                head.append(actions);
            }
            panel.append(head);
            if (!sites.length) {
                intro.append(node('p',archive ? 'В этой выборке снимка нет сайтов по адресу.' :
                    'Нет связанных сайтов в выборке. Для отчёта с доменом сначала добавьте его DNS-зону.','audit-muted'));
                return;
            }
            const summary = totals(sites.flatMap(s=>s.checks));
            const reported = new Set(files.filter(f=>sources.includes(f.source)).map(f=>f.domain));
            const covered = sites.filter(s=>reported.has(s.name)||s.checks.some(c=>sources.includes(c.source))).length;
            const stats = node('div',undefined,'ip-audit-stats');
            for (const [label,n] of [['Сайтов',sites.length],['С веб-отчётом',covered],['Замечаний',summary.issues],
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
                if (!archive && !site.name.includes('*')) choices.append(button('Добавить отчёт',()=>addReport(site.name),'btn btn-secondary'));
            }
            panel.append(choices);
            if (sites.length>1) panel.append(node('p','Итоги по всем сайтам в выборке. Отчёт относится только к выбранному сайту.','audit-muted'));
        }

        function siteReports(box,site,archive,files) {
            const reports = summarize(site,files);
            if (!reports.length && (archive || site.name.includes('*'))) return;
            const section = node('div',undefined,'site-audit');
            const head = node('div',undefined,'audit-bar');
            head.append(node('strong','Веб-отчёты'));
            if (!archive && !site.name.includes('*')) head.append(button('+ Добавить',()=>addReport(site.name),'audit-link add-site-report'));
            section.append(head);
            if (!reports.length) section.append(node('p','WPProbe, Wapiti или WP-CLI · JSON','audit-muted'));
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
        return {review,siteReports};
    }
    globalThis.RouterSiteAudit=Object.freeze({mount,summarize,roles});
})();
