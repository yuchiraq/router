(() => {
    const section = document.getElementById('map-checks');
    const onMap=()=>!section.hidden && !document.getElementById('audit-map').hidden;
    const output=document.getElementById('check-output');
    const outputToggle=document.getElementById('check-output-toggle');
    const optionsToggle=document.getElementById('check-options-toggle');
    const optionsPanel=document.getElementById('check-options');
    optionsToggle.onclick=()=>{
        optionsPanel.hidden=!optionsPanel.hidden;
        optionsToggle.setAttribute('aria-expanded',String(!optionsPanel.hidden));
    };
    function showOutput(show) {
        output.hidden=!show;
        outputToggle.setAttribute('aria-expanded',String(show));
        outputToggle.textContent=show?'Свернуть результаты':'Результаты и история';
        if (show) window.dispatchEvent(new Event('router-network-view'));
        else if (location.hash==='#network') window.history.replaceState(null,'',location.pathname+location.search);
    }
    outputToggle.onclick=()=>{
        showOutput(output.hidden);
        if (!output.hidden) refresh();
        else schedule();
    };
    document.getElementById('check-hide').onclick=()=>{
        showOutput(false);
        outputToggle.focus();
        section.scrollIntoView({block:'start'});
    };
    window.addEventListener('router-network-collapse',()=>showOutput(false));
    const form = document.getElementById('diagnostics-form');
    const start = document.getElementById('diagnostics-start');
    const cancel = document.getElementById('diagnostics-cancel');
    const download = document.getElementById('diagnostics-download');
    const status = document.getElementById('diagnostics-status');
    const report = document.getElementById('diagnostics-report');
    const history = document.getElementById('diagnostics-history');
    const onlyOpen = document.getElementById('diagnostics-only-open');
    const time = new Intl.DateTimeFormat('ru-RU', {dateStyle:'short',timeStyle:'short'});
    const states = {running:'Проверяется',stopping:'Останавливаем…',done:'Завершено',failed:'Не завершено',cancelled:'Отменено'};
    const portStates = {open:'Открыт',closed:'Отказ в соединении',timeout:'Нет ответа (тайм-аут)',unreachable:'Недоступен',cancelled:'Не завершено'};
    let data = {jobs:[],retryIn:0};
    let selected;
    let timer;
    let busy = false;
    let expired = false;
    let rendered;
    const assets=RouterAssets;
    function appendIP(cell, ip) {
        const info=data.addressBook?.[ip], note=assets.warning(info);
        const description=[assets.describe(info),assets.os(ip)].filter(Boolean).join(' · ');
        if (description) cell.append(element('div',description,'asset-meta'));
        if (note) cell.append(element('div',note,'ip-warning'));
    }

    function element(tag, text, className) {
        const el = document.createElement(tag);
        if (text !== undefined) el.textContent = text;
        if (className) el.className = className;
        return el;
    }
    // Keep the selected run independent from the current proxy map. Opening
    // evidence navigates within this page, never to the reported URL.
    const overview=document.getElementById('network-summary');
    function showResponse(index) {
        const response=document.getElementById('diagnostics-web-results').children[index];
        if (!response) return;
        response.open=true;
        response.querySelector('summary').focus({preventScroll:true});
        response.scrollIntoView({block:'start'});
    }
    function renderSummary(job) {
        const summary=RouterSiteAudit.reportSummary(job);
        const expanded=new Set([...overview.querySelectorAll('details[open]')].map(d=>d.dataset.key));
        overview.replaceChildren();
        overview.hidden=!summary;
        if (!summary) return;
        const heading=element('div',undefined,'audit-bar');
        heading.append(element('h3','Сводка проверки'));
        if (summary.state!=='done') heading.append(element('strong','Неполный результат','run-caution'));
        overview.append(heading);
        const web=job.report.web || [];
        const metrics=element('div',undefined,'run-metrics');
        function metric(name,n,total) {
            const item=element('div');
            item.append(element('span',name),element('strong',total ? n+' из '+total : 'Нет данных'));
            metrics.append(item);
        }
        const certs=web.filter(w=>w.certificate);
        metric('IP в проверке',summary.tested,summary.dns);
        metric('Ответы HTTP и HTTPS',summary.responses,summary.web);
        metric('Успешные проверки TLS',certs.filter(w=>w.certificate.valid).length,certs.length);
        metric('Успешные подключения TCP',summary.open,summary.connections);
        overview.append(metrics);
        function group(title,indexes,kind,notes) {
            const detail=element('details',undefined,'run-group');
            detail.dataset.key=JSON.stringify([job.id,kind,title]);
            detail.dataset.kind=kind;
            detail.open=expanded.has(detail.dataset.key);
            const label=element('summary',title);
            label.append(element('small','Записей · '+indexes.length));
            detail.append(label);
            if (notes) {
                for (const note of new Set(notes.filter(Boolean))) detail.append(element('p',note,'audit-muted'));
            }
            const links=element('div',undefined,'run-links');
            for (const i of indexes) {
                const item=web[i];
                const link=element('button',[item.url,item.ip,item.status ? 'HTTP '+item.status : 'Нет ответа'].filter(Boolean).join(' · ')+' →','audit-link');
                link.type='button';
                link.onclick=()=>showResponse(i);
                links.append(link);
            }
            detail.append(links);
            overview.append(detail);
        }
        if (summary.errors) {
            const failed=web.map((item,i)=>item.error || !item.status ? i : -1).filter(i=>i>=0);
            group('Неполные ответы и ошибки соединения',failed,'error',failed.map(i=>web[i].error));
        }
        if (!summary.web) {
            overview.append(element('p','В этом запуске нет результатов проверки HTTP и HTTPS.','audit-muted'));
        } else if (!summary.warnings.length && !summary.errors && summary.state==='done') {
            overview.append(element('p','В полученных ответах нет предупреждений по выполненным проверкам.','audit-muted'));
        }
        for (const [kind,rows] of [['warning',summary.warnings],['info',summary.notices]]) {
            if (!rows.length) continue;
            const label=kind==='warning' ? 'Замечания' : 'Сведения';
            overview.append(element('h4',label+' · '+rows.length));
            for (const {title,indexes} of rows) {
                const notes=indexes.flatMap(i=>web[i].findings.filter(f=>f.level===kind && f.title===title).map(f=>f.detail));
                group(title,indexes,kind,notes);
            }
        }
        if (assets.normalize(summary.host)) {
            overview.append(element('p','Результат относится к самому IP. Сайты с разными доменными именами на этом адресе могут отвечать по-разному.','audit-muted run-scope'));
        }
    }

    function active() { return data.jobs.find(job => ['running','stopping'].includes(job.state)); }
    function selectedJob() { return data.jobs.find(job => job.id === selected) || data.jobs[0]; }
    function render() {
        start.disabled = expired || busy || !!active() || data.retryIn > 0;
        const job = selectedJob();
        document.getElementById('diagnostics-empty').hidden = !!job;
        report.hidden = !job;
        download.hidden = !job?.report;
        cancel.hidden = !job || !['running','stopping'].includes(job.state);
        cancel.disabled = busy || job?.state === 'stopping';
        status.textContent = active() ? 'Проверка идёт на сервере. Можно перейти в другой раздел.' : data.retryIn ? `Повторная проверка через ${data.retryIn} с` : '';
        const key = JSON.stringify([data.jobs,job?.id,onlyOpen.checked,data.addressBook,data.host]);
        window.dispatchEvent(new CustomEvent('router-network-result',{detail:{
            key:job ? job.id+'|'+job.state : '',
            complete:job?.state==='done',
            target:job?.report?.host || RouterZone.normalizeHost(job?.target)
        }}));
        if (key === rendered) return;
        rendered = key;
        history.replaceChildren();
        for (const entry of data.jobs) {
            const row = element('li');
            const button = element('button'); button.type = 'button';
            button.setAttribute('aria-current', String(entry.id === job?.id));
            button.append(element('span', entry.target), element('small', `${time.format(new Date(entry.startedAt))} · ${states[entry.state]}`));
            button.onclick = () => { selected = entry.id; render(); };
            row.append(button); history.append(row);
        }
        renderSummary(job);
        if (!job) return;
        document.getElementById('diagnostics-report-title').textContent = job.target;
        document.getElementById('diagnostics-report-meta').textContent = `${time.format(new Date(job.startedAt))} · ${states[job.state]}`;
        document.getElementById('diagnostics-running').hidden = !['running','stopping'].includes(job.state);
        const error = document.getElementById('diagnostics-error'); error.hidden = !job.error; error.textContent = job.error || '';
        const addresses = document.getElementById('diagnostics-addresses'); addresses.replaceChildren();
        const web = document.getElementById('diagnostics-web-results');
        const openDetails = new Set([...web.querySelectorAll('details[open]')].map(el => el.dataset.key));
        web.replaceChildren();
        const result = job.report;
        if (result) {
            for (const ip of result.addresses || []) {
                const addr=element('dd',ip);
                appendIP(addr,ip);
                if (!assets.os(ip)) addr.append(element('div','ОС неизвестна','asset-meta'));
                if (assets.normalize(ip)) {
                    const review=element('button','Связи IP на карте →','audit-link address-review');
                    review.type='button';
                    review.onclick=()=>window.dispatchEvent(new CustomEvent('router-ip-review',{detail:{ip}}));
                    addr.append(review);
                }
                addresses.append(element('dt',result.testedAddresses?.includes(ip) ? 'Проверен' : 'Адрес DNS'),addr);
            }
            for (const item of result.web || []) {
                const detail = element('details', undefined, 'diagnostics-web'); detail.dataset.key = `${job.id}:${item.url}:${item.ip}`;
                detail.open = openDetails.has(detail.dataset.key) || result.web.length === 1;
                const summary = element('summary'); summary.append(element('span',item.url), element('span',item.status ? `HTTP ${item.status}` : 'Нет ответа'));
                detail.append(summary,element('p',`IP: ${item.ip}${item.redirect ? ` · Переход: ${item.redirect}` : ''}`,'diagnostics-web-meta'));
                appendIP(detail,item.ip);
                if (item.certificate) {
                    const cert = item.certificate;
                    detail.append(element('p',[cert.protocol, cert.notAfter && !cert.notAfter.startsWith('0001') ? `Сертификат до ${time.format(new Date(cert.notAfter))}` : '', cert.issuer].filter(Boolean).join(' · '),'diagnostics-web-meta'));
                }
                const findings = element('ul',undefined,'diagnostics-findings');
                const all = [...(item.findings || [])];
                if (item.error) all.unshift({level:'warning',title:'Не удалось получить HTTP-ответ',detail:item.error});
                for (const finding of all) {
                    const row = element('li'); row.dataset.level = finding.level;
                    const icon = element('span',undefined,'diagnostics-finding-icon');icon.setAttribute('aria-hidden','true');
                    const copy = element('div'); copy.append(element('strong',finding.title),element('p',finding.detail));row.append(icon,copy);findings.append(row);
                }
                detail.append(findings);
                const headers = element('dl',undefined,'diagnostics-header-values');
                for (const [name,value] of Object.entries(item.headers || {})) headers.append(element('dt',name),element('dd',value));
                detail.append(headers); web.append(detail);
            }
        }
        const ports = result?.ports || [];
        document.getElementById('diagnostics-port-results').hidden = !ports.length;
        document.getElementById('diagnostics-port-summary').textContent = `Открыто ${ports.filter(port=>port.state==='open').length} из ${ports.length} проверенных соединений. Версии берутся из инвентаризации за последние 30 минут при точном совпадении IP и порта.`;
        const rows = document.getElementById('diagnostics-port-rows'); rows.replaceChildren();
        const filtered = ports.filter(port=>!onlyOpen.checked || port.state==='open');
        for (const port of filtered) {
            const row = element('tr'); row.dataset.state = port.state;
            const ip=element('td',port.ip);
            appendIP(ip,port.ip);
            const app=element('td'), update=element('td');
            const p=port.state==='open' && assets.software(port.ip,port.number);
            if (p) {
                app.append(element('strong',p.product+' '+p.installed),element('div',p.source,'asset-meta'));
                if (p.replaced) app.append(element('div','Установленный пакет. Версия работающего процесса неизвестна.','asset-update'));
                const label=p.status==='update' ? 'Доступно обновление' : p.status==='current' ? 'Совпадает с APT' : 'Без сравнения';
                update.append(element('strong',label,'asset-'+p.status),element('div',p.difference,'asset-meta'));
            } else {
                app.textContent=port.service ? port.service+' · по номеру порта' : '—';
                if (port.state==='open') app.append(element('div','Версия неизвестна','asset-meta'));
                update.textContent=port.state==='open' ? 'Нет данных' : '—';
            }
            row.append(ip,element('td',port.number),app,update,element('td',portStates[port.state] || port.state),element('td',port.latencyMS+' мс'));
            rows.append(row);
        }
        if (!filtered.length) { const row = element('tr'); const cell = element('td','Открытых портов в проверенном списке не найдено');cell.colSpan=6;row.append(cell);rows.append(row); }
    }

    async function request(url, options) {
        const response = await fetch(url,{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(8000),...options,headers:{Accept:'application/json','X-Router-Request':'1',...options?.headers}});
        if (response.status === 401) { expired = true; throw new Error('Сеанс завершён. Войдите в панель снова.'); }
        if (!response.ok) throw new Error((await response.text()).trim());
        const responseData=await response.json();
        assets.setHost(responseData.host);
        return responseData;
    }
    function schedule() {
        clearTimeout(timer);
        if (!expired && !document.hidden && onMap() && (!output.hidden || active() || data.retryIn)) timer = setTimeout(refresh,active() ? 2000 : data.retryIn ? 3000 : 15000);
    }
    async function refresh() {
        if (busy || document.hidden || !onMap() || (output.hidden && !active() && !data.retryIn)) {schedule();return;}
        busy=true;
        try {data=await request('/diagnostics/data');busy=false;render();}
        catch(error){status.textContent=window.RouterUI.errorMessage(error);start.disabled=expired || !!active() || data.retryIn > 0;}
        finally{busy=false;schedule();}
    }
    form.addEventListener('submit',async event=>{
        event.preventDefault();
        if (!onMap() || busy || active()) return;
        busy=true; start.disabled=true; clearTimeout(timer);
        try{
            const options={target:document.getElementById('diagnostics-target').value.trim(),ports:document.getElementById('diagnostics-port-list').value,checkPorts:document.getElementById('diagnostics-ports').checked,checkWeb:document.getElementById('diagnostics-web').checked,authorized:document.getElementById('diagnostics-authorized').checked};
            data=await request('/diagnostics/run',{method:'POST',headers:{Accept:'application/json','Content-Type':'application/json','X-Router-Request':'1'},body:JSON.stringify(options)});
            selected=data.jobs[0]?.id;busy=false;
            if (onMap()) showOutput(true);
            render();
        }catch(error){busy=false;render();status.textContent=window.RouterUI.errorMessage(error);}
        finally{busy=false;schedule();}
    });
    cancel.onclick=async()=>{
        if(busy)return;
        busy=true;cancel.disabled=true;
        try{data=await request('/diagnostics/cancel',{method:'POST',headers:{Accept:'application/json','Content-Type':'application/x-www-form-urlencoded','X-Router-Request':'1'},body:new URLSearchParams({id:selectedJob().id})});busy=false;render();}
        catch(error){status.textContent=window.RouterUI.errorMessage(error);cancel.disabled=false;}
        finally{busy=false;schedule();}
    };
    onlyOpen.onchange=render;
    window.addEventListener('router-inventory-changed',()=>{rendered=undefined;if (onMap()) render();});
    download.onclick=()=>{
        const job=selectedJob();if(!job?.report)return;
        const url=URL.createObjectURL(new Blob([JSON.stringify(job,null,2)],{type:'application/json'}));
        const link=element('a');link.href=url;link.download=`router-diagnostics-${job.id}.json`;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    };
    document.addEventListener('visibilitychange',()=>{if(document.hidden)clearTimeout(timer);else refresh();});
    window.addEventListener('router-audit-mode', () => {
        if (!onMap()) {
            clearTimeout(timer);
            if (location.hash==='#network') window.history.replaceState(null,'',location.pathname+location.search);
        } else refresh();
    });
    function openNetwork() {
        if (location.hash!=='#network' || section.hidden) return;
        if (!onMap()) document.getElementById('tab-map').click();
        showOutput(true);
        refresh();
        section.scrollIntoView({block:'start'});
    }
    window.addEventListener('hashchange',openNetwork);
    openNetwork();
})();
