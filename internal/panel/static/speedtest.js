(() => {
    'use strict';
    const $ = id => document.getElementById('speed-' + id);
    const api = '/stats/speedtest';
    const fmt = new Intl.NumberFormat('ru-RU', {maximumFractionDigits:2});
    const number = value => Number.isFinite(value) ? fmt.format(value) : '—';
    const clock = new Intl.DateTimeFormat('ru-RU', {timeZone:'Europe/Minsk',year:'numeric',
        month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
    const stamp = at => at && Number.isFinite(Date.parse(at)) ? clock.format(new Date(at)) : '—';
    const date = day => day.split('-').reverse().join('.');
    const dateKey = at => {
        const parts = Object.fromEntries(clock.formatToParts(new Date(at)).map(p=>[p.type,p.value]));
        return {day:[parts.year,parts.month,parts.day].join('-'),hour:Number(parts.hour)};
    };
    const station = s => [s.provider,s.name || s.server].filter(Boolean).join(' · ');
    const labels = {
        disabled:'На сервере нет доступных сервисов проверки.',
        idle:'Замер временно нагружает канал сервера.',
        running:'Измеряем скорость на сервере…', stopping:'Останавливаем тест…',
        cancelled:'Замер отменён.', done:'Замер завершён.', failed:'Ошибка замера.',
        interrupted:'Замер прерван.'
    };
    const active = s => s?.state === 'running' || s?.state === 'stopping';
    const el = (tag,text,cls) => {
        const e = document.createElement(tag);
        if (text != null) e.textContent = text;
        if (cls) e.className = cls;
        return e;
    };
    const feedback = (msg,error) => window.RouterUI.announce(msg,error);
    const explanation = err => err.name === 'TimeoutError' ? 'Сервер не ответил вовремя.' : window.RouterUI.errorMessage(err);
    function linkResult(container,url) {
        if (typeof url!=='string' || !/^https:\/\/www\.speedtest\.net\/result\/(?:c\/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9]{1,24})$/i.test(url)) return;
        const link = el('a','Результат Speedtest','speed-source');
        link.href = url;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        container.append(link);
    }

    // Both rates must come from the router, never from the server interface.
    function quietWAN(row) {
        const sample = row.usage?.wan;
        if (!sample || sample.rxUnknown || sample.txUnknown || row.usage.busy || row.usage.wanState==='packets' ||
            !(sample.seconds>=30) || !(row.tariffDown>0 && row.tariffUp>0)) return false;
        return sample.rx>=0 && sample.tx>=0 && Number.isFinite(sample.rx) && Number.isFinite(sample.tx) &&
            sample.rx < row.tariffDown*.05 && sample.tx < row.tariffUp*.05;
    }

    let state, poll, expired = false, writing = false, statusRequest;
    let servers = [], report, reportRequest, updatedAt = 0, printing = false;
    const manual = {provider:$('provider'),server:$('server')};
    const scheduled = {provider:$('auto-provider'),server:$('auto-server')};
    const choices = pair => pair===manual ? servers : servers.filter(s=>!s.manualOnly);
    function warnInternational() {
        $('international').hidden = !servers.find(s=>s.id===manual.server.value)?.manualOnly;
    }
    function selectServers(pair, id) {
        const items = choices(pair).filter(s=>s.provider === pair.provider.value);
        pair.server.replaceChildren(...items.map(s=>new Option(s.name,s.id)));
        if (items.some(s=>s.id===id)) pair.server.value = id;
        if (pair===manual) warnInternational();
    }
    function selectProviders(pair,id) {
        const items = choices(pair);
        const selected = items.find(s=>s.id===id) || items[0];
        pair.provider.replaceChildren(...Array.from(new Set(items.map(s=>s.provider)),v=>new Option(v,v)));
        if (selected) pair.provider.value = selected.provider;
        selectServers(pair,id);
    }
    for (const pair of [manual,scheduled]) pair.provider.onchange = () => selectServers(pair);
    manual.server.onchange = warnInternational;

    function toggleOptions(show) {
        $('config').setAttribute('aria-expanded',String(show));
        $('options').hidden = !show;
        $('form-error').hidden = true;
        if (!show) return;
        const s = state.settings;
        selectProviders(scheduled,s.server);
        $('automatic').checked = s.automatic;
        $('isp').value = s.isp || '';
        $('tariff-down').value = s.tariffDown || '';
        $('tariff-up').value = s.tariffUp || '';
    }
    $('config').onclick = () => toggleOptions($('options').hidden);
    $('options').onsubmit = event => {
        event.preventDefault();
        $('form-error').hidden = true;
        update('PUT',{automatic:$('automatic').checked,server:scheduled.server.value || state.settings.server,isp:$('isp').value.trim(),
            tariffDown:Number($('tariff-down').value),tariffUp:Number($('tariff-up').value)});
    };

    const rates = s => s ? '↓ ' + number(s.rxUnknown ? null : s.rx) + '   ↑ ' + number(s.txUnknown ? null : s.tx) : '—';
    const packets = usage => usage?.wanState==='packets' && !usage.busy && usage.wanPackets;
    function interfaceInfo(s) {
        const fields = [s.name, s.linkMbps>0 && number(s.linkMbps)+' Мбит/с',s.seconds+' с'];
        if (s.rxErrors!=null && s.txErrors!=null) fields.push('Ошибок ' + (s.rxErrors+s.txErrors));
        if (s.rxDropped!=null && s.txDropped!=null) fields.push('Сброшено ' + (s.rxDropped+s.txDropped));
        return fields.filter(Boolean).join(' · ');
    }
    function renderUsage(usage) {
        $('usage').hidden = !usage;
        if (!usage) return;
        for (const [prefix,key] of [['host','server'],['wan','wan']]) {
            const packetRate = key==='wan' && packets(usage);
            if (packetRate) {
                $('wan-rate').textContent = rates(packetRate)+' пак./с';
                $('wan-info').textContent = 'За '+packetRate.seconds+' с · Роутер сообщает только число пакетов. Объём трафика всей сети неизвестен.';
                continue;
            }
            const sample = usage[key];
            const reason = usage.busy ? 'busy' : usage[key+'State'];
            $(prefix+'-rate').textContent = sample ? rates(sample)+' Мбит/с' : ({
                warming:'Собираем данные…',busy:'Пауза на время теста',disabled:'Сбор отключён'
            }[reason] || 'Нет данных');
            $(prefix+'-info').textContent = sample ? interfaceInfo(sample) :
                key==='wan' ? 'Для общего трафика нужны счётчики WAN роутера.' : 'Только трафик сервера, включая локальный обмен.';
        }
    }

    function controls() {
        const blocked = expired || writing;
        const unavailable = !state || state.state === 'disabled' || !servers.length;
        $('start').disabled = blocked || unavailable || active(state) || state.retry_in>0;
        $('stop').disabled = blocked || state?.state==='stopping';
        $('config').disabled = blocked || !state?.settings || state.settingsReadOnly || !state.historyAvailable || unavailable;
        for (const control of $('options').elements) control.disabled = $('config').disabled;
        const manualOnly = !choices(scheduled).length;
        if (manualOnly) $('automatic').disabled = scheduled.provider.disabled = scheduled.server.disabled = true;
        $('hours').hidden = manualOnly;
        $('no-auto').hidden = !manualOnly;
        scheduled.provider.parentElement.hidden = scheduled.server.parentElement.hidden = manualOnly;
        manual.provider.disabled = manual.server.disabled = blocked || unavailable || active(state);
    }
    function renderStatus(data) {
        const finished = active(state) && !active(data) || state && state.last?.at !== data.last?.at;
        state = data;
        if (JSON.stringify(servers)!==JSON.stringify(data.servers || [])) {
            servers = data.servers || [];
            selectProviders(manual,manual.server.value || data.settings?.server);
            if (!$('options').hidden) selectProviders(scheduled,scheduled.server.value);
            filterOptions();
        }
        const focus = document.activeElement;
        $('start').hidden = active(data);
        $('stop').hidden = !active(data);
        $('stage').dataset.state = $('status').dataset.state = data.state;
        $('status').textContent = data.error || labels[data.state] || 'Нет данных о состоянии проверки.';
        $('cooldown').hidden = !data.retry_in;
        $('cooldown').textContent = data.retry_in ? 'Повтор через '+data.retry_in+' с' : '';
        const config = data.settings;
        const target = servers.find(s=>s.id===config?.server);
        const plan = config?.automatic ? ['Каждые 4 ч',target && station(target),
            data.nextAt && 'следующий замер '+stamp(data.nextAt)].filter(Boolean).join(' · ') : 'Автозамеры выключены';
        $('plan').textContent = data.historyAvailable ? plan+' · время Минска' : 'История и расписание недоступны';
        const last = data.last;
        for (const id of ['download','upload','ping','jitter']) $(id).textContent = number(last?.[id]);
        $('result').hidden = !last;
        if (last) {
            $('result').textContent = ['Последний успешный замер '+stamp(last.at),last.isp,station(last),
                Number.isFinite(last.loss) && 'Потери '+number(last.loss)+'%'].filter(Boolean).join(' · ');
            linkResult($('result'),last.resultUrl);
        }
        renderUsage(data.usage);
        controls();
        if (focus===$('start') && active(data)) $('stop').focus();
        if (focus===$('stop') && $('stop').hidden) $('status').focus();
        if (!$('history').hidden && !reportRequest && !printing && (finished || Date.now()-updatedAt>300000)) loadReport(false);
    }

    async function request(url,opts) {
        const res = await fetch(url,{cache:'no-store',redirect:'error',headers:{
            Accept:'application/json','X-Router-Request':'1',...(opts.body && {'Content-Type':'application/json'})
        },...opts});
        if (res.status===401) {
            expired = true;
            clearTimeout(poll);
            controls();
            $('report').hidden = $('csv').hidden = true;
            $('print').disabled = true;
            $('status').textContent = 'Сессия завершена. Войдите снова.';
            throw new Error($('status').textContent);
        }
        if (!res.ok) throw new Error((await res.text()).trim() || 'Не удалось получить данные.');
        return res.json();
    }
    async function update(method='GET',payload) {
        if (expired || writing || document.hidden && method==='GET') return;
        clearTimeout(poll);
        statusRequest?.abort();
        const controller = statusRequest = new AbortController();
        writing = method!=='GET';
        controls();
        let retry = false;
        try {
            const data = await request(api,{method,signal:AbortSignal.any([controller.signal,AbortSignal.timeout(10000)]),
                body:payload ? JSON.stringify(payload) : undefined});
            if (controller.signal.aborted || expired) return;
            writing = false;
            renderStatus(data);
            if (method==='PUT') {
                toggleOptions(false);
                $('config').focus();
                feedback('Расписание и тариф сохранены.');
            }
        } catch (error) {
            if (controller.signal.aborted) return;
            retry = true;
            if (method==='GET') $('status').textContent = explanation(error);
            else if (method==='PUT') {
                $('form-error').textContent = explanation(error);
                $('form-error').hidden = false;
            } else feedback(explanation(error),true);
        } finally {
            if (controller===statusRequest) {
                writing = false;
                controls();
                if (!expired && !document.hidden) {
                    poll = setTimeout(update,retry?5000:active(state)?1500:state?.retry_in?3000:15000);
                }
            }
        }
    }

    // Group successful measurements by local calendar day. A missing window
    // remains empty, including dates on which all attempts failed.
    function windows(rows) {
        const byDay = new Map(), day = [], evening = [];
        for (const row of rows) {
            if (row.state!=='done' || !Number.isFinite(row.download)) continue;
            const key = dateKey(row.at);
            if (key.hour < 6 || key.hour >= 23) continue;
            if (!byDay.has(key.day)) byDay.set(key.day,{day:[],evening:[]});
            const group = key.hour<18 ? 'day':'evening';
            byDay.get(key.day)[group].push(row.download);
            (group==='day'?day:evening).push(row.download);
        }
        return {byDay,day,evening};
    }
    const average = arr => arr?.length ? arr.reduce((sum,n)=>sum+n,0)/arr.length : null;
    function drawChart() {
        if (!report || $('history').hidden || $('report').hidden) return;
        const {from,to,measurements} = report;
        const root = $('plot');
        $('chart').hidden = !measurements.byDay.size;
        if ($('chart').hidden) return;
        const width = Math.max(270,printing ? 760 : root.clientWidth), height = 172;
        const left = 54, right = width-24, base = height-26;
        const start = Date.parse(from), count = Math.round((Date.parse(to)-start)/86400000)+1;
        if (count < 1 || count > 366) return;
        const peak = Math.max(1,...Array.from(measurements.byDay.values(),s=>Math.max(average(s.day),average(s.evening))));
        const unit = 10**Math.floor(Math.log10(peak));
        const max = Math.ceil(peak/unit)*unit;
        const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
        svg.setAttribute('viewBox','0 0 '+width+' '+height);
        const add = (tag,attrs,text) => {
            const item = document.createElementNS(svg.namespaceURI,tag);
            for (const [key,value] of Object.entries(attrs)) item.setAttribute(key,String(value));
            if (text!=null) item.textContent = text;
            svg.append(item);
        };
        const x = i => count===1 ? (right+left)/2 : left+(right-left)*i/(count-1);
        const y = n => base-n*(base-12)/max;
        for (const value of [0,max/2,max]) {
            add('line',{x1:left,x2:right,y1:y(value),y2:y(value),class:'speed-gridline'});
            add('text',{x:left-9,y:y(value)+4,'text-anchor':'end'},number(value));
        }
        const days = Array.from({length:count},(_,i)=>new Date(start+i*86400000).toISOString().slice(0,10));
        const ticks = Math.min(days.length, Math.max(2,Math.floor((right-left)/60)+1));
        for (let i=0;i<ticks;i++) {
            const idx = ticks===1 ? 0 : Math.round(i*(days.length-1)/(ticks-1));
            add('text',{x:x(idx),y:height-4,'text-anchor':'middle'},date(days[idx]).slice(0,5));
        }
        for (const key of ['day','evening']) {
            let last;
            days.forEach((date,i)=>{
                const value = average(measurements.byDay.get(date)?.[key]);
                if (value==null) { last=null; return; }
                const pt = {x:x(i),y:y(value)};
                if (last) add('line',{class:'speed-'+key,x1:last.x,y1:last.y,x2:pt.x,y2:pt.y});
                add('circle',{class:'speed-'+key,cx:pt.x,cy:pt.y,r:count>45?1.5:3.3});
                last = pt;
            });
        }
        root.replaceChildren(svg);
    }

    const pages = {days:0,records:0};
    function table(id,headers,rows,columns) {
        const container = $(id);
        const size = id==='days' ? 14 : 12;
        const max = Math.max(0,Math.ceil(rows.length/size)-1);
        pages[id] = Math.min(max,pages[id]);
        const page = pages[id], start = page*size;
        const grid = el('table');
        grid.setAttribute('aria-labelledby','speed-'+id+'-title');
        const head = grid.createTHead().insertRow(), body = grid.createTBody();
        for (const header of headers) {
            const th = el('th',header);
            th.scope = 'col';
            head.append(th);
        }
        for (const item of printing ? rows : rows.slice(start,start+size)) {
            const row = body.insertRow();
            const values = columns(item);
            values.forEach((value,i)=>{
                const cell = row.insertCell();
                cell.dataset.label = headers[i];
                if (typeof value === 'string') cell.textContent = value;
                else cell.append(value);
            });
        }
        container.replaceChildren(grid);
        if (!max || printing) return;
        const pager = el('div',null,'speed-pager');
        pager.append(el('span',(start+1)+'–'+Math.min(start+size,rows.length)+' из '+rows.length));
        for (const [label,step] of [['← Назад',-1],['Далее →',1]]) {
            const button = el('button',label,'speed-link');
            button.type = 'button';
            button.disabled = step < 0 ? !page : page>=max;
            button.onclick = () => {
                pages[id] += step;
                table(id,headers,rows,columns);
                $(id+'-title').scrollIntoView({block:'start'});
            };
            pager.append(button);
        }
        container.append(pager);
    }
    const pair = (first,second,cls) => {
        const node = el('div',first,cls);
        if (second) node.append(el('small',second));
        return node;
    };
    const tariff = (n,actual) => n>0 ? 'Тариф '+number(n)+(Number.isFinite(actual)?' · '+number(100*actual/n)+'%':'') : '';
    function recordColumns(r) {
        const ok = r.state==='done';
        const value = n => ok ? number(n) : '—';
        const host = r.usage?.server, wan = r.usage?.wan;
        const mode = r.mode==='auto' ? 'По расписанию' : 'Вручную';
        const condition = !ok && (r.error || labels[r.state] || 'Нет данных');
        const target = pair(station(r),condition,condition?'speed-error':'');
        if (ok) linkResult(target,r.resultUrl);
        const speed = pair('↓ '+value(r.download),tariff(r.tariffDown,ok && r.download));
        const up = pair('↑ '+value(r.upload),tariff(r.tariffUp,ok && r.upload));
        const quality = pair(value(r.ping)+' / '+value(r.jitter),ok && Number.isFinite(r.loss)?'Потери '+number(r.loss)+'%':'');
        const packetRate = packets(r.usage);
        const background = packetRate
            ? pair(rates(packetRate)+' пак./с',packetRate.seconds+' с · Объём трафика неизвестен')
            : pair(rates(wan),wan && wan.seconds+' с');
        if (quietWAN(r)) background.append(el('small','Низкая нагрузка','speed-quiet'));
        const time = pair(stamp(r.at),[mode,r.isp].filter(Boolean).join(' · '));
        return [time,target,speed,up,quality,pair(rates(host),host && interfaceInfo(host)),background];
    }
    function dayColumns(row) {
        const s = row.summary;
        const samples = report.measurements.byDay.get(row.date);
        const window = values => values?.length ? pair(number(average(values)),'Замеров '+values.length) : '—';
        const value = n => s.done ? number(n) : '—';
        return [date(row.date),s.done+' / '+s.total,pair(value(s.avgDownload),s.done && 'Мин. '+number(s.minDownload)),
            value(s.avgUpload),window(samples?.day),window(samples?.evening),value(s.avgPing)+' / '+value(s.avgJitter)];
    }
    function renderTables() {
        table('days',['Дата','Успешно / всего','↓ За сутки','↑ За сутки','↓ День','↓ Вечер','Задержка / джиттер'],report.days,dayColumns);
        table('records',['Время','Узел и статус','Скачивание','Отдача','Задержка / джиттер','Фон сервера','Фон WAN'],report.records,recordColumns);
    }
    function renderReport(data,params) {
        report = {...data,measurements:windows(data.records)};
        const s=data.summary, counts=report.measurements;
        $('history-status').textContent = data.records.length ? '' : 'За выбранный период на этих узлах замеров пока нет.';
        $('report').hidden = $('csv').hidden = $('print').disabled = !data.records.length;
        if (!data.records.length) return;
        $('csv').href = api+'/history?'+params+'&format=csv';
        // LibreSpeed auto-selects an actual host under one shared service ID.
        // Failed attempts can contain a generic entry instead of a host name.
        const observed = s.done ? data.records.filter(r=>r.state==='done') : data.records;
        const nodes = new Set(observed.map(r=>r.serverId==='librespeed' ? station(r) : r.serverId));
        const selected = $('filter').value && $('filter').selectedOptions[0].textContent;
        const nodeLabel = nodes.size===1 ? station(observed[0]) :
            [selected,'Узлов измерения '+nodes.size].filter(Boolean).join(' · ');
        const contracts = new Set(data.records.map(r=>[r.isp,r.tariffDown>0 && '↓ '+number(r.tariffDown)+' Мбит/с',
            r.tariffUp>0 && '↑ '+number(r.tariffUp)+' Мбит/с'].filter(Boolean).join(' · ')));
        $('report-period').textContent = [contracts.size===1 ? [...contracts][0] : 'Данные договора приведены в журнале',
            date(data.from)+' — '+date(data.to),'время Минска (UTC+3)',
            nodeLabel,params.get('mode')==='auto' && 'Только по расписанию','Router by Qoncept'].filter(Boolean).join(' · ');
        $('summary').replaceChildren();
        const value = n => s.done ? number(n) : '—';
        for (const [label,metric,note] of [
            ['Замеры',s.done+' / '+s.total,'Успешно / всего'],
            ['Средняя отдача',value(s.avgUpload),'Мбит/с за период'],
            ['Скачивание днём',number(average(counts.day)),'Мбит/с · замеров '+counts.day.length],
            ['Скачивание вечером',number(average(counts.evening)),'Мбит/с · замеров '+counts.evening.length]
        ]) {
            const group = el('div');
            group.append(el('span',label),el('strong',metric),el('small',note));
            $('summary').append(group);
        }
        $('sample').textContent = ['Среднее скачивание '+value(s.avgDownload)+' Мбит/с',
            (s.received || s.sent) && 'трафик замеров '+number((s.received+s.sent)/1e9)+' ГБ',
            'ошибок '+s.failed,'отменено '+s.cancelled,'прервано '+s.interrupted,s.running && 'в работе '+s.running,
            nodes.size>1 && 'В выборке несколько узлов. Скорость может зависеть от маршрута до каждого из них.'].filter(Boolean).join(' · ');
        const quiet = data.records.filter(r=>r.state==='done' && quietWAN(r));
        $('quiet').hidden = !quiet.length;
        if (quiet.length) {
            const {day,evening} = windows(quiet);
            $('quiet').textContent = ['Успешных замеров при низкой нагрузке WAN — '+quiet.length,
                day.length && 'скачивание днём '+number(average(day))+' Мбит/с ('+day.length+')',
                evening.length && 'вечером '+number(average(evening))+' Мбит/с ('+evening.length+')'
            ].filter(Boolean).join(' · ');
        }
        drawChart();
        renderTables();
    }

    function filterOptions() {
        const select = $('filter'), previous = select.value;
        const names = new Map(servers.map(s=>[s.id,station(s)]));
        for (const row of report?.records || []) {
            if (row.serverId && !names.has(row.serverId)) names.set(row.serverId,row.serverId==='librespeed' ? 'LibreSpeed · автовыбор' : station(row));
        }
        if (previous && !names.has(previous)) names.set(previous,select.selectedOptions[0].textContent);
        select.replaceChildren(new Option('Все узлы',''),...Array.from(names,([id,label])=>new Option(label,id)));
        select.value = previous;
    }
    async function loadReport(reset=true) {
        if (expired || $('history').hidden || printing) return;
        const params = new URLSearchParams({days:$('period').value});
        if ($('filter').value) params.set('server',$('filter').value);
        if ($('only-auto').checked) params.set('mode','auto');
        reportRequest?.abort();
        const controller = reportRequest = new AbortController();
        if (reset) {
            pages.days=pages.records=0;
            $('report').hidden = $('csv').hidden = $('print').disabled = true;
            $('history-status').textContent = 'Загрузка истории…';
        }
        try {
            const data = await request(api+'/history?'+params,{signal:AbortSignal.any([controller.signal,AbortSignal.timeout(15000)])});
            if (controller.signal.aborted || expired || printing) return;
            renderReport(data,params);
            filterOptions();
        } catch (error) {
            if (!controller.signal.aborted) {
                $('history-status').textContent = explanation(error);
                $('report').hidden = $('csv').hidden = $('print').disabled = true;
            }
        } finally {
            if (controller===reportRequest) {
                updatedAt = Date.now();
                reportRequest = null;
            }
        }
    }
    function toggleHistory(show) {
        $('history').hidden = !show;
        $('details').setAttribute('aria-expanded',String(show));
        if (show) {
            loadReport();
            $('history-title').focus({preventScroll:true});
            $('history').scrollIntoView({block:'start'});
        } else {
            reportRequest?.abort();
            $('details').focus();
        }
    }
    function changeHistory(show) {
        history.replaceState(null,'',show?'#speed-history':location.pathname+location.search);
        toggleHistory(show);
    }
    $('details').onclick = () => changeHistory($('history').hidden);
    $('hide').onclick = () => changeHistory(false);
    $('period').onchange = $('filter').onchange = $('only-auto').onchange = $('refresh').onclick = () => loadReport();
    $('print').onclick = () => window.print();
    window.addEventListener('beforeprint',()=>{
        if ($('history').hidden || $('report').hidden || !report) return;
        printing = true;
        renderTables();
        drawChart();
    });
    window.addEventListener('afterprint',()=>{
        if (!printing) return;
        printing = false;
        renderTables();
        drawChart();
    });
    new ResizeObserver(()=>{ if (!printing) drawChart(); }).observe($('plot'));
    window.addEventListener('hashchange',()=>toggleHistory(location.hash==='#speed-history'));
    $('start').onclick = () => update('POST',{server:manual.server.value});
    $('stop').onclick = () => update('DELETE');
    document.addEventListener('visibilitychange',()=>{
        if (document.hidden) clearTimeout(poll);
        else update();
    });
    update();
    if (location.hash==='#speed-history') toggleHistory(true);
})();
