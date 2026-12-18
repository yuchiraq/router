// The only inputs are sites already present on the map. No network access.
(() => {
    'use strict';
    const normalize = RouterZone.normalizeHost;
    const inside = (name,root) => name===root || name.endsWith('.'+root);
    const validRoot = input => {
        const name = normalize(input);
        return name.includes('.') && !name.includes(':') && !name.includes('*') &&
            !/^\d+\.\d+\.\d+\.\d+$/.test(name) ? name : '';
    };
    const isName = name => !!validRoot(name.replace(/^\*\./,''));
    const parent = name => name.includes('.') ? name.slice(name.indexOf('.')+1) : '';
    function catalogue(sites) {
        const names = new Set(sites.map(s=>s.name).filter(isName));
        const count = new Map(), bySite = new Map();
        for (const site of sites) {
            if (!names.has(site.name)) continue;
            let root = site.root;
            if (!root || !inside(site.name,root)) {
                root = site.name.replace(/^\*\./,'');
                for (let p=parent(root);p;p=parent(p)) if (names.has(p)) root=p;
            }
            bySite.set(site.name,root);
            count.set(root,(count.get(root)||0)+1);
        }
        const groups = [...count].sort((a,b)=>b[1]-a[1] || a[0].localeCompare(b[0]));
        return {groups,bySite};
    }
    // Compress absent intermediates. Only the chosen root may be a grouping
    // label without its own observations. Such a label is never a site.
    function hierarchy(sites,root,collapsed=new Set()) {
        const group = new Map();
        for (const site of sites) {
            if (inside(site.name,root)) group.set(site.name,{name:site.name,site,children:[]});
        }
        const tree=group.get(root) || {name:root,children:[]};
        for (const item of group.values()) {
            if (item===tree) continue;
            let p=parent(item.name);
            while (p && p!==root && !group.has(p)) p=parent(p);
            (group.get(p) || tree).children.push(item);
        }
        const rows=[];
        function visit(item,depth) {
            rows.push({item,depth});
            if (collapsed.has(item.name)) return;
            item.children.sort((a,b)=>a.name.localeCompare(b.name));
            for (const child of item.children) visit(child,depth+1);
        }
        if (group.size) visit(tree,0);
        return rows;
    }
    function sources(s) {
        const result = new Set();
        if (s.routes.length) result.add('Маршрут');
        if (s.aliases.length) result.add('CNAME');
        for (const a of s.addresses) {
            if (a.kind==='ingress') result.add('Трафик');
            if (a.kind==='zone') result.add(s.aliases.length?'CNAME':a.ip.includes(':')?'AAAA':'A');
            if (a.kind==='report') result.add('История DNS');
        }
        for (const c of s.checks) {
            if (c.id==='san') result.add('Сертификат');
            if (c.id.startsWith('target.')) result.add('Цель '+c.id.slice(7));
            if (['Trivy','npm audit','WPProbe','WP-CLI','Wapiti'].includes(c.source)) result.add(c.source);
        }
        return [...result];
    }
    function coverage(s) {
        const hasDNS = s.addresses.some(a=>a.kind==='zone'||a.kind==='report');
        const tls = s.checks.filter(c=>c.source==='TLS' && c.id!=='san');
        const html = s.checks.filter(c=>c.source==='HTML'||c.source==='Сервис');
        const status = (rows,ok) => {
            const issues=rows.filter(RouterInventory.actionable).length;
            if (issues) return ['warn','Замечаний '+issues];
            if (!rows.length || rows.every(c=>c.level==='unknown')) return ['none','Нет данных'];
            return ['seen',ok];
        };
        const online = s.routes.some(r=>r.state==='online');
        return [
            ['DNS',...status(s.checks.filter(c=>c.source==='DNS').concat(hasDNS?[{level:'info'}]:[]),hasDNS?'Есть адрес':'Есть запись')],
            ['Сервис',...(s.routes.some(r=>r.state==='down') ? ['warn','Сбой'] : online ? ['seen','Отвечает'] :
                ['none',s.routes.some(r=>r.state==='paused')?'Обслуживание':s.routes.length?'Ожидание':'Нет маршрута'])],
            ['TLS',...status(tls,'Есть проверка')],
            ['Заголовки',...status(html,html.some(c=>c.source==='HTML')?'HTML сайта':'Внутренний ответ')]
        ];
    }

    globalThis.RouterDomains={validRoot,inside,catalogue,hierarchy,sources,coverage,mount};
    function mount({node,button,showFixes,openGraph,captionFor,flagged,redraw,resetFilters}) {
        const $=id=>document.getElementById(id);
        const input=$('domain-root'), list=$('domain-nodes'), card=$('domain-card');
        let root='', selection='', page=0, collapsed=new Set(), catalogueKey, all, lastQuery;
        const size=36;
        function choose(name) {
            input.setCustomValidity('');
            root=name;
            selection='';
            page=0;
            collapsed.clear();
            resetFilters();
            input.value=root;
            redraw();
        }
        $('domain-form').onsubmit=e=>{
            e.preventDefault();
            const name=validRoot(input.value);
            if (!name) {
                input.setCustomValidity('Введите доменное имя без протокола, пути или звёздочки.');
                input.reportValidity();
                return;
            }
            choose(name);
        };
        input.oninput=()=>input.setCustomValidity('');
        function buildCard(site) {
            card.replaceChildren();
            if (!site) {
                card.append(node('p','Выберите известное имя в дереве.','audit-muted'));
                return;
            }
            const label=site.name.startsWith('*.') ? 'Шаблон' : site.name===root ? 'Корневой домен':'Поддомен';
            card.append(node('p',label,'audit-muted'),node('h3',site.name));
            const origin=node('div',null,'domain-tags');
            for (const source of sources(site)) origin.append(node('span',source));
            card.append(origin);
            const grid=node('div',null,'domain-grid');
            for (const [what,status,value] of coverage(site)) {
                const cell=node('div');
                cell.append(node('small',what),node('strong',value));
                cell.dataset.status=status;
                grid.append(cell);
            }
            card.append(grid);
            const more = site.checks.filter(c=>c.id==='san'||c.id.startsWith('target.'));
            for (const c of more.slice(0,4)) card.append(node('p',c.evidence,'audit-muted domain-note'));
            if (more.length>4) card.append(node('p','Ещё источников в результатах — '+(more.length-4),'audit-muted'));
            if (site.aliases.length) card.append(node('p','CNAME → '+site.aliases.join(' → '),'domain-note'));
            for (const [label,values] of [['IP',site.ips],['Сервис',site.services]]) {
                for (const value of values.slice(0,4)) {
                    const line=node('div',undefined,'domain-link');
                    line.append(node('small',label),button(value,()=>openGraph(value,site.name)));
                    card.append(line);
                    if (label==='IP' && captionFor(value)) card.append(node('p',captionFor(value),flagged(value)?'ip-warning':'audit-muted'));
                }
                if (values.length>4) card.append(node('p','Все связи доступны на графе.','audit-muted'));
            }
            const actions=node('div',undefined,'audit-actions');
            actions.append(button('Показать связи',()=>openGraph('',site.name),'btn btn-secondary'));
            if (site.checks.length) actions.append(button('Результаты · '+site.checks.length,()=>showFixes(site.name)));
            card.append(actions);
        }
        function render(sites,filtered,query,filter) {
            if (catalogueKey!==sites) {
                all=catalogue(sites);catalogueKey=sites;
                const opts=all.groups.slice(0,120).map(([z])=>new Option(z,z));
                $('domain-suggestions').replaceChildren(...opts);
            }
            if (!root) root=all.groups[0]?.[0] || '';
            if (document.activeElement!==input) input.value=root;
            const key=[query,filter,root].join('|');
            if (lastQuery!==key) {page=0;collapsed.clear();lastQuery=key;}
            const chips=$('domain-zones');
            chips.replaceChildren();
            for (const [z,n] of all.groups.slice(0,8)) {
                const btn=button(z+' · '+n,()=>choose(z),'domain-chip');
                btn.setAttribute('aria-pressed',String(root===z));
                chips.append(btn);
            }
            const matches=filtered.filter(s=>root && inside(s.name,root));
            const children=matches.filter(s=>s.name!==root && !s.name.startsWith('*.'));
            const wild=matches.filter(s=>s.name.startsWith('*.')).length;
            $('domain-checks').hidden=!root || !sites.some(s=>inside(s.name,root) && s.checks.length);
            $('domain-checks').onclick=()=>showFixes(root,true);
            const hint=$('domain-hint');
            hint.textContent=matches.length ? ['Поддоменов '+children.length,'С маршрутом '+children.filter(s=>s.routes.length).length,
                'С замечаниями '+children.filter(s=>s.issues).length,wild?'Шаблонов '+wild:''].filter(Boolean).join(' · ') :
                'Нет имён в выбранных источниках. Сверьте фильтр и корневой домен или добавьте DNS-зону.';
            const rows=root ? hierarchy(matches,root,collapsed) : [];
            const expand=$('domain-expand');
            expand.hidden=!rows.some(({item,depth})=>depth>0 && item.children.length);
            expand.textContent=collapsed.size?'Развернуть всё':'Свернуть ветви';
            expand.onclick=()=>{
                collapsed=collapsed.size ? new Set() : new Set(rows.filter(r=>r.depth && r.item.children.length).map(r=>r.item.name));
                page=0;redraw();
            };
            page=Math.max(0,Math.min(page,Math.ceil(rows.length/size)-1));
            const shown=rows.slice(page*size,(page+1)*size);
            list.replaceChildren();
            if (!shown.some(r=>r.item.site && r.item.name===selection)) selection=shown.find(r=>r.item.site)?.item.name || '';
            const toggle=(item)=>{
                if (collapsed.has(item.name)) collapsed.delete(item.name);else collapsed.add(item.name);
                redraw();
                [...list.querySelectorAll('.domain-toggle')].find(el=>el.dataset.branch===item.name)?.focus({preventScroll:true});
            };
            for (const {item,depth} of shown) {
                const site=item.site;
                const row=node('div',undefined,'domain-branch');
                row.style.setProperty('--level',Math.min(depth,6));
                if (depth) row.classList.add('nested');
                if (depth && item.children.length) {
                    const t=button(collapsed.has(item.name)?'▸':'▾',()=>toggle(item),'domain-toggle');
                    t.dataset.branch=item.name;
                    t.setAttribute('aria-expanded',String(!collapsed.has(item.name)));
                    t.setAttribute('aria-label','Ветвь '+item.name);
                    row.append(t);
                } else row.append(node('span',undefined,'domain-dot'));
                if (!site) {
                    const title=node('div',undefined,'domain-group');
                    title.append(node('strong',item.name),node('small','Группа · нет отдельной записи'));
                    row.append(title);
                } else {
                    const btn=button(undefined,()=>{
                        selection=site.name;
                        for (const el of list.querySelectorAll('.domain-select')) el.setAttribute('aria-pressed',String(el===btn));
                        buildCard(site);
                        if (matchMedia('(max-width:760px)').matches) card.scrollIntoView({block:'start'});
                    },'domain-select');
                    btn.setAttribute('aria-pressed',String(selection===site.name));
                    const title=node('span');
                    title.append(node('strong',site.name),node('small',sources(site).join(' · ') || 'Данные карты'));
                    const status=site.issues ? 'Замечаний '+site.issues :
                        site.ips.some(flagged) ? 'В журнале' : site.routes.length ? 'Маршрут' : 'Без маршрута';
                    btn.append(title,node('span',status,'domain-state'));
                    if (site.issues || site.ips.some(flagged)) btn.classList.add('attention');
                    row.append(btn);
                }
                list.append(row);
            }
            const pager=$('domain-pager');
            pager.replaceChildren();
            pager.hidden=rows.length<=size;
            if (!pager.hidden) {
                const go=n=>{page=n;redraw();list.scrollTop=0;$('domain-outline').scrollIntoView({block:'start'});};
                const prev=button('Назад',()=>go(page-1)),next=button('Далее',()=>go(page+1));
                prev.disabled=!page;
                next.disabled=(page+1)*size>=rows.length;
                pager.append(node('span',(page*size+1)+'–'+(page*size+shown.length)+' из '+rows.length),prev,next);
            }
            $('domain-panel').querySelector('.domain-main').hidden=!matches.length;
            buildCard(shown.find(r=>r.item.name===selection)?.item.site);
        }
        function start(sites,text,preferred) {
            const scope=validRoot(text);
            if (scope && sites.some(s=>inside(s.name,scope))) root=scope;
            else if (!root && preferred) root=catalogue(sites).bySite.get(preferred) || '';
            page=0;
            collapsed.clear();
        }
        return {render,start,reset:()=>{root='';selection='';page=0;collapsed.clear();}};
    }
})();
