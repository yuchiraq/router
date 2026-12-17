// A bounded view of the current inventory page. Keep evidence sources separate,
// even when a DNS address and the Router's incoming socket have the same IP.
(() => {
    'use strict';
    function build(sites, issues = []) {
        const endpoints = new Map(), links = [];
        const hosts = sites.map(site => ({kind:'host', value:site.name, site, peers:[]}));
        const counts = {ip:0, service:0};
        const skipped = new Set();
        function connect(host, kind, value) {
            const key = kind + '|' + value;
            let endpoint = endpoints.get(key);
            if (!endpoint) {
                const group = kind === 'service' ? 'service' : 'ip';
                if (counts[group] >= 16) { skipped.add(key); return; }
                counts[group]++;
                endpoint = {kind, value, peers:[]};
                endpoints.set(key, endpoint);
            }
            if (endpoint.peers.includes(host)) return;
            endpoint.peers.push(host);
            host.peers.push(endpoint);
            links.push({host, endpoint});
        }
        for (const host of hosts) {
            for (const {kind, ip} of host.site.addresses) connect(host, kind, ip);
            for (const service of host.site.services) connect(host, 'service', service);
        }
        if (hosts.length === 1) {
            for (const [index,row] of issues.slice(0,3).entries()) {
                const issue = {kind:'issue', value:row.title, index, peers:[hosts[0]]};
                endpoints.set('issue|' + index, issue);
                hosts[0].peers.push(issue);
                links.push({host:hosts[0],endpoint:issue});
            }
        }
        return {hosts, endpoints:[...endpoints.values()], links, omitted:skipped.size};
    }

    // Shared nodes form the spine. Balance branches by their number of leaves.
    // On compact screens the three lanes leave room for every touch target.
    function layout({hosts, endpoints}, width, minHeight) {
        const shared = endpoints.filter(n => n.peers.length > 1);
        const wings = width >= 735 && shared.length && hosts.length > 2;
        const columns = [];
        const lane = (x, items, bend = 0) => {
            if (items.length) columns.push({x,items,bend});
        };
        if (wings) {
            const sides = [[],[]], weight = [0,0];
            for (const host of hosts) {
                const i = weight[0] <= weight[1] ? 0 : 1;
                sides[i].push(host);
                weight[i] += Math.max(1,host.peers.filter(n => n.peers.length === 1).length);
            }
            lane(.5,shared);
            for (const [i, side] of sides.entries()) {
                const leaves = side.flatMap(h => h.peers.filter(n => n.peers.length === 1));
                const sign = i ? 1 : -1;
                lane(.5 + sign * (leaves.length ? .20 : .31),side,sign);
                lane(.5 + sign * .40,leaves,-sign);
            }
        } else {
            const addresses = endpoints.filter(n => n.kind !== 'service' && n.kind !== 'issue');
            const services = endpoints.filter(n => n.kind === 'service' || n.kind === 'issue');
            const both = addresses.length && services.length;
            lane(both ? 1/6 : .25,addresses,-1);
            lane(both || !endpoints.length ? .5 : addresses.length ? .72 : .28,hosts);
            lane(both ? 5/6 : .75,services,1);
        }
        const rows = Math.max(1,...columns.map(c => c.items.length));
        const height = Math.max(minHeight, rows * 76 + 16);
        const slots = wings ? 5 : Math.max(2,columns.length);
        const labelWidth = Math.floor(width / slots) - (wings ? 20 : 10);
        for (const {x,items,bend} of columns) {
            const step = Math.min((height - 16) / items.length, items.length < 3 ? 194 : 136);
            items.forEach((item, i) => {
                const offset = (i - (items.length - 1)/2) * step;
                const curve = items.length > 2 ? Math.cos(offset * 2 * Math.PI / height) : 0;
                item.x = Math.round(x * width + bend * curve * (wings ? 9 : 4));
                item.y = Math.round(height / 2 + offset - 10);
            });
        }
        return {height, labelWidth:Math.min(240,labelWidth)};
    }

    function mount({node, button, icon, captionFor, flagged, serviceIP, select, filter, sources, states, issuesFor, openIssue}) {
        const $ = id => document.getElementById(id);
        const map = $('map-graph'), viewport = $('map-viewport');
        const info = $('graph-tools'), focus = $('graph-focus');
        const pager = $('map-pager');
        const svg = name => document.createElementNS('http://www.w3.org/2000/svg',name);
        const zoomIn = $('graph-zoom-in'), zoomOut = $('graph-zoom-out'), fit = $('graph-fit');
        let data, selected, focused = false, zoom = 100, signature, drag;

        function makeNode(n) {
            const {kind, value, site} = n;
            if (kind === 'issue') {
                const el = button(undefined, () => openIssue(n.index),'graph-node map-issue');
                const symbol = node('span',undefined,'graph-symbol');
                symbol.append(icon('triangle-alert'));
                el.append(symbol,node('strong',value));
                el.title = 'Открыть замечание · ' + value;
                el.setAttribute('aria-label',el.title);
                n.el = el;
                return el;
            }
            const service = kind === 'service';
            const ip = service ? serviceIP(value) : value;
            const label = service ? value.split('://')[1] : value;
            const caption = site ? [site.aliases.length ? 'CNAME' : '', site.routes.length ?
                states[site.routes[0].state] : 'Без маршрута',site.issues ? 'Замечаний ' + site.issues : ''] :
                [service ? 'Сервис Router' : sources[kind], captionFor(ip)];
            const el = button(undefined, site ? () => select(site) : () => filter(value), 'graph-node map-' + kind);
            el.title = [value,...caption].filter(Boolean).join(' · ');
            el.setAttribute('aria-label',el.title);
            const symbol = node('span',undefined,'graph-symbol');
            symbol.append(icon(site ? 'route' : service ? 'server' : 'network'));
            el.append(symbol,node('strong',label));
            if (site) {
                if (site.issues) {
                    el.append(node('span',String(site.issues),'graph-issues'));
                    el.classList.add('has-issues');
                }
                el.setAttribute('aria-pressed',String(site.name === selected));
            } else {
                el.classList.toggle('related',n.peers.some(h => h.value === selected));
                if (ip && flagged(ip)) el.append(node('span','!','graph-issues'));
            }
            n.el = el;
            return el;
        }

        function position() {
            if (!data || !viewport.clientWidth) return;
            const width = Math.round(viewport.clientWidth * zoom / 100);
            const {height,labelWidth} = layout(data,width,Math.round(viewport.clientHeight * zoom / 100));
            map.style.width = width + 'px';
            map.style.height = height + 'px';
            map.style.setProperty('--label-width',labelWidth + 'px');
            for (const n of [...data.hosts,...data.endpoints]) {
                n.el.style.left = n.x + 'px';
                n.el.style.top = n.y + 'px';
            }
            for (const {host,endpoint,path} of data.links) {
                path.setAttribute('d',['M',host.x,host.y,'L',endpoint.x,endpoint.y].join(' '));
            }
        }
        new ResizeObserver(position).observe(viewport);
        function center() {
            const n = data?.hosts.find(h => h.value === selected);
            if (!n) return;
            viewport.scrollLeft = n.x - viewport.clientWidth/2;
            viewport.scrollTop = n.y - viewport.clientHeight/2;
        }
        function scale(next) {
            zoom = next;
            fit.textContent = zoom + '%';
            zoomIn.disabled = zoom >= 225;
            zoomOut.disabled = zoom <= 100;
            position();
            center();
        }
        fit.onclick = () => scale(100);
        zoomIn.onclick = () => scale(Math.min(225,zoom+25));
        zoomOut.onclick = () => scale(Math.max(100,zoom-25));

        function draw(sites, active) {
            info.hidden = !sites.length;
            pager.querySelector('.graph-range')?.remove();
            data = null;
            if (!sites.length) {
                map.style.removeProperty('width');
                map.style.removeProperty('height');
            }
            $('graph-limit').hidden = true;
            if (!sites.length) {
                signature = null;
                focused = false;
                focus.onclick = null;
                return;
            }
            const key = JSON.stringify(sites.map(s => s.name));
            const changed = key !== signature;
            if (changed) focused = false;
            signature = key;
            selected = active;
            focus.setAttribute('aria-pressed',String(focused));
            focus.textContent = focused ? 'Все связи' : 'Только этот сайт';
            focus.disabled = sites.length === 1;
            focus.title = focused ? 'Вернуть все связи на странице' : 'Оставить связи выбранного сайта';
            focus.onclick = () => {
                focused = !focused;
                map.replaceChildren();
                draw(sites,active);
                scale(100);
            };
            if (focused) pager.append(node('span','Показаны связи · ' + active,'graph-range'));
            const visible = focused ? sites.filter(s => s.name === active) : sites;
            data = build(visible,visible.length === 1 ? issuesFor(visible[0]) : []);
            const lines = svg('svg');
            lines.setAttribute('aria-hidden','true');
            data.links.sort((a,b) => Number(a.host.value === active) - Number(b.host.value === active));
            for (const link of data.links) {
                const path = svg('path');
                path.setAttribute('class',link.endpoint.kind + (link.host.value === active ? ' active' : ''));
                lines.append(path);
                link.path = path;
            }
            map.append(lines,...data.hosts.map(makeNode),...data.endpoints.map(makeNode));
            $('graph-limit').hidden = !data.omitted;
            $('graph-limit').textContent = 'Ещё узлов за пределами графа — ' + data.omitted + '. Все адреса есть в карточках сайтов.';
            if (changed) scale(100);
            else position();
        }
        // Touch screens use native scrolling. A mouse can also drag empty space.
        viewport.addEventListener('pointerdown', e => {
            if (!data || e.pointerType !== 'mouse' || e.button !== 0 || e.target.closest('button')) return;
            viewport.setPointerCapture(e.pointerId);
            drag = {x:e.clientX + viewport.scrollLeft, y:e.clientY + viewport.scrollTop};
        });
        viewport.addEventListener('pointermove', e => {
            if (!drag || !viewport.hasPointerCapture(e.pointerId)) return;
            viewport.scrollLeft = drag.x - e.clientX;
            viewport.scrollTop = drag.y - e.clientY;
        });
        viewport.addEventListener('lostpointercapture', () => { drag = null; });
        return {draw};
    }
    globalThis.RouterGraph = Object.freeze({build,layout,mount});
})();
