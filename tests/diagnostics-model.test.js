'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
require('../internal/panel/static/diagnostics-model.js');
const {build, search, snapshot, changes} = RouterInventory;
const at = '2026-12-15T10:00:00Z';
const zone = text => RouterZone.parse(text, 'example.test').records;
const job = (name, ip, state = 'done', web = []) =>
    ({state, startedAt:at, report:{host:name, addresses:[ip], web}});
const check = level => ({id:'nosniff',scope:'',title:'MIME',level,evidence:'e',fix:'f',verify:'v'});
const route = (level, service = 'http://127.0.0.1:8099') => ({
    host:'example.test', service, state:'pending', observations:[
        {ip:'192.0.2.1', seenAt:at, checkedAt:at, checks:[check(level)]}
    ]
});

test('DNS, incoming sockets and backend addresses are distinct even when searched together', () => {
    const model = build({routes:[route('low')], jobs:[
        job('example.test','192.0.2.7','failed'),job('example.test','192.0.2.8'),job('example.test','192.0.2.9'),
        job('192.0.2.11','192.0.2.11')
    ], records:zone('@ IN A 192.0.2.10\nwww CNAME @\nedge AAAA 2001:db8::5')});
    const names = (q, filter) => search(model.sites,q,filter).map(s => s.name);
    assert.deepEqual(names('192.0.2.1'),['example.test']);
    assert.deepEqual(names('192.0.2.10'),['example.test','www.example.test']);
    assert.deepEqual(names('192.0.2.8'),['example.test']);
    for (const n of [7,9,11]) assert.deepEqual(names('192.0.2.'+n),[]);
    assert.deepEqual(names('127.0.0.1'),['example.test']);
    assert.deepEqual(names('2001:0db8:0:0:0:0:0:5'),['edge.example.test']);
    assert.deepEqual(names('','observed'),['example.test']);
    assert.deepEqual(names('','issues'),['example.test']);
    assert.deepEqual(names('','no-route'),['edge.example.test','www.example.test']);
    const site = model.sites.find(s => s.name === 'example.test');
    assert.deepEqual(site.ips,['192.0.2.1','192.0.2.10','192.0.2.8']);
    assert.deepEqual(site.addresses.map(a => a.kind),['ingress','report','zone']);
    assert.equal(model.checks.find(c => c.id === 'difference').level,'info');
});

test('alias conflicts and cycles never invent a DNS link or a confirmed external fault', () => {
    const result = build({records:zone([
        'a CNAME b','b CNAME a','bad CNAME ok','bad A 192.0.2.12',
        'multi CNAME ok','multi CNAME b','ok A 192.0.2.1','ext CNAME cdn.external.test.'
    ].join('\n'))});
    for (const s of result.sites.filter(s => !s.name.startsWith('ok.'))) {
        assert.deepEqual(s.ips,[]);
        assert.equal(s.checks[0].level, s.name.startsWith('ext.') ? 'unknown' : 'medium');
    }
});

test('alias traversal has depth and fan-out bounds', () => {
    const chain = Array.from({length:18},(_,i) => 'q'+i+' CNAME q'+(i+1));
    const graph = build({records:zone([...chain, 'q18 A 192.0.2.10'].join('\n'))});
    assert.equal(graph.sites.find(s => s.name === 'q0.example.test').checks[0].level,'unknown');
    const many = Array.from({length:180},(_,i)=>'n'+i+' CNAME @\n@ A 192.0.2.'+(i+1));
    assert.throws(() => build({records:zone(many.join('\n'))}), /30 000/);
});

test('TLS handshake failure is inconclusive, verified short validity is a dated reminder', () => {
    const web = [{valid:false}, {protocol:'TLS 1.3',valid:false}, {valid:true,notAfter:'2026-12-20T10:00:00Z'}]
        .map((certificate,i) => ({ip:'192.0.2.'+(i+1),url:'https://example.test/',certificate}));
    const model = build({jobs:[job('example.test','192.0.2.1','done',web)]});
    assert.deepEqual(model.checks.map(c=>c.level),['high','medium','unknown']);
    assert.match(model.checks[1].evidence,/5/);
    assert.equal(model.checks[1].at,at);
});

test('diff requires a positive result on the same control and endpoint', () => {
    const previous = snapshot(build({routes:[route('low')]}),at);
    for (const [routes,label] of [[[route('ok')],'Исправлено'],[[route('unknown')],'Нет подтверждения'],
        [[],'Нет подтверждения'],[[route('ok','https://new.test:443')],'Нет подтверждения']]) {
        const notes = changes(build({routes}),previous);
        assert.equal(notes[0].label,label);
    }
    const withoutService = build({routes:[route('ok','')]});
    assert.doesNotMatch(withoutService.checks[0].scope,/undefined/);
});

test('a duplicate pass cannot close a failure, even if input order changes', () => {
    const original = build({routes:[route('low'),route('ok')]});
    const previous = snapshot(original,at);
    assert.deepEqual(changes(original,previous),[]);
    assert.deepEqual(changes(build({routes:[route('ok'),route('low')]}),previous),[]);
    const notes = changes(build({routes:[route('ok'),route('ok')]}),previous);
    assert.deepEqual(notes.map(n=>n.label),['Исправлено']);
});

test('new and missing names, address changes, route changes and regressions are distinct', () => {
    const previous = snapshot(build({routes:[route('ok')], records:zone('old A 192.0.2.7\n@ A 192.0.2.10')}),at);
    const next = build({routes:[route('low'),{host:'example.test',service:'http://127.0.0.1:9999',state:'pending'}],
        records:zone('new A 192.0.2.7\n@ A 192.0.2.11')});
    assert.deepEqual(new Set(changes(next,previous).map(n=>n.label)),
        new Set(['Сервис','Ухудшение','DNS-зона','Новое имя','Нет в текущих данных']));
});
test('local reports follow the assigned route and survive snapshot round-trip',()=>{
    const audits=['govulncheck','lynis','ssh-audit','testssl','Ubuntu USN'].map(source=>({source,domain:source==='govulncheck'?'example.test':'',checks:[check('high')]}));
    const model=build({routes:[route('ok')],audits});
    const result=RouterInventory.openSnapshot(snapshot(model,at));
    assert.equal(result.checks.filter(row=>audits.some(a=>a.source===row.source)).length,5);
    assert.ok(result.sites[0].checks.some(c=>c.source==='govulncheck'));
    assert.ok(!result.sites[0].checks.some(c=>c.source==='lynis'));
});
