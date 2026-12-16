'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
require('../internal/panel/static/diagnostics-model.js');
require('../internal/panel/static/diagnostics-domains.js');

const d=RouterDomains, at='2026-12-16T08:30:00Z';
const name='alpha.example.test';
const zone=RouterZone.parse(['$ORIGIN example.test.','alpha A 192.0.2.8','@ MX 10 mail','mail A 192.0.2.9',
    'www CNAME alpha','v2.alpha A 192.0.2.10','@ NS ns1','*.example.test. A 192.0.2.1','otherexample.test. A 192.0.2.4'].join('\n'));
const model=RouterInventory.build({...zone,at,origins:[zone.origin],routes:[{host:name,service:'http://127.0.0.1:8000',state:'online'}],
    certificateNames:['alt.example.test','*.example.test'].map(n=>({name:n,route:name,until:'2027-01-30T06:00:00Z',valid:true}))});
test('Tree uses exact suffix boundaries, excludes IPs and does not invent an apex',()=>{
    assert.equal(d.validRoot('EXample.Test.'),'example.test');
    assert.equal(d.validRoot('пример.рф'),'xn--e1afmkfd.xn--p1ai');
    for (const bad of ['*.site.test','192.0.2.1','2001:db8::1','https://site.test','test']) assert.equal(d.validRoot(bad),'');
    const tree=d.hierarchy(model.sites,'example.test');
    assert.equal(tree[0].item.site,undefined);
    assert.equal(tree.length,8);
    assert.equal(tree.find(r=>r.item.name==='v2.alpha.example.test').depth,2);
    assert.equal(tree.some(r=>r.item.name==='otherexample.test'),false);
    assert.equal(d.hierarchy(model.sites,'example.test',new Set([name])).length,tree.length-1);
    assert.equal(d.hierarchy(model.sites,name).length,2);
    assert.equal(d.catalogue(model.sites).groups[0][0],'example.test');
});
test('Names referenced in zones or certificates get their own evidence, never a borrowed route',()=>{
    const byName=n=>model.sites.find(s=>s.name===n+'.example.test');
    const san=byName('alt');
    assert.deepEqual(san.ips,[]);
    assert.deepEqual(san.services,[]);
    assert.deepEqual(d.sources(san),['Сертификат']);
    assert.equal(d.coverage(san).find(r=>r[0]==='TLS')[1],'none');
    assert.equal(byName('ns1').checks.find(c=>c.id==='target.NS').level,'unknown');
    assert.equal(byName('mail').checks.find(c=>c.id==='target.MX').level,'ok');
    assert.equal(byName('www').routes.length,0);
    assert.equal(d.coverage(byName('alpha')).find(r=>r[0]==='Сервис')[1],'seen');
    assert.equal(d.coverage(byName('www')).find(r=>r[0]==='Сервис')[1],'none');
    assert.equal(model.sites.filter(s=>s.name.startsWith('*.')).length,1);
});
test('Scope and additional names survive offline archive; reject unrelated roots',()=>{
    const saved=JSON.parse(JSON.stringify(RouterInventory.snapshot(model,at)));
    const copy=RouterInventory.openSnapshot(saved);
    assert.deepEqual(d.catalogue(model.sites).groups,d.catalogue(copy.sites).groups);
    assert.deepEqual(RouterInventory.changes(copy,saved),[]);
    saved.sites[0].root='unrelated.test';
    assert.throws(()=>RouterInventory.openSnapshot(saved));
});
test('Large zone grouping is bounded by the number of input names',()=>{
    const sites=Array.from({length:5000},(_,i)=>({name:'host-'+i+'.demo.test',root:'demo.test'}));
    assert.deepEqual(d.catalogue(sites).groups,[['demo.test',5000]]);
    assert.equal(d.hierarchy(sites,'demo.test').length,5001);
});
