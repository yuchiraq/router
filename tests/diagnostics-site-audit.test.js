'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
for (const name of ['zone','model','wp','wapiti','import','site-audit']) {
    require('../internal/panel/static/diagnostics-'+name+'.js');
}

const {parse,merge}=RouterAuditImport;
const {build,search,snapshot,openSnapshot}=RouterInventory;
const {summarize,roles}=RouterSiteAudit;
const site='a.test', neighbor='b.test', ip='192.0.2.18';
const records=[site,neighbor].map(name=>({name,type:'A',value:ip}));
const wp=JSON.stringify([{url:'https://a.test/',plugins:{shop:[{version:'1.2',severities:[
    {high:[{vulnerabilities:[{cve:'CVE-2099-0005',title:'private-data'}]}]}
]}]}}]);
const cli=ver=>JSON.stringify([{name:'shop',status:'active',version:ver,update:'none'}]);
const app=name=>JSON.stringify({infos:{target:'https://'+name+'/'},vulnerabilities:{
    'SQL Injection':[{level:3,path:'/private-data',parameter:'private-data'}]
}});

test('an IP offers navigation only, findings and package versions never leak across virtual hosts',()=>{
    const reports=merge(merge([],[parse(wp,site),parse(app(site),site)],site),[parse(cli('9.9'),neighbor)],neighbor);
    const model=build({reports,records});
    const [a,b]=search(model.sites,ip);
    assert.deepEqual(roles(a,ip),['DNS-зона']);
    assert.equal(a.issues,2);
    assert.equal(b.issues,0);
    assert.deepEqual(summarize(a,reports).map(r=>r.source),['WPProbe','Wapiti']);
    assert.deepEqual(summarize(b,reports).map(r=>r.source),['WP-CLI']);
    const saved=JSON.stringify(snapshot(model,'2026-12-17T15:00:00Z'));
    assert.doesNotMatch(saved,/private-data|https:\/\/a\.test/);
    const restored=openSnapshot(JSON.parse(saved));
    assert.deepEqual(summarize(restored.sites[0],[]),summarize(a,reports));
});

test('direct IP reports require a matching target, including canonical IPv6',()=>{
    assert.throws(()=>parse(wp,ip));
    assert.throws(()=>parse(cli('1.2'),ip),/домен/);
    assert.throws(()=>parse(app(neighbor),ip));
    const host='2001:db8::1';
    const report=parse(app('[2001:0db8::1]'),host);
    const model=build({reports:merge([],[report],host)});
    const found=search(model.sites,host);
    assert.deepEqual(found.map(r=>r.name),[host]);
    assert.deepEqual(roles(found[0],host),['Отчёт по IP']);
    assert.equal(search(model.sites,'2001:db8::10').length,0);
});

test('WP-CLI evidence can disagree with WPProbe without overwriting the original report',()=>{
    const original=merge([],[parse(wp,site)],site);
    const check=release=>build({reports:merge(original,[parse(cli(release),site)],site)}).checks.find(r=>r.source==='WPProbe');
    assert.equal(check('1.2').level,'high');
    assert.match(check('1.2').evidence,/совпадает/);
    assert.equal(check('1.3').level,'unknown');
    assert.match(check('1.3').evidence,/1\.3.*CVE-2099-0005.*1\.2/);
    assert.equal(original[0].checks[0].level,'high');
    assert.doesNotMatch(original[0].checks[0].evidence,/WP-CLI/);
});

test('batch replacement is per site and format and rejects duplicates and excess rows',()=>{
    const report=parse(app(site),site);
    const other=parse(app(neighbor),neighbor);
    const list=merge(merge([],[other],neighbor),[report],site);
    assert.throws(()=>merge(list,[report,report],site));
    assert.throws(()=>merge(list,[{source:'WPProbe',checks:Array(5000)}],site));
    const empty=parse(JSON.stringify({infos:{target:'https://a.test/'},vulnerabilities:{}}),site);
    const next=merge(list,[empty],site);
    assert.equal(build({reports:next}).sites.length,2);
    assert.equal(next.find(e=>e.domain===neighbor).checks.length,1);
    assert.equal(next.find(e=>e.domain===site).checks.length,0);
    assert.equal(list[1].checks.length,1);
});
