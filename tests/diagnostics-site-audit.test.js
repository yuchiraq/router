'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
for (const name of ['zone','model','assets','wp','wapiti','import','site-audit']) {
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


test('native review selects an exact configured name or all confirmed IP links without needing reports',()=>{
    const service='http://[2001:db8::1]:8080';
    const routes=[{host:site,service,observations:[{ip}]},{host:neighbor,service},
        {host:'api.a.test',service:'http://192.0.2.180:80'}];
    const jobs=[neighbor,'retired.test'].map(host=>({state:'done',report:{host,addresses:[ip],web:[]}}));
    const active=build({routes,jobs,records:[{name:'api.a.test',type:'A',value:ip}]});
    const names=key=>RouterSiteAudit.matchingSites(active.sites,key).map(s=>s.name);
    assert.deepEqual(names('A.test.'),[site]);
    assert.deepEqual(names('test'),[]);
    assert.deepEqual(names('*.a.test'),[]);
    assert.deepEqual(names('retired.test'),[]);
    assert.deepEqual(names(ip),[site,neighbor]);
    assert.deepEqual(names('::ffff:192.0.2.18'),[site,neighbor]);
    assert.deepEqual(names('2001:0db8::1'),[site,neighbor]);
    assert.deepEqual(names('192.0.2.180'),['api.a.test']);
    assert.deepEqual(names('192.0.2.1'),[]);
});

test('native review keeps site counters separate from visitor IPs, files and archived results',()=>{
    const activityAt='2026-12-17T17:00:00Z';
    const activity={[site]:{count:17,signals:[{kind:'wp-login',count:3}]},[neighbor]:{count:0,signals:[]}};
    const reports=merge([],[parse(wp,site)],site);
    const routes=[site,neighbor].map(host=>({host,state:'pending'}));
    const model=build({routes,activity,activityAt,reports});
    const [a,b]=model.sites;
    assert.equal(a.activity.count,17);
    assert.equal(a.activityAt,activityAt);
    assert.equal(b.activity.count,0);
    assert.equal(a.issues,1);
    assert.equal(RouterSiteAudit.automatic(a).issues.length,0);
    assert.equal(RouterSiteAudit.automatic(a).wordpress,undefined);
    assert.equal(build({routes}).sites[0].activity,undefined);
    const saved=snapshot(model,activityAt);
    assert.doesNotMatch(JSON.stringify(saved),/activity|wp-login/);
    assert.equal(openSnapshot(saved).sites[0].activity,undefined);
});

test('fresh health data replaces stale service rows without treating missing markup as a fix',()=>{
    const scope='http://127.0.0.1:8080';
    const healthAt='2026-12-17T17:00:00Z';
    const sample={id:'markup.sample',scope,title:'Sample',evidence:'coverage',fix:'',verify:'',level:'info'};
    const password={...sample,id:'markup.password-get',level:'medium'};
    const wordpress={...sample,id:'markup.wp-generator'};
    const review={rows:[sample,password].map(r=>({...r,domain:site,source:'Сервис',at:'2026-12-17T16:50:00Z'}))};
    const latest=serviceChecks=>build({review,routes:[{host:site,service:scope,state:'pending',healthAt,serviceChecks}]});
    const current=latest([sample,password,wordpress]);
    const info=RouterSiteAudit.automatic(current.sites[0]);
    assert.equal(info.rows.length,3);
    assert.deepEqual(info.issues.map(r=>r.id),[password.id]);
    assert.equal(info.wordpress.level,'info');
    assert.equal(info.markup.at,healthAt);
    assert.equal(info.rows.filter(r=>r.review).length,2);
    assert.equal(latest(null).checks.length,0);
    assert.equal(latest([{...sample,scope:'http://localhost:8080'}]).checks[0].review,undefined);
    const newer=latest([sample]);
    const comparison=RouterInventory.changes(newer,snapshot(current,healthAt));
    assert.deepEqual(comparison.map(r=>r.label),['Нет подтверждения']);
});
