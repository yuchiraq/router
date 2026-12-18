'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
require('../internal/panel/static/diagnostics-model.js');
require('../internal/panel/static/diagnostics-import.js');
require('../internal/panel/static/diagnostics-wapiti.js');
const {matches, parse} = RouterWapiti;
const domain = 'demo.test';
const url = 'https://DEMO.test.:8443/a?session=private-value#x';
const fixture = (rows = []) => ({
    infos:{target:url, scope:'folder', auth:'private-value', crawled_pages:[{request:{url}}]},
    classifications:{'SQL Injection':{desc:'private-value',sol:'private-value'}},
    vulnerabilities:{'SQL Injection':rows}, anomalies:{}, additionals:{}, suppressed_findings:{}
});

test('Wapiti groups by category, counts records and projects only allowed fields', () => {
    const row = {level:1, path:'/private-value', parameter:'private-value', info:'private-value', http_request:'private-value',
        detail:{response:'private-value'}, module:'private-value', curl_command:'private-value'};
    const report = fixture([row,{...row,level:'3'}]);
    report.vulnerabilities['Blind SQL Injection'] = [{level:2}];
    report.vulnerabilities['CVE-2099-1111'] = [{level:4}];
    report.vulnerabilities['private-value'] = [{level:0}];
    report.anomalies['Internal Server Error'] = [{level:3}];
    report.additionals['Fingerprint web technology'] = [{level:4}];
    report.suppressed_findings['private-value'] = 7;
    const before = JSON.stringify(report);
    assert.ok(matches(report));
    const result = parse(report,domain);
    assert.equal(JSON.stringify(report),before);
    assert.equal(result.source,'Wapiti');
    assert.equal(result.target,domain);
    assert.doesNotMatch(JSON.stringify(result),/private-value|session=|https?:|8443/);
    const [sql,cve,other,extra] = result.checks;
    assert.equal(result.checks.length,4);
    assert.equal(sql.level,'high');
    assert.match(sql.evidence,/3/);
    assert.match(sql.fix,/параметризованные/);
    assert.match(cve.title,/CVE-2099-1111/);
    assert.equal(cve.level,'critical');
    assert.equal(other.level,'info');
    assert.equal(extra.level,'info');
    assert.match(extra.evidence,/1.*1.*7/);
});

test('Wapiti validates an exact host, including optional detailed entries', () => {
    const report = fixture([{level:1}]);
    for (const host of ['',null,'*.demo.test','other.test','demo.test/foo']) {
        assert.throws(() => parse(report,host));
    }
    for (const target of ['http://demo.test.other.test', 'https://sub.demo.test/', 'https://demo.test@other.test',
        'https://private-value@demo.test/', 'https://%64emo.test/', 'file://demo.test', 'https://demo.test\\foo',
        'https://demo.test:500000', 'https://d\temo.test/', null]) {
        assert.throws(() => parse({...report,infos:{target}},domain), error => !/private-value/.test(error.message));
    }
    assert.throws(() => parse({...report,infos:{target:'https://127.1/'}},'127.0.0.1'));
    for (const item of [{url:'https://other.test/'},{path:'//other.test/'},{path:'https://other.test/'},{host:'other.test'}]) {
        assert.throws(() => parse(fixture([{level:1,...item}]),domain));
    }
    for (const scope of ['domain','punk']) assert.throws(() => parse({...report,infos:{target:url,scope}},domain));
    report.infos.crawled_pages.push({request:{url:'https://other.test/secret'}});
    assert.throws(() => parse(report,domain),/не совпадает/);
    for (const [site,target] of [['2001:db8::1','https://[2001:db8::1]/'],['xn--e1afmkfd.test','http://пример.test/']]) {
        assert.equal(parse({...report,infos:{target}},site).target,site);
    }
});

test('Wapiti refuses malformed or oversized reports without disclosing their fields', () => {
    for (const data of [null, [], {}, {auditReportVersion:2,vulnerabilities:{}}]) {
        assert.equal(matches(data),false);
        assert.throws(() => parse(data,domain));
    }
    for (const row of [null,{},[],{level:5},{level:'private-value'},{level:['3']},{level:-1},{level:true}]) {
        assert.throws(() => parse(fixture([row]),domain),/структура/);
    }
    for (const item of [{anomalies:null},{additionals:{name:'private-value'}},{suppressed_findings:{foo:-1}},{Error:'private-value'}]) {
        assert.throws(() => parse({...fixture(),...item},domain),/структура/);
    }
    const report = fixture(Array(5000).fill({level:2}));
    assert.equal(parse(report,domain).checks[0].level,'medium');
    report.anomalies.other = [{level:1}];
    assert.throws(() => parse(report,domain),/5 000/);
});

test('Wapiti survives a Router snapshot and removal does not imply a fix', () => {
    const file = RouterAuditImport.parse(JSON.stringify(fixture([{level:1}])),domain);
    assert.equal(file.checks[0].level,'low');
    const reports = RouterAuditImport.merge([], [file], domain);
    const model = RouterInventory.build({reports});
    const snapshot = RouterInventory.snapshot(model, '2026-10-12T12:00:00Z');
    assert.equal(RouterInventory.openSnapshot(snapshot).sites[0].issues,1);
    assert.doesNotMatch(JSON.stringify(snapshot),/private-value/);
    const clean = parse(fixture(),domain);
    assert.deepEqual(clean.checks,[]);
    const updated = RouterInventory.build({reports:RouterAuditImport.merge(reports,[clean],domain)});
    assert.equal(RouterInventory.changes(updated,snapshot)[0].label,'Нет подтверждения');
});
