'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
require('../internal/panel/static/diagnostics-wp.js');
const {matches,parse} = RouterWP;
const site = 'demo.test';
const url = 'https://DEMO.test.:8443/a?session=private-value#x';
const cli = {name:'demo-plugin',status:'active',version:'1.0',update:'available',update_version:'1.1'};
const group = (level='high',cve='CVE-2099-0001',cvss_score=8.2) => ({
    [level]:[{auth_type:'private-value',vulnerabilities:[{cve,cvss_score,title:'private-value',cve_link:url}]}]
});
const probe = (version='1.0',severities=[group()])=>({url,plugins:{'demo-plugin':[{version,severities}]}});

test('WordPress exports are distinguished from other JSON without accepting empty input',()=>{
    for (const data of [null,{},[],[null],{plugins:{}},[{name:'example'}]]) {
        assert.equal(matches(data),false);
        assert.throws(()=>parse(data,site));
    }
    for (const data of [[cli],[probe()]]) {
        assert.equal(matches(data),true);
        for (const host of ['',null,'*.demo.test','demo.test/path','http://demo.test']) {
            assert.throws(()=>parse(data,host),/конкретный сайт/);
        }
    }
});

test('WPProbe groups duplicate findings and separates themes from identically named plugins',()=>{
    const row=probe('1.0',[group('low'),group('critical','cve-2099-0001',9.8),group('medium','CVE-2099-1234')]);
    row.themes={'demo-plugin':[{version:'2.0'}]};
    const before=JSON.stringify(row);
    const out=parse([row,row],site);
    assert.equal(JSON.stringify(row),before);
    assert.equal(out.source,'WPProbe');
    assert.equal(out.checks.length,3);
    const [main,risk,theme]=out.checks;
    assert.equal(main.level,'critical');
    assert.match(main.title,/CVE-2099-0001/);
    assert.match(main.evidence,/1\.0 .*9\.8/);
    assert.equal(risk.level,'medium');
    assert.equal(theme.level,'info');
    assert.match(theme.scope,/Тема/);
    assert.equal(new Set(out.checks.map(c=>c.id)).size,3);
    assert.doesNotMatch(JSON.stringify(out),/private-value|https|session|demo\.test/i);
});

test('unknown, contradictory or unidentifiable versions are never a confirmed pass or CVE match',()=>{
    const out=parse([probe(),probe('2.0')],site);
    assert.equal(out.checks[0].level,'unknown');
    assert.match(out.checks[0].evidence,/разные версии/);
    const data=parse([probe('Unknown',[group('low',''),group('high','bad/private-value')])],site);
    assert.equal(data.checks.length,1);
    assert.equal(data.checks[0].level,'unknown');
    assert.match(data.checks[0].evidence,/без распознанного CVE — 2/);
    assert.doesNotMatch(JSON.stringify(data),/private-value/);
});

test('WPProbe fails atomically on mixed targets, ambiguous URLs and malformed nested data',()=>{
    for (const bad of ['https://else.test','https://sub.demo.test','https://demo.test.else.test','https://demo.test@else.test',
        'https://user@demo.test','https://%64emo.test','https://demo.test\\@else.test','file:///demo.test','//demo.test',
        'https://demo.test:99999']) {
        assert.throws(()=>parse([probe(),{...probe(),url:bad}],site),/не совпадает/);
    }
    for (const bad of [cli,probe('1.0',[{}]),probe('1.0',[{high:[{vulnerabilities:[{}]}]}]),
        probe('1.0',[{critical:[]}]),{url,plugins:{'<script>':[{version:'2'}]}},{url,plugins:null},
        {url,plugins:{'demo-plugin':[]}}, {...probe(),error:'private-value'}]) {
        assert.throws(()=>parse([probe(),bad],site),/Проверьте/);
    }
    assert.throws(()=>parse([{url,plugins:{}}],site),/нет записей/);
    assert.throws(()=>parse([{...probe(),url:'https://127.1/'}],'127.0.0.1'),/не совпадает/);
    assert.equal(parse([{...probe(),url:'https://пример.бел'}],RouterZone.normalizeHost('пример.бел')).source,'WPProbe');
});

test('WP-CLI only emits structured inventory and differentiates an update from a security advisory',()=>{
    const row={...cli,update_package:url,description:'private-value'};
    const out=parse([row,row,{...cli,name:'other',status:'inactive',update:'none',update_version:null},
        {...cli,name:'old',status:'must-use',update:'unavailable'}],site);
    assert.equal(out.source,'WP-CLI');
    assert.equal(out.checks.length,3);
    assert.deepEqual(out.checks.map(c=>c.level),['low','info','unknown']);
    assert.match(out.checks[0].evidence,/1\.0.*1\.1/);
    assert.doesNotMatch(JSON.stringify(out),/private-value|CVE|https|demo\.test/);
    assert.equal(parse([cli,{...cli,version:'1.2'}],site).checks[0].level,'unknown');
    assert.throws(()=>parse([{...cli,host:'else.test'}],site));
    assert.throws(()=>parse([{...cli,name:'private/value'}],site));
    assert.throws(()=>parse([cli,probe()],site));
    assert.doesNotMatch(JSON.stringify(parse([{...cli,version:'<script>',update_version:url}],site)),/script|https/);
});

test('size limits count untrusted rows before deduplication, including nested groups',()=>{
    assert.throws(()=>parse(Array(5001).fill(cli),site),/5 000/);
    assert.throws(()=>parse([{url,plugins:{a:Array(3000).fill({version:'1'}),b:Array(2001).fill({version:'1'})}}],site),/5 000/);
    const repeated={high:[{vulnerabilities:Array(2501).fill({cve:''})}]};
    assert.throws(()=>parse([probe('1',[repeated,repeated])],site),/5 000/);
});
