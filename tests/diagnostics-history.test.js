'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
require('../internal/panel/static/diagnostics-history.js');
require('../internal/panel/static/diagnostics-world.js');
const {index,regions,match}=globalThis.RouterHistoryModel;

const now='2026-03-19T13:16:08Z';
const old='2026-03-14T13:16:08Z';
const ip='192.0.2.1', second='192.0.2.12', local='fd00::5';
const network={countryCode:'BY',country:'Беларусь',asn:64500,org:'Example Network',kind:'public'};
const fixture={now,days:90,
    current:{[ip]:{banned:true,since:old},[local]:{hits:3,last:now}},
    networks:{[ip]:network,[second]:network,[local]:{kind:'local'}},
    events:[
        {kind:'started',domain:'no-result.example.org',at:now,imported:true},
        {kind:'expired',ip:second,at:now},
        {kind:'manual',ip,at:old},
        {kind:'auto',ip:second,at:old,hits:4},
        {kind:'check',ip:second,at:old,domain:'api.example.org'},
        {kind:'dns',ip:second,at:old,domain:'api.example.org'},
        {kind:'check',ip,at:old}
    ]
};

test('Only exact addresses link to a historical name, including mixed DNS and incident records',()=>{
    const {items,starts}=index(fixture,90);
    assert.equal(items.length,3);
    assert.equal(items[0].ip,ip);
    assert.equal(items[0].names.size,0);
    assert.equal(starts.length,1);
    const row=items.find(r=>r.ip===second);
    assert.deepEqual([...row.names],['api.example.org']);
    assert.ok(match(row,'flagged','as64500'));
    assert.ok(match(row,'past','example network'));
    assert.ok(!match(row,'banned',''));
    assert.ok(match(row,'check','api.example.org'));
    assert.ok(!items.some(r=>match(r,'all','no-result')));
    assert.deepEqual(regions(items),[
        {code:'BY',name:'Беларусь',count:2,banned:1},
        {code:'local',name:'Локальная сеть',count:1,banned:0}
    ]);
});

test('Time filters preserve current bans and separate them from activity in the period',()=>{
    const {items}=index(fixture,1);
    assert.equal(items.filter(r=>match(r,'banned','')).length,1);
    assert.equal(items.filter(r=>match(r,'past','')).length,0);
    assert.equal(items.filter(r=>match(r,'check','')).length,0);
    assert.equal(items.filter(r=>match(r,'flagged','')).length,1);
    assert.equal(items.find(r=>r.ip===ip).events.length,0);
});

test('World map uses local two-letter paths including small countries and French and Norwegian regions',()=>{
    for (const code of ['BY','FR','NO','SG','HK','MT','US','BR','NL']) assert.ok(globalThis.RouterWorld[code]);
    for (const [code,path] of Object.entries(globalThis.RouterWorld)){
        assert.match(code,/^[A-Z]{2}$/);
        assert.match(path,/^M[-0-9.MmlLhHvVzZ ,]+[zZ]$/);
    }
});
test('SSH alone remains searchable without counting it as a website ban',()=>{
  const {items}=index({...fixture,current:{[ip]:{ssh:{since:now}}},events:[]},90);
  assert.equal(items.length,1);
  assert.equal(items[0].last,Date.parse(now));
  assert.equal(match(items[0],'ssh','беларусь'),true);
  assert.equal(match(items[0],'banned',''),false);
});
