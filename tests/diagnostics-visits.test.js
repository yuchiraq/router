'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
require('../internal/panel/static/diagnostics-history.js');
require('../internal/panel/static/diagnostics-visits.js');
const {index,match}=RouterHistoryModel;
const {query,groups,explain}=RouterVisitModel;

const ip='192.0.2.31', domain='shop.example.org', now='2026-12-10T10:00:00Z';
test('Contacted sites and threat labels do not invent DNS records or active bans',()=>{
    const data={networks:{[ip]:{kind:'public'}},current:{},events:[],days:90,now,
        traffic:{[ip]:{count:3,targets:[domain],last:now}},listings:{[ip]:[{id:'test',name:'Test Feed'}]}};
    const row=index(data,90).items[0];
    assert.ok(match(row,'traffic',domain));
    assert.ok(match(row,'listed','test feed'));
    assert.equal(row.names.size,0);
    for(const filter of ['check','banned','trigger','past']) assert.equal(match(row,filter,''),false);
});
test('Historical proximity does not make a blocked request the reason for the ban',()=>{
    const bans=[{at:now,kind:'auto',reason:'unknown host'}];
    const v={at:now,outcome:'blocked',ip,domain};
    assert.doesNotMatch(explain(v,bans).join(' '),/вызвал/i);
    assert.match(explain({...v,banAt:now,windowHits:3,windowSec:120},bans).join(' '),/вызвал.*Неизвестный Host.*120 с · 3/);
});
test('The same Host can be routed and unknown at different times',()=>{
    const v={known:true,domain};
    const rows=groups([v,{...v,known:false},v],0);
    assert.deepEqual([...rows.values()],[[0,2],[1]]);
    const uri=new URL(query('2001:db8::5',7,30,'blocked',{known:false,domain:''}),'https://router.test');
    assert.equal(uri.pathname,'/diagnostics/visits');
    assert.deepEqual(Object.fromEntries(uri.searchParams),{ip:'2001:db8::5',days:'7',offset:'30',filter:'blocked',domain:'',known:'0'});
});
