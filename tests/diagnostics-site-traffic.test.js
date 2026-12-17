'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
require('../internal/panel/static/diagnostics-history.js');
require('../internal/panel/static/diagnostics-visits.js');
const {siteScope,index,regions}=RouterHistoryModel;
const {routedSite,query}=RouterVisitModel;

const domain='shop.example.org', child='api.'+domain;
const first='192.0.2.1', second='192.0.2.2', third='192.0.2.3';
const now='2026-03-19T13:16:08Z';
const {items}=index({
    now,days:90,current:{},
    networks:{[first]:{countryCode:'BY'},[second]:{countryCode:'FR'},[third]:{countryCode:'NO'}},
    traffic:{[first]:{count:5,targets:[child,domain]},[second]:{count:3,targets:[child]}},
    events:[{kind:'dns',ip:third,at:now,domain}]
},90);

test('Site traffic covers exact destinations only, independently of DNS and subdomains',()=>{
    const scoped=siteScope(items,domain);
    assert.deepEqual(scoped.items.map(r=>r.ip),[first]);
    assert.deepEqual(regions(scoped.items).map(r=>r.code),['BY']);
    assert.deepEqual(scoped.targets,new Set([child,domain]));
    assert.equal(siteScope(items,child).items.length,2);
    assert.equal(siteScope(items,'').items.length,3);
});

test('A site with no visits stays selected without falling back to another IP',()=>{
    const empty='empty.example.org';
    const result=siteScope(items,empty);
    assert.deepEqual(result.items,[]);
    assert.ok(result.targets.has(empty));
    assert.deepEqual(siteScope([],domain),{items:[],targets:new Set([domain])});
});

test('Only routed requests can open the site, and blocked requests stay scoped',()=>{
    const known={known:true,domain};
    assert.equal(routedSite(known),domain);
    assert.equal(routedSite({domain,known:false}),'');
    assert.equal(routedSite({domain}),'');
    assert.equal(routedSite({domain:'',known:true}),'');
    const url=new URL(query(first,7,30,'blocked',known),'https://router.test');
    assert.equal(url.searchParams.get('domain'),domain);
    assert.equal(url.searchParams.get('known'),'1');
    assert.equal(url.searchParams.get('days'),'7');
});
