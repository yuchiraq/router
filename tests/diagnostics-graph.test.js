'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
require('../internal/panel/static/diagnostics-graph.js');
const {build,layout} = RouterGraph;
const ip = (ip,kind='zone') => ({ip,kind});
const host = (name,addresses=[],services=[]) => ({name,addresses,services});

test('common endpoints form one node per source, never merging DNS, ingress and service', () => {
    const addr='192.0.2.1', url='https://192.0.2.1';
    const sites=[host('a.test',[ip(addr),ip(addr),ip(addr,'ingress')],[url]),
        host('b.test',[ip(addr),ip(addr,'report')],[url])];
    const g=build(sites);
    assert.deepEqual(g.endpoints.map(n=>[n.kind,n.peers.length]),[
        ['zone',2],['ingress',1],['service',2],['report',1]
    ]);
    assert.equal(g.links.length,6);
    assert.equal(g.omitted,0);
    assert.equal(sites[0].addresses.length,3);
});

test('the focused graph links separate findings by index even with identical labels', () => {
    const issues=Array.from({length:5},()=>({title:'Контроль'}));
    const site=host('a.test');
    assert.equal(build([site,host('b.test')],issues).links.length,0);
    const g=build([site],issues);
    assert.deepEqual(g.endpoints.map(n=>[n.kind,n.index]),[['issue',0],['issue',1],['issue',2]]);
    assert.ok(g.links.every(l=>l.host.site===site));
});

test('each endpoint class is bounded and omitted nodes are counted once', () => {
    const ips=Array.from({length:20},(_,i)=>ip('192.0.2.'+(i+1)));
    const urls=ips.map(a=>'https://'+a.ip);
    const g=build([host('a.test',ips,urls),host('b.test',ips,urls)]);
    assert.equal(g.omitted,8);
    assert.equal(g.links.length,64);
    assert.equal(g.endpoints.length,32);
});

test('labels fit the drawing area and rows have room for the hit targets', () => {
    for (const width of [270,340,586,734,735,870,1234]) {
        for (const count of [1,2,3,4,8]) {
            const sites=Array.from({length:count},(_,i)=>host(i+'.test',
                [ip('192.0.2.1'),ip('198.51.100.'+i)],i%2 ? [] : ['https://shared.test']));
            const g=build(sites), {height,labelWidth}=layout(g,width,375);
            const nodes=[...g.hosts,...g.endpoints];
            for (const n of nodes) {
                assert.ok(n.x>=labelWidth/2 && n.x+labelWidth/2<=width);
                assert.ok(n.y>=23 && n.y+42<=height);
                for (const b of nodes) {
                    if (n!==b) assert.ok(Math.abs(n.y-b.y)>=65 || Math.abs(n.x-b.x)>=labelWidth,
                        JSON.stringify([count,width,labelWidth,n.x,n.y,b.x,b.y]));
                }
            }
        }
    }
});
