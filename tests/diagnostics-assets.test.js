'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
require('../internal/panel/static/diagnostics-assets.js');
const a=RouterAssets;
const host=()=>({version:1,at:new Date().toISOString(),os:'Example OS',kernel:'1.2',addresses:['192.0.2.1','2001:db8::1'],
    packages:[{name:'openssh-server',product:'OpenSSH',installed:'1:9.6p1-1',candidate:'1:9.6p1-4',status:'update',difference:'1 → 4'}],
    listeners:[{ip:'192.0.2.1',port:2222,package:'openssh-server'}]});
test('Version needs an exact fresh confirmed endpoint, irrespective of convention',()=>{
    a.setHost(host());
    assert.equal(a.os('2001:0db8::1'),'Example OS');
    assert.equal(a.os('192.0.2.2'),'');
    assert.equal(a.software('::ffff:192.0.2.1',2222).status,'update');
    assert.equal(a.software('192.0.2.1',22),null);
    assert.equal(a.software('192.0.2.2',2222),null);
    assert.equal(a.software('2001:db8::1',2222),null);
    const stale=host();
    stale.at=new Date(Date.now()-31*60000).toISOString();
    a.setHost(stale);
    assert.equal(a.software('192.0.2.1',2222),null);
    assert.equal(a.os('192.0.2.1'),'');
});
test('Conflicting or malformed observations never confirm software',()=>{
    const h=host();
    h.packages.push({...h.packages[0],name:'different',product:'Other'});
    h.listeners.push({...h.listeners[0],package:'different'});
    a.setHost(h);
    assert.equal(a.software('192.0.2.1',2222),null);
    for(const ip of ['0.0.0.0','::','domain.example','127.1']) {
        const input=host();
        input.listeners[0].ip=ip;
        assert.throws(()=>a.parse(input,'test'));
    }
    const input=host();
    input.packages[0].status='current';
    assert.throws(()=>a.parse(input,'test'));
});
test('Distinguish administrative bans, exact suspicious hits, networks and private addresses',()=>{
    assert.equal(a.warning({match:{banned:true,hits:0}}),'Заблокирован вручную');
    assert.match(a.warning({match:{banned:true,hits:9,autoBanned:true}}),/9.*Автоблокировка/);
    assert.equal(a.warning({}), '');
    assert.equal(a.describe({kind:'local'}),'Локальная сеть');
    assert.match(a.describe({kind:'public',country:'Страна',org:'Сеть',asn:64500}),/Страна.*Сеть.*AS64500/);
});
