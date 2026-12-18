'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
for (const name of ['zone','model','assets','site-audit']) {
    require('../internal/panel/static/diagnostics-'+name+'.js');
}

const {reportSummary} = RouterSiteAudit;
const ip = '192.0.2.18';
const other = '2001:db8::1';

test('a job without a report has no summary, including failures and cancellations',()=>{
    for (const state of ['running','failed','cancelled']) {
        assert.equal(reportSummary({id:'empty',target:ip,state}),null);
    }
});

test('an unconfigured domain groups existing findings by level and distinct response index',()=>{
    const warning = {level:'warning',title:'Policy',detail:'private-detail'};
    const notice = {level:'info',title:'Policy',detail:'private-notice'};
    const report = {
        host:'demo.test',addresses:[ip,other,'192.0.2.19'],testedAddresses:[ip,other],
        ports:[{ip,state:'open'},{ip:other,state:'closed'},{ip,state:'timeout'}],
        web:[
            {ip,status:200,url:'https://demo.test/',headers:{Server:'private-value'},
                findings:[warning,warning,notice,{level:'ok',title:'OK'}]},
            {ip,status:302,redirect:'https://demo.test/private-path',
                findings:[{level:'warning',title:'Redirect'},notice,notice]},
            {ip:other,status:404,findings:[{...warning,detail:'another-detail'}]}
        ]
    };
    const summary = reportSummary({id:'first',state:'done',target:'https://demo.test/',report});
    assert.deepEqual(summary,{
        host:'demo.test',state:'done',dns:3,tested:2,connections:3,open:1,web:3,responses:3,errors:0,
        warnings:[{title:'Policy',indexes:[0,2]},{title:'Redirect',indexes:[1]}],
        notices:[{title:'Policy',indexes:[0,1]}]
    });
    assert.doesNotMatch(JSON.stringify(summary),/private-|another-detail|192\.0\.2|2001:db8/);
});

test('partial IP reports preserve state and count errors once even when a status exists',()=>{
    const report = {
        host:other,addresses:[other],testedAddresses:[other],ports:[],
        web:[
            {error:'private-connection-error',findings:[]},
            {status:0,findings:[]},
            {status:503,error:'private-read-error',findings:[{level:'info',title:'Incomplete'}]},
            {status:500,findings:[]}
        ]
    };
    assert.deepEqual(reportSummary({id:'partial',state:'cancelled',target:other,report}),{
        host:other,state:'cancelled',dns:1,tested:1,connections:0,open:0,web:4,responses:2,errors:3,
        warnings:[],notices:[{title:'Incomplete',indexes:[2]}]
    });
});

test('a later IP job with no web results cannot inherit findings from the same IP',()=>{
    const report = {host:ip,addresses:[ip],testedAddresses:[ip],ports:[{ip,state:'open'}],web:[]};
    const first = reportSummary({id:'a',state:'done',target:ip,report:{...report,
        web:[{ip,status:200,findings:[{level:'warning',title:'Earlier'}]}]}});
    const second = reportSummary({id:'b',state:'done',target:ip,report});
    assert.deepEqual(second,{
        host:ip,state:'done',dns:1,tested:1,connections:1,open:1,web:0,responses:0,errors:0,
        warnings:[],notices:[]
    });
    assert.deepEqual(first.warnings,[{title:'Earlier',indexes:[0]}]);
});
