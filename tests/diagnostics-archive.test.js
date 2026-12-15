'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
require('../internal/panel/static/diagnostics-model.js');

const at = '2026-12-15T10:10:00Z';
const model = RouterInventory.build({
    routes: [{host:'demo.test',service:'http://[2001:db8::3]:8090',state:'online',healthAt:at,
        observations:[{ip:'192.0.2.4',seenAt:at,checkedAt:at,checks:[{
            id:'framing',scope:'',title:'Встраивание',level:'low',evidence:'Проверка',fix:'Уточните',verify:'Проверьте'}]}]}],
    records: RouterZone.parse('$ORIGIN demo.test.\n@ IN A 192.0.2.1\nwww CNAME @\nwww2 CNAME www').records
});
function file() {
    return JSON.parse(JSON.stringify(RouterInventory.snapshot(model, at)));
}
test('saved map reopens with the same search results, levels and links', () => {
    const saved = file();
    const archived = RouterInventory.openSnapshot(saved);
    assert.deepEqual(RouterInventory.changes(archived, saved), []);
    assert.deepEqual(RouterInventory.search(archived.sites,'192.0.2.1').map(site => site.name), ['demo.test','www.demo.test','www2.demo.test']);
    assert.equal(RouterInventory.search(archived.sites,'2001:db8::3').length,1);
    assert.equal(archived.sites[0].issues,1);
    assert.equal(archived.sites[0].checks.length,2);
    assert.equal(archived.sites[2].aliases.length,2);
});

test('rejects invalid archive data before replacing the current map', () => {
    for (const corrupt of [
        f => f.sites.push(f.sites[0]),
        f => f.sites[0].routes[0].service = 'https://test:secret@host.test:443/',
        f => f.sites[0].routes[0].service = 'file:///local.test:443',
        f => f.sites[0].addresses[0].ip = '192.0.2.1/path',
        f => f.sites[0].addresses[0].kind = 'other',
        f => f.sites[0].routes[0].healthAt = 'invalid',
        f => f.checks[0].at = 'invalid',
        f => f.checks[0].level = 'not-a-priority',
        f => f.checks[0].domain = 'missing.test',
        f => f.checks[0].fix = {},
        f => f.sites[0].name = 'label/private',
        f => f.checks[0].scope = 'x'.repeat(4097)
    ]) {
        const saved = file();
        corrupt(saved);
        assert.throws(() => RouterInventory.openSnapshot(saved));
    }
    assert.equal(model.sites[0].name, 'demo.test');
});
