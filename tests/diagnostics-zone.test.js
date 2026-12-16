'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
require('../internal/panel/static/diagnostics-zone.js');
const {normalizeHost, parse} = RouterZone;

test('canonical host keys match DNS, route and imported address formats', () => {
    for (const [raw, want] of [
        [' EXAMPLE.Org. ', 'example.org'],
        ['*.пример.рф.', '*.xn--e1afmkfd.xn--p1ai'],
        ['_acme-challenge.Example.org', '_acme-challenge.example.org'],
        ['192.0.2.1', '192.0.2.1'],
        ['[2001:0DB8:0:0::1]', '2001:db8::1'],
        ['2001:db8::01', '2001:db8::1'],
        ['::ffff:192.0.2.1', '::ffff:c000:201'],
    ]) assert.equal(normalizeHost(raw), want, raw);
});

test('rejects credentials, URL delimiters, ambiguous IPs and invalid labels', () => {
    for (const raw of [
        null, 0, 'www.user@example.org', 'host:123', '//host/path', 'https://host',
        'host/path', 'host#section', 'a?b', 'a\\b', 'x%2eevil', 'example.org:443',
        '[::1]:8080', '::1%lo', '1.256.3.4', '0x7f000001', '127.1', '010.0.0.1',
        'a.*.org', 'a..org', '-a.example.org', 'test-.com', '.com', 'host..',
        'a'.repeat(64) + '.com', 'b.'.repeat(127) + 'org', 'ho\u200Bst.test'
    ]) assert.equal(normalizeHost(raw), '', raw);
});

test('imports A/AAAA/CNAME with inherited names, both TTL orders and nested origins', () => {
    const source = [
        '\uFEFF$ORIGIN Example.org.',
        '$TTL 2h30m',
        '@ IN SOA ns admin (',
        '   1234 300 1800 500000 600 ) ; SOA',
        '@ 300 IN A 192.0.2.1',
        '\tIN 60 aaaa 2001:0DB8::01 ; IPv6',
        'WWW in 1h CNAME @',
        '* 2d A 192.0.2.1',
        '$ORIGIN apps',
        '   IN AAAA ::1',
        'cdn IN CNAME test',
        'test.apps.example.org. 10 A 127.0.0.1',
        'test A 127.0.0.1',
        'private TXT "a secret ; ( ) \\" ; text" ; hidden',
        '_service TXT ("do not parse"\n "fake A 10.1.1.1")'
    ].join('\r\n');
    assert.deepEqual(parse(source), {
        origin: 'example.org',
        references: [
            {name: 'example.org', type: 'CNAME', owner: 'www.example.org'},
            {name: 'test.apps.example.org', type: 'CNAME', owner: 'cdn.apps.example.org'}
        ],
        ignored: 4, records: [
            {name: 'example.org', type: 'A', value: '192.0.2.1'},
            {name: 'example.org', type: 'AAAA', value: '2001:db8::1'},
            {name: 'www.example.org', type: 'CNAME', value: 'example.org'},
            {name: '*.example.org', type: 'A', value: '192.0.2.1'},
            {name: '*.example.org', type: 'AAAA', value: '::1'},
            {name: 'cdn.apps.example.org', type: 'CNAME', value: 'test.apps.example.org'},
            {name: 'test.apps.example.org', type: 'A', value: '127.0.0.1'}
        ]
    });
});

test('uses explicit zone and keeps alias cycles as data without resolution', () => {
    const zone = parse('api CNAME web\nweb CNAME api\n@ A ( 192.0.2.8 )', 'Example.ORG');
    assert.deepEqual(zone.records, [
        {name:'api.example.org', type:'CNAME', value:'web.example.org'},
        {name:'web.example.org', type:'CNAME', value:'api.example.org'},
        {name:'example.org', type:'A', value:'192.0.2.8'}
    ]);
    assert.deepEqual(parse('host.test. A 192.0.2.1').records, [{name:'host.test', type:'A', value:'192.0.2.1'}]);
    assert.throws(() => parse('web IN CNAME beta'), /домен зоны/);
    assert.throws(() => parse('host.test. IN CNAME beta'), /домен зоны/);
});

test('invalid exports fail atomically with line numbers, no quoted values or file access', () => {
    for (const line of [
        '$INCLUDE secret.zone', '$GENERATE 1-3 host$ A 10.0.0.$', '$TTL 2147483648',
        '@ IN A secret', 'host IN 900 A 01.2.3.4', 'host IN AAAA 192.0.2.1',
        'host IN AAAA [::1]', 'host IN AAAA :::', 'host IN CH A 127.0.0.1',
        'host A 127.0.0.1 extra', 'host 1 1 A 127.0.0.1', 'host IN A',
        'host IN CNAME http://secret.example.org/', 'host CNAME *.example.org.',
        'host TXT "secret', 'host TXT (', 'host TXT )', 'a..b. A 192.0.2.1'
    ]) {
        assert.throws(() => parse('@ IN A 10.0.0.1\n' + line, 'test.org'),
            error => error.message.startsWith('Строка 2.') && !error.message.includes('secret'), line);
    }
    assert.throws(() => parse('  IN A 10.0.0.1', 'test.org'), /без отступа/);
    assert.throws(() => parse('a.test. TXT "hidden"'), /не содержит/);
});

test('record and byte limits apply before displaying or expanding a zone', () => {
    assert.throws(() => parse('a.test. A 10.0.0.1\n'.repeat(5001)), /5 000/);
    assert.throws(() => parse('@ MX 20 mail\n'.repeat(5001), 'example.org'), /5 000/);
    assert.throws(() => parse('ё'.repeat(1024 * 1024 + 1)), /2 МиБ/);
    assert.throws(() => parse('example.org. A 10.0.0.1\0'), /UTF-8/);
});

test('a zone containing only local MX, NS and SRV targets is useful without address records', () => {
    const zone = parse([
        '$ORIGIN Example.Co.UK.',
        '@ IN MX 20 Mail',
        '  300 IN mx 10 mail.EXAMPLE.co.uk.',
        '  IN NS ns',
        '$ORIGIN dev',
        '  NS ns2',
        '_chat._tcp IN SRV ( 1 4',
        '  65535 node )'
    ].join('\n'));
    assert.deepEqual(zone, {
        origin:'example.co.uk', records:[], ignored:1, references:[
            {name:'mail.example.co.uk', type:'MX', owner:'example.co.uk'},
            {name:'ns.example.co.uk', type:'NS', owner:'example.co.uk'},
            {name:'ns2.dev.example.co.uk', type:'NS', owner:'example.co.uk'},
            {name:'node.dev.example.co.uk', type:'SRV', owner:'_chat._tcp.dev.example.co.uk'}
        ]
    });
});

test('a reference never broadens the fixed boundary or resolves a wildcard', () => {
    const zone = parse([
        '@ MX 10 m',
        '@ MX 0 .',
        '@ NS ns.notexample.org.',
        '@ NS ns.example.org.external.test.',
        '@ NS *.example.org.',
        '_chat._tcp SRV 0 0 0 .',
        '@ CNAME edge.external.test.',
        '$ORIGIN external.test.',
        '@ MX 10 outside',
        '@ NS ns.example.org.',
        'alias CNAME dest.example.org.'
    ].join('\n'), 'EXAMPLE.org.');
    assert.equal(zone.origin, 'example.org');
    assert.equal(zone.ignored, 7);
    assert.deepEqual(zone.references, [{name:'m.example.org', type:'MX', owner:'example.org'}]);
    assert.equal(zone.records.length, 2);
    assert.equal(zone.records[0].value, 'edge.external.test');
});

test('unscoped exports do not assume authority over absolute targets', () => {
    for (const directive of ['', '$ORIGIN .\n']) {
        const zone = parse(directive + 'x.example.org. NS ns.example.org.\nx.example.org. CNAME y.example.org.');
        assert.deepEqual(zone.references, []);
        assert.equal(zone.origin, undefined);
        assert.equal(zone.ignored, 1);
    }
    const local = parse('@ IN MX 0 Почта', 'пример.рф');
    assert.equal(local.origin, 'xn--e1afmkfd.xn--p1ai');
    assert.equal(local.references[0].name, normalizeHost('почта.пример.рф'));
});

test('service record parameters are bounded and parsing errors never repeat user data', () => {
    for (const line of ['@ MX secret host', '@ MX 65536 m', '@ MX -1 mail', '@ NS ns secret',
        '@ NS https://secret.example.org/', '@ SRV 0 1 65536 host', '@ SRV 1 2 host', '@ NS 192.0.2.1.']) {
        assert.throws(() => parse('@ A 192.0.2.1\n'+line,'example.org'),
            e => e.message.startsWith('Строка 2.') && !e.message.includes('secret'), line);
    }
});
