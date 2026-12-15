const test = require('node:test');
const assert = require('node:assert/strict');

require('../internal/panel/static/diagnostics-import.js');
const {parse} = globalThis.RouterAuditImport;
const read = report => parse(JSON.stringify(report));
const trivyRow = {
    PkgName: 'libexample1', InstalledVersion: '1:2.0-1+deb12u1', FixedVersion: '1:2.1-1+deb12u2',
    VulnerabilityID: 'CVE-2099-0010', Severity: 'HIGH'
};
const trivy = (...rows) => ({
    SchemaVersion: 2, ArtifactName: 'example:latest', Results: [{Class: 'os-pkgs', Type: 'debian', Vulnerabilities: rows}]
});
const npm = (...rows) => ({
    auditReportVersion: 2, vulnerabilities: Object.fromEntries(rows.map(row => [row.name, row]))
});
const npmRow = {
    name: '@example/client', isDirect: true, range: '>=1.0.0 <2.0.0 || 2.1.0', severity: 'moderate',
    via: [{source: 222, url: 'https://github.com/advisories/GHSA-abcd-efgh-1234'}, 'another-dep'],
    fixAvailable: {name: '@example/core', version: '3.0.0', isSemVerMajor: true}
};

test('Trivy deduplicates advisory across versions and preserves the strongest rating and fix caveats', () => {
    const report = trivy(trivyRow, trivyRow, {...trivyRow, InstalledVersion: '3.0', FixedVersion: '', Severity: 'critical'});
    report.Results.push({
        Class: 'lang-pkgs', Type: 'gobinary', Vulnerabilities: [
            {...trivyRow, PkgName: 'golang.org/x/example', InstalledVersion: 'v1.0.0', FixedVersion: 'v1.1.1, v1.2.0'},
            {...trivyRow, PkgName: '@scope/lib', Severity: 'unexpected', FixedVersion: ''}
        ]
    });
    const parsed = read(report);
    assert.equal(parsed.source, 'Trivy');
    assert.equal(parsed.target, 'example:latest');
    assert.equal(parsed.checks.length, 3);
    const [main, go, unknown] = parsed.checks;
    assert.equal(main.id, read(trivy({...trivyRow, InstalledVersion:'4.0'})).checks[0].id);
    assert.equal(main.title, trivyRow.VulnerabilityID);
    assert.equal(main.level, 'critical');
    assert.ok(main.evidence.includes(trivyRow.InstalledVersion));
    assert.match(main.evidence, /3\.0/);
    assert.ok(main.fix.includes(trivyRow.FixedVersion));
    assert.match(main.fix, /уточнить/);
    assert.match(go.fix, /v1\.1\.1, v1\.2\.0/);
    assert.equal(unknown.level, 'unknown');
    assert.match(unknown.fix, /поставщика/);
    assert.equal(new Set(parsed.checks.map(check => check.id)).size, 3);
});

test('npm audit reports a package once, including parent fix, major version warning and advisory', () => {
    const report = npm(npmRow, {name: 'child', via: [{source: 123}], isDirect: false, severity: 'low', fixAvailable: true},
        {name:'other', via:['child'], fixAvailable:false});
    const parsed = parse('\uFEFF' + JSON.stringify(report));
    assert.equal(parsed.source, 'npm audit');
    assert.equal(parsed.checks.length, 3);
    const [main, child, other] = parsed.checks;
    assert.equal(main.scope, npmRow.name);
    assert.equal(main.level, 'medium');
    assert.ok(main.evidence.includes(npmRow.range));
    assert.match(main.evidence, /GHSA-abcd-efgh-1234/);
    assert.match(main.evidence, /another-dep/);
    assert.match(main.fix, /@example\/core@3\.0\.0/);
    assert.match(main.fix, /несовместимые/);
    assert.match(child.evidence, /Косвенная.*#123/);
    assert.match(child.fix, /доступно исправление/);
    assert.equal(other.level, 'unknown');
    assert.match(other.fix, /не указано/);
});

test('irrelevant fields, secrets, file paths and untrusted links never enter exported checks', () => {
    const hidden = 'sensitive-value';
    const report = trivy({...trivyRow, Description: hidden, PkgPath: hidden, Title: hidden,
        InstalledVersion: 'https://u:' + hidden + '@test.invalid/', FixedVersion: '/tmp/' + hidden});
    report.ArtifactName = 'https://user:' + hidden + '@test.invalid/' + hidden;
    report.Results[0].Target = hidden;
    report.Results.push({Class: 'secret', Secrets: [{Match: hidden}]}, {Class:'config', Misconfigurations:[hidden]});
    const deps = npm({...npmRow, via: [{title: hidden, url: 'https://test.invalid/' + hidden}], range: '<img src=x/' + hidden + '>',
        nodes: ['/root/' + hidden], fixAvailable: {name:'../' + hidden, version:'1.2.3'}});
    for (const parsed of [read(report), read(deps)]) {
        assert.equal(parsed.checks.length, 1);
        assert.doesNotMatch(JSON.stringify(parsed), /sensitive-value|https:|<img/);
    }
});

test('empty scope has no success finding', () => {
    assert.deepEqual(read(npm()).checks, []);
    assert.deepEqual(read(trivy()).checks, []);
    assert.deepEqual(read({SchemaVersion: 2, Results:[{Class: 'lang-pkgs', Type: 'npm'}]}).checks, []);
});

test('malformed, incomplete and unsupported reports fail as a whole with localized messages', () => {
    for (const input of ['', '{sensitive-value', 'null', '[]', '{}', 0]) assert.throws(() => parse(input), /[а-я]/i);
    for (const report of [
        {...npm(npmRow), error: {message:'failed'}}, {...npm(), metadata:{vulnerabilities:{total:1}}},
        {...npm(), auditReportVersion:1}, {auditReportVersion:2, vulnerabilities: []}, npm({name:'invalid'}),
        npm({...npmRow, name: '../path'}), npm({...npmRow, via:[[]]}),
        {SchemaVersion:2}, {...trivy(), ...npm()}, {SchemaVersion:2, Results:[null]},
        trivy(trivyRow, null), trivy({}), trivy({...trivyRow, PkgName: 'https://test.invalid/private'}),
        trivy({...trivyRow, VulnerabilityID:'<script>'})
    ]) assert.throws(() => read(report), /[а-я]/i);
});

test('limits count source rows before grouping and size in UTF-8 bytes', () => {
    assert.throws(() => read(trivy(...Array(5001).fill(trivyRow))), /5 000/);
    assert.throws(() => read(npm(...Array.from({length:5001}, (_, i) => ({...npmRow, name:'pkg' + i})))), /5 000/);
    assert.throws(() => parse('я'.repeat(5 * 1024 * 1024 + 1)), /10 МБ/);
});
