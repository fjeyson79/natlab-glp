'use strict';
// NAT-Lab Plugins — GLP Room software creation and distribution backed by the
// private R2 release library. No database. R2 is replaced by a loopback S3
// stand-in; the Mac agent by HTTP calls with the agent token.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const express = require('express');
const plugins = require('../server/plugins');
const reg = require('../server/plugins/glpRoom/registry');
const releases = require('../server/plugins/glpRoom/releases');
const glpRoom = require('../server/plugins/glpRoom');

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

// ---------------------------------------------------------------- S3 stand-in
function startS3() {
    const objects = new Map(); const log = [];
    const srv = http.createServer((req, res) => {
        const u = new URL(req.url, 'http://x');
        const [, bucket, ...rest] = u.pathname.split('/');
        const key = decodeURIComponent(rest.join('/'));
        log.push({ method: req.method, bucket, key, auth: !!req.headers.authorization });
        if (req.method !== 'GET' || bucket !== 'glp-room-releases') { res.writeHead(403); return res.end(); }
        const o = objects.get(key);
        if (!o) { res.writeHead(404, { 'content-type': 'application/xml' }); return res.end('<?xml version="1.0"?><Error><Code>NoSuchKey</Code></Error>'); }
        const etag = '"' + crypto.createHash('md5').update(o).digest('hex') + '"';
        if (req.headers['if-none-match'] === etag) { res.writeHead(304, { etag }); return res.end(); }
        res.writeHead(200, { etag, 'content-length': o.length, 'content-type': 'application/octet-stream' });
        res.end(o);
    });
    return new Promise(r => srv.listen(0, '127.0.0.1', () => r({ srv, objects, log, endpoint: 'http://127.0.0.1:' + srv.address().port })));
}

// ------------------------------------------------------ synthetic signed releases
function mkKey(cls, label) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const key_id = sha(publicKey.export({ type: 'spki', format: 'der' })).slice(0, 32);
    return { privateKey, entry: { key_id, usage: 'release', class: cls, label, public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }) } };
}
function mkRelease(objects, key, cls, version, { status_events, evidence = [] } = {}) {
    const artifact = crypto.randomBytes(300 * 1024); const file = `GLP-Room-${version}.zip`;
    const installer = Buffer.from('installer ' + version); const ifile = 'GLP-Room-Installer-0.7.0.zip';
    const manifest = Buffer.from(JSON.stringify({ version, source: { commit: 'a'.repeat(40) }, provenance: { distribution_tool: { commit: 'b'.repeat(40) } }, distribution_rules: 'v0.7', schema_version: 2,
        runtime: { container_profile: 'debian-hardened' }, artifact: { file, sha256: sha(artifact), bytes: artifact.length },
        install: { module_ids: ['dashboard', 'share-out'], upgrade: { from_schema_min: 1 }, installer: { file: ifile, version: '0.7.0', sha256: sha(installer) } } }));
    const sums = Buffer.from([[file, artifact], ['manifest.json', manifest], [ifile, installer]].map(([n, b]) => `${sha(b)}  ${n}`).join('\n') + '\n');
    const signed = { usage: 'release', key_id: key.entry.key_id, signed_at: new Date().toISOString(), version, artifact: { sha256: sha(artifact) }, files: { SHA256SUMS: sha(sums), 'manifest.json': sha(manifest) } };
    const sig = Buffer.from(JSON.stringify({ signed, signature: crypto.sign(null, Buffer.from(releases.canonical(signed)), key.privateKey).toString('base64') }));
    const p = `releases/${cls}/${version}/`;
    for (const [n, b] of [[file, artifact], ['manifest.json', manifest], [ifile, installer], ['SHA256SUMS', sums], ['SIGNATURE.json', sig], ['signing-key.json', Buffer.from('{"unverified":true}')]]) objects.set(p + n, b);
    const ev = evidence.map(([name, body]) => { objects.set(`evidence/${cls}/${version}/${name}`, Buffer.from(body)); return { name, kind: 'validation', sha256: sha(Buffer.from(body)), bytes: body.length }; });
    return { class: cls, version, published_at: new Date().toISOString(), release_notes: 'Notes ' + version, capabilities_added: ['Capability of ' + version], status_events, evidence: ev, build_request_id: null, artifact, file };
}

// ------------------------------------------------------------------ portal app
const OWNER = { researcher_id: 'owner-1', role: 'pi', institution_email: 'owner@lab.example' };
const OTHER_PI = { researcher_id: 'pi-2', role: 'pi', institution_email: 'pi2@lab.example' };
const AGENT_TOKEN = crypto.randomBytes(32).toString('hex');
async function startPortal(env) {
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => { const u = req.get('x-test-user'); req.session = u ? { user: JSON.parse(u) } : {}; next(); });
    const p = plugins.createPlugins({ env, requireSameOrigin: (req, res, next) => next() });
    app.use('/api/plugins', p.api); app.use('/plugins', p.pages);
    return new Promise(r => { const s = app.listen(0, '127.0.0.1', () => r({ s, base: 'http://127.0.0.1:' + s.address().port })); });
}
const as = (user) => ({ 'x-test-user': JSON.stringify(user), 'content-type': 'application/json' });

let S3, P, PROD, TEST, ENV, REL;
test.before(async () => {
    S3 = await startS3();
    PROD = mkKey('production', 'Production release key'); TEST = mkKey('test', 'TEST release key');
    const rogue = mkKey('production', 'not trusted');
    REL = {
        t1: mkRelease(S3.objects, TEST, 'test', '0.5.0-r05b3c', { evidence: [['security-assessment.md', '# CVE: 0 critical, 12 high (justified)']] }),
        p1: mkRelease(S3.objects, PROD, 'production', '0.5.0-r05b3c'),
        old: mkRelease(S3.objects, PROD, 'production', '0.4.1', { status_events: [{ at: '2026-12-01T00:00:00Z', status: 'insecure', reason: 'superseded, CVE' }] }),
        claim: mkRelease(S3.objects, TEST, 'production', '0.6.0'),     // registered as production, signed with the TEST key
        rogue: mkRelease(S3.objects, rogue, 'production', '0.6.1'),   // signed by an untrusted key
    };
    const entries = Object.values(REL).map(({ artifact, file, ...e }) => e);
    S3.objects.set('registry/releases.json', Buffer.from(JSON.stringify({ format: 'glp-room-release-registry/1', updated_at: new Date().toISOString(), releases: entries,
        builds: [{ id: 'br-0123456789abcdef', version: '0.5.0-r05b3c', outcome: 'published', finished_at: new Date().toISOString(), gates_passed: 14, gates_total: 14 }] })));
    S3.objects.set('builds/br-0123456789abcdef/build.log', Buffer.from('gate 1 ok\n'));
    S3.objects.set('registry/installations.json', Buffer.from(JSON.stringify({ format: 'glp-room-installation-registry/1', installations: [
        { id: '11111111-2222-3333-4444-555555555555', slug: 'taldeki', laboratory_name: 'TALDEKI', domain: 'taldeki.glp-room.com', kind: 'real', status: 'operational', ownership: 'transfer-pending',
          confirmed: { version: '0.4.1', schema_version: 2 }, upgrades: [] }] })));
    ENV = { PLUGINS_ENABLED: '1', GLP_ROOM_PLUGIN_ENABLED: '1', PLUGINS_OWNER_EMAILS: 'owner@lab.example',
        GLP_ROOM_RELEASES_ENDPOINT: S3.endpoint, GLP_ROOM_RELEASES_ALLOW_LOOPBACK: '1', GLP_ROOM_RELEASES_BUCKET: 'glp-room-releases',
        GLP_ROOM_RELEASES_ACCESS_KEY_ID: 'reader-id', GLP_ROOM_RELEASES_SECRET_ACCESS_KEY: 'reader-secret',
        GLP_ROOM_TRUST_KEYS: JSON.stringify({ format: 'glp-room-trust/1', keys: [PROD.entry, TEST.entry] }),
        GLP_ROOM_AGENT_TOKEN_SHA256: sha(AGENT_TOKEN) };
    P = await startPortal(ENV);
});
test.after(() => { P && P.s.close(); S3 && S3.srv.close(); });

// ------------------------------------------------------------------ gating
test('Plugins and the GLP Room plugin are disabled by default and independently', () => {
    assert.strictEqual(plugins.enabled({}), false);
    const p = plugins.PLUGINS.find(x => x.id === 'glp-room');
    assert.strictEqual(plugins.pluginEnabled(p, { PLUGINS_ENABLED: '1' }), false);
    assert.strictEqual(plugins.pluginEnabled(p, { GLP_ROOM_PLUGIN_ENABLED: '1' }), false);
    assert.strictEqual(plugins.pluginEnabled(p, { PLUGINS_ENABLED: '1', GLP_ROOM_PLUGIN_ENABLED: 'true' }), true);
});

test('only a configured software owner with the PI role is an owner', () => {
    const env = { PLUGINS_OWNER_EMAILS: ' Owner@Lab.example , other@lab.example' };
    assert.strictEqual(plugins.isOwner({ role: 'pi', institution_email: 'owner@lab.example' }, env), true);
    assert.strictEqual(plugins.isOwner({ role: 'pi', institution_email: 'pi2@lab.example' }, env), false);
    assert.strictEqual(plugins.isOwner({ role: 'supervisor', institution_email: 'owner@lab.example' }, env), false);
    assert.strictEqual(plugins.isOwner({ role: 'pi', institution_email: 'owner@lab.example' }, {}), false, 'no owners configured => nobody');
});

test('server enforces owner-only access on every API route and the page', async () => {
    let r = await fetch(P.base + '/api/plugins/glp-room/releases');
    assert.strictEqual(r.status, 401);
    for (const u of [OTHER_PI, { ...OWNER, role: 'researcher' }]) {
        for (const p of ['/api/plugins/status', '/api/plugins/glp-room/releases', '/api/plugins/glp-room/releases/test/0.5.0-r05b3c/files/SHA256SUMS', '/api/plugins/glp-room/installations']) {
            r = await fetch(P.base + p, { headers: as(u) }); assert.strictEqual(r.status, 404, p + ' must be hidden from ' + u.researcher_id);
        }
        r = await fetch(P.base + '/api/plugins/glp-room/builds', { method: 'POST', headers: as(u), body: '{}' }); assert.strictEqual(r.status, 404);
        r = await fetch(P.base + '/plugins/', { headers: as(u) }); assert.strictEqual(r.status, 404);
    }
    r = await fetch(P.base + '/plugins/', { headers: as(OWNER) });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.headers.get('cache-control'), 'no-store');
    assert.strictEqual(r.headers.get('x-frame-options'), 'DENY');
    assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    r = await fetch(P.base + '/api/plugins/glp-room/overview', { headers: as(OWNER) });
    assert.strictEqual(r.status, 200); assert.strictEqual(r.headers.get('cache-control'), 'no-store');
});

test('a disabled plugin answers 404 even to the owner', async () => {
    const off = await startPortal({ ...ENV, GLP_ROOM_PLUGIN_ENABLED: '0' });
    try {
        const r = await fetch(off.base + '/api/plugins/glp-room/releases', { headers: as(OWNER) }); assert.strictEqual(r.status, 404);
        const a = await fetch(off.base + '/api/plugins/glp-room/agent/hello', { method: 'POST', headers: { authorization: 'Bearer ' + AGENT_TOKEN } }); assert.strictEqual(a.status, 404);
    } finally { off.s.close(); }
});

// ------------------------------------------------------------- release library
test('releases are read from R2 and verified against the trust keys (class from trust, never from the release)', async () => {
    const l = await (await fetch(P.base + '/api/plugins/glp-room/releases', { headers: as(OWNER) })).json();
    assert.strictEqual(l.available, true);
    const by = (id) => l.releases.find(x => x.id === id);
    assert.strictEqual(by('production/0.5.0-r05b3c').authorization, 'PRODUCTION_AUTHORIZED');
    assert.strictEqual(by('production/0.5.0-r05b3c').installable, true);
    assert.strictEqual(by('test/0.5.0-r05b3c').authorization, 'TEST_SIGNED');
    assert.strictEqual(by('test/0.5.0-r05b3c').installable, false, 'TEST releases are never installable for laboratories');
    assert.strictEqual(by('production/0.6.0').authorization, 'INVALID', 'a TEST-signed release registered as production is refused');
    assert.match(by('production/0.6.0').signature.errors.join(), /signed by a test key/);
    assert.strictEqual(by('production/0.6.1').authorization, 'INVALID');
    assert.strictEqual(by('production/0.4.1').status, 'insecure');
    assert.strictEqual(by('production/0.4.1').installable, false, 'an insecure release is not installable');
    const p1 = by('production/0.5.0-r05b3c');
    assert.strictEqual(p1.source_commit, 'a'.repeat(40)); assert.strictEqual(p1.schema_version, 2); assert.strictEqual(p1.upgrade_from_schema_min, 1);
    assert.deepStrictEqual(p1.capabilities_added, ['Capability of 0.5.0-r05b3c']);
    assert.strictEqual(l.builds[0].id, 'br-0123456789abcdef');
    assert.ok(S3.log.every(x => x.method === 'GET'), 'the portal never writes to R2');
    assert.ok(S3.log.every(x => x.auth), 'every R2 request is signed with the reader credential');
});

test('downloads stream verified bytes; tampered or invalid releases are refused', async () => {
    const u = P.base + '/api/plugins/glp-room/releases/production/0.5.0-r05b3c/files/' + REL.p1.file;
    let r = await fetch(u, { headers: as(OWNER) });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.headers.get('x-content-sha256'), sha(REL.p1.artifact));
    assert.match(r.headers.get('content-disposition'), /attachment/);
    assert.strictEqual(sha(Buffer.from(await r.arrayBuffer())), sha(REL.p1.artifact));
    // an invalid release offers nothing
    r = await fetch(P.base + '/api/plugins/glp-room/releases/production/0.6.0/files/SHA256SUMS', { headers: as(OWNER) });
    assert.strictEqual(r.status, 409);
    // a file not listed in the signed checksums is not served
    r = await fetch(P.base + '/api/plugins/glp-room/releases/production/0.5.0-r05b3c/files/other.zip', { headers: as(OWNER) });
    assert.strictEqual(r.status, 404);
    // present in R2 but not covered by SHA256SUMS (signing-key.json): not served
    r = await fetch(P.base + '/api/plugins/glp-room/releases/production/0.5.0-r05b3c/files/signing-key.json', { headers: as(OWNER) });
    assert.strictEqual(r.status, 404);
    r = await fetch(P.base + '/api/plugins/glp-room/releases/production/..%2F..%2Fregistry/files/x', { headers: as(OWNER) });
    assert.strictEqual(r.status, 404);
    // the object is altered in R2 after signing: the download never completes
    const key = 'releases/production/0.5.0-r05b3c/' + REL.p1.file;
    const good = S3.objects.get(key); const bad = Buffer.from(good); bad[bad.length - 10] ^= 0xff; S3.objects.set(key, bad);
    try {
        r = await fetch(u, { headers: as(OWNER) });
        await assert.rejects(r.arrayBuffer(), 'a corrupted package must not arrive as a complete download');
    } finally { S3.objects.set(key, good); }
});

test('evidence and build logs are downloadable; unknown names are not', async () => {
    let r = await fetch(P.base + '/api/plugins/glp-room/releases/test/0.5.0-r05b3c/evidence/security-assessment.md', { headers: as(OWNER) });
    assert.strictEqual(r.status, 200); assert.match(await r.text(), /12 high/);
    r = await fetch(P.base + '/api/plugins/glp-room/releases/test/0.5.0-r05b3c/evidence/other.md', { headers: as(OWNER) }); assert.strictEqual(r.status, 404);
    r = await fetch(P.base + '/api/plugins/glp-room/builds/br-0123456789abcdef/log', { headers: as(OWNER) }); assert.strictEqual(await r.text(), 'gate 1 ok\n');
    r = await fetch(P.base + '/api/plugins/glp-room/builds/x/log', { headers: as(OWNER) }); assert.strictEqual(r.status, 404);
});

test('an unconfigured library or trust store fails closed', async () => {
    const lib = require('../server/plugins/r2').create({});
    assert.strictEqual(lib.available().ok, false);
    const l = await releases.list(lib, {}); assert.strictEqual(l.available, false);
    assert.strictEqual(require('../server/plugins/r2').config({ ...ENV, GLP_ROOM_RELEASES_ALLOW_LOOPBACK: '' }).ok, false, 'loopback only in tests');
    assert.match(releases.trust({ GLP_ROOM_TRUST_KEYS: JSON.stringify({ format: 'glp-room-trust/1', keys: [{ x: '-----BEGIN PRIVATE KEY-----' }] }) }).error, /public keys only/);
    const lib2 = require('../server/plugins/r2').create(ENV);
    const l2 = await releases.list(lib2, { ...ENV, GLP_ROOM_TRUST_KEYS: '' });
    assert.ok(l2.releases.every(r => r.authorization === 'INVALID'), 'without trust keys nothing verifies');
});

test('the frozen TEST release 0.5.0-r05b3c verifies with the committed trust store (when present locally)', (t) => {
    const d = path.join(os.homedir(), 'dev/glp-room/release-library/0.5.0-r05b3c');
    const tf = path.join(os.homedir(), 'dev/glp-room/glp-room-dist/trust/trusted-keys.json');
    if (!fs.existsSync(d) || !fs.existsSync(tf)) return t.skip('release library not on this machine');
    const v = releases.verifyDocs({ sig: fs.readFileSync(path.join(d, 'SIGNATURE.json')), sums: fs.readFileSync(path.join(d, 'SHA256SUMS')), manifest: fs.readFileSync(path.join(d, 'manifest.json')) }, JSON.parse(fs.readFileSync(tf)));
    assert.strictEqual(v.ok, true, v.errors.join('; '));
    assert.strictEqual(v.key_class, 'test');
});

// --------------------------------------------------------------- agent channel
test('agent channel: token required, outbound pull, builds validated, progress reported', async () => {
    const A = (p, body, tok = AGENT_TOKEN) => fetch(P.base + '/api/plugins/glp-room/agent' + p, { method: 'POST', headers: { authorization: 'Bearer ' + tok, 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
    assert.strictEqual((await A('/hello', {}, 'x'.repeat(64))).status, 404, 'wrong token');
    assert.strictEqual((await fetch(P.base + '/api/plugins/glp-room/agent/next', { method: 'POST' })).status, 404, 'no token');
    // the owner page shows that the Mac is needed
    let n = await (await fetch(P.base + '/api/plugins/glp-room/new-version', { headers: as(OWNER) })).json();
    assert.strictEqual(n.agent.ok, false);
    let r = await fetch(P.base + '/api/plugins/glp-room/builds', { method: 'POST', headers: as(OWNER), body: JSON.stringify({ version: '0.6.2', source_commit: 'c'.repeat(40), profile: 'standard', confirm: true }) });
    assert.strictEqual(r.status, 503);
    // the agent connects (outbound) and advertises the approved snapshot
    assert.strictEqual((await A('/hello', { agent_id: 'mac', advertised: { source: { commit: 'c'.repeat(40), label: 'natlab-glp-r02b /Users/frank/secret' }, profiles: [{ id: 'standard', rules: 'v0.7' }], signing: { key_id: TEST.entry.key_id, class: 'test' } } })).status, 200);
    n = await (await fetch(P.base + '/api/plugins/glp-room/new-version', { headers: as(OWNER) })).json();
    assert.strictEqual(n.agent.ok, true); assert.strictEqual(n.source.commit, 'c'.repeat(40));
    assert.doesNotMatch(n.source.label, /Users/, 'local paths are never shown');
    const b = (x) => fetch(P.base + '/api/plugins/glp-room/builds', { method: 'POST', headers: as(OWNER), body: JSON.stringify({ version: '0.6.2', source_commit: 'c'.repeat(40), profile: 'standard', confirm: true, ...x }) });
    assert.strictEqual((await b({ confirm: false })).status, 400);
    assert.strictEqual((await b({ version: '0.5.0-r05b3c' })).status, 409, 'an existing version is never rebuilt');
    assert.strictEqual((await b({ source_commit: 'd'.repeat(40) })).status, 409, 'only the advertised snapshot');
    assert.strictEqual((await b({ signing_key: 'x' })).status, 400, 'unknown fields');
    r = await b({ release_notes: 'n', capabilities_added: ['New thing'] });
    assert.strictEqual(r.status, 202); const { id } = await r.json();
    assert.strictEqual((await b({ version: '0.6.3' })).status, 409, 'one build at a time');
    // the agent pulls the request and reports progress
    const next = await (await A('/next')).json();
    assert.strictEqual(next.item.id, id); assert.strictEqual(next.item.payload.version, '0.6.2'); assert.strictEqual(next.item.payload.requested_by, 'owner-1');
    assert.strictEqual((await A('/next')).status, 204);
    assert.strictEqual((await A('/report', { id, state: 'BUILDING', progress: { done: 3, total: 14, current: 'gate 3' } })).status, 200);
    assert.strictEqual((await A('/report', { id, state: 'COMPLETED', gates: [{ name: 'signature', ok: true }], result: { release_id: 'test/0.6.2', artifact_sha256: 'e'.repeat(64), secret: 'x' } })).status, 200);
    assert.strictEqual((await A('/report', { id, state: 'FAILED' })).status, 409, 'a finished item is final');
    const live = (await (await fetch(P.base + '/api/plugins/glp-room/builds', { headers: as(OWNER) })).json()).live;
    assert.strictEqual(live[0].state, 'COMPLETED'); assert.deepStrictEqual(Object.keys(live[0].result).sort(), ['artifact_sha256', 'journal_key', 'message', 'release_id']);
    // the agent token grants nothing else
    assert.strictEqual((await fetch(P.base + '/api/plugins/glp-room/releases', { headers: { authorization: 'Bearer ' + AGENT_TOKEN } })).status, 401);
});

test('registry changes are validated and never accept credentials', async () => {
    const c = (b) => fetch(P.base + '/api/plugins/glp-room/changes', { method: 'POST', headers: as(OWNER), body: JSON.stringify(b) });
    assert.strictEqual((await c({ type: 'installation.plan', slug: 'taldeki', laboratory_name: 'TALDEKI', domain: 'taldeki.glp-room.com' })).status, 202);
    assert.strictEqual((await c({ type: 'installation.plan', slug: 'labx', laboratory_name: 'Lab X', railway_token: 'abc' })).status, 400);
    assert.strictEqual((await c({ type: 'installation.plan', slug: 'taldeki', laboratory_name: 'T', password: 'p' })).status, 400);
    assert.strictEqual((await c({ type: 'release.status', release_id: 'production/0.4.1', status: 'insecure' })).status, 400, 'a reason is required');
    assert.strictEqual((await c({ type: 'release.status', release_id: 'production/0.4.1', status: 'deleted', reason: 'x' })).status, 400, 'records are never deleted');
    assert.strictEqual((await c({ type: 'installation.confirm-version', id: '11111111-2222-3333-4444-555555555555', software_version: '0.5.0-r05b3c', schema_version: 2 })).status, 202);
    assert.strictEqual((await c({ type: 'unknown' })).status, 400);
    const inst = (await (await fetch(P.base + '/api/plugins/glp-room/installations', { headers: as(OWNER) })).json()).installations[0];
    assert.deepStrictEqual(inst.compatible_newer.map(v => v.version), ['0.5.0-r05b3c'], 'newer production releases compatible with the installed schema');
});

test('registration files are validated strictly', () => {
    assert.ok(reg.validateRegistration(null).length > 0);
    assert.ok(reg.credKeys({ a: { RAILWAY_TOKEN: 'x' } }).length > 0);
    assert.strictEqual(reg.credKeys({ slug: 'a', domain: 'b' }).length, 0);
});

test('distribution excludes the Plugins module (mount line and dashboard markers)', () => {
    const root = path.join(__dirname, '..');
    const server = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
    assert.match(server, /try \{\n    const natlabPlugins = require\('\.\/server\/plugins'\)\.createPlugins\(\{ requireSameOrigin \}\);/);
    const dash = fs.readFileSync(path.join(root, 'public/pi-dashboard.html'), 'utf8');
    const m = dash.match(/<!-- @glp-room:exclude plugins begin -->([\s\S]*?)<!-- @glp-room:exclude plugins end -->/);
    assert.ok(m && /plTabBtn/.test(m[1]), 'the Plugins button is inside the exclusion markers');
    assert.strictEqual((dash.match(/plTabBtn/g) || []).length, 2);
});

test('the portal module never writes to R2 and holds no signing or publisher material', () => {
    const dir = path.join(__dirname, '..', 'server', 'plugins');
    const src = ['r2.js', 'index.js', 'glpRoom/index.js', 'glpRoom/releases.js', 'glpRoom/agent.js'].map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
    assert.doesNotMatch(src, /PutObjectCommand|DeleteObjectCommand|CopyObjectCommand|createPrivateKey|crypto\.sign\(|\bpool\b|require\('pg'\)/);
});

test('installation version check reads at most 64 KB of a laboratory answer (endless body refused)', async () => {
    const srv = http.createServer((req, res) => {
        if (req.url === '/small') return res.end('{"software_version":"0.5.0-r05b3c"}');
        if (req.url === '/declared') { res.writeHead(200, { 'content-length': String(glpRoom.HEALTH_MAX_BYTES + 1) }); return res.end(); }
        res.writeHead(200); const chunk = Buffer.alloc(16384, 0x20);
        const pump = () => { while (res.write(chunk)) { /* fill */ } res.once('drain', pump); };
        res.on('close', () => res.removeAllListeners('drain')); pump();
    });
    await new Promise(r => srv.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + srv.address().port;
    try {
        assert.strictEqual(await glpRoom.readCapped(await fetch(base + '/small'), glpRoom.HEALTH_MAX_BYTES), '{"software_version":"0.5.0-r05b3c"}');
        await assert.rejects(glpRoom.readCapped(await fetch(base + '/declared'), glpRoom.HEALTH_MAX_BYTES), /too large/);
        const before = process.memoryUsage().rss;
        await assert.rejects(glpRoom.readCapped(await fetch(base + '/endless'), glpRoom.HEALTH_MAX_BYTES), /too large/);
        assert.ok(process.memoryUsage().rss - before < 64 * 1024 * 1024, 'stream must be cancelled early');
    } finally { srv.closeAllConnections(); srv.close(); }
});
