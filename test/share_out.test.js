// Share Out R1.0 — unit, static and (optional) database integration tests.
// DB tests run only when SO_TEST_PGHOST points to a local Unix-socket directory
// (e.g. SO_TEST_PGHOST=/tmp/sopg). Never reads DATABASE_URL/.env; refuses TCP hosts.
// R2 is replaced by an in-memory object store behind a real S3Client (presigning is offline).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const http = require('node:http');
const crypto = require('crypto');
const express = require('express');
const { S3Client } = require('@aws-sdk/client-s3');
const policy = require('../server/shareOut/policy');
const page = require('../server/shareOut/page');

// ------------------------------------------------------------------ unit
test('alias validation: accepts examples, rejects unsafe/reserved/length', () => {
    for (const a of ['CTP', 'IMMUNase', 'AECC2027', 'my-talk']) assert.ok(policy.validateAlias(a).ok, a);
    for (const a of ['research', 'Team', 'PUBLICATIONS', 'technologies', 'about', 'contact', '', 'a', 'a/b', '../x', 'x y', '-ab', 'ab-', 'a--b', 'api', 'DI', 'so', 'health', 'é1', 'a'.repeat(49), '<s>'])
        assert.ok(!policy.validateAlias(a).ok, a);
    assert.strictEqual(policy.validateAlias('CTP').alias_lower, 'ctp');
    assert.ok(policy.validateAlias(policy.suggestAlias('Cancer Targeting Peptides')).ok);
    assert.strictEqual(policy.suggestAlias('Cancer Targeting Peptides'), 'CTP');
});

test('public host detection and access decision', () => {
    const env = { SHARE_OUT_PUBLIC_HOSTS: 'hernandezlab.com,share.localhost:3000' };
    assert.ok(policy.isPublicHost('hernandezlab.com', env));
    assert.ok(policy.isPublicHost('HernandezLab.com:443', env));
    assert.ok(policy.isPublicHost('share.localhost:3000', env));
    assert.ok(!policy.isPublicHost('glp.hernandezlab.com', env));
    const ok = { status: 'PUBLISHED', visibility: 'public', media_state: 'READY', media_key: 'k' };
    assert.strictEqual(policy.publicAccessDecision(ok), 'ok');
    assert.strictEqual(policy.publicAccessDecision({ ...ok, status: 'REVOKED' }), 'revoked');
    assert.strictEqual(policy.publicAccessDecision({ ...ok, expires_at: new Date(Date.now() - 1000) }), 'expired');
    assert.strictEqual(policy.publicAccessDecision({ ...ok, status: 'DRAFT' }), 'not_found');
    assert.strictEqual(policy.publicAccessDecision({ ...ok, deleted_at: new Date() }), 'not_found');
    assert.strictEqual(policy.publicAccessDecision({ ...ok, visibility: 'protected' }), 'not_found');
    assert.strictEqual(policy.publicAccessDecision({ ...ok, media_state: 'VERIFYING' }), 'not_found');
});

test('bot / device / country classification and client event normalisation', () => {
    assert.ok(policy.isBot('facebookexternalhit/1.1'));
    assert.ok(policy.isBot('Slackbot-LinkExpanding 1.0'));
    assert.ok(policy.isBot(''));
    const iphone = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1';
    assert.ok(!policy.isBot(iphone));
    assert.strictEqual(policy.deviceOf(iphone), 'mobile');
    assert.strictEqual(policy.deviceOf('Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)'), 'tablet');
    assert.strictEqual(policy.countryOf('se'), 'SE');
    assert.strictEqual(policy.countryOf('XX'), null);
    const sid = 'a'.repeat(32);
    assert.deepStrictEqual(policy.normalizeClientEvent({ type: 'video_pct', sid, value: 50 }), { type: 'video_pct', sid, value: 50 });
    assert.strictEqual(policy.normalizeClientEvent({ type: 'page_view', sid }), null, 'server-only event refused');
    assert.strictEqual(policy.normalizeClientEvent({ type: 'video_pct', sid, value: 500 }), null);
    assert.strictEqual(policy.normalizeClientEvent({ type: 'session_start', sid: 'x' }), null);
});

test('magic-byte sniffing', () => {
    assert.ok(policy.sniff(Buffer.from('%PDF-1.7 aaaaaaaa'), 'application/pdf'));
    assert.ok(policy.sniff(Buffer.from('\0\0\0\x18ftypmp42aaaa', 'latin1'), 'video/mp4'));
    assert.ok(!policy.sniff(Buffer.from('<html>aaaaaaaaaa'), 'video/mp4'));
    assert.ok(!policy.sniff(Buffer.from('<html>aaaaaaaaaa'), 'application/pdf'));
});

test('page template escapes content, sets noindex, no portal links', () => {
    const html = page.renderPage({ link: { title: '<script>x</script>', subtitle: '"q"', media_kind: 'mp4', allow_download: false },
        pageUrl: 'https://hernandezlab.com/CTP', thumbUrl: null, mediaEndpoint: '/so/media/CTP', eventEndpoint: '/so/event/CTP', preview: false, nonce: 'n' });
    assert.ok(!html.includes('<script>x</script>'));
    assert.match(html, /noindex/);
    assert.match(html, /Powered by Share Out/);
    assert.match(html, /<video[^>]+controls[^>]+playsinline/);
    assert.doesNotMatch(html, /\/api\/|\/di\/|pi-dashboard|r2_object_key/);
});

// ------------------------------------------------------------------ static
const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
test('server.js: public host gate before session + static; admin mounted; no domain literal', () => {
    const gate = server.indexOf('app.use(shareOut.publicHostGate)');
    assert.ok(gate > 0);
    assert.ok(gate < server.indexOf('app.use(session('), 'before sessions');
    assert.ok(gate < server.indexOf("app.use('/di', express.static("), 'before static');
    assert.match(server, /app\.use\('\/api\/share-out', shareOut\.admin\)/);
    assert.doesNotMatch(server, /hernandezlab/i);
});

test('host gate: manipulated Host / forwarded headers / encoded paths never reach the portal', async () => {
    const env = process.env.SHARE_OUT_PUBLIC_HOSTS, flag = process.env.SHARE_OUT_ENABLED;
    process.env.SHARE_OUT_PUBLIC_HOSTS = 'hernandezlab.com,www.hernandezlab.com';
    const { createShareOut } = require('../server/shareOut');
    const pool = { query: async () => ({ rows: [] }) };
    const so = createShareOut({ pool, getR2Client: () => null, r2Enabled: () => false, requirePI: (q, s, n) => n(), notify: null });
    const app = express();
    app.set('trust proxy', 1);
    app.use(express.json());
    app.use(so.publicHostGate);
    app.use((req, res) => res.status(200).send('PORTAL'));
    const srv = http.createServer(app).listen(0);
    const port = srv.address().port;
    const raw = (lines) => new Promise((resolve) => {
        const sock = require('net').connect(port, '127.0.0.1', () => sock.end(lines.join('\r\n') + '\r\n\r\n'));
        let d = ''; sock.on('data', c => d += c); sock.on('end', () => resolve(d)); sock.on('error', () => resolve(d));
    });
    const portalReached = (d) => /\r\n\r\nPORTAL$/.test(d);
    try {
        for (const f of ['1', '0']) {
            process.env.SHARE_OUT_ENABLED = f;
            const cases = [
                ['GET /di/access.html HTTP/1.1', 'Host: hernandezlab.com'],
                ['GET /di/access.html HTTP/1.1', 'Host: HERNANDEZLAB.COM'],
                ['GET /di/access.html HTTP/1.1', 'Host: hernandezlab.com.'],
                ['GET /di/access.html HTTP/1.1', 'Host: hernandezlab.com.:443'],
                ['GET /di/access.html HTTP/1.1', 'Host: hernandezlab.com:8080'],
                ['GET /di/access.html HTTP/1.1', 'Host: www.hernandezlab.com'],
                ['GET /api/share-out/links HTTP/1.1', 'Host: hernandezlab.com', 'X-Forwarded-Host: glp.hernandezlab.com'],
                ['GET /api/me HTTP/1.1', 'Host: hernandezlab.com', 'X-Forwarded-Host: glp.hernandezlab.com', 'X-Forwarded-Proto: https', 'X-Forwarded-For: 10.0.0.1', 'X-Original-URL: /di/access.html', 'X-Rewrite-URL: /di/access.html'],
                ['GET http://glp.hernandezlab.com/di/access.html HTTP/1.1', 'Host: hernandezlab.com'],
                ['GET //di/access.html HTTP/1.1', 'Host: hernandezlab.com'],
                ['GET /di%2Faccess.html HTTP/1.1', 'Host: hernandezlab.com'],
                ['GET /%2e%2e/di/access.html HTTP/1.1', 'Host: hernandezlab.com'],
                ['GET /CTP/../di/access.html HTTP/1.1', 'Host: hernandezlab.com'],
                ['GET /health HTTP/1.1', 'Host: hernandezlab.com'],
                ['POST /api/auth/login HTTP/1.1', 'Host: hernandezlab.com', 'Content-Type: application/json', 'Content-Length: 2', '', '{}'],
            ];
            for (const c of cases) {
                const d = await raw(c);
                assert.ok(!portalReached(d), `flag=${f} portal reached: ${c.join(' | ')}`);
                assert.match(d, /^HTTP\/1\.1 ([45]\d\d)/, c.join(' | '));
            }
        }
        // control: the portal host is untouched, even with a spoofed X-Forwarded-Host
        assert.ok(portalReached(await raw(['GET /di/access.html HTTP/1.1', 'Host: glp.hernandezlab.com', 'X-Forwarded-Host: hernandezlab.com'])));
    } finally {
        process.env.SHARE_OUT_PUBLIC_HOSTS = env; process.env.SHARE_OUT_ENABLED = flag; srv.close();
    }
});

test('fail closed: schema initialisation failure serves nothing and runs no query', async () => {
    const env = process.env.SHARE_OUT_PUBLIC_HOSTS, flag = process.env.SHARE_OUT_ENABLED;
    Object.assign(process.env, { SHARE_OUT_PUBLIC_HOSTS: 'hernandezlab.com', SHARE_OUT_ENABLED: '1' });
    let queries = 0;
    const pool = { connect: async () => { throw new Error('db down'); }, query: async () => { queries++; return { rows: [] }; } };
    const { createShareOut } = require('../server/shareOut');
    const so = createShareOut({ pool, getR2Client: () => null, r2Enabled: () => true, requirePI: (q, s, n) => n(), notify: null });
    await assert.rejects(so.ensureSchemaIfEnabled(), /db down/);
    const app = express(); app.use(express.json()); app.use(so.publicHostGate);
    app.use((req, res, next) => { req.session = { user: { researcher_id: 'P', role: 'pi' } }; next(); });
    app.use('/api/share-out', so.admin);
    const srv = http.createServer(app).listen(0);
    const get = (p, host, method = 'GET') => new Promise(r => { const q = http.request({ host: '127.0.0.1', port: srv.address().port, path: p, method, headers: { host, origin: `http://${host}`, 'content-type': 'application/json' } }, rs => { rs.resume(); rs.on('end', () => r(rs.statusCode)); }); q.end(method === 'POST' ? '{}' : undefined); });
    try {
        assert.strictEqual(await get('/CTP', 'hernandezlab.com'), 503);
        assert.strictEqual(await get('/so/media/CTP', 'hernandezlab.com', 'POST'), 503);
        assert.strictEqual(await get('/di/access.html', 'hernandezlab.com'), 503);
        assert.strictEqual(await get('/api/share-out/links', 'glp.local'), 503);
        assert.strictEqual(queries, 0, 'no query issued against an uninitialised schema');
    } finally { process.env.SHARE_OUT_PUBLIC_HOSTS = env; process.env.SHARE_OUT_ENABLED = flag; srv.close(); }
});

// ------------------------------------------------------------------ integration
const HOST = process.env.SO_TEST_PGHOST || '';
const LOCAL = HOST.startsWith('/');
const skip = LOCAL ? false : 'set SO_TEST_PGHOST to a local Unix-socket directory to run database tests';

function fakeR2() {
    const store = new Map();
    const client = new S3Client({ region: 'auto', endpoint: 'https://acct.r2.cloudflarestorage.com', credentials: { accessKeyId: 'AK', secretAccessKey: 'SK' } });
    client.send = async (cmd) => {
        const n = cmd.constructor.name, i = cmd.input;
        if (n === 'PutObjectCommand') { store.set(i.Key, { body: Buffer.from(i.Body), ct: i.ContentType }); return {}; }
        if (n === 'CopyObjectCommand') { const src = store.get(i.CopySource.replace(/^[^/]+\//, '')); if (!src) throw new Error('NoSuchKey'); store.set(i.Key, { body: Buffer.from(src.body), ct: i.ContentType || src.ct }); return {}; }
        const o = store.get(i.Key);
        if (n === 'DeleteObjectCommand') { store.delete(i.Key); return {}; }
        if (!o) { const e = new Error('NoSuchKey'); e.name = 'NoSuchKey'; throw e; }
        if (n === 'HeadObjectCommand') return { ContentType: o.ct, ContentLength: o.body.length };
        if (n === 'GetObjectCommand') return { Body: (async function* () { yield o.body.slice(0, 7); yield o.body.slice(7); })() };
        throw new Error('unexpected ' + n);
    };
    return { client, store };
}

test('integration: admin authz, upload/verify, publish, public page, analytics, revoke/expire/delete', { skip }, async () => {
    const { Pool } = require('pg');
    const admin = new Pool({ host: HOST, user: 'postgres', database: 'postgres' });
    await admin.query('DROP DATABASE IF EXISTS share_out_test'); await admin.query('CREATE DATABASE share_out_test'); await admin.end();
    const pool = new Pool({ host: HOST, user: 'postgres', database: 'share_out_test', max: 4 });
    process.env.SHARE_OUT_ENABLED = '1';
    process.env.SHARE_OUT_PUBLIC_HOSTS = 'hernandezlab.com';
    process.env.R2_BUCKET = 'b';
    Object.assign(process.env, { R2_ENDPOINT: 'https://acct.r2.cloudflarestorage.com', R2_ACCESS_KEY_ID: 'AK', R2_SECRET_ACCESS_KEY: 'SK' });
    const r2 = fakeR2();
    const { createShareOut } = require('../server/shareOut');
    const requirePI = (req, res, next) => !req.session.user ? res.status(401).json({}) : req.session.user.role !== 'pi' ? res.status(403).json({}) : next();
    const so = createShareOut({ pool, getR2Client: () => r2.client, r2Enabled: () => true, requirePI, notify: null });
    await so.ensureSchemaIfEnabled();
    const app = express();
    app.set('trust proxy', 1);
    app.use(express.json());
    app.use(so.publicHostGate);
    app.use((req, res, next) => { const r = req.get('x-test-role'); req.session = { user: r ? { researcher_id: 'U1', role: r } : null }; next(); });
    app.use('/api/share-out', so.admin);
    app.get('/di/access.html', (req, res) => res.send('PORTAL'));
    const srv = http.createServer(app).listen(0);
    const port = srv.address().port;
    const call = async (method, p, { role, host, body, origin, ua } = {}) => {
        const headers = { 'content-type': 'application/json', host: host || `localhost:${port}`, 'user-agent': ua || 'Mozilla/5.0 (Macintosh) Safari/605' };
        if (role) headers['x-test-role'] = role;
        if (origin) headers.origin = origin;
        const r = await new Promise((resolve, reject) => {
            const rq = http.request({ host: '127.0.0.1', port, path: p, method, headers }, (rs) => { let d = ''; rs.on('data', c => d += c); rs.on('end', () => resolve({ status: rs.statusCode, txt: d, headers: rs.headers })); });
            rq.on('error', reject); if (body) rq.write(JSON.stringify(body)); rq.end();
        });
        let json = null; try { json = JSON.parse(r.txt); } catch (_) {}
        return { status: r.status, json, txt: r.txt, h: { get: (k) => r.headers[k.toLowerCase()] ?? null } };
    };
    const waitState = async (id, field, want) => { for (let i = 0; i < 50; i++) { const r = await call('GET', `/api/share-out/links/${id}`, { role: 'pi' }); if (r.json.link[field] !== 'VERIFYING') return r.json.link; await new Promise(z => setTimeout(z, 20)); } };
    const PUB = { host: 'hernandezlab.com', origin: 'https://hernandezlab.com' };
    try {
        // 1. PI-only administration
        assert.strictEqual((await call('GET', '/api/share-out/links')).status, 401);
        assert.strictEqual((await call('GET', '/api/share-out/links', { role: 'researcher' })).status, 403);
        assert.strictEqual((await call('POST', '/api/share-out/links', { role: 'supervisor', body: { title: 'x', alias: 'XX' } })).status, 403);
        assert.strictEqual((await call('GET', '/api/share-out/links', { role: 'pi' })).status, 200);

        // 3. alias creation + duplicate / reserved / unsafe prevention
        const c = await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'Cancer Targeting Peptides', subtitle: 'Scientific video', alias: 'CTP' } });
        assert.strictEqual(c.status, 201); const id = c.json.link.id;
        assert.strictEqual(c.json.link.public_url, 'https://hernandezlab.com/CTP');
        assert.strictEqual((await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'dup', alias: 'ctp' } })).status, 409);
        assert.strictEqual((await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'r', alias: 'api' } })).status, 400);
        assert.strictEqual((await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'u', alias: '../x' } })).status, 400);
        assert.strictEqual((await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'p', alias: 'PROT', visibility: 'protected' } })).status, 400);
        assert.strictEqual((await call('GET', '/api/share-out/alias-check?alias=CTP', { role: 'pi' })).json.available, false);
        assert.strictEqual((await call('GET', '/api/share-out/alias-check?alias=IMMUNase', { role: 'pi' })).json.available, true);

        // 2. direct upload authorization + server-side validation
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/upload-url`, { role: 'pi', body: { content_type: 'text/html', size: 10 } })).status, 400);
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/upload-url`, { role: 'pi', body: { content_type: 'video/mp4', size: 3 * 1024 ** 3 } })).status, 400);
        // a fake file (HTML disguised as mp4) is rejected after verification and removed
        let u = await call('POST', `/api/share-out/links/${id}/upload-url`, { role: 'pi', body: { content_type: 'video/mp4', size: 20, filename: 'x.mp4' } });
        let key = decodeURIComponent(new URL(u.json.upload_url).pathname).replace(/^\/b\//, '').replace(/^\//, '');
        assert.ok(key.startsWith('share-out/') && new URL(u.json.upload_url).host.endsWith('r2.cloudflarestorage.com'), u.json.upload_url);
        assert.match(u.json.upload_url, /X-Amz-Expires=900/);
        assert.doesNotMatch(u.json.upload_url, /x-amz-checksum|x-amz-sdk-checksum/i, 'no empty-body checksum in presigned PUT');
        r2.store.set(key, { body: Buffer.from('<html>evil</html>xxx'), ct: 'video/mp4' });
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/upload-complete`, { role: 'pi', body: {} })).status, 202);
        assert.strictEqual((await waitState(id, 'media_state')).media_state, 'REJECTED');
        assert.ok(!r2.store.has(key), 'rejected object deleted');
        // the real file
        const mp4 = Buffer.concat([Buffer.from('\0\0\0\x18ftypmp42', 'latin1'), crypto.randomBytes(5000)]);
        u = await call('POST', `/api/share-out/links/${id}/upload-url`, { role: 'pi', body: { content_type: 'video/mp4', size: mp4.length, filename: 'ctp.mp4' } });
        key = decodeURIComponent(new URL(u.json.upload_url).pathname).replace(/^\/b\//, '').replace(/^\//, '');
        r2.store.set(key, { body: mp4, ct: 'video/mp4' });
        await call('POST', `/api/share-out/links/${id}/upload-complete`, { role: 'pi', body: {} });
        const ready = await waitState(id, 'media_state');
        assert.strictEqual(ready.media_state, 'READY');
        assert.strictEqual(ready.media_sha256, crypto.createHash('sha256').update(mp4).digest('hex'), 'SHA-256 of stored bytes');
        assert.ok(!JSON.stringify(ready).includes('share-out/'), 'no storage key in admin API');

        // 4. preview + publication (clearance required)
        const pv = await call('GET', `/api/share-out/links/${id}/preview`, { role: 'pi' });
        assert.strictEqual(pv.status, 200); assert.match(pv.txt, /PREVIEW/);
        assert.strictEqual((await call('GET', `/api/share-out/links/${id}/preview`, { role: 'researcher' })).status, 403);
        assert.strictEqual((await call('GET', '/CTP', PUB)).status, 404, 'draft not public');
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/publish`, { role: 'pi', body: {} })).status, 400);
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/publish`, { role: 'pi', body: { cleared_for_public: true } })).status, 200);
        // immutability: API + DB trigger
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/upload-url`, { role: 'pi', body: { content_type: 'video/mp4', size: 100 } })).status, 409);
        assert.strictEqual((await call('PATCH', `/api/share-out/links/${id}`, { role: 'pi', body: { alias: 'CTP2' } })).status, 409);
        await assert.rejects(pool.query(`UPDATE share_out_links SET media_key='share-out/other' WHERE id=$1`, [id]), /immutable/);
        // stale presigned PUT (staging key) replayed after publication cannot alter published bytes
        const finalKey = (await pool.query('SELECT media_key FROM share_out_links WHERE id=$1', [id])).rows[0].media_key;
        assert.ok(finalKey.includes('-final-') && finalKey !== key, 'published object lives at a never-presigned final key');
        assert.ok(!r2.store.has(key), 'staging object removed after verification');
        r2.store.set(key, { body: Buffer.from('\0\0\0\x18ftypEVIL' + 'x'.repeat(100), 'latin1'), ct: 'video/mp4' }); // attacker replays URL
        assert.ok(r2.store.get(finalKey).body.equals(mp4), 'published object unchanged');
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/upload-complete`, { role: 'pi', body: {} })).status, 409, 'replayed staging object cannot be adopted');

        // 5/6. anonymous public access; 11. no internal exposure
        const pg = await call('GET', '/CTP', { ...PUB, ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1' });
        assert.strictEqual(pg.status, 200);
        assert.match(pg.h.get('x-robots-tag'), /noindex/);
        assert.strictEqual(pg.h.get('cache-control'), 'no-store');
        assert.match(pg.h.get('content-security-policy'), /frame-ancestors 'none'/);
        assert.strictEqual(pg.h.get('set-cookie'), null, 'no cookie');
        assert.doesNotMatch(pg.txt, /share-out\/|\/api\/|X-Amz|di\/access|pi-dashboard|U1/);
        assert.match(pg.txt, /og:title" content="Cancer Targeting Peptides"/);
        assert.strictEqual((await call('GET', '/ctp', PUB)).status, 200, 'case-insensitive alias');
        assert.strictEqual((await call('GET', '/di/access.html', PUB)).status, 404, 'portal unreachable on public host');
        assert.strictEqual((await call('GET', '/api/share-out/links', { ...PUB, role: 'pi' })).status, 404, 'admin unreachable on public host');
        assert.strictEqual((await call('GET', '/NOPE', PUB)).status, 404);
        assert.match((await call('GET', '/robots.txt', PUB)).txt, /Disallow: \//);
        assert.strictEqual((await call('GET', '/di/access.html')).txt, 'PORTAL', 'portal unaffected on glp host');
        // short-lived media authorization
        const m = await call('POST', '/so/media/CTP', { ...PUB, body: { mode: 'view' } });
        assert.strictEqual(m.status, 200);
        assert.match(m.json.url, /X-Amz-Expires=600/); assert.match(m.json.url, /response-cache-control=private%2C%20no-store/); assert.strictEqual(m.h.get('cache-control'), 'no-store'); assert.match(m.json.url, /response-content-disposition=inline/);
        assert.strictEqual((await call('POST', '/so/media/CTP', { host: PUB.host, body: {} })).status, 403, 'no Origin');
        assert.strictEqual((await call('POST', '/so/media/CTP', { host: PUB.host, origin: 'https://evil.example', body: {} })).status, 403, 'cross-site');
        assert.strictEqual((await call('POST', '/so/media/CTP', { ...PUB, body: { mode: 'download' } })).status, 403, 'download disabled');

        // 8. analytics
        const sid = crypto.randomBytes(16).toString('hex');
        for (const e of [{ type: 'session_start' }, { type: 'video_start' }, { type: 'video_pct', value: 50 }, { type: 'video_pct', value: 100 }, { type: 'video_watch', value: 42.5 }, { type: 'page_view' }])
            assert.strictEqual((await call('POST', '/so/event/CTP', { ...PUB, body: { ...e, sid } })).status, 204);
        await call('GET', '/CTP', { ...PUB, ua: 'facebookexternalhit/1.1' });
        await new Promise(z => setTimeout(z, 50));
        const an = (await call('GET', `/api/share-out/links/${id}/analytics`, { role: 'pi' })).json;
        assert.strictEqual(an.totals.page_views, 2); assert.strictEqual(an.totals.bot_previews, 1);
        assert.strictEqual(an.totals.unique_sessions, 1); assert.strictEqual(an.totals.video_starts, 1);
        assert.strictEqual(an.totals.watch_seconds, 42.5); assert.strictEqual(an.totals.avg_completion, 100);
        assert.strictEqual((await pool.query(`SELECT COUNT(*)::int n FROM share_out_events WHERE event_type='page_view' AND session_id IS NOT NULL`)).rows[0].n, 0, 'client cannot forge page_view');
        const cols = (await pool.query(`SELECT column_name FROM information_schema.columns WHERE table_name='share_out_events'`)).rows.map(r => r.column_name);
        assert.ok(!cols.some(c => /^(ip|ip_address|remote_addr|user_agent|ua)$/.test(c)), 'no raw IP / UA stored');
        assert.ok((await pool.query(`SELECT first_access_at FROM share_out_links WHERE id=$1`, [id])).rows[0].first_access_at);
        assert.strictEqual((await call('GET', `/api/share-out/links/${id}/analytics`, { role: 'researcher' })).status, 403);

        // QR
        const qr = await call('GET', `/api/share-out/links/${id}/qr.svg`, { role: 'pi' });
        assert.strictEqual(qr.status, 200); assert.match(qr.txt, /^<svg/);

        // 9. expiration + revocation on every new authorization
        await call('PATCH', `/api/share-out/links/${id}`, { role: 'pi', body: { expires_at: new Date(Date.now() - 60000).toISOString() } });
        const ex = await call('GET', '/CTP', PUB); assert.strictEqual(ex.status, 410); assert.strictEqual(ex.h.get('cache-control'), 'no-store');
        const exm = await call('POST', '/so/media/CTP', { ...PUB, body: {} }); assert.strictEqual(exm.status, 410); assert.strictEqual(exm.h.get('cache-control'), 'no-store');
        await call('PATCH', `/api/share-out/links/${id}`, { role: 'pi', body: { expires_at: null, allow_download: true } });
        const dl = await call('POST', '/so/media/CTP', { ...PUB, body: { mode: 'download' } });
        assert.strictEqual(dl.status, 200); assert.match(dl.json.url, /attachment/);
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/revoke`, { role: 'pi', body: {} })).status, 200);
        assert.strictEqual((await call('GET', '/CTP', PUB)).status, 410);
        assert.strictEqual((await call('POST', '/so/media/CTP', { ...PUB, body: {} })).status, 410);
        assert.strictEqual((await call('POST', `/api/share-out/links/${id}/publish`, { role: 'pi', body: { cleared_for_public: true } })).status, 200);
        assert.strictEqual((await call('GET', '/CTP', PUB)).status, 200, 're-published');

        // 7. PDF
        const p = (await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'Paper', alias: 'IMMUNase' } })).json.link;
        const pdf = Buffer.from('%PDF-1.7\n' + 'x'.repeat(500));
        u = await call('POST', `/api/share-out/links/${p.id}/upload-url`, { role: 'pi', body: { content_type: 'application/pdf', size: pdf.length } });
        r2.store.set(decodeURIComponent(new URL(u.json.upload_url).pathname).replace(/^\/b\//, '').replace(/^\//, ''), { body: pdf, ct: 'application/pdf' });
        await call('POST', `/api/share-out/links/${p.id}/upload-complete`, { role: 'pi', body: {} });
        assert.strictEqual((await waitState(p.id, 'media_state')).media_state, 'READY');
        await call('POST', `/api/share-out/links/${p.id}/publish`, { role: 'pi', body: { cleared_for_public: true } });
        assert.match((await call('GET', '/IMMUNase', PUB)).txt, /<iframe id="p"/);

        // delete: objects removed, alias stays reserved
        const before = r2.store.size;
        assert.strictEqual((await call('DELETE', `/api/share-out/links/${p.id}`, { role: 'pi' })).status, 200);
        assert.strictEqual(r2.store.size, before - 1);
        assert.strictEqual((await call('GET', '/IMMUNase', PUB)).status, 404);
        assert.strictEqual((await call('POST', '/api/share-out/links', { role: 'pi', body: { title: 'again', alias: 'immunase' } })).status, 409);

        // audit trail
        const au = (await call('GET', `/api/share-out/links/${id}/audit`, { role: 'pi' })).json.audit.map(a => a.action);
        for (const a of ['create', 'media_rejected', 'media_verified', 'publish', 'revoke', 'republish', 'update']) assert.ok(au.includes(a), a);

        // flag off: admin 404, public host 404
        process.env.SHARE_OUT_ENABLED = '0';
        assert.strictEqual((await call('GET', '/api/share-out/links', { role: 'pi' })).status, 404);
        assert.strictEqual((await call('GET', '/CTP', PUB)).status, 404);
    } finally {
        process.env.SHARE_OUT_ENABLED = '';
        srv.close(); await pool.end();
    }
});
