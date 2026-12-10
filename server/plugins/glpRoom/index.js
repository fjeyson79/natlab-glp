'use strict';
// ============================================================================
// GLP Room plugin — owner-only software creation and distribution.
//   Overview · Create new version · Releases · Builds · Installations · Configuration
//
// Reads: the private R2 release library (read-only credential) and the owner's
// public trust keys. Writes: NONE. Every change (build, release registration,
// registry update, deprecation) is handed to the owner's on-demand Mac agent,
// which holds the publisher credential and the TEST build key and writes to R2.
// Production signing is a separate offline operation (never through the portal).
// The portal holds no signing key, no publisher credential and no laboratory
// credential, and it never deploys or upgrades any installation.
// ============================================================================
const crypto = require('crypto');
const { Transform } = require('stream');
const r2lib = require('../r2');
const releases = require('./releases');
const agentLib = require('./agent');
const reg = require('./registry');

const NOTES_MAX = 20000;
const bad = (res, msg, status = 400) => res.status(status).json({ error: msg });
const STANDARD_PROFILE = {
    id: 'standard', name: 'GLP Room standard distribution',
    modules: ['Dashboard', 'GLP Vision (incl. 1-to-1 meetings)', 'Group Docs (incl. internal documents, Data Export)', 'Group Meetings', 'Notify', 'User Control', 'Training', 'Inventory', 'Share Out'],
    excluded: ['Plugins', 'Backup', 'Oligo-ID', 'Theralia', 'Skinotek', 'Investor portals / InvestRoom', 'Company and R&D environments', 'Arrhenius', 'Retired NAT-Lab features'],
};
const CHANGE_TYPES = ['installation.plan', 'installation.update', 'installation.import-registration', 'installation.record-distribution', 'installation.confirm-version', 'installation.record-upgrade', 'release.status'];
const OWNERSHIP = ['software-owner', 'transfer-pending', 'laboratory'];
const DOMAIN = reg.DOMAIN;
// A laboratory's health answer is a few hundred bytes. Read at most this much
// and cancel the stream beyond it, so a hostile endpoint cannot exhaust memory.
const HEALTH_MAX_BYTES = 65536;
async function readCapped(r, max) {
    if (Number(r.headers.get('content-length')) > max) throw new Error('answer too large');
    const reader = r.body.getReader(), parts = [];
    let n = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        n += value.byteLength;
        if (n > max) { await reader.cancel().catch(() => {}); throw new Error('answer too large'); }
        parts.push(value);
    }
    return Buffer.concat(parts).toString('utf8');
}

function create({ env = process.env, audit }) {
    const lib = r2lib.create(env);
    const agent = agentLib.create(env);
    const actor = (req) => req.session.user.researcher_id;

    async function installationsDoc() {
        const d = await lib.getJson('registry/installations.json');
        if (d && d.format !== 'glp-room-installation-registry/1') throw Object.assign(new Error('registry/installations.json has an unknown format'), { status: 502 });
        return d || { format: 'glp-room-installation-registry/1', installations: [] };
    }
    // Newer production releases an installation could adopt (never automatic).
    function compatible(rels, inst) {
        const cur = inst.confirmed && inst.confirmed.version;
        if (!cur) return [];
        const schema = inst.confirmed.schema_version;
        return rels.filter(r => r.installable && releases.cmpVer(r.version, cur) > 0 && (schema == null || r.upgrade_from_schema_min == null || schema >= r.upgrade_from_schema_min))
            .map(r => ({ version: r.version, schema_version: r.schema_version }));
    }
    function suggestVersion(rels) {
        const top = rels[0]; if (!top) return '0.1.0';
        const [M, m, p] = top.version.split('-')[0].split('.').map(Number);
        return `${M}.${m}.${p + 1}`;
    }

    function mount(router) {
        // ------------------------------------------------------------ overview
        router.get('/overview', async (req, res) => {
            const l = await releases.list(lib, env);
            const valid = l.releases.filter(r => r.signature.valid);
            const prod = valid.find(r => r.class === 'production' && r.status === 'active') || null;
            const latest = valid[0] || null;
            let inst = []; let instErr = null;
            try { inst = (await installationsDoc()).installations || []; } catch (e) { instErr = e.message; }
            const warnings = [];
            if (!l.available) warnings.push('Release library: ' + l.reason + '.');
            else if (!l.initialised) warnings.push('Release library is empty: initialise it with the publisher on your Mac (release-r2.js init).');
            if (l.trust_error) warnings.push('Trust keys: ' + l.trust_error + '.');
            if (!prod) warnings.push('No production-authorized release yet. TEST-signed releases must never be installed for a laboratory.');
            if (instErr) warnings.push('Installation registry: ' + instErr + '.');
            const av = agent.available();
            res.json({
                library: l.available ? { initialised: !!l.initialised, updated_at: l.updated_at || null } : { initialised: false, reason: l.reason },
                latest_release: latest && { id: latest.id, version: latest.version, authorization: latest.authorization, created_at: latest.created_at, status: latest.status },
                production_release: prod && { id: prod.id, version: prod.version, created_at: prod.created_at },
                releases_total: l.releases.length, invalid_releases: l.releases.filter(r => !r.signature.valid).length,
                installations: { total: inst.length, real: inst.filter(i => i.kind === 'real').length, confirmed: inst.filter(i => i.confirmed && i.confirmed.version).length },
                agent: av, pending: agent.items().filter(t => !agentLib.TERMINAL.includes(t.state)).length, warnings,
            });
        });

        // ---------------------------------------------------- create new version
        router.get('/new-version', async (req, res) => {
            const l = await releases.list(lib, env);
            const a = agent.advertised();
            res.json({ agent: agent.available(), channel_configured: agent.enabled, source: a ? a.source : null, profiles: a ? a.profiles : [], signing: a ? a.signing : null,
                profile: STANDARD_PROFILE, suggested_version: suggestVersion(l.releases), existing_versions: [...new Set(l.releases.map(r => r.version))], active_build: agent.activeBuild() });
        });
        router.post('/builds', async (req, res) => {
            const b = req.body || {};
            if (Object.keys(b).some(k => !['version', 'source_commit', 'release_notes', 'capabilities_added', 'profile', 'confirm'].includes(k))) return bad(res, 'unknown fields');
            if (b.confirm !== true) return bad(res, 'confirmation required');
            const av = agent.available(); if (!av.ok) return bad(res, 'Your Mac agent is not running: ' + av.reason, 503);
            const a = agent.advertised() || {};
            const version = String(b.version || '').trim();
            if (!releases.VERSION_RE.test(version)) return bad(res, 'Version must be x.y.z or x.y.z-tag (lower case).');
            if (b.profile !== STANDARD_PROFILE.id || !(a.profiles || []).some(p => p.id === b.profile)) return bad(res, 'Unknown distribution profile.');
            if (!a.source || !a.source.commit || b.source_commit !== a.source.commit) return bad(res, 'The source commit must be the approved snapshot offered by your Mac agent.', 409);
            const notes = b.release_notes === undefined ? '' : b.release_notes;
            if (typeof notes !== 'string' || notes.length > NOTES_MAX) return bad(res, 'Release notes must be text (max 20 000 characters).');
            const caps = b.capabilities_added === undefined ? [] : b.capabilities_added;
            if (!Array.isArray(caps) || caps.length > 30 || caps.some(c => typeof c !== 'string' || !c.trim() || c.length > 300 || /[<>]/.test(c))) return bad(res, 'Additional capabilities: up to 30 lines of text.');
            const l = await releases.list(lib, env);
            if (l.releases.some(r => r.version === version)) { audit(req, 'build.request', 'refused', { version, reason: 'version exists' }); return bad(res, `Version ${version} already exists in the release library (published versions are never replaced).`, 409); }
            if (agent.activeBuild()) return bad(res, 'Another build is already in progress.', 409);
            const payload = { format: 'glp-room-build-request/1', version, source_commit: a.source.commit, profile: STANDARD_PROFILE.id, release_notes: notes,
                capabilities_added: caps.map(c => c.trim()), requested_by: actor(req), requested_at: new Date().toISOString() };
            let id; try { id = agent.enqueue('build', payload, actor(req), `Build ${version}`); } catch (e) { return bad(res, e.message, e.status || 500); }
            audit(req, 'build.request', 'queued', { id, version, commit: a.source.commit });
            res.status(202).json({ id });
        });
        router.get('/builds', async (req, res) => {
            const l = await releases.list(lib, env);
            res.json({ live: agent.items().filter(t => t.kind === 'build'), history: l.builds || [] });
        });
        router.get('/builds/:id/log', async (req, res) => {
            if (!/^br-[0-9a-f]{16}$/.test(req.params.id)) return bad(res, 'Not found', 404);
            const b = await lib.getBuffer(`builds/${req.params.id}/build.log`, { max: 2 * 1024 * 1024 });
            if (!b) return bad(res, 'No build log in the release library for this build.', 404);
            res.set('Content-Type', 'text/plain; charset=utf-8'); res.set('X-Content-Type-Options', 'nosniff');
            res.send(b);
        });

        // ------------------------------------------------------------- releases
        router.get('/releases', async (req, res) => res.json(await releases.list(lib, env)));
        router.get('/releases/:cls/:version/files/:name', async (req, res) => {
            const { cls, version, name } = req.params;
            if (!releases.CLASS_RE.test(cls) || !releases.VERSION_RE.test(version) || !releases.FILE_RE.test(name)) return bad(res, 'Not found', 404);
            const l = await releases.list(lib, env);
            const rel = l.releases.find(r => r.class === cls && r.version === version);
            if (!rel) return bad(res, 'Not found', 404);
            if (!rel.signature.valid) { audit(req, 'release.download', 'refused', { id: rel.id, name, reason: 'does not verify' }); return bad(res, 'This release does not verify: ' + rel.signature.errors.join('; '), 409); }
            const listed = rel.files.find(f => f.name === name);
            // Unlisted files are served only if they are the signed documents themselves
            // (verified on read). Everything else must carry a SHA256SUMS hash.
            if (!listed && !['SIGNATURE.json', 'SHA256SUMS'].includes(name)) return bad(res, 'Not found', 404);
            return sendObject(req, res, releases.prefix(cls, version) + name, name, listed ? listed.sha256 : null, { id: rel.id, key_class: rel.signature.key_class });
        });
        router.get('/releases/:cls/:version/evidence/:name', async (req, res) => {
            const { cls, version, name } = req.params;
            if (!releases.CLASS_RE.test(cls) || !releases.VERSION_RE.test(version) || !releases.FILE_RE.test(name)) return bad(res, 'Not found', 404);
            const l = await releases.list(lib, env);
            const rel = l.releases.find(r => r.class === cls && r.version === version);
            const ev = rel && rel.evidence.find(e => e.name === name);
            if (!ev) return bad(res, 'Not found', 404);
            return sendObject(req, res, `evidence/${cls}/${version}/${name}`, name, ev.sha256, { id: rel.id, evidence: true });
        });
        // Streams an object to the owner, hashing on the way. A mismatch aborts the
        // response (the browser sees a failed download, never a silently wrong file).
        async function sendObject(req, res, key, name, sha, detail) {
            let obj; try { obj = await lib.stream(key); } catch (e) { return bad(res, e.message, e.status || 502); }
            const h = crypto.createHash('sha256');
            res.set('Content-Type', /\.json$/.test(name) ? 'application/json' : /\.zip$/.test(name) ? 'application/zip' : /\.(md|txt|log)$|SUMS$/.test(name) ? 'text/plain; charset=utf-8' : 'application/octet-stream');
            res.set('Content-Disposition', `attachment; filename="${name}"`);
            res.set('X-Content-Type-Options', 'nosniff');
            if (sha) res.set('X-Content-SHA256', sha);
            if (obj.length != null) res.set('Content-Length', String(obj.length));
            // The last chunk is held back until the hash is verified, so a corrupted
            // object can never reach the browser as a complete download.
            let held = null;
            const check = new Transform({
                transform(chunk, _e, cb) { h.update(chunk); const prev = held; held = chunk; cb(null, prev || undefined); },
                flush(cb) {
                    const got = h.digest('hex');
                    if (sha && got !== sha) { audit(req, 'release.download', 'integrity-failure', { ...detail, name }); return cb(new Error('integrity check failed')); }
                    if (held) this.push(held); cb();
                },
            });
            check.on('error', () => res.destroy());
            obj.body.on('error', () => res.destroy());
            audit(req, 'release.download', 'started', { ...detail, name });
            obj.body.pipe(check).pipe(res);
        }

        // -------------------------------------------------------- installations
        router.get('/installations', async (req, res) => {
            const [l, d] = await Promise.all([releases.list(lib, env), installationsDoc()]);
            res.json({ installations: (d.installations || []).map(i => ({ ...i, compatible_newer: compatible(l.releases, i) })), updated_at: d.updated_at || null });
        });
        // On-demand reading of a laboratory's PUBLIC health endpoint (no credential,
        // nothing stored here). The owner can then record the confirmed version.
        router.post('/installations/:id/check', async (req, res) => {
            const d = await installationsDoc();
            const i = (d.installations || []).find(x => x.id === req.params.id);
            if (!i || !DOMAIN.test(i.domain || '')) return bad(res, 'Unknown installation or no domain recorded.', 404);
            try {
                const r = await fetch(`https://${i.domain}/api/glp-room/health`, { redirect: 'manual', signal: AbortSignal.timeout(6000), headers: { accept: 'application/json' } });
                if (r.status !== 200) return bad(res, `The laboratory answered HTTP ${r.status}.`, 502);
                const h = JSON.parse(await readCapped(r, HEALTH_MAX_BYTES));
                const out = { software_version: releases.VERSION_RE.test(h.software_version || '') ? h.software_version : null, schema_version: Number.isInteger(h.schema_version) ? h.schema_version : null,
                    install_fingerprint: /^[0-9a-f]{16}$/.test(h.install_fingerprint || '') ? h.install_fingerprint : null, deployment_class: ['production', 'validation'].includes(h.deployment_class) ? h.deployment_class : null, checked_at: new Date().toISOString() };
                out.fingerprint_matches = !i.install_fingerprint || i.install_fingerprint === out.install_fingerprint;
                audit(req, 'installation.check', 'ok', { id: i.id, version: out.software_version });
                res.json({ health: out });
            } catch (e) { return bad(res, 'The laboratory could not be reached (' + (e.name === 'TimeoutError' ? 'timeout' : 'unreadable answer') + ').', 502); }
        });

        // ---------------------------------- registry changes (applied by the agent)
        router.post('/changes', async (req, res) => {
            const b = req.body || {};
            if (!CHANGE_TYPES.includes(b.type)) return bad(res, 'unknown change type');
            if (reg.credKeys(b).length) return bad(res, 'Credential fields are never accepted.');
            const e = validateChange(b);
            if (e.length) return bad(res, 'Invalid: ' + e.join('; '));
            let id; try { id = agent.enqueue('change', { format: 'glp-room-change-request/1', ...b, requested_by: actor(req), requested_at: new Date().toISOString() }, actor(req), summarize(b)); }
            catch (x) { return bad(res, x.message, x.status || 500); }
            audit(req, 'change.request', 'queued', { id, type: b.type });
            res.status(202).json({ id, agent: agent.available() });
        });
        router.get('/changes', (req, res) => res.json({ items: agent.items().filter(t => t.kind === 'change'), agent: agent.available() }));

        // -------------------------------------------------------- configuration
        router.get('/config', (req, res) => {
            const t = releases.trust(env); const a = agent.advertised();
            res.json({
                release_library: lib.available(), owners_configured: require('../index').owners(env).length,
                trust: { error: t.error || null, keys: (t.keys || []).map(k => ({ key_id: k.key_id, usage: k.usage, class: k.class || 'unclassified', label: k.label, not_after: k.not_after || null, revoked: !!k.revoked_at })) },
                agent: { channel_configured: agent.enabled, ...agent.available(), signing: a ? a.signing : null, profiles: a ? a.profiles : [] },
                profile: STANDARD_PROFILE,
                boundaries: ['The portal holds only a read-only credential for the release library; it writes nothing.', 'Builds, publishing and registry changes run only on your Mac (on-demand agent or publisher).',
                    'Production signing is a separate offline operation with your production key.', 'Nothing here deploys, upgrades or changes any laboratory installation.', 'No database table, volume, service or background task is used.'],
            });
        });
    }

    function validateChange(b) {
        const e = []; const allowed = (keys) => Object.keys(b).every(k => ['type', ...keys].includes(k)) || e.push('unknown fields');
        const ID = /^[0-9a-f-]{36}$/;
        switch (b.type) {
            case 'installation.plan':
                allowed(['slug', 'laboratory_name', 'domain', 'notes', 'ownership']);
                if (!reg.SLUG.test(b.slug || '')) e.push('slug'); if (!reg.NAME.test(b.laboratory_name || '')) e.push('laboratory_name');
                if (b.domain && !DOMAIN.test(b.domain)) e.push('domain'); if (b.ownership && !OWNERSHIP.includes(b.ownership)) e.push('ownership');
                if (b.notes !== undefined && (typeof b.notes !== 'string' || b.notes.length > 4000)) e.push('notes'); break;
            case 'installation.update':
                allowed(['id', 'laboratory_name', 'domain', 'notes', 'ownership', 'status']);
                if (!ID.test(b.id || '')) e.push('id'); if (b.laboratory_name !== undefined && !reg.NAME.test(b.laboratory_name)) e.push('laboratory_name');
                if (b.domain !== undefined && b.domain !== null && !DOMAIN.test(b.domain)) e.push('domain'); if (b.ownership !== undefined && !OWNERSHIP.includes(b.ownership)) e.push('ownership');
                if (b.status !== undefined && !['planned', 'decommissioned'].includes(b.status)) e.push('status (installation states come only from installer registrations)');
                if (b.notes !== undefined && (typeof b.notes !== 'string' || b.notes.length > 4000)) e.push('notes'); break;
            case 'installation.import-registration':
                allowed(['registration']); e.push(...reg.validateRegistration(b.registration)); break;
            case 'installation.record-distribution':
                allowed(['id', 'release_id', 'note']);
                if (!ID.test(b.id || '')) e.push('id'); if (!/^(test|production)\/\d+\.\d+\.\d+(-[a-z0-9.]+)?$/.test(b.release_id || '')) e.push('release_id');
                if (b.note !== undefined && (typeof b.note !== 'string' || b.note.length > 1000)) e.push('note'); break;
            case 'installation.confirm-version':
                allowed(['id', 'software_version', 'schema_version', 'install_fingerprint', 'checked_at']);
                if (!ID.test(b.id || '')) e.push('id'); if (!releases.VERSION_RE.test(b.software_version || '')) e.push('software_version');
                if (b.schema_version != null && !Number.isInteger(b.schema_version)) e.push('schema_version'); if (b.install_fingerprint && !/^[0-9a-f]{16}$/.test(b.install_fingerprint)) e.push('install_fingerprint'); break;
            case 'installation.record-upgrade':
                allowed(['id', 'from_version', 'to_version', 'outcome', 'note']);
                if (!ID.test(b.id || '')) e.push('id'); if (!releases.VERSION_RE.test(b.from_version || '') || !releases.VERSION_RE.test(b.to_version || '')) e.push('versions');
                if (!['completed', 'failed', 'rolled-back'].includes(b.outcome)) e.push('outcome'); if (b.note !== undefined && (typeof b.note !== 'string' || b.note.length > 2000)) e.push('note'); break;
            case 'release.status':
                allowed(['release_id', 'status', 'reason']);
                if (!/^(test|production)\/\d+\.\d+\.\d+(-[a-z0-9.]+)?$/.test(b.release_id || '')) e.push('release_id');
                if (!['active', 'deprecated', 'insecure'].includes(b.status)) e.push('status');
                if (typeof b.reason !== 'string' || !b.reason.trim() || b.reason.length > 1000) e.push('reason (required)'); break;
        }
        return e;
    }
    const summarize = (b) => ({ 'installation.plan': `Plan installation ${b.slug}`, 'installation.update': 'Update installation', 'installation.import-registration': `Register installation ${b.registration && b.registration.slug}`,
        'installation.record-distribution': `Record distribution of ${b.release_id}`, 'installation.confirm-version': `Confirm installed version ${b.software_version}`, 'installation.record-upgrade': `Record upgrade ${b.from_version} → ${b.to_version}`,
        'release.status': `Mark ${b.release_id} ${b.status}` })[b.type];

    // Async route errors become JSON answers (Express 5 forwards rejected promises).
    return { mount: (router) => { mount(router); router.use((err, req, res, next) => { if (res.headersSent) return res.destroy(); bad(res, err.message || 'error', err.status || 500); }); }, agentRouter: agent.router, _agent: agent, _lib: lib, validateChange };
}

module.exports = { create, STANDARD_PROFILE, CHANGE_TYPES, readCapped, HEALTH_MAX_BYTES };
