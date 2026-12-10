'use strict';
// GLP Room releases as seen by the portal: read from the R2 release library and
// verified HERE against the owner's public trust keys before anything is shown as
// valid or offered for download.
//
// Trust anchor (independent of the bucket): GLP_ROOM_TRUST_KEYS = the JSON of a
// glp-room-trust/1 document with PUBLIC keys only. A key's class (test /
// production) comes from this document, never from the release itself, so a
// release cannot claim to be production-authorized.
//
// R2 layout (glp-room-release-library/1; written only by the owner's publisher):
//   registry/releases.json                 index: releases, status events, builds
//   registry/installations.json            installation registry
//   registry/journal/<time>-<id>.json      append-only change journal (recovery)
//   releases/<class>/<version>/<file>      immutable release files (class = test | production)
//   evidence/<class>/<version>/<file>      validation reports, security assessments
//   builds/<request id>/status.json|build.log
//   trust/trusted-keys.json                informational copy of the public trust store
const crypto = require('crypto');

const VERSION_RE = /^\d+\.\d+\.\d+(-[a-z0-9.]+)?$/;
const CLASS_RE = /^(test|production)$/;
const FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/;
const MAX_RELEASES = 200;
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const canonical = (v) => Array.isArray(v) ? '[' + v.map(canonical).join(',') + ']'
    : (v && typeof v === 'object') ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}' : JSON.stringify(v);
const keyIdOf = (pub) => sha256(pub.export({ type: 'spki', format: 'der' })).slice(0, 32);

function trust(env = process.env) {
    const raw = String(env.GLP_ROOM_TRUST_KEYS || '').trim();
    if (!raw) return { keys: [], error: 'GLP_ROOM_TRUST_KEYS is not configured' };
    try {
        const t = JSON.parse(raw);
        if (t.format !== 'glp-room-trust/1' || !Array.isArray(t.keys)) throw new Error();
        if (JSON.stringify(t).match(/PRIVATE KEY/)) return { keys: [], error: 'trust keys must contain public keys only' };
        return t;
    } catch (_) { return { keys: [], error: 'GLP_ROOM_TRUST_KEYS is not a glp-room-trust/1 document' }; }
}

// Verifies the signed documents of one release (no large file is read).
function verifyDocs({ sig, sums, manifest }, t) {
    const errors = [];
    let s = {}, m = null, k = null, signature = null;
    try { const d = JSON.parse(sig.toString('utf8')); s = d.signed || {}; signature = d.signature; } catch (_) { return { ok: false, errors: ['SIGNATURE.json missing or unreadable'], sums: [] }; }
    k = (t.keys || []).find(x => x.key_id === s.key_id) || null;
    if (!k) errors.push('signing key not in the trust store');
    else {
        if (k.revoked_at) errors.push('signing key REVOKED');
        if (k.usage !== s.usage) errors.push('key usage mismatch');
        const when = Date.parse(s.signed_at);
        if ((k.not_before && when < Date.parse(k.not_before)) || (k.not_after && when > Date.parse(k.not_after))) errors.push('signed outside the key validity period');
        try {
            const pub = crypto.createPublicKey(k.public_key_pem);
            if (keyIdOf(pub) !== s.key_id || !crypto.verify(null, Buffer.from(canonical(s)), pub, Buffer.from(String(signature), 'base64'))) errors.push('SIGNATURE INVALID');
        } catch (_) { errors.push('SIGNATURE INVALID'); }
    }
    if (s.usage !== 'release') errors.push('not a release signature');
    if (!sums || !s.files || sha256(sums) !== s.files.SHA256SUMS) errors.push('SHA256SUMS does not match the signature');
    if (!manifest || !s.files || sha256(manifest) !== s.files['manifest.json']) errors.push('manifest.json does not match the signature');
    const list = [];
    if (sums) for (const line of sums.toString('utf8').trim().split('\n')) {
        const [h, name] = line.split(/\s+/);
        if (/^[0-9a-f]{64}$/.test(h || '') && FILE_RE.test(name || '')) list.push({ name, sha256: h }); else errors.push('SHA256SUMS line malformed');
    }
    try { m = JSON.parse(manifest.toString('utf8')); } catch (_) { errors.push('manifest unreadable'); }
    if (m && (!s.artifact || !m.artifact || m.artifact.sha256 !== s.artifact.sha256 || m.version !== s.version)) errors.push('manifest does not match the signature');
    if (m && m.artifact && !list.some(x => x.name === m.artifact.file && x.sha256 === m.artifact.sha256)) errors.push('artifact not listed in SHA256SUMS');
    return { ok: errors.length === 0, errors, key_id: s.key_id || null, key_class: k ? (k.class || 'unclassified') : null, key_label: k ? k.label : null, signed_at: s.signed_at || null, manifest: m, sums: list };
}

const cmpVer = (a, b) => {
    const pa = a.split('-')[0].split('.').map(Number), pb = b.split('-')[0].split('.').map(Number);
    for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i];
    const ta = a.split('-')[1], tb = b.split('-')[1];
    if (!ta && tb) return 1; if (ta && !tb) return -1; return String(ta || '').localeCompare(String(tb || ''), 'en', { numeric: true });
};
const prefix = (cls, v) => `releases/${cls}/${v}/`;
const latestStatus = (events) => { const e = (events || []).slice(-1)[0]; return e ? { status: e.status, reason: e.reason || null, at: e.at || null } : { status: 'active', reason: null, at: null }; };

async function verifyRelease(lib, entry, t) {
    const p = prefix(entry.class, entry.version);
    const [sig, sums, manifest] = await Promise.all(['SIGNATURE.json', 'SHA256SUMS', 'manifest.json'].map(f => lib.getBuffer(p + f)));
    if (!sig) return { ok: false, errors: ['release files missing in the library'], sums: [] };
    const r = verifyDocs({ sig, sums, manifest }, t);
    // the registry's classification must agree with the trust store's class of the signing key
    if (r.ok && r.key_class !== entry.class) { r.ok = false; r.errors.push(`registered as ${entry.class} but signed by a ${r.key_class} key`); }
    return r;
}

// The release list shown in the portal (registry + independent verification).
async function list(lib, env = process.env) {
    const av = lib.available();
    if (!av.ok) return { available: false, reason: av.reason, releases: [], builds: [] };
    const t = trust(env);
    let reg;
    try { reg = await lib.getJson('registry/releases.json'); } catch (e) { return { available: false, reason: e.message, releases: [], builds: [] }; }
    if (!reg) return { available: true, initialised: false, trust_error: t.error || null, releases: [], builds: [] };
    if (reg.format !== 'glp-room-release-registry/1') return { available: false, reason: 'registry/releases.json has an unknown format', releases: [], builds: [] };
    const entries = (reg.releases || []).filter(e => VERSION_RE.test(e.version) && CLASS_RE.test(e.class)).slice(0, MAX_RELEASES);
    const out = [];
    for (const e of entries) {
        let r; try { r = await verifyRelease(lib, e, t); } catch (x) { r = { ok: false, errors: [x.message], sums: [] }; }
        const m = r.manifest || {}; const ins = m.install || {}; const prov = m.provenance || {};
        const st = latestStatus(e.status_events);
        const authorization = !r.ok ? 'INVALID' : r.key_class === 'production' ? 'PRODUCTION_AUTHORIZED' : 'TEST_SIGNED';
        out.push({
            id: `${e.class}/${e.version}`, class: e.class, version: e.version, published_at: e.published_at || null, created_at: r.signed_at,
            source_commit: m.source && m.source.commit, source_commit_date: m.source && m.source.commit_date,
            tool_commit: prov.distribution_tool ? prov.distribution_tool.commit : null, rules: m.distribution_rules || null, container: (m.runtime || {}).container_profile || null,
            schema_version: m.schema_version ?? null, upgrade_from_schema_min: ins.upgrade ? ins.upgrade.from_schema_min : null,
            release_notes: e.release_notes || m.release_notes || '', capabilities_added: Array.isArray(e.capabilities_added) ? e.capabilities_added : [],
            modules: m.modules || null, module_ids: ins.module_ids || [],
            signature: { valid: r.ok, key_id: r.key_id, key_class: r.key_class, key_label: r.key_label, errors: r.errors },
            authorization, status: st.status, status_reason: st.reason, status_events: e.status_events || [],
            installable: r.ok && r.key_class === 'production' && !['insecure', 'deprecated'].includes(st.status),
            artifact: m.artifact ? { file: m.artifact.file, sha256: m.artifact.sha256, bytes: m.artifact.bytes } : null,
            installer: ins.installer ? { file: ins.installer.file, version: ins.installer.version, sha256: ins.installer.sha256 } : null,
            files: (r.sums || []).map(f => ({ ...f, bytes: (e.files || []).find(x => x.name === f.name)?.bytes ?? null })),
            evidence: (e.evidence || []).filter(x => FILE_RE.test(x.name || '') && /^[0-9a-f]{64}$/.test(x.sha256 || '')).map(x => ({ name: x.name, kind: x.kind || 'evidence', sha256: x.sha256, bytes: x.bytes ?? null })),
            authorization_record: e.authorization_record || null, build_request_id: e.build_request_id || null,
        });
    }
    out.sort((a, b) => cmpVer(b.version, a.version) || (a.class === 'production' ? -1 : 1));
    const builds = (reg.builds || []).slice(-100).reverse();
    return { available: true, initialised: true, trust_error: t.error || null, updated_at: reg.updated_at || null, releases: out, builds };
}

module.exports = { list, verifyDocs, verifyRelease, trust, cmpVer, prefix, latestStatus, VERSION_RE, CLASS_RE, FILE_RE, sha256, canonical };
