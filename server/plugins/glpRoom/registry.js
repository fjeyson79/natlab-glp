'use strict';
// GLP Rooms registry: administrative metadata about independent installations.
// Only what software administration needs; never scientific data, user
// activity or any credential. Strict validation of the installer's
// glp-room-registration/1 file; unknown fields are refused.
const crypto = require('crypto');

const SLUG = /^[a-z][a-z0-9-]{2,30}$/;
const FP = /^[0-9a-f]{16}$/;
const NAME = /^[A-Za-z0-9À-ɏ][A-Za-z0-9À-ɏ .,_()-]{0,59}$/;
const DOMAIN = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const VERSION = /^\d+\.\d+\.\d+(-[a-z0-9.]+)?$/;
const RID = /^[A-Za-z0-9-]{1,64}$/;
const EMAIL = /^[^\s@<>,;"]{1,64}@[a-z0-9.-]{3,100}\.[a-z]{2,63}$/;
const STATES = ['PLANNED', 'IN_PROGRESS', 'INCOMPLETE', 'VALIDATION_FAILED', 'INSTALLED_AWAITING_EXTERNAL', 'INSTALLED', 'REMOVED'];
const AWAIT = ['dns', 'dns_or_tls', 'first_pi_claim', 'first_pi_validation', 'notify_activation', 'production_signed_release'];
const CRED = /secret|token|password|passphrase|api_?key|access_?key|private|credential/i;
const OWNERSHIP = ['software-owner', 'laboratory', 'transfer-pending'];
const STATUS = ['planned', 'installing', 'awaiting_external', 'installed', 'validation_failed', 'incomplete', 'decommissioned'];

const exact = (o, keys) => o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).every(k => keys.includes(k));
function credKeys(o, at = '') { const out = []; if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) { if (CRED.test(k)) out.push(at + k); out.push(...credKeys(v, at + k + '.')); } return out; }

function validateRegistration(r) {
    const e = [];
    if (!r || typeof r !== 'object' || Array.isArray(r)) return ['not a JSON object'];
    if (JSON.stringify(r).length > 16384) e.push('file too large');
    const cred = credKeys(r); if (cred.length) e.push('credential-like fields are not accepted: ' + cred.join(', '));
    if (r.format !== 'glp-room-registration/1') e.push('format must be glp-room-registration/1');
    if (!exact(r, ['format', 'deployment_class', 'slug', 'install_fingerprint', 'laboratory_name', 'domain', 'software', 'railway', 'state', 'awaiting', 'registered_at', 'simulated'])) e.push('unknown fields');
    if (r.deployment_class !== undefined && !['production', 'validation'].includes(r.deployment_class)) e.push('deployment_class');
    if (!SLUG.test(r.slug || '')) e.push('slug');
    if (!FP.test(r.install_fingerprint || '')) e.push('install_fingerprint');
    if (!NAME.test(r.laboratory_name || '')) e.push('laboratory_name');
    if (!DOMAIN.test(r.domain || '')) e.push('domain');
    const s = r.software || {};
    if (!exact(s, ['version', 'artifact_sha256', 'key_class']) || !VERSION.test(s.version || '') || !/^[0-9a-f]{64}$/.test(s.artifact_sha256 || '') || !['development', 'test', 'production', 'unclassified'].includes(s.key_class)) e.push('software');
    const w = r.railway || {};
    if (!exact(w, ['workspace_id', 'project_id', 'environment_id']) || !['workspace_id', 'project_id', 'environment_id'].every(k => RID.test(w[k] || ''))) e.push('railway');
    if (!STATES.includes(r.state)) e.push('state');
    if (!Array.isArray(r.awaiting) || r.awaiting.some(a => !AWAIT.includes(a))) e.push('awaiting');
    if (!Number.isFinite(Date.parse(r.registered_at))) e.push('registered_at');
    if (typeof r.simulated !== 'boolean') e.push('simulated must be true or false');
    return e;
}

function statusFromState(state) {
    return { PLANNED: 'planned', IN_PROGRESS: 'installing', INCOMPLETE: 'incomplete', VALIDATION_FAILED: 'validation_failed', INSTALLED_AWAITING_EXTERNAL: 'awaiting_external', INSTALLED: 'installed', REMOVED: 'decommissioned' }[state];
}

// Apply a validated registration to the registry (insert, or update the same installation).
function importRegistration(list, r, actor) {
    const now = new Date().toISOString();
    let rec = list.find(x => x.install_fingerprint === r.install_fingerprint) || list.find(x => x.kind === 'planned' && x.slug === r.slug);
    const fields = {
        slug: r.slug, install_fingerprint: r.install_fingerprint, laboratory_name: r.laboratory_name, domain: r.domain,
        // a disposable validation installation is never counted as a laboratory installation
        kind: r.simulated ? 'simulated' : (r.deployment_class === 'validation' ? 'validation' : 'real'), installed_version: r.software.version, artifact_sha256: r.software.artifact_sha256, key_class: r.software.key_class,
        status: statusFromState(r.state), awaiting: r.awaiting, railway: { ...((rec && rec.railway) || {}), workspace_id: r.railway.workspace_id, project_id: r.railway.project_id, environment_id: r.railway.environment_id },
        installed_at: (rec && rec.installed_at) || (['INSTALLED', 'INSTALLED_AWAITING_EXTERNAL'].includes(r.state) ? r.registered_at : null), last_registration_at: r.registered_at,
    };
    if (rec && rec.kind === 'real' && (r.simulated || r.deployment_class === 'validation')) throw Object.assign(new Error('a simulated registration cannot replace a real installation'), { status: 409 });
    if (rec) { Object.assign(rec, fields, { updated_at: now, updated_by: actor }); return { rec, created: false }; }
    rec = { id: crypto.randomUUID(), ...fields, pi_name: null, pi_email: null, notes: '', source: 'registration-import', created_at: now, updated_at: now, updated_by: actor };
    rec.railway.ownership = 'software-owner';
    list.push(rec);
    return { rec, created: true };
}

// Manual entries are PLANNED installations only: a manual action can never
// mark something as installed (that requires the installer's registration).
function validateManual(b, { create }) {
    const e = [];
    const allowed = ['slug', 'laboratory_name', 'domain', 'pi_name', 'pi_email', 'notes', 'railway_ownership', 'status'];
    if (!exact(b, allowed)) e.push('unknown fields');
    if (credKeys(b).length) e.push('credential-like fields are not accepted');
    if (create || b.slug !== undefined) if (!SLUG.test(b.slug || '')) e.push('slug');
    if (create || b.laboratory_name !== undefined) if (!NAME.test(b.laboratory_name || '')) e.push('laboratory_name');
    if (b.domain !== undefined && b.domain !== null && b.domain !== '' && !DOMAIN.test(b.domain)) e.push('domain');
    if (b.pi_name !== undefined && b.pi_name !== null && (typeof b.pi_name !== 'string' || b.pi_name.length > 120 || /[<>]/.test(b.pi_name))) e.push('pi_name');
    if (b.pi_email !== undefined && b.pi_email !== null && b.pi_email !== '' && !EMAIL.test(String(b.pi_email).toLowerCase())) e.push('pi_email');
    if (b.notes !== undefined && (typeof b.notes !== 'string' || b.notes.length > 4000)) e.push('notes');
    if (b.railway_ownership !== undefined && !OWNERSHIP.includes(b.railway_ownership)) e.push('railway_ownership');
    if (b.status !== undefined && !['planned', 'decommissioned'].includes(b.status)) e.push('status: only "planned" or "decommissioned" can be set manually; installation states come from the installer registration');
    return e;
}

module.exports = { validateRegistration, importRegistration, validateManual, STATUS, OWNERSHIP, SLUG, DOMAIN, EMAIL, NAME, credKeys };
