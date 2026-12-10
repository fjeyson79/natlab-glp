'use strict';
// ============================================================================
// On-demand owner agent channel (glp-room-agent/1).
//
// The owner's Mac runs `glp-room-dist/tools/glp-room-agent.js` only when he
// wants to build or publish. The agent connects OUTBOUND to the portal over
// HTTPS with a bearer token whose SHA-256 is GLP_ROOM_AGENT_TOKEN_SHA256; there is
// no inbound endpoint on the Mac and no permanent connection. Without that
// variable every agent route answers 404.
//
// The portal keeps only transient work here, IN MEMORY and bounded:
//   * pending items (build requests and registry change requests) — at most 10;
//   * live progress of items the agent is working on — at most 30, 24 h;
//   * the agent's last heartbeat and what it advertises (approved source
//     snapshot, profiles, public signing identity).
// A portal restart forgets pending items (the page then shows them as lost);
// nothing authoritative lives here. Results are written by the agent directly
// to the R2 release library, where the portal reads them.
// The agent's token grants nothing else: no portal data, no session, no R2.
// ============================================================================
const crypto = require('crypto');

const ITEM_ID = /^(br|cr)-[0-9a-f]{16}$/;
const MAX_PENDING = 10, MAX_TRACKED = 30, TTL_MS = 24 * 3600e3, HEARTBEAT_MS = 90e3;
const STATES = ['QUEUED', 'BUILDING', 'VALIDATING', 'PUBLISHING', 'APPLYING', 'COMPLETED', 'FAILED', 'REFUSED'];
const TERMINAL = ['COMPLETED', 'FAILED', 'REFUSED'];
const clip = (s, n) => String(s == null ? '' : s).replace(/\/(Users|home|private|tmp|var)\/[^\s"']+/g, '<path>').replace(/[A-Za-z0-9+/_=-]{40,}/g, '<redacted>').slice(0, n);

function create(env = process.env) {
    const want = String(env.GLP_ROOM_AGENT_TOKEN_SHA256 || '').trim().toLowerCase();
    const enabled = /^[0-9a-f]{64}$/.test(want);
    const pending = [];            // { id, kind, payload, queued_at, queued_by }
    const tracked = new Map();     // id -> { id, kind, summary, state, progress, gates, errors, result, updated_at, queued_at }
    let agent = null;              // { agent_id, heartbeat_at, advertised }

    const prune = () => { const now = Date.now(); for (const [id, t] of tracked) if (now - Date.parse(t.updated_at) > TTL_MS) tracked.delete(id); while (tracked.size > MAX_TRACKED) tracked.delete(tracked.keys().next().value); };
    function authorized(req) {
        if (!enabled) return false;
        const m = /^Bearer ([A-Za-z0-9_-]{32,128})$/.exec(String(req.get('authorization') || ''));
        if (!m) return false;
        const got = crypto.createHash('sha256').update(m[1]).digest();
        return crypto.timingSafeEqual(got, Buffer.from(want, 'hex'));
    }
    function available() {
        if (!enabled) return { ok: false, reason: 'agent channel not configured (GLP_ROOM_AGENT_TOKEN_SHA256)' };
        if (!agent) return { ok: false, reason: 'your Mac agent is not running' };
        if (!(Date.now() - Date.parse(agent.heartbeat_at) < HEARTBEAT_MS)) return { ok: false, reason: 'your Mac agent is not running (last seen ' + agent.heartbeat_at + ')', last_seen: agent.heartbeat_at };
        return { ok: true, agent_id: agent.agent_id, last_seen: agent.heartbeat_at };
    }
    // Portal side (owner session): queue work for the agent.
    function enqueue(kind, payload, by, summary) {
        prune();
        if (!enabled) throw Object.assign(new Error('agent channel not configured'), { status: 503 });
        if (pending.length >= MAX_PENDING) throw Object.assign(new Error('too many items waiting for your Mac agent'), { status: 409 });
        const id = (kind === 'build' ? 'br-' : 'cr-') + crypto.randomBytes(8).toString('hex');
        const now = new Date().toISOString();
        pending.push({ id, kind, payload, queued_at: now, queued_by: by });
        tracked.set(id, { id, kind, summary, state: 'QUEUED', progress: null, gates: [], errors: [], result: null, queued_at: now, updated_at: now });
        return id;
    }
    const items = () => { prune(); return [...tracked.values()].sort((a, b) => String(b.queued_at).localeCompare(String(a.queued_at))); };
    const activeBuild = () => items().find(t => t.kind === 'build' && !TERMINAL.includes(t.state)) || null;

    // Agent side (bearer token): heartbeat, take the next item, report progress.
    const express = require('express');
    const router = express.Router();
    router.use((req, res, next) => { if (!authorized(req)) return res.status(404).json({ error: 'Not found' }); res.set('Cache-Control', 'no-store'); next(); });
    router.post('/hello', (req, res) => {
        const b = req.body || {}; const a = b.advertised || {};
        const src = a.source || {};
        agent = { agent_id: clip(b.agent_id, 80), heartbeat_at: new Date().toISOString(),
            advertised: { source: { label: clip(src.label, 80), ref: clip(src.ref, 80), commit: /^[0-9a-f]{40}$/.test(src.commit || '') ? src.commit : null, commit_date: clip(src.commit_date, 40), subject: clip(src.subject, 200) },
                profiles: (Array.isArray(a.profiles) ? a.profiles : []).slice(0, 4).map(p => ({ id: clip(p.id, 30), rules: clip(p.rules, 10), container: clip(p.container, 40), description: clip(p.description, 300) })),
                signing: a.signing ? { key_id: clip(a.signing.key_id, 40), class: clip(a.signing.class, 20), label: clip(a.signing.label, 120) } : null } };
        res.json({ ok: true, pending: pending.length });
    });
    router.post('/next', (req, res) => {
        if (agent) agent.heartbeat_at = new Date().toISOString();
        const it = pending.shift();
        if (!it) return res.status(204).end();
        const t = tracked.get(it.id); if (t) { t.state = 'QUEUED'; t.updated_at = new Date().toISOString(); }
        res.json({ item: it });
    });
    router.post('/report', (req, res) => {
        const b = req.body || {};
        if (agent) agent.heartbeat_at = new Date().toISOString();
        const t = tracked.get(b.id);
        if (!ITEM_ID.test(String(b.id || '')) || !t) return res.status(404).json({ error: 'unknown item' });
        if (TERMINAL.includes(t.state)) return res.status(409).json({ error: 'item already finished' });
        if (!STATES.includes(b.state)) return res.status(400).json({ error: 'bad state' });
        t.state = b.state;
        if (b.progress) t.progress = { done: Number(b.progress.done) || 0, total: Number(b.progress.total) || 0, current: clip(b.progress.current, 120) };
        if (Array.isArray(b.gates)) t.gates = b.gates.slice(0, 40).map(g => ({ name: clip(g.name, 160), ok: !!g.ok }));
        if (Array.isArray(b.errors)) t.errors = b.errors.slice(0, 5).map(e => clip(e, 400));
        if (b.result && typeof b.result === 'object') {
            const r = b.result, KEY = /^[A-Za-z0-9][A-Za-z0-9._\/-]{0,200}$/;
            t.result = { release_id: /^(test|production)\/\d+\.\d+\.\d+(-[a-z0-9.]+)?$/.test(r.release_id || '') ? r.release_id : null,
                artifact_sha256: /^[0-9a-f]{64}$/.test(r.artifact_sha256 || '') ? r.artifact_sha256 : null,
                journal_key: KEY.test(r.journal_key || '') ? r.journal_key : null, message: clip(r.message, 300) };
        }
        t.updated_at = new Date().toISOString();
        res.json({ ok: true });
    });
    return { enabled, available, advertised: () => (agent ? agent.advertised : null), enqueue, items, activeBuild, router, _pending: pending };
}

module.exports = { create, TERMINAL, ITEM_ID };
