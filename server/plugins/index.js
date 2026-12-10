'use strict';
// ============================================================================
// NAT-Lab Plugins — owner-only administrative extensions (R0.5a framework,
// R2 release library integration 2026-12).
//
//   PLUGINS_ENABLED           master switch (default OFF)
//   PLUGINS_OWNER_EMAILS      comma list of the software owner's sign-in
//                             addresses. Empty => nobody (fail closed).
//                             Being a PI is NOT enough.
//   per plugin                its own flag (GLP Room: GLP_ROOM_PLUGIN_ENABLED)
//
// Access rules (enforced on the server, every request):
//   * plugins disabled                      -> 404
//   * not signed in                         -> 401
//   * signed in but not the software owner  -> 404 (existence not revealed)
//   * state-changing requests additionally pass the portal's same-origin check.
// The module opens no database connection and adds no table, volume, service
// or background task. Persistent GLP Room distribution data lives only in the
// private R2 release library (see glpRoom/releases.js). server.js mounts it
// inside a try/catch, so a failure here can never stop or slow the portal.
// Distributed GLP Room installations never contain this directory (excluded
// by the distribution rules: server/plugins/ and the mount line in server.js).
// ============================================================================
const express = require('express');

const FLAG_ON = (v) => ['1', 'true', 'yes', 'on'].includes(String(v || '').trim().toLowerCase());
const enabled = (env = process.env) => FLAG_ON(env.PLUGINS_ENABLED);
function owners(env = process.env) {
    return String(env.PLUGINS_OWNER_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(s => /^[^\s@]+@[^\s@]+$/.test(s));
}
function isOwner(user, env = process.env) {
    if (!user || user.role !== 'pi') return false;
    const email = String(user.institution_email || '').trim().toLowerCase();
    return !!email && owners(env).includes(email);
}

const PLUGINS = [
    { id: 'glp-room', name: 'GLP Room', description: 'Independent GLP Room distribution: versions, release library, installations.',
      flag: 'GLP_ROOM_PLUGIN_ENABLED', load: () => require('./glpRoom') },
];
const pluginEnabled = (p, env = process.env) => enabled(env) && FLAG_ON(env[p.flag]);

function createPlugins({ requireSameOrigin, env = process.env } = {}) {
    const notFound = (res) => res.status(404).json({ error: 'Not found' });
    function gate(req, res, next) {
        if (!enabled(env)) return notFound(res);
        const u = req.session && req.session.user;
        if (!u) return res.status(401).json({ error: 'Not authenticated' });
        if (!isOwner(u, env)) return notFound(res);
        res.set('Cache-Control', 'no-store');
        next();
    }
    // Administrative actions are logged to the platform log (no persistent store
    // in the portal); authoritative changes are journaled in R2 by the publisher.
    const audit = (req, action, outcome, detail) => {
        try { console.log('[PLUGINS-AUDIT]', JSON.stringify({ at: new Date().toISOString(), actor: req.session && req.session.user && req.session.user.researcher_id, action, outcome, detail })); } catch (_) { /* never breaks a request */ }
    };

    const api = express.Router();
    const mounted = [];
    for (const p of PLUGINS) {
        try { mounted.push({ p, plugin: p.load().create({ env, audit }) }); }
        catch (e) { console.error(`[PLUGINS] plugin ${p.id} unavailable:`, e && e.message); mounted.push({ p, plugin: null }); }
    }
    // Machine routes (bearer token, no session): only the GLP Room agent channel.
    for (const { p, plugin } of mounted) {
        if (plugin && plugin.agentRouter) api.use('/' + p.id + '/agent', (req, res, next) => (pluginEnabled(p, env) ? next() : notFound(res)), plugin.agentRouter);
    }
    api.use(gate);
    if (requireSameOrigin) api.use(requireSameOrigin);
    api.get('/status', (req, res) => {
        res.json({ enabled: true, owner: true, plugins: PLUGINS.map(p => ({ id: p.id, name: p.name, description: p.description, enabled: pluginEnabled(p, env) })) });
    });
    for (const { p, plugin } of mounted) {
        const sub = express.Router();
        sub.use((req, res, next) => (pluginEnabled(p, env) ? next() : notFound(res)));
        if (plugin) plugin.mount(sub); else sub.use((req, res) => res.status(503).json({ error: 'Plugin unavailable' }));
        api.use('/' + p.id, sub);
    }
    api.use((req, res) => notFound(res));

    const pages = express.Router();
    pages.get(['/', '/index.html'], (req, res) => {
        if (!enabled(env)) return res.status(404).send('Not found');
        const u = req.session && req.session.user;
        if (!u) return res.redirect(302, '/di/access.html');
        if (!isOwner(u, env)) return res.status(404).send('Not found');
        res.set('Cache-Control', 'no-store');
        res.set('X-Frame-Options', 'DENY');
        res.set('Referrer-Policy', 'no-referrer');
        res.set('Content-Security-Policy', "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
        res.sendFile(require('path').join(__dirname, 'ui', 'plugins.html'));
    });
    pages.use((req, res) => res.status(404).send('Not found'));
    return { api, pages };
}

module.exports = { createPlugins, isOwner, owners, enabled, pluginEnabled, PLUGINS, FLAG_ON };
