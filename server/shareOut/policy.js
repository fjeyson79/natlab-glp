'use strict';
// Share Out R1.0 — pure policy helpers (no I/O; unit-tested in test/share_out.test.js).

const FLAG_ON = (v) => ['1', 'true', 'yes', 'on'].includes(String(v || '').trim().toLowerCase());

function isEnabled(env = process.env) { return FLAG_ON(env.SHARE_OUT_ENABLED); }
// Protected (verified-recipient) sharing is NOT implemented in R1.0. The flag
// exists so the API can refuse it explicitly; it cannot be turned on usefully.
function protectedEnabled() { return false; }

function publicHosts(env = process.env) {
    return String(env.SHARE_OUT_PUBLIC_HOSTS || 'hernandezlab.com,www.hernandezlab.com')
        .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
}
function publicBase(env = process.env) {
    return String(env.SHARE_OUT_PUBLIC_BASE || 'https://hernandezlab.com').replace(/\/+$/, '');
}
// True when the request Host is one of the external Share Out hosts. Compared
// with and without the port so local testing (e.g. share.localhost:3000) works.
function isPublicHost(hostHeader, env = process.env) {
    const h = String(hostHeader || '').trim().toLowerCase();
    if (!h) return false;
    // Trailing-dot FQDN form ("hernandezlab.com.") is the same host: normalise it,
    // otherwise such a request would fall through to the portal.
    const full = h.replace(/\.(?=:\d+$|$)/, '');
    const bare = full.replace(/:\d+$/, '');
    const hosts = publicHosts(env);
    return hosts.includes(full) || hosts.includes(bare);
}

// ---------------------------------------------------------------- aliases
const ALIAS_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,46}[A-Za-z0-9])?$/;
const RESERVED = new Set([
    'api', 'di', 'so', 'health', 'robots', 'robots-txt', 'favicon', 'sitemap', 'admin', 'login', 'logout',
    'auth', 'portal', 'glp', 'share', 'share-out', 'shareout', 'static', 'assets', 'public', 'www', 'mail',
    'app', 'dashboard', 'upload', 'well-known', 'index', 'home', 'about', 'contact', 'privacy', 'terms',
    'oligo-id', 'pi-dashboard', 'access', 'null', 'undefined', 'cdn', 'media', 'files', 'download',
    // future hernandezlab.com website sections
    'research', 'team', 'people', 'members', 'publications', 'papers', 'technologies', 'technology', 'projects',
    'news', 'events', 'blog', 'careers', 'jobs', 'join', 'lab', 'search', 'en', 'sv', 'es',
]);

function validateAlias(alias) {
    const a = String(alias || '').trim();
    if (!a) return { ok: false, code: 'alias_required', message: 'Alias is required.' };
    if (a.length < 2 || a.length > 48) return { ok: false, code: 'alias_length', message: 'Alias must be 2–48 characters.' };
    if (!ALIAS_RE.test(a)) return { ok: false, code: 'alias_chars', message: 'Use letters, digits and single hyphens only (no leading/trailing hyphen).' };
    if (/--/.test(a)) return { ok: false, code: 'alias_chars', message: 'Consecutive hyphens are not allowed.' };
    if (RESERVED.has(a.toLowerCase())) return { ok: false, code: 'alias_reserved', message: 'This alias is reserved.' };
    return { ok: true, alias: a, alias_lower: a.toLowerCase() };
}

function suggestAlias(title) {
    const words = String(title || '').normalize('NFKD').replace(/[^\w\s-]/g, ' ').split(/[\s_-]+/).filter(Boolean);
    let s;
    if (words.length >= 2) s = words.slice(0, 6).map(w => (/^[A-Z0-9]+$/.test(w) ? w : w[0].toUpperCase())).join('');
    else s = (words[0] || 'share').slice(0, 24);
    s = s.replace(/[^A-Za-z0-9]/g, '').slice(0, 32);
    if (s.length < 2) s = 'share' + s;
    if (RESERVED.has(s.toLowerCase())) s += '1';
    return s;
}

// ---------------------------------------------------------------- media
const MB = 1024 * 1024;
function mediaLimits(env = process.env) {
    const vid = Math.max(1, parseInt(env.SHARE_OUT_MAX_VIDEO_MB || '2048', 10) || 2048);
    const pdf = Math.max(1, parseInt(env.SHARE_OUT_MAX_PDF_MB || '200', 10) || 200);
    return {
        media: { 'video/mp4': { kind: 'mp4', ext: 'mp4', max: vid * MB }, 'application/pdf': { kind: 'pdf', ext: 'pdf', max: pdf * MB } },
        thumb: { 'image/jpeg': { ext: 'jpg', max: 5 * MB }, 'image/png': { ext: 'png', max: 5 * MB }, 'image/webp': { ext: 'webp', max: 5 * MB } },
    };
}

// Magic-byte check of the first bytes actually stored in R2.
function sniff(buf, contentType) {
    if (!buf || buf.length < 12) return false;
    switch (contentType) {
        case 'application/pdf': return buf.slice(0, 5).toString('latin1') === '%PDF-';
        case 'video/mp4': return buf.slice(4, 8).toString('latin1') === 'ftyp';
        case 'image/jpeg': return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
        case 'image/png': return buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
        case 'image/webp': return buf.slice(0, 4).toString('latin1') === 'RIFF' && buf.slice(8, 12).toString('latin1') === 'WEBP';
        default: return false;
    }
}

// ---------------------------------------------------------------- access
// The single gate applied to EVERY new public media/page authorization.
function publicAccessDecision(link, now = new Date()) {
    if (!link) return 'not_found';
    if (link.deleted_at || link.status === 'DELETED') return 'not_found';
    if (link.status === 'REVOKED') return 'revoked';
    if (link.status !== 'PUBLISHED') return 'not_found';
    if (link.visibility !== 'public') return 'not_found'; // protected sharing not available in R1.0
    if (link.expires_at && new Date(link.expires_at) <= now) return 'expired';
    if (link.media_state !== 'READY' || !link.media_key) return 'not_found';
    return 'ok';
}

// ---------------------------------------------------------------- analytics
const BOT_RE = /bot\b|bot\/|crawl|spider|slurp|facebookexternalhit|facebot|embedly|preview|whatsapp|telegram|discord|slack|skype|linkedin|twitter|pinterest|vkshare|w3c_validator|headless|lighthouse|curl\/|wget|python-|okhttp|go-http-client|java\/|axios|node-fetch|httpclient|microsoft office|outlook|teams\/|googleother|bingpreview|applebot|yandex|baidu|duckduck|semrush|ahrefs|mj12/i;
function isBot(ua) { const u = String(ua || ''); return !u || BOT_RE.test(u); }
function deviceOf(ua) {
    const u = String(ua || '');
    if (isBot(u)) return 'bot';
    if (/ipad|tablet|kindle|silk|playbook|(android(?!.*mobile))/i.test(u)) return 'tablet';
    if (/mobi|iphone|ipod|android|windows phone/i.test(u)) return 'mobile';
    // iPadOS reports a desktop Safari UA; it is counted as desktop (no fingerprinting).
    return 'desktop';
}
function countryOf(h) {
    const c = String(h || '').trim().toUpperCase();
    return /^[A-Z]{2}$/.test(c) && c !== 'XX' && c !== 'T1' ? c : null;
}
const CLIENT_EVENTS = new Set(['session_start', 'video_start', 'video_pct', 'video_watch', 'pdf_view']);
function normalizeClientEvent(body) {
    const b = body && typeof body === 'object' ? body : {};
    const type = String(b.type || '');
    if (!CLIENT_EVENTS.has(type)) return null;
    const sid = String(b.sid || '');
    if (!/^[A-Za-z0-9]{16,40}$/.test(sid)) return null;
    let value = null;
    if (type === 'video_pct') { value = Math.round(Number(b.value)); if (!(value >= 0 && value <= 100)) return null; }
    if (type === 'video_watch') { value = Number(b.value); if (!(value > 0 && value <= 3600)) return null; value = Math.round(value * 10) / 10; }
    return { type, sid, value };
}

function retentionDays(env = process.env) {
    const d = parseInt(env.SHARE_OUT_RETENTION_DAYS || '395', 10);
    return d >= 7 ? Math.min(d, 3650) : 395;
}

module.exports = {
    isEnabled, protectedEnabled, publicHosts, publicBase, isPublicHost,
    validateAlias, suggestAlias, RESERVED, mediaLimits, sniff, publicAccessDecision,
    isBot, deviceOf, countryOf, normalizeClientEvent, retentionDays, FLAG_ON,
};
