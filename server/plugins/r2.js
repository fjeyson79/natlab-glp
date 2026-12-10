'use strict';
// ============================================================================
// GLP Room release library — READ-ONLY access from the NAT-Lab portal.
//
// The authoritative store of the GLP Room software distribution is the private
// Cloudflare R2 bucket named by GLP_ROOM_RELEASES_BUCKET (glp-room-releases, in
// the separate "GLP Room Validation" Cloudflare account). The portal holds only
// an Object-Read credential for that one bucket:
//   GLP_ROOM_RELEASES_ENDPOINT        https://<account id>.r2.cloudflarestorage.com
//   GLP_ROOM_RELEASES_BUCKET          glp-room-releases
//   GLP_ROOM_RELEASES_ACCESS_KEY_ID   } "glp-room-release-reader" (Object Read only,
//   GLP_ROOM_RELEASES_SECRET_ACCESS_KEY } restricted to this bucket)
// The portal never writes to R2: publishing and registry changes are made only
// by the owner's publisher on his own machine (glp-room-dist/tools/release-r2.js).
//
// Efficiency: small JSON documents are cached in memory (bounded entries, short
// TTL, revalidated with ETags, fetched only when a page asks); large packages
// are streamed to the browser, never buffered. Nothing polls R2.
// ============================================================================
const { S3Client, GetObjectCommand } = require('@aws-sdk/client-s3');

const SMALL_MAX = 4 * 1024 * 1024;        // registry, manifests, signatures, logs
const CACHE_TTL_MS = 60 * 1000;
const CACHE_MAX = 300;
const KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._\/-]{0,300}$/;
const ENDPOINT_RE = /^https:\/\/[0-9a-f]{32}\.r2\.cloudflarestorage\.com$/;

function config(env = process.env) {
    const endpoint = String(env.GLP_ROOM_RELEASES_ENDPOINT || '').trim();
    const bucket = String(env.GLP_ROOM_RELEASES_BUCKET || '').trim();
    const id = String(env.GLP_ROOM_RELEASES_ACCESS_KEY_ID || '').trim();
    const secret = String(env.GLP_ROOM_RELEASES_SECRET_ACCESS_KEY || '').trim();
    // Tests may point at a loopback stand-in; production requires the R2 endpoint form.
    const loopback = env.GLP_ROOM_RELEASES_ALLOW_LOOPBACK === '1' && /^http:\/\/127\.0\.0\.1:\d+$/.test(endpoint);
    if (!endpoint || !bucket || !id || !secret) return { ok: false, reason: 'release library not configured (GLP_ROOM_RELEASES_*)' };
    if (!ENDPOINT_RE.test(endpoint) && !loopback) return { ok: false, reason: 'GLP_ROOM_RELEASES_ENDPOINT must be https://<account id>.r2.cloudflarestorage.com' };
    if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket)) return { ok: false, reason: 'GLP_ROOM_RELEASES_BUCKET is not a bucket name' };
    return { ok: true, endpoint, bucket, id, secret };
}

function create(env = process.env) {
    const c = config(env);
    let client = null;
    const cache = new Map(); // key -> { etag, buf, at }
    const s3 = () => client || (client = new S3Client({ region: 'auto', endpoint: c.endpoint, forcePathStyle: true,
        credentials: { accessKeyId: c.id, secretAccessKey: c.secret }, maxAttempts: 2 }));
    const status = (e) => (e && e.$metadata && e.$metadata.httpStatusCode) || 0;
    const err = (msg, code) => Object.assign(new Error(msg), { status: code });

    async function readAll(body, max) {
        const chunks = []; let n = 0;
        for await (const ch of body) { n += ch.length; if (n > max) { body.destroy && body.destroy(); throw err('object too large', 502); } chunks.push(ch); }
        return Buffer.concat(chunks);
    }
    function remember(key, etag, buf) {
        if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
        cache.set(key, { etag, buf, at: Date.now() });
    }
    // Small object as a Buffer (null if absent). Cached with ETag revalidation.
    async function getBuffer(key, { max = SMALL_MAX, fresh = false } = {}) {
        if (!c.ok) throw err(c.reason, 503);
        if (!KEY_RE.test(key) || key.includes('..')) throw err('bad key', 400);
        const hit = cache.get(key);
        if (hit && !fresh && Date.now() - hit.at < CACHE_TTL_MS) return hit.buf;
        try {
            const out = await s3().send(new GetObjectCommand({ Bucket: c.bucket, Key: key, ...(hit && hit.etag ? { IfNoneMatch: hit.etag } : {}) }));
            const buf = await readAll(out.Body, max);
            remember(key, out.ETag || null, buf);
            return buf;
        } catch (e) {
            const s = status(e);
            if (s === 304 && hit) { hit.at = Date.now(); return hit.buf; }
            if (s === 404 || e.name === 'NoSuchKey') { cache.delete(key); return null; }
            if (s === 403) throw err('release library refused access (check the reader credential)', 502);
            if (e.status) throw e;
            throw err('release library unreachable', 502);
        }
    }
    async function getJson(key, o) {
        const b = await getBuffer(key, o);
        if (!b) return null;
        try { return JSON.parse(b.toString('utf8')); } catch (_) { throw err(`${key}: not valid JSON`, 502); }
    }
    // Large object as a stream (never buffered here).
    async function stream(key) {
        if (!c.ok) throw err(c.reason, 503);
        if (!KEY_RE.test(key) || key.includes('..')) throw err('bad key', 400);
        try {
            const out = await s3().send(new GetObjectCommand({ Bucket: c.bucket, Key: key }));
            return { body: out.Body, length: out.ContentLength, etag: out.ETag };
        } catch (e) {
            if (status(e) === 404 || e.name === 'NoSuchKey') throw err('not found', 404);
            throw err('release library unreachable', 502);
        }
    }
    return { available: () => (c.ok ? { ok: true, bucket: c.bucket } : { ok: false, reason: c.reason }), getBuffer, getJson, stream, _cache: cache };
}

module.exports = { create, config, KEY_RE };
