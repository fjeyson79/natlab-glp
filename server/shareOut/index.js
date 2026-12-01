'use strict';
// ============================================================================
// Share Out R1.0 — PI-only external sharing of scientific content.
//
//   Admin API  : /api/share-out/*  (glp host; requirePI on every route; CSRF via
//                the global /api csrfGuard). Answers 404 while the flag is off.
//   Public site: SHARE_OUT_PUBLIC_HOSTS (default hernandezlab.com). The host gate
//                is registered BEFORE sessions/static: on those hosts ONLY
//                /<alias>, /so/* and /robots.txt exist; the portal is never
//                reachable there, whatever the flag.
//   Storage    : private R2 under the dedicated prefix share-out/. Browsers
//                upload/download directly with short-lived presigned URLs
//                (R2 serves HTTP Range natively), so media never streams through
//                Railway except one server-side SHA-256 + magic-byte verification.
//   Isolation  : own tables (share_out_*), no reference to internal documents.
// ============================================================================
const express = require('express');
const crypto = require('crypto');
const { S3Client, PutObjectCommand, GetObjectCommand, HeadObjectCommand, DeleteObjectCommand, CopyObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const policy = require('./policy');
const schema = require('./schema');
const page = require('./page');

const PREFIX = 'share-out/';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MEDIA_TTL = () => Math.min(3600, Math.max(60, parseInt(process.env.SHARE_OUT_MEDIA_TTL || '600', 10) || 600));
const UPLOAD_TTL = 900; // staging-key PUT only; final keys are never presigned for PUT

function linkView(l) {
    return {
        id: l.id, alias: l.alias, title: l.title, subtitle: l.subtitle, visibility: l.visibility, status: l.status,
        media_kind: l.media_kind, media_size: l.media_size ? Number(l.media_size) : null, media_sha256: l.media_sha256,
        media_state: l.media_state, media_reject_reason: l.media_reject_reason, media_original_name: l.media_original_name,
        thumb_state: l.thumb_state, allow_download: l.allow_download, expires_at: l.expires_at,
        notify_first_access: l.notify_first_access, first_access_at: l.first_access_at, cleared_for_public: l.cleared_for_public,
        created_at: l.created_at, updated_at: l.updated_at, published_at: l.published_at, revoked_at: l.revoked_at,
        public_url: `${policy.publicBase()}/${l.alias}`,
        effective: l.status === 'PUBLISHED' ? policy.publicAccessDecision(l) : l.status.toLowerCase(),
    };
}

function createShareOut({ pool, getR2Client, r2Enabled, requirePI, notify = require('../notify') }) {
    const bucket = () => process.env.R2_BUCKET;
    const s3 = () => getR2Client();
    const enabled = () => policy.isEnabled();
    let schemaReady = false; // fail closed: nothing is served until the schema ensure succeeded
    const nonce = () => crypto.randomBytes(16).toString('base64');
    // Upload presigning uses its own client: SDK >= 3.729 otherwise embeds an
    // x-amz-checksum-crc32 of an EMPTY body in presigned PUT URLs, which makes
    // every real browser upload fail. The shared portal R2 client is untouched.
    let _putSigner = null;
    const putSigner = () => _putSigner || (_putSigner = new S3Client({
        region: 'auto', endpoint: process.env.R2_ENDPOINT, requestChecksumCalculation: 'WHEN_REQUIRED',
        credentials: { accessKeyId: process.env.R2_ACCESS_KEY_ID, secretAccessKey: process.env.R2_SECRET_ACCESS_KEY },
    }));

    async function audit(linkId, action, actorId, detail) {
        try {
            await pool.query('INSERT INTO share_out_audit (link_id, action, actor_id, detail) VALUES ($1,$2,$3,$4)',
                [linkId, action, String(actorId || 'system'), detail ? JSON.stringify(detail) : null]);
        } catch (e) { console.error('[SHARE-OUT] audit write failed:', e && e.message); }
    }
    const getLink = async (id) => UUID_RE.test(String(id)) ? (await pool.query('SELECT * FROM share_out_links WHERE id = $1', [id])).rows[0] : null;
    const getByAlias = async (alias) => {
        const a = String(alias || '').toLowerCase();
        if (!/^[a-z0-9-]{2,48}$/.test(a)) return null;
        return (await pool.query('SELECT * FROM share_out_links WHERE alias_lower = $1', [a])).rows[0] || null;
    };
    async function presignGet(key, { download = false, filename = 'file', contentType } = {}) {
        return getSignedUrl(s3(), new GetObjectCommand({
            Bucket: bucket(), Key: key,
            ResponseContentDisposition: `${download ? 'attachment' : 'inline'}; filename="${filename.replace(/[^\w.-]/g, '_')}"`,
            ResponseContentType: contentType, ResponseCacheControl: 'private, no-store',
        }), { expiresIn: MEDIA_TTL() });
    }
    const safeDelete = async (key) => { if (key && key.startsWith(PREFIX)) { try { await s3().send(new DeleteObjectCommand({ Bucket: bucket(), Key: key })); } catch (e) { console.warn('[SHARE-OUT] R2 delete failed'); } } };

    // ------------------------------------------------------------ verification
    // The browser uploads to a STAGING key (the only key ever presigned for PUT).
    // R2 then copies it server-side to a fresh FINAL key that no upload URL has
    // ever targeted, the staging object is deleted, and the SHA-256 + magic bytes
    // are computed on the FINAL object. A leaked/stale presigned PUT URL can
    // therefore never alter verified or published content (it can only recreate
    // an orphan staging object, which nothing references).
    async function verifyObject(linkId, field, stagingKey, contentType, expectedSize) {
        const stateCol = field === 'media' ? 'media_state' : 'thumb_state';
        const shaCol = field === 'media' ? 'media_sha256' : 'thumb_sha256';
        const keyCol = field === 'media' ? 'media_key' : 'thumb_key';
        const ext = stagingKey.split('.').pop();
        const finalKey = `${PREFIX}${linkId}/${field}-final-${crypto.randomUUID()}.${ext}`;
        const reject = async (reason) => {
            await safeDelete(finalKey); await safeDelete(stagingKey);
            await pool.query(`UPDATE share_out_links SET ${stateCol}='REJECTED'${field === 'media' ? ', media_reject_reason=$3' : ''}, updated_at=NOW() WHERE id=$1 AND ${keyCol}=$2`,
                field === 'media' ? [linkId, stagingKey, reason] : [linkId, stagingKey]);
            await audit(linkId, `${field}_rejected`, 'system', { reason });
        };
        try {
            await s3().send(new CopyObjectCommand({ Bucket: bucket(), Key: finalKey, CopySource: `${bucket()}/${stagingKey}`, ContentType: contentType, MetadataDirective: 'REPLACE' }));
            await safeDelete(stagingKey);
            const obj = await s3().send(new GetObjectCommand({ Bucket: bucket(), Key: finalKey }));
            const hash = crypto.createHash('sha256');
            let head = Buffer.alloc(0), size = 0;
            for await (const chunk of obj.Body) {
                const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                if (head.length < 16) head = Buffer.concat([head, b.slice(0, 16 - head.length)]);
                size += b.length; hash.update(b);
            }
            if (size !== expectedSize) return reject('size_mismatch');
            if (!policy.sniff(head, contentType)) return reject('content_type_mismatch');
            const sha = hash.digest('hex');
            const r = await pool.query(`UPDATE share_out_links SET ${stateCol}='READY', ${keyCol}=$3, ${shaCol}=$4${field === 'media' ? ', media_size=$5, media_reject_reason=NULL' : ''}, updated_at=NOW() WHERE id=$1 AND ${keyCol}=$2`,
                field === 'media' ? [linkId, stagingKey, finalKey, sha, size] : [linkId, stagingKey, finalKey, sha]);
            if (!r.rowCount) { await safeDelete(finalKey); return; } // superseded by a newer upload
            await audit(linkId, `${field}_verified`, 'system', { sha256: sha, size });
        } catch (e) {
            console.error('[SHARE-OUT] verification failed:', e && e.message);
            await reject('verification_error').catch(() => {});
        }
    }

    // ------------------------------------------------------------ admin router
    const admin = express.Router();
    admin.use((req, res, next) => enabled() ? next() : res.status(404).json({ error: 'Not found' }));
    admin.use((req, res, next) => schemaReady ? next() : res.status(503).json({ error: 'Share Out is unavailable (schema not initialised).' }));
    admin.use(requirePI);
    admin.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
    const actor = (req) => req.session.user.researcher_id;
    const wrap = (fn) => (req, res) => fn(req, res).catch(e => {
        console.error('[SHARE-OUT] admin error:', e && e.message);
        if (!res.headersSent) res.status(500).json({ error: 'Share Out request failed' });
    });
    const needR2 = (res) => { if (!r2Enabled()) { res.status(503).json({ error: 'R2 storage is not configured' }); return false; } return true; };

    admin.get('/status', (req, res) => res.json({ enabled: true, public_base: policy.publicBase(), protected_enabled: policy.protectedEnabled(), r2: r2Enabled(), retention_days: policy.retentionDays() }));

    admin.get('/links', wrap(async (req, res) => {
        const r = await pool.query(`SELECT l.*, (SELECT COUNT(*) FROM share_out_events e WHERE e.link_id=l.id AND e.event_type='page_view' AND NOT e.is_bot)::int AS views,
            (SELECT MAX(created_at) FROM share_out_events e WHERE e.link_id=l.id AND NOT e.is_bot) AS last_access
            FROM share_out_links l WHERE l.deleted_at IS NULL ORDER BY l.created_at DESC`);
        res.json({ links: r.rows.map(l => ({ ...linkView(l), views: l.views, last_access: l.last_access })) });
    }));

    admin.get('/alias-check', wrap(async (req, res) => {
        const v = policy.validateAlias(req.query.alias);
        if (!v.ok) return res.json({ available: false, code: v.code, message: v.message });
        const taken = await getByAlias(v.alias_lower);
        res.json(taken ? { available: false, code: 'alias_taken', message: 'This alias is already in use (aliases are never reused).' } : { available: true, alias: v.alias });
    }));

    admin.get('/alias-suggest', wrap(async (req, res) => {
        const base = policy.suggestAlias(req.query.title);
        for (let i = 0; i < 20; i++) {
            const cand = i ? `${base}${i + 1}` : base;
            if (policy.validateAlias(cand).ok && !(await getByAlias(cand))) return res.json({ alias: cand });
        }
        res.json({ alias: `${base}-${crypto.randomBytes(2).toString('hex')}` });
    }));

    function readMeta(body, partial) {
        const out = {}, b = body || {};
        if (!partial || 'title' in b) { const t = String(b.title || '').trim(); if (!t || t.length > 200) return { error: 'Title is required (max 200 characters).' }; out.title = t; }
        if ('subtitle' in b) { const s = String(b.subtitle || '').trim(); if (s.length > 300) return { error: 'Subtitle max 300 characters.' }; out.subtitle = s || null; }
        if ('allow_download' in b) out.allow_download = b.allow_download === true;
        if ('notify_first_access' in b) out.notify_first_access = b.notify_first_access === true;
        if ('expires_at' in b) {
            if (b.expires_at === null || b.expires_at === '') out.expires_at = null;
            else { const d = new Date(b.expires_at); if (isNaN(d)) return { error: 'Invalid expiration date.' }; out.expires_at = d.toISOString(); }
        }
        if ('visibility' in b && b.visibility !== 'public') return { error: 'Protected sharing is not available in Share Out R1.0.' };
        return { out };
    }

    admin.post('/links', wrap(async (req, res) => {
        const m = readMeta(req.body, false); if (m.error) return res.status(400).json({ error: m.error });
        const v = policy.validateAlias(req.body && req.body.alias); if (!v.ok) return res.status(400).json({ error: v.message, code: v.code });
        try {
            const r = await pool.query(`INSERT INTO share_out_links (alias, alias_lower, title, subtitle, allow_download, expires_at, notify_first_access, created_by)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
                [v.alias, v.alias_lower, m.out.title, m.out.subtitle || null, !!m.out.allow_download, m.out.expires_at || null, !!m.out.notify_first_access, actor(req)]);
            await audit(r.rows[0].id, 'create', actor(req), { alias: v.alias });
            res.status(201).json({ link: linkView(r.rows[0]) });
        } catch (e) {
            if (e.code === '23505') return res.status(409).json({ error: 'This alias is already in use.', code: 'alias_taken' });
            throw e;
        }
    }));

    admin.get('/links/:id', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).json({ error: 'Not found' });
        res.json({ link: linkView(l) });
    }));

    admin.patch('/links/:id', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).json({ error: 'Not found' });
        const m = readMeta(req.body, true); if (m.error) return res.status(400).json({ error: m.error });
        const sets = [], vals = [l.id];
        for (const [k, val] of Object.entries(m.out)) { vals.push(val); sets.push(`${k}=$${vals.length}`); }
        if (req.body && 'alias' in req.body && String(req.body.alias) !== l.alias) {
            if (l.published_at) return res.status(409).json({ error: 'A published alias cannot change.', code: 'alias_locked' });
            const v = policy.validateAlias(req.body.alias); if (!v.ok) return res.status(400).json({ error: v.message, code: v.code });
            vals.push(v.alias); sets.push(`alias=$${vals.length}`); vals.push(v.alias_lower); sets.push(`alias_lower=$${vals.length}`);
        }
        if (!sets.length) return res.json({ link: linkView(l) });
        try {
            const r = await pool.query(`UPDATE share_out_links SET ${sets.join(', ')}, updated_at=NOW() WHERE id=$1 RETURNING *`, vals);
            await audit(l.id, 'update', actor(req), { fields: Object.keys(m.out).concat(req.body && 'alias' in req.body ? ['alias'] : []) });
            res.json({ link: linkView(r.rows[0]) });
        } catch (e) {
            if (e.code === '23505') return res.status(409).json({ error: 'This alias is already in use.', code: 'alias_taken' });
            throw e;
        }
    }));

    // Authorized direct-to-R2 upload. Media can only be set while the link has
    // never been published (published snapshots are immutable; DB trigger too).
    admin.post('/links/:id/upload-url', wrap(async (req, res) => {
        if (!needR2(res)) return;
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).json({ error: 'Not found' });
        const field = req.body && req.body.field === 'thumb' ? 'thumb' : 'media';
        if (field === 'media' && l.published_at) return res.status(409).json({ error: 'Published content is immutable. Create a new link for a new version.', code: 'immutable' });
        const ct = String((req.body && req.body.content_type) || '').toLowerCase();
        const size = Number(req.body && req.body.size);
        const spec = policy.mediaLimits()[field][ct];
        if (!spec) return res.status(400).json({ error: field === 'media' ? 'Only PDF and MP4 files are accepted.' : 'Thumbnail must be JPEG, PNG or WebP.' });
        if (!(Number.isInteger(size) && size > 0 && size <= spec.max)) return res.status(400).json({ error: `File too large (max ${Math.round(spec.max / 1048576)} MB).` });
        const key = `${PREFIX}${l.id}/${field}-staging-${crypto.randomUUID()}.${spec.ext}`;
        const url = await getSignedUrl(putSigner(), new PutObjectCommand({ Bucket: bucket(), Key: key, ContentType: ct }), { expiresIn: UPLOAD_TTL });
        const oldKey = field === 'media' ? l.media_key : l.thumb_key;
        if (field === 'media') {
            const name = String((req.body && req.body.filename) || '').slice(0, 255) || null;
            await pool.query(`UPDATE share_out_links SET media_key=$2, media_kind=$3, media_state='PENDING', media_sha256=NULL, media_size=$4, media_original_name=$5, media_reject_reason=NULL, updated_at=NOW() WHERE id=$1`, [l.id, key, spec.kind, size, name]);
        } else {
            await pool.query(`UPDATE share_out_links SET thumb_key=$2, thumb_state='PENDING', thumb_sha256=NULL, updated_at=NOW() WHERE id=$1`, [l.id, key]);
        }
        if (oldKey && !(field === 'media' && l.published_at)) safeDelete(oldKey);
        await audit(l.id, `${field}_upload_authorized`, actor(req), { content_type: ct, size });
        res.json({ upload_url: url, method: 'PUT', headers: { 'Content-Type': ct }, expires_in: UPLOAD_TTL });
    }));

    admin.post('/links/:id/upload-complete', wrap(async (req, res) => {
        if (!needR2(res)) return;
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).json({ error: 'Not found' });
        const field = req.body && req.body.field === 'thumb' ? 'thumb' : 'media';
        const key = field === 'media' ? l.media_key : l.thumb_key;
        const state = field === 'media' ? l.media_state : l.thumb_state;
        if (!key || state !== 'PENDING') return res.status(409).json({ error: 'No pending upload.' });
        let head;
        try { head = await s3().send(new HeadObjectCommand({ Bucket: bucket(), Key: key })); }
        catch (_) { return res.status(400).json({ error: 'Upload not found in storage. Please retry the upload.' }); }
        const ct = String(head.ContentType || '').toLowerCase();
        const spec = policy.mediaLimits()[field][ct];
        const size = Number(head.ContentLength);
        if (!spec || !(size > 0 && size <= spec.max) || (field === 'media' && spec.kind !== l.media_kind)) {
            await safeDelete(key);
            await pool.query(`UPDATE share_out_links SET ${field}_state='REJECTED', updated_at=NOW() WHERE id=$1`, [l.id]);
            return res.status(400).json({ error: 'Uploaded object failed type/size validation.' });
        }
        await pool.query(`UPDATE share_out_links SET ${field}_state='VERIFYING', updated_at=NOW() WHERE id=$1`, [l.id]);
        verifyObject(l.id, field, key, ct, size); // background; the UI polls the link
        res.status(202).json({ state: 'VERIFYING' });
    }));

    admin.post('/links/:id/publish', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).json({ error: 'Not found' });
        if (!(req.body && req.body.cleared_for_public === true)) return res.status(400).json({ error: 'Confirm that this content is cleared for public release (no confidential SOPs or DATA).', code: 'not_cleared' });
        if (l.media_state !== 'READY') return res.status(409).json({ error: 'The file must be uploaded and verified before publishing.' });
        if (l.visibility !== 'public') return res.status(409).json({ error: 'Protected sharing is not available.' });
        if (l.expires_at && new Date(l.expires_at) <= new Date()) return res.status(409).json({ error: 'The expiration date is in the past.' });
        const r = await pool.query(`UPDATE share_out_links SET status='PUBLISHED', cleared_for_public=TRUE, published_at=COALESCE(published_at, NOW()), revoked_at=NULL, updated_at=NOW()
            WHERE id=$1 AND status IN ('DRAFT','REVOKED') RETURNING *`, [l.id]);
        if (!r.rows[0]) return res.status(409).json({ error: 'Link cannot be published from its current state.' });
        await audit(l.id, l.status === 'REVOKED' ? 'republish' : 'publish', actor(req), { sha256: l.media_sha256 });
        res.json({ link: linkView(r.rows[0]) });
    }));

    admin.post('/links/:id/revoke', wrap(async (req, res) => {
        const r = await pool.query(`UPDATE share_out_links SET status='REVOKED', revoked_at=NOW(), updated_at=NOW() WHERE id=$1 AND status='PUBLISHED' AND deleted_at IS NULL RETURNING *`,
            [UUID_RE.test(req.params.id) ? req.params.id : null]);
        if (!r.rows[0]) return res.status(409).json({ error: 'Only a published link can be revoked.' });
        await audit(r.rows[0].id, 'revoke', actor(req));
        res.json({ link: linkView(r.rows[0]) });
    }));

    // Delete: files removed from R2, row kept (alias reserved forever, audit kept).
    admin.delete('/links/:id', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).json({ error: 'Not found' });
        await pool.query(`UPDATE share_out_links SET status='DELETED', deleted_at=NOW(), updated_at=NOW() WHERE id=$1`, [l.id]);
        await safeDelete(l.media_key); await safeDelete(l.thumb_key);
        await audit(l.id, 'delete', actor(req), { alias: l.alias, sha256: l.media_sha256 });
        res.json({ ok: true });
    }));

    admin.get('/links/:id/analytics', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l) return res.status(404).json({ error: 'Not found' });
        const q = (sql) => pool.query(sql, [l.id]).then(r => r.rows);
        const [tot] = await q(`SELECT
            COUNT(*) FILTER (WHERE event_type='page_view' AND NOT is_bot)::int AS page_views,
            COUNT(*) FILTER (WHERE event_type='page_view' AND is_bot)::int AS bot_previews,
            COUNT(DISTINCT session_id) FILTER (WHERE event_type='session_start' AND NOT is_bot)::int AS unique_sessions,
            COUNT(*) FILTER (WHERE event_type='video_start' AND NOT is_bot)::int AS video_starts,
            COALESCE(SUM(value_num) FILTER (WHERE event_type='video_watch' AND NOT is_bot),0)::float AS watch_seconds,
            COUNT(*) FILTER (WHERE event_type='pdf_view' AND NOT is_bot)::int AS pdf_views,
            COUNT(*) FILTER (WHERE event_type='download_request' AND NOT is_bot)::int AS downloads,
            MAX(created_at) FILTER (WHERE NOT is_bot) AS last_access
            FROM share_out_events WHERE link_id=$1`);
        const [comp] = await q(`SELECT COALESCE(AVG(mx),0)::float AS avg_completion, COUNT(*) FILTER (WHERE mx>=90)::int AS completed
            FROM (SELECT session_id, MAX(value_num) mx FROM share_out_events WHERE link_id=$1 AND event_type='video_pct' AND NOT is_bot GROUP BY session_id) s`);
        const devices = await q(`SELECT device, COUNT(DISTINCT session_id)::int n FROM share_out_events WHERE link_id=$1 AND event_type='session_start' GROUP BY device ORDER BY n DESC`);
        const countries = await q(`SELECT COALESCE(country,'—') country, COUNT(DISTINCT session_id)::int n FROM share_out_events WHERE link_id=$1 AND event_type='session_start' AND NOT is_bot GROUP BY 1 ORDER BY n DESC LIMIT 20`);
        const recent = await q(`SELECT event_type, is_bot, device, country, value_num, created_at, LEFT(session_id,6) AS session FROM share_out_events WHERE link_id=$1 ORDER BY created_at DESC LIMIT 200`);
        res.json({ totals: { ...tot, ...comp }, devices, countries, recent, retention_days: policy.retentionDays() });
    }));

    admin.get('/links/:id/audit', wrap(async (req, res) => {
        if (!UUID_RE.test(req.params.id)) return res.status(404).json({ error: 'Not found' });
        const r = await pool.query('SELECT action, actor_id, detail, created_at FROM share_out_audit WHERE link_id=$1 ORDER BY created_at DESC LIMIT 200', [req.params.id]);
        res.json({ audit: r.rows });
    }));

    admin.get('/links/:id/qr.svg', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).end();
        const svg = await require('qrcode').toString(`${policy.publicBase()}/${l.alias}`, { type: 'svg', margin: 2, errorCorrectionLevel: 'M' });
        res.type('image/svg+xml').set('Content-Disposition', `inline; filename="${l.alias}-qr.svg"`).send(svg);
    }));

    // PI preview: same template, PI-only media authorization, no analytics.
    admin.get('/links/:id/preview', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at) return res.status(404).send('Not found');
        if (l.media_state !== 'READY') return res.status(409).send('Upload and verify a file first.');
        const n = nonce(); page.securityHeaders(res, n);
        res.type('html').send(page.renderPage({ link: l, pageUrl: null, thumbUrl: l.thumb_state === 'READY' ? `/api/share-out/links/${l.id}/thumb` : null,
            mediaEndpoint: `/api/share-out/links/${l.id}/media-url`, eventEndpoint: null, preview: true, nonce: n }));
    }));
    admin.post('/links/:id/media-url', wrap(async (req, res) => {
        if (!needR2(res)) return;
        const l = await getLink(req.params.id); if (!l || l.deleted_at || l.media_state !== 'READY') return res.status(404).json({ error: 'Not found' });
        const dl = req.body && req.body.mode === 'download';
        res.json({ url: await presignGet(l.media_key, { download: dl, filename: `${l.alias}.${l.media_kind}`, contentType: l.media_kind === 'mp4' ? 'video/mp4' : 'application/pdf' }), expires_in: MEDIA_TTL() });
    }));
    admin.get('/links/:id/thumb', wrap(async (req, res) => {
        const l = await getLink(req.params.id); if (!l || l.deleted_at || l.thumb_state !== 'READY' || !r2Enabled()) return res.status(404).end();
        res.redirect(302, await presignGet(l.thumb_key, { filename: 'thumb' }));
    }));

    // ------------------------------------------------------------ public host
    const hits = new Map(); // in-memory rate limit; key = salted hash, never stored
    const salt = crypto.randomBytes(16);
    function limited(req, max) {
        const k = crypto.createHmac('sha256', salt).update(String(req.get('cf-connecting-ip') || req.ip || '')).digest('base64').slice(0, 16);
        const now = Date.now(), e = hits.get(k);
        if (!e || now - e.t > 60000) { hits.set(k, { t: now, n: 1 }); if (hits.size > 20000) hits.clear(); return false; }
        return ++e.n > max;
    }
    const sameOriginPost = (req) => {
        const o = req.get('origin');
        try { return !!o && new URL(o).host.toLowerCase() === String(req.get('host') || '').toLowerCase(); } catch (_) { return false; }
    };
    async function record(link, req, type, extra = {}) {
        const ua = req.get('user-agent');
        const bot = policy.isBot(ua);
        try {
            await pool.query(`INSERT INTO share_out_events (link_id, event_type, session_id, is_bot, device, country, value_num) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
                [link.id, type, extra.sid || null, bot, policy.deviceOf(ua), policy.countryOf(req.get('cf-ipcountry')), extra.value ?? null]);
            if (!bot && (type === 'session_start') && !link.first_access_at) firstAccess(link);
        } catch (e) { console.error('[SHARE-OUT] event write failed:', e && e.message); }
    }
    async function firstAccess(link) {
        const r = await pool.query(`UPDATE share_out_links SET first_access_at=NOW() WHERE id=$1 AND first_access_at IS NULL RETURNING notify_first_access, title, alias`, [link.id]).catch(() => ({ rows: [] }));
        const row = r.rows[0];
        if (!row || !row.notify_first_access || !policy.FLAG_ON(process.env.SHARE_OUT_NOTIFY_ENABLED) || !notify) return;
        const to = notify.piAddress(); if (!to) return;
        const url = `${policy.publicBase()}/${row.alias}`;
        notify.sendEmail({ event: 'share_out_first_access', to, subject: `Share Out: first access to “${row.title}”`,
            text: `Your shared link ${url} was opened for the first time.`, html: `<p>Your shared link <strong>${notify.esc(url)}</strong> (“${notify.esc(row.title)}”) was opened for the first time.</p><p>See Share Out analytics in the NAT-Lab Portal.</p>`,
            idempotencyKey: `share-out-first-${link.id}` }).catch(() => {});
    }

    const pub = express.Router();
    pub.get('/robots.txt', (req, res) => res.type('text/plain').set('Cache-Control', 'public, max-age=3600').send('User-agent: *\nDisallow: /\n'));
    pub.get('/', (req, res) => page.renderMessage(res, 404, 'Nothing to see here.', nonce()));
    pub.post('/so/media/:alias', async (req, res) => {
        res.set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' });
        if (!sameOriginPost(req) || limited(req, 60)) return res.status(403).json({ error: 'Forbidden' });
        try {
            const l = await getByAlias(req.params.alias);
            const d = policy.publicAccessDecision(l);
            if (d !== 'ok') return res.status(d === 'revoked' || d === 'expired' ? 410 : 404).json({ error: 'Unavailable' });
            const dl = req.body && req.body.mode === 'download';
            if (dl && !l.allow_download) return res.status(403).json({ error: 'Download disabled' });
            if (dl) record(l, req, 'download_request');
            res.json({ url: await presignGet(l.media_key, { download: dl, filename: `${l.alias}.${l.media_kind}`, contentType: l.media_kind === 'mp4' ? 'video/mp4' : 'application/pdf' }), expires_in: MEDIA_TTL() });
        } catch (e) { console.error('[SHARE-OUT] media auth error:', e && e.message); res.status(500).json({ error: 'Unavailable' }); }
    });
    pub.post('/so/event/:alias', async (req, res) => {
        res.set('Cache-Control', 'no-store');
        if (!sameOriginPost(req) || limited(req, 120)) return res.status(204).end();
        const evt = policy.normalizeClientEvent(req.body);
        if (!evt) return res.status(204).end();
        try {
            const l = await getByAlias(req.params.alias);
            if (policy.publicAccessDecision(l) === 'ok') await record(l, req, evt.type, { sid: evt.sid, value: evt.value });
        } catch (_) { /* analytics never fails the page */ }
        res.status(204).end();
    });
    pub.get('/so/thumb/:alias', async (req, res) => {
        try {
            const l = await getByAlias(req.params.alias);
            if (policy.publicAccessDecision(l) !== 'ok' || l.thumb_state !== 'READY') return res.status(404).end();
            res.set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' }).redirect(302, await presignGet(l.thumb_key, { filename: 'preview' }));
        } catch (_) { res.status(404).end(); }
    });
    pub.get('/:alias', async (req, res) => {
        const n = nonce();
        if (limited(req, 120)) return page.renderMessage(res, 429, 'Too many requests. Please try again shortly.', n);
        try {
            const l = await getByAlias(req.params.alias);
            const d = policy.publicAccessDecision(l);
            if (d === 'revoked' || d === 'expired') return page.renderMessage(res, 410, 'This link is no longer available.', n);
            if (d !== 'ok') return page.renderMessage(res, 404, 'This page does not exist.', n);
            record(l, req, 'page_view');
            const base = policy.publicBase();
            page.securityHeaders(res, n);
            res.type('html').send(page.renderPage({ link: l, pageUrl: `${base}/${l.alias}`, thumbUrl: l.thumb_state === 'READY' ? `${base}/so/thumb/${encodeURIComponent(l.alias)}` : null,
                mediaEndpoint: `/so/media/${encodeURIComponent(l.alias)}`, eventEndpoint: `/so/event/${encodeURIComponent(l.alias)}`, preview: false, nonce: n }));
        } catch (e) { console.error('[SHARE-OUT] page error:', e && e.message); page.renderMessage(res, 503, 'Temporarily unavailable.', n); }
    });

    // Registered before sessions/static. On public hosts nothing else is reachable.
    function publicHostGate(req, res, next) {
        if (!policy.isPublicHost(req.get('host'))) return next();
        if (!enabled()) return page.renderMessage(res, 404, 'This page does not exist.', nonce());
        if (!schemaReady) return page.renderMessage(res, 503, 'Temporarily unavailable.', nonce());
        pub(req, res, () => page.renderMessage(res, 404, 'This page does not exist.', nonce()));
    }

    // ------------------------------------------------------------ lifecycle
    async function purge() {
        try {
            const r = await pool.query(`DELETE FROM share_out_events WHERE created_at < NOW() - ($1 || ' days')::interval`, [String(policy.retentionDays())]);
            if (r.rowCount) console.log(`[SHARE-OUT] retention purge removed ${r.rowCount} event(s)`);
        } catch (e) { console.warn('[SHARE-OUT] retention purge skipped:', e && e.message); }
    }
    async function ensureSchemaIfEnabled() {
        if (!enabled()) { console.log('[SHARE-OUT] disabled (SHARE_OUT_ENABLED not set)'); return; }
        await schema.applySchema(pool);
        schemaReady = true;
        console.log('[SHARE-OUT] schema ready');
        purge();
        setInterval(purge, 24 * 3600 * 1000).unref();
    }

    return { admin, publicHostGate, ensureSchemaIfEnabled, _internals: { pub, linkView } };
}

module.exports = { createShareOut, policy };
