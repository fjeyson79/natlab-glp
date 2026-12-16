'use strict';
// ============================================================================
// GLP Notify 2.2 — storing, reading and attaching Notify images. Generic: the
// caller supplies the database pool and a storage adapter
//   { putIfAbsent(key, bytes, contentType) -> Promise<void>, get(key) -> Promise<Buffer|null>,
//     replaceVerified?(key, bytes, contentType) -> Promise<void> }   (restore of an altered object only)
// (no bucket, endpoint, laboratory or credential in this file).
// ----------------------------------------------------------------------------
// Ported from the validated TOUCAN-MRSA implementation (lib/notify/image-store.ts
// at 491f580); no shared code or data.
//
// Storage: a private bucket, namespace notify-images/, key =
// notify-images/<sha256>.<png|jpg>, derived here from the VALIDATED bytes (a
// request never names one). Content-addressed and immutable: the same bytes are
// stored once (the 200 MB cap counts unique images), an object is written only
// if absent, and the database record can be neither changed nor deleted
// (trigger). Nothing is ever deleted automatically.
//
// Reading re-hashes the bytes and compares them with the recorded SHA-256: a
// missing or altered object is "unavailable", never sent. Sending checks every
// image of a message BEFORE anything is queued, and each e-mail's own images
// again immediately before it is handed to the provider.
// ============================================================================

const crypto = require('crypto');
const { IMAGE_LIMITS, CONTENT_TYPE, EXTENSION, checkImage, cidOf, cidsIn, isImageId } = require('./images');

const SCHEMA = [
    `CREATE TABLE IF NOT EXISTS notify_images (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        sha256 CHAR(64) NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        object_key VARCHAR(120) NOT NULL UNIQUE CHECK (object_key ~ '^notify-images/[0-9a-f]{64}[.](png|jpg)$'),
        content_type VARCHAR(20) NOT NULL CHECK (content_type IN ('image/png', 'image/jpeg')),
        bytes INTEGER NOT NULL CHECK (bytes BETWEEN 1 AND ${IMAGE_LIMITS.maxBytes}),
        width INTEGER NOT NULL CHECK (width BETWEEN 1 AND ${IMAGE_LIMITS.maxSide}),
        height INTEGER NOT NULL CHECK (height BETWEEN 1 AND ${IMAGE_LIMITS.maxSide}),
        first_message_id UUID,
        created_by VARCHAR(100) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`,
    // Immutable: an image record is never changed or deleted (sent e-mails and drafts refer to it).
    `CREATE OR REPLACE FUNCTION notify_images_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN RAISE EXCEPTION 'notify images are immutable (% on %)', TG_OP, TG_TABLE_NAME; END $$`,
    `DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'notify_images_no_change') THEN
            CREATE TRIGGER notify_images_no_change BEFORE UPDATE OR DELETE ON notify_images FOR EACH ROW EXECUTE FUNCTION notify_images_immutable();
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'notify_images_no_truncate') THEN
            CREATE TRIGGER notify_images_no_truncate BEFORE TRUNCATE ON notify_images FOR EACH STATEMENT EXECUTE FUNCTION notify_images_immutable();
        END IF;
     END $$`,
];
const COLS = 'id, sha256, object_key, content_type, bytes, width, height';
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

function createImageStore({ pool, storage, capBytes }) {
    const CAP = Number.isFinite(capBytes) ? capBytes : IMAGE_LIMITS.storageBytes;
    const available = () => !!(storage && typeof storage.putIfAbsent === 'function' && typeof storage.get === 'function');

    async function ensureSchema() { for (const sql of SCHEMA) await pool.query(sql); }

    /** Validate, clean and store one uploaded image for a draft. Deduplicated by content. */
    async function store({ bytes, messageId, actor }) {
        if (!available()) return { ok: false, error: 'storage-unavailable' };
        const c = checkImage(bytes);
        if (!c.ok) return c;
        const hash = sha256(c.bytes);
        const contentType = CONTENT_TYPE[c.kind];
        const objectKey = `notify-images/${hash}.${EXTENSION[c.kind]}`;
        const client = await pool.connect();
        let rec, dedup = false;
        try {
            await client.query('BEGIN');
            // One upload at a time decides the cap (several images dropped together).
            await client.query(`SELECT pg_advisory_xact_lock(hashtext('notify_images.store'))`);
            const m = (await client.query(`SELECT status, kind FROM notify_messages WHERE id = $1`, [messageId])).rows[0];
            if (!m || m.kind !== 'manual') { await client.query('ROLLBACK'); return { ok: false, error: 'not-found' }; }
            if (m.status !== 'DRAFT') { await client.query('ROLLBACK'); return { ok: false, error: 'not-draft' }; }
            rec = (await client.query(`SELECT ${COLS} FROM notify_images WHERE sha256 = $1`, [hash])).rows[0];
            if (rec) dedup = true;
            else {
                const used = Number((await client.query(`SELECT COALESCE(sum(bytes), 0)::bigint AS n FROM notify_images`)).rows[0].n);
                if (used + c.bytes.length > CAP) { await client.query('ROLLBACK'); return { ok: false, error: 'storage-full' }; }
                rec = (await client.query(`INSERT INTO notify_images (sha256, object_key, content_type, bytes, width, height, first_message_id, created_by)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ${COLS}`,
                    [hash, objectKey, contentType, c.bytes.length, c.width, c.height, messageId, String(actor || 'unknown').slice(0, 100)])).rows[0];
            }
            await client.query('COMMIT');
        } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e; } finally { client.release(); }
        // The object: written only if absent (also for a deduplicated image, so an earlier
        // interrupted upload is completed). Its key and bytes come from the validated image.
        try { await storage.putIfAbsent(rec.object_key, c.bytes, rec.content_type); }
        catch (_) { return { ok: false, error: 'storage-unavailable' }; }
        return { ok: true, image: rec, deduplicated: dedup, removed: c.removed };
    }

    /** The records of the given ids (an id with no record is simply absent from the map). */
    async function records(ids) {
        const list = [...new Set(ids)].filter(isImageId);
        if (!list.length) return new Map();
        const r = await pool.query(`SELECT ${COLS} FROM notify_images WHERE id = ANY($1::uuid[])`, [list]);
        return new Map(r.rows.map(x => [x.id, x]));
    }

    /** The stored bytes, only if they still hash to the recorded SHA-256 (else null). */
    async function read(rec) {
        if (!available() || !rec || !/^notify-images\//.test(rec.object_key)) return null;
        let b;
        try { b = await storage.get(rec.object_key); } catch (_) { return null; }
        if (!b) return null;
        return b.length === rec.bytes && sha256(b) === rec.sha256 ? b : null;
    }

    /** Problems of a message's images that need the database: unknown references, the 4 MB total. */
    function problems(ids, map) {
        const out = [];
        const missing = ids.filter(id => !map.has(id)).length;
        if (missing) out.push(`${missing === 1 ? 'An image' : missing + ' images'} of this message ${missing === 1 ? 'does' : 'do'} not exist in the image store — remove ${missing === 1 ? 'it' : 'them'} and insert again.`);
        const total = ids.reduce((n, id) => n + (map.has(id) ? map.get(id).bytes : 0), 0);
        if (total > IMAGE_LIMITS.messageBytes) out.push(`The images of this message together are ${(total / 1048576).toFixed(1)} MB; at most ${IMAGE_LIMITS.messageBytes / 1048576} MB are allowed.`);
        return out;
    }

    /** Read and verify every given image once. */
    async function verify(map, ids) {
        const bytes = new Map(), unavailable = [];
        for (const id of new Set(ids)) {
            const b = map.has(id) ? await read(map.get(id)) : null;
            if (b) bytes.set(id, b); else unavailable.push(id);
        }
        return unavailable.length ? { ok: false, unavailable } : { ok: true, bytes };
    }

    /** The inline attachments of one e-mail: exactly the images its HTML shows, verified now.
     *  [] = no images; null = one of them is not available (the e-mail must not be sent). */
    async function attachmentsFor(html, cache) {
        const ids = cidsIn(html);
        if (!ids.length) return [];
        const c = cache || { records: new Map(), bytes: new Map() };
        const unknown = ids.filter(x => !c.records.has(x));
        if (unknown.length) for (const [k, v] of await records(unknown)) c.records.set(k, v);
        const out = [];
        for (const [k, id] of ids.entries()) {
            const rec = c.records.get(id);
            if (!rec) return null;
            if (!c.bytes.has(id)) { const b = await read(rec); if (!b) return null; c.bytes.set(id, b); }
            out.push({ filename: `image-${k + 1}.${rec.content_type === 'image/png' ? 'png' : 'jpg'}`, content: c.bytes.get(id).toString('base64'), content_type: rec.content_type, content_id: cidOf(id) });
        }
        return out;
    }

    // ---------------------------------------------------------------- backup and restore (2.2b)
    // The records are the source of truth: each names the exact bytes (SHA-256, length) of
    // its object. Because images are immutable and never deleted, a later backup snapshot
    // contains every image an earlier database backup refers to.
    const allRecords = async () => (await pool.query(`SELECT ${COLS} FROM notify_images ORDER BY created_at, id`)).rows;
    async function state(rec) {
        const b = await storage.get(rec.object_key); // a storage error propagates: nothing can be concluded
        if (!b) return 'missing';
        return b.length === rec.bytes && sha256(b) === rec.sha256 ? 'ok' : 'altered';
    }
    const brief = (r) => ({ id: r.id, object_key: r.object_key });

    /** Every stored image checked against its record. */
    async function integrity() {
        if (!available()) return { ok: false, error: 'storage-unavailable' };
        const rows = await allRecords();
        const missing = [], altered = [];
        for (const r of rows) { const s = await state(r); if (s === 'missing') missing.push(brief(r)); else if (s === 'altered') altered.push(brief(r)); }
        return { ok: true, records: rows.length, verified: rows.length - missing.length - altered.length, missing, altered };
    }

    /** Which records a backup listing [{ key, size }] covers (same key, same length). */
    async function backupCoverage(listing) {
        const rows = await allRecords();
        const inBackup = new Map(listing.map(o => [o.key, o.size]));
        const absent = rows.filter(r => !inBackup.has(r.object_key)).map(brief);
        const sizeDiffers = rows.filter(r => inBackup.has(r.object_key) && inBackup.get(r.object_key) !== r.bytes).map(brief);
        const known = new Set(rows.map(r => r.object_key));
        return { records: rows.length, covered: rows.length - absent.length - sizeDiffers.length, absent, size_differs: sizeDiffers,
            backup_objects: listing.length, without_record: listing.filter(o => !known.has(o.key)).length };
    }

    /** Restore the images whose stored object is missing or altered from a backup source
     *  { get(key) -> Buffer|null }. A backup copy is used only if it hashes to the recorded
     *  SHA-256; a present object is replaced only when it fails that check itself. */
    async function restoreFrom(source, { dryRun = false } = {}) {
        if (!available()) return { ok: false, error: 'storage-unavailable' };
        const rows = await allRecords();
        const out = { ok: true, dry_run: !!dryRun, records: rows.length, intact: 0, restored: [], would_restore: [], not_in_backup: [], backup_altered: [], failed: [] };
        for (const r of rows) {
            const s = await state(r);
            if (s === 'ok') { out.intact++; continue; }
            let b = null;
            try { b = await source.get(r.object_key); } catch (_) { out.failed.push({ ...brief(r), why: 'backup read failed' }); continue; }
            if (!b) { out.not_in_backup.push(brief(r)); continue; }
            if (b.length !== r.bytes || sha256(b) !== r.sha256) { out.backup_altered.push(brief(r)); continue; }
            if (dryRun) { out.would_restore.push({ ...brief(r), was: s }); continue; }
            try {
                if (s === 'missing') await storage.putIfAbsent(r.object_key, b, r.content_type);
                else if (typeof storage.replaceVerified === 'function') await storage.replaceVerified(r.object_key, b, r.content_type);
                else { out.failed.push({ ...brief(r), why: 'altered object cannot be replaced by this storage' }); continue; }
            } catch (_) { out.failed.push({ ...brief(r), why: 'storage write failed' }); continue; }
            if ((await state(r)) === 'ok') out.restored.push({ ...brief(r), was: s });
            else out.failed.push({ ...brief(r), why: 'not verified after writing' });
        }
        return out;
    }

    async function usage() {
        const r = (await pool.query(`SELECT count(*)::int AS images, COALESCE(sum(bytes), 0)::bigint AS bytes FROM notify_images`)).rows[0];
        return { images: r.images, bytes: Number(r.bytes), cap_bytes: CAP, available: available() };
    }

    return { ensureSchema, store, records, read, problems, verify, attachmentsFor, usage, available, integrity, backupCoverage, restoreFrom };
}

module.exports = { createImageStore, sha256, SCHEMA };
