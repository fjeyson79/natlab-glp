'use strict';
// GLP-NOTIFY 2.2 — inline images and the per-message e-mail header (pure: no database, no storage).
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const nimg = require('../server/notify2/images');
const rich = require('../server/notify2/rich');
const notify = require('../server/notify');
const { renderFor, RICH_OPTS } = require('../server/notifyCenter');

// ---------------------------------------------------------------- fixtures
function chunk(type, data) {
    const l = Buffer.alloc(4); l.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, 'latin1'), data]);
    const c = Buffer.alloc(4); c.writeUInt32BE(nimg.crc32(td, 0, td.length));
    return Buffer.concat([l, td, c]);
}
function png(w, h, extra) {
    const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = 2;
    const raw = Buffer.alloc((w * 3 + 1) * Math.min(h, 64));
    return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), ...(extra || []), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
// A 24 × 16 baseline JPEG with EXIF (APP1), JFIF (APP0) and Photoshop (APP13) segments (made with macOS sips).
const JPEG = Buffer.from('/9j/4AAQSkZJRgABAQAASABIAAD/4QBMRXhpZgAATU0AKgAAAAgAAYdpAAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAGKADAAQAAAABAAAAEAAAAAD/7QA4UGhvdG9zaG9wIDMuMAA4QklNBAQAAAAAAAA4QklNBCUAAAAAABDUHYzZjwCyBOmACZjs+EJ+/8AAEQgAEAAYAwEiAAIRAQMRAf/EAB8AAAEFAQEBAQEBAAAAAAAAAAABAgMEBQYHCAkKC//EALUQAAIBAwMCBAMFBQQEAAABfQECAwAEEQUSITFBBhNRYQcicRQygZGhCCNCscEVUtHwJDNicoIJChYXGBkaJSYnKCkqNDU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6g4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2drh4uPk5ebn6Onq8fLz9PX29/j5+v/EAB8BAAMBAQEBAQEBAQEAAAAAAAABAgMEBQYHCAkKC//EALURAAIBAgQEAwQHBQQEAAECdwABAgMRBAUhMQYSQVEHYXETIjKBCBRCkaGxwQkjM1LwFWJy0QoWJDThJfEXGBkaJicoKSo1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoKDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uLj5OXm5+jp6vLz9PX29/j5+v/bAEMAAgICAgICAwICAwUDAwMFBgUFBQUGCAYGBgYGCAoICAgICAgKCgoKCgoKCgwMDAwMDA4ODg4ODw8PDw8PDw8PD//bAEMBAgICBAQEBwQEBxALCQsQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEP/dAAQAAv/aAAwDAQACEQMRAD8A/NvRPhf9391+lewaJ8L/ALv7r9K+utE+F/3f3P6V7BonwvPy/uf0r6rPvFvf3z8z8JPHL4PfPkTRPhePl/c/pXVf8KvH/PH9K+8dE+F5+X9z+ldV/wAKvP8Azx/SvyPGeLf7x++f6HcNeOX+yR98/9k=', 'base64');
const ID1 = '11111111-1111-4111-8111-111111111111', ID2 = '22222222-2222-4222-8222-222222222222', ID3 = '33333333-3333-4333-8333-333333333333';
const para = (t) => ({ type: 'paragraph', content: [{ type: 'text', text: t }] });
const image = (id, more) => ({ type: 'image', attrs: Object.assign({ id, alt: 'A gel', decorative: false, width: 360, align: 'center', href: null }, more || {}) });
const v2 = (content, header) => JSON.stringify(Object.assign({ format: 'notify-rich-v2' }, header ? { header } : {}, { doc: { type: 'doc', content } }));

test('image validation: PNG and JPEG accepted by their bytes; metadata removed', () => {
    const p = png(24, 16, [chunk('tEXt', Buffer.from('Author\0someone')), chunk('eXIf', Buffer.from('xx'))]);
    const r = nimg.checkImage(p);
    assert.strictEqual(r.ok, true); assert.strictEqual(r.kind, 'png'); assert.deepStrictEqual([r.width, r.height], [24, 16]);
    assert.deepStrictEqual(r.removed, ['tEXt', 'eXIf']);
    assert.ok(!r.bytes.includes(Buffer.from('someone')));
    assert.strictEqual(nimg.checkImage(r.bytes).ok, true, 'the cleaned bytes are themselves valid');
    const j = nimg.checkImage(JPEG);
    assert.strictEqual(j.ok, true); assert.strictEqual(j.kind, 'jpeg'); assert.deepStrictEqual([j.width, j.height], [24, 16]);
    assert.deepStrictEqual(j.removed, ['APP0', 'APP1', 'APP13']);
    assert.ok(!j.bytes.includes(Buffer.from('Exif')) && !j.bytes.includes(Buffer.from('Photoshop')));
    assert.strictEqual(nimg.checkImage(j.bytes).ok, true);
});

test('image validation: everything else refused (format, structure, animation, size, trailing data)', () => {
    const p = png(24, 16);
    const bad = (b, error) => assert.deepStrictEqual(nimg.checkImage(b), { ok: false, error }, error);
    bad(Buffer.alloc(0), 'empty');
    bad(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'), 'not-an-image');
    bad(Buffer.from('<html><img src=x onerror=alert(1)></html>'), 'not-an-image');
    bad(Buffer.from('GIF89a' + 'x'.repeat(30)), 'unsupported-format');
    bad(Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBPVP8 '), Buffer.alloc(20)]), 'unsupported-format');
    const crc = Buffer.from(p); crc[30] ^= 0xff; bad(crc, 'corrupt');                              // CRC mismatch
    bad(Buffer.concat([p, Buffer.from('<?php echo 1; ?>')]), 'corrupt');                            // data after IEND
    bad(p.subarray(0, p.length - 12), 'corrupt');                                                    // no IEND
    bad(png(24, 16, [chunk('acTL', Buffer.alloc(8))]), 'animated');                                  // APNG
    bad(png(24, 16, [chunk('ABCD', Buffer.alloc(2))]), 'corrupt');                                   // unknown critical chunk
    bad(png(5000, 10), 'too-many-pixels');
    bad(png(4000, 4001), 'too-many-pixels');
    bad(Buffer.concat([JPEG, Buffer.from('trailing')]), 'corrupt');                                  // data after EOI
    bad(JPEG.subarray(0, JPEG.length - 2), 'corrupt');                                               // no EOI
    const big = Buffer.concat([p.subarray(0, 33), chunk('IDAT', Buffer.alloc(2 * 1024 * 1024)), chunk('IEND', Buffer.alloc(0))]);
    bad(big, 'too-large');
});

test('image references and Content-IDs', () => {
    assert.ok(nimg.isImageId(ID1)); assert.ok(!nimg.isImageId('../etc/passwd')); assert.ok(!nimg.isImageId('notify-images/x.png')); assert.ok(!nimg.isImageId('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'.toUpperCase())); assert.ok(nimg.isImageId('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'));
    assert.strictEqual(nimg.cidOf(ID1), 'nimg-' + ID1);
    assert.deepStrictEqual(nimg.cidsIn(`<img src="cid:nimg-${ID2}"> <img src="cid:nimg-${ID1}"> <img src="cid:nimg-${ID2}"> <img src="cid:other">`), [ID2, ID1]);
});

test('document v2: images only in v2, top level only; every attribute rebuilt', () => {
    const d = rich.parseRichBody(v2([para('Hi'), image(ID1, { alt: '  Western\u0007 blot  ', extra: 'x', src: 'https://evil.example/x.png' })]), RICH_OPTS);
    assert.strictEqual(d.ok, true);
    assert.deepStrictEqual(d.value.content[1], { type: 'image', attrs: { id: ID1, alt: 'Western blot', decorative: false, width: 360, align: 'center', href: null } });
    assert.deepStrictEqual(d.header, { mode: 'standard' });
    const refused = (body, re) => { const r = rich.parseRichBody(body, RICH_OPTS); assert.strictEqual(r.ok, false, body); assert.match(r.error, re); };
    refused(JSON.stringify({ format: 'notify-rich-v1', doc: { type: 'doc', content: [image(ID1)] } }), /unsupported element "image"/);
    refused(v2([{ type: 'bulletList', content: [{ type: 'listItem', content: [image(ID1)] }] }]), /inside a list/);
    refused(v2([image('notify-images/abc.png')]), /reference is not valid/);
    refused(v2([image(ID1, { width: 79 })]), /width/); refused(v2([image(ID1, { width: 553 })]), /width/); refused(v2([image(ID1, { width: 200.5 })]), /width/);
    refused(v2([image(ID1, { align: 'justify' })]), /alignment/);
    refused(v2([image(ID1, { alt: 'x'.repeat(301) })]), /longer than 300/);
    refused(v2([image(ID1, { href: 'javascript:alert(1)' })]), /image link/);
    refused(v2([image(ID1, { href: 'http://insecure.example/' })]), /image link/);
    refused(v2([image(ID1)], { mode: 'custom' }), /needs an image/);
    refused(v2([image(ID1)], { mode: 'fancy' }), /header setting/);
    refused(JSON.stringify({ format: 'notify-rich-v2', doc: { type: 'doc', content: [] }, extra: 1 }), /unknown message format/);
    const dec = rich.parseRichBody(v2([image(ID1, { decorative: true, alt: 'ignored', href: '{{portal_link}}' })]), RICH_OPTS);
    assert.deepStrictEqual(dec.value.content[0].attrs, { id: ID1, alt: '', decorative: true, width: 360, align: 'center', href: '{{portal_link}}' });
});

test('limits: at most 10 images per message, the custom header image included', () => {
    const ten = Array.from({ length: 10 }, () => image(ID1));
    assert.strictEqual(rich.parseRichBody(v2(ten), RICH_OPTS).ok, true);
    const r = rich.parseRichBody(v2(ten, { mode: 'custom', image: { id: ID2, alt: 'Logo', width: 300, align: 'center' } }), RICH_OPTS);
    assert.strictEqual(r.ok, false); assert.match(r.error, /at most 10 images \(the header image included\)/);
    assert.strictEqual(rich.parseRichBody(v2(ten.concat(image(ID1))), RICH_OPTS).ok, false);
    assert.deepStrictEqual(rich.imageIds(rich.parseRichBody(v2([image(ID1), image(ID3), image(ID1)], { mode: 'custom', image: { id: ID2, alt: 'L', width: 300, align: 'left' } }), RICH_OPTS).value,
        { mode: 'custom', image: { id: ID2 } }), [ID1, ID3, ID2]);
});

test('stored form: v1 unless there is an image or a non-standard header (2.1 documents keep their exact form)', () => {
    const doc = { type: 'doc', content: [para('x')] };
    assert.strictEqual(rich.serializeDoc(doc), '{"format":"notify-rich-v1","doc":{"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"x"}]}]}}');
    assert.strictEqual(rich.serializeDoc(doc, { mode: 'standard' }), rich.serializeDoc(doc));
    assert.match(rich.serializeDoc(doc, { mode: 'none' }), /^\{"format":"notify-rich-v2","header":\{"mode":"none"\},"doc":/);
    const withImg = { type: 'doc', content: [image(ID1)] };
    assert.match(rich.serializeDoc(withImg), /^\{"format":"notify-rich-v2","doc":/);
    // every stored formatted body ends in }} (the 6946067 rollback guard depends on it)
    for (const b of [rich.serializeDoc(doc), rich.serializeDoc(doc, { mode: 'none' }), rich.serializeDoc(withImg)]) assert.ok(b.endsWith('}}'));
});

const rec = (w, h) => ({ width: w, height: h, bytes: 1000, content_type: 'image/png' });
const R = { name: 'Itziar Example', affiliation: 'UNAV' };
test('rendering: images by Content-ID, proportions kept, alt text, link; decorative images have no words', () => {
    const images = new Map([[ID1, rec(1200, 600)], [ID2, rec(400, 400)]]);
    const body = v2([para('See {{first_name}}:'), image(ID1, { alt: 'Gel <lane> "3"', width: 480, align: 'right', href: '{{portal_link}}' }), image(ID2, { decorative: true, alt: '', width: 200, align: 'left' })]);
    const r = renderFor(R, 'S', body, { meetingGroup: null, images });
    assert.match(r.html, new RegExp(`<td align="right" style="padding:0;"><a href="[^"]+/di/access.html" style="text-decoration:none;"><img src="cid:nimg-${ID1}" width="480" height="240" alt="Gel &lt;lane&gt; &quot;3&quot;"`));
    assert.match(r.html, new RegExp(`<img src="cid:nimg-${ID2}" width="200" height="200" alt="" style="[^"]*margin:0;">`));
    assert.match(r.text, /See Itziar:\n\n\[Image: Gel <lane> "3"\] \(http[^)]+\/di\/access.html\)\n\n--\n/, 'decorative image adds nothing to the plain text');
    assert.ok(!/https?:\/\/[^"]*notify-images|r2\.|cloudflare/i.test(r.html), 'no storage address in the e-mail');
});

test('rendering: a missing image is never rendered or frozen (refused)', () => {
    assert.throws(() => renderFor(R, 'S', v2([image(ID1)]), { meetingGroup: null, images: new Map() }), /image not available/);
    assert.throws(() => renderFor(R, 'S', v2([para('x')], { mode: 'custom', image: { id: ID2, alt: 'L', width: 300, align: 'center' } }), { meetingGroup: null }), /image not available/);
});

test('header: standard banner byte-identical; custom image replaces it; none removes it; images in the text unaffected', () => {
    const doc = { type: 'doc', content: [para('Hello')] };
    const std = renderFor(R, 'S', rich.serializeDoc(doc), { meetingGroup: null });
    const banner = '<div style="background:#1a365d;color:#fff;padding:14px 20px;border-radius:8px 8px 0 0;font-size:16px;font-weight:bold;">NAT-Lab | GLP</div>\n';
    assert.ok(std.html.includes('color:#1f2937;">\n' + banner + '<div style="padding:20px 24px;'));
    const plain = renderFor(R, 'S', 'Hello', { meetingGroup: null });
    assert.ok(plain.html.includes(banner), 'plain messages keep the banner');
    const none = renderFor(R, 'S', rich.serializeDoc(doc, { mode: 'none' }), { meetingGroup: null });
    assert.ok(!none.html.includes('NAT-Lab | GLP</div>') && none.html.includes('color:#1f2937;">\n<div style="padding:20px 24px;'));
    assert.strictEqual(none.text, std.text);
    const images = new Map([[ID2, rec(800, 200)], [ID1, rec(100, 100)]]);
    const cust = renderFor(R, 'S', JSON.stringify({ format: 'notify-rich-v2', header: { mode: 'custom', image: { id: ID2, alt: 'Lab logo', decorative: false, width: 400, align: 'center' } }, doc: { type: 'doc', content: [para('Hello'), image(ID1)] } }), { meetingGroup: null, images });
    assert.ok(!cust.html.includes('NAT-Lab | GLP</div>'));
    assert.match(cust.html, new RegExp(`^<!DOCTYPE html><html><body[^>]*>\\n<div style="background:#f8f9fa;padding:20px 24px 4px;border-radius:8px 8px 0 0;"><img src="cid:nimg-${ID2}" width="400" height="100" alt="Lab logo" style="[^"]*margin:0 auto;"></div>\\n<div style="padding:20px 24px;`));
    assert.ok(cust.html.includes(`cid:nimg-${ID1}`), 'the image in the text stays');
    assert.ok(cust.text.startsWith('[Image: Lab logo]\n\nHello\n\n[Image: A gel]'));
    const dec = renderFor(R, 'S', rich.serializeDoc(doc, { mode: 'custom', image: { id: ID2, alt: '', decorative: true, width: 200, align: 'left' } }), { meetingGroup: null, images });
    assert.ok(dec.text.startsWith('Hello'));
});

test('Resend request: inline images as attachments with content_id only when there are images', async () => {
    const seen = [];
    const env = { ...process.env };
    Object.assign(process.env, { RESEND_API_KEY: 're_test', NOTIFY_FROM: 'NAT-Lab <noreply@example.test>', NOTIFY_SENDING_ENABLED: 'true', RESEND_API_URL: 'http://127.0.0.1:1/emails' });
    const f = global.fetch;
    global.fetch = async (url, o) => { seen.push({ url, timeout: !!o.signal, body: JSON.parse(o.body) }); return new Response('{"id":"x"}', { status: 200 }); };
    try {
        await notify.deliver({ event: 't', to: 'a@example.test', subject: 'S', html: '<p>x</p>', text: 'x', idempotencyKey: 'k1' });
        await notify.deliver({ event: 't', to: 'a@example.test', subject: 'S', html: '<p>x</p>', text: 'x', idempotencyKey: 'k2', attachments: [] });
        await notify.deliver({ event: 't', to: 'a@example.test', subject: 'S', html: `<img src="cid:nimg-${ID1}">`, text: 'x', idempotencyKey: 'k3',
            attachments: [{ filename: 'image-1.png', content: 'QUJD', content_type: 'image/png', content_id: 'nimg-' + ID1, extra: 'dropped' }] });
    } finally { global.fetch = f; for (const k of Object.keys(process.env)) if (!(k in env)) delete process.env[k]; Object.assign(process.env, env); }
    assert.strictEqual(seen.length, 3);
    assert.ok(!('attachments' in seen[0].body) && !('attachments' in seen[1].body));
    assert.deepStrictEqual(Object.keys(seen[0].body), Object.keys(seen[1].body));
    assert.deepStrictEqual(seen[2].body.attachments, [{ filename: 'image-1.png', content: 'QUJD', content_type: 'image/png', content_id: 'nimg-' + ID1 }]);
});

test('rollback guard: releases before 2.2 refuse notify-rich-v2 (images / header), never send it without its images', () => {
    const body = rich.serializeDoc({ type: 'doc', content: [para('Hello'), image(ID1)] }, { mode: 'custom', image: { id: ID2, alt: 'L', decorative: false, width: 300, align: 'center' } });
    const none = rich.serializeDoc({ type: 'doc', content: [para('Hello')] }, { mode: 'none' });
    const root = path.join(__dirname, '..');
    const tmp = path.join(root, 'server', 'notify2', `.rollback-check-${process.pid}.js`);
    try {
        // 2.1 (0de00f3): v2 is an unsupported format
        fs.writeFileSync(tmp, execFileSync('git', ['show', '0de00f3:server/notify2/rich.js'], { cwd: root }));
        const old21 = require(tmp);
        for (const b of [body, none]) {
            assert.strictEqual(old21.looksFormatted(b), true);
            const r = old21.parseRichBody(b, RICH_OPTS);
            assert.strictEqual(r.ok, false); assert.match(r.error, /unsupported message format/);
        }
    } finally { try { fs.unlinkSync(tmp); } catch (_) { /* */ } delete require.cache[tmp]; }
    // 6946067: the serialized document ends in }} -> malformed braces
    const tmp2 = path.join(root, 'server', `.rollback-check-${process.pid}.js`);
    try {
        fs.writeFileSync(tmp2, execFileSync('git', ['show', '6946067:server/notifyCenter.js'], { cwd: root }));
        const old = require(tmp2);
        for (const b of [body, none]) assert.strictEqual(old.variablesIn(b).malformed, true);
    } finally { try { fs.unlinkSync(tmp2); } catch (_) { /* */ } delete require.cache[tmp2]; }
});

test('isolation: the generic modules carry no laboratory, provider, bucket or TOUCAN identifiers', () => {
    for (const f of ['server/notify2/images.js', 'server/notify2/imageStore.js', 'server/notify2/rich.js', 'public/js/notify-images.js', 'public/js/notify-editor.js']) {
        const t = fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
        assert.ok(!/NAT-Lab|hernandezlab|glp@|RESEND_API|R2_BUCKET|R2_ENDPOINT|cloudflare|toucan-mrsa\.com|nucworkai|portal@toucan/i.test(t), f);
    }
});

// ---------------------------------------------------------------- 2.2b backup and restore (fake pool and storage)
test('backup restore: only missing or altered objects, only from SHA-256-verified backup copies; dry run writes nothing', async () => {
    const { createImageStore, sha256 } = require('../server/notify2/imageStore');
    const mk = (n) => { const b = png(10 + n, 10); const h = sha256(b); return { b, rec: { id: `00000000-0000-4000-8000-00000000000${n}`, sha256: h, object_key: `notify-images/${h}.png`, content_type: 'image/png', bytes: b.length, width: 10 + n, height: 10 } }; };
    const I = [1, 2, 3, 4, 5].map(mk); // 1 intact, 2 missing, 3 altered, 4 missing + damaged backup, 5 missing + not in backup
    const pool = { query: async (sql) => { assert.ok(/FROM notify_images ORDER BY created_at, id/.test(sql), sql); return { rows: I.map(x => x.rec) }; } };
    const live = new Map([[I[0].rec.object_key, I[0].b], [I[2].rec.object_key, Buffer.concat([I[2].b, Buffer.from('x')])]]);
    const writes = [];
    const storage = { get: async (k) => live.get(k) || null,
        putIfAbsent: async (k, b) => { writes.push('put ' + k.slice(14, 20)); if (!live.has(k)) live.set(k, b); },
        replaceVerified: async (k, b) => { writes.push('replace ' + k.slice(14, 20)); live.set(k, b); } };
    const backup = new Map(I.slice(0, 3).map(x => [x.rec.object_key, x.b]));
    backup.set(I[3].rec.object_key, Buffer.from(I[3].b).fill(7, 40, 41));
    const store = createImageStore({ pool, storage });
    const before = await store.integrity();
    assert.deepStrictEqual([before.records, before.verified, before.missing.length, before.altered.length], [5, 1, 3, 1]);
    const cov = await store.backupCoverage([...backup].map(([key, b]) => ({ key, size: b.length })).concat([{ key: 'notify-images/' + 'f'.repeat(64) + '.png', size: 9 }]));
    assert.deepStrictEqual([cov.covered, cov.absent.length, cov.size_differs.length, cov.without_record], [4, 1, 0, 1]);
    const dry = await store.restoreFrom({ get: async (k) => backup.get(k) || null }, { dryRun: true });
    assert.deepStrictEqual([dry.intact, dry.would_restore.length, dry.not_in_backup.length, dry.backup_altered.length, writes.length], [1, 2, 1, 1, 0]);
    const r = await store.restoreFrom({ get: async (k) => backup.get(k) || null });
    assert.deepStrictEqual(r.restored.map(x => x.was), ['missing', 'altered']);
    assert.deepStrictEqual([r.not_in_backup[0].id, r.backup_altered[0].id, r.failed.length], [I[4].rec.id, I[3].rec.id, 0]);
    assert.deepStrictEqual(writes, ['put ' + I[1].rec.sha256.slice(0, 6), 'replace ' + I[2].rec.sha256.slice(0, 6)]);
    const after = await store.integrity();
    assert.deepStrictEqual([after.verified, after.missing.map(x => x.id).sort()], [3, [I[3].rec.id, I[4].rec.id].sort()]);
    // a storage without replaceVerified never overwrites an object
    const live2 = new Map([[I[2].rec.object_key, Buffer.from('bad')]]);
    const s2 = createImageStore({ pool: { query: async () => ({ rows: [I[2].rec] }) }, storage: { get: async (k) => live2.get(k) || null, putIfAbsent: async () => { throw new Error('no'); } } });
    const r2 = await s2.restoreFrom({ get: async () => I[2].b });
    assert.deepStrictEqual([r2.restored.length, r2.failed.length, live2.get(I[2].rec.object_key).toString()], [0, 1, 'bad']);
});
