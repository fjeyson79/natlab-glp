/* GLP Notify 2.2 — inline images in the browser (generic: no laboratory branding here).
 *
 * Ported from the validated TOUCAN-MRSA implementation (image-client.ts, CidFrame.tsx at 491f580).
 *  - optimise(file): resize (at most 1200 px wide), convert (WebP → PNG or JPEG) and re-encode;
 *    transparency kept as PNG, everything else JPEG. Re-encoding drops all metadata (EXIF,
 *    location, comments). Kept under 1.5 MB. The server validates everything again.
 *  - upload(url, draftId, optimised): one image for a saved draft; the answer is its id and size.
 *  - showEmail(iframe, html): an e-mail refers to its images by Content-ID (cid:nimg-<id>), exactly
 *    as delivered. The frame stays fully sandboxed (no scripts, no same-origin, so it cannot fetch
 *    anything itself): this page fetches each referenced image once from the PI-only image route,
 *    checks it is a PNG or JPEG, and replaces exactly that cid: source with an in-memory data: URI
 *    before the HTML is handed to the frame. The stored HTML is never changed.
 */
(function () {
    'use strict';
    const IMG = Object.freeze({ maxBytes: 1572864, optimizedWidth: 1200, maxSide: 4000, minWidth: 80, maxWidth: 552, perMessage: 10, sizes: { small: 200, medium: 360, large: 480, full: 552 } });
    const ID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
    const isImageId = (x) => typeof x === 'string' && new RegExp('^' + ID + '$').test(x);

    async function optimise(file) {
        if (!file || !/^image\/(png|jpeg|webp)$/.test(file.type)) return { ok: false, error: 'Only PNG, JPEG and WebP images can be inserted.' };
        if (file.size > 30 * 1048576) return { ok: false, error: 'This file is too large to process (over 30 MB).' };
        let bmp;
        try { bmp = await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch (_) { return { ok: false, error: 'This image cannot be read.' }; }
        let scale = Math.min(1, IMG.optimizedWidth / bmp.width, IMG.maxSide / bmp.height);
        let quality = 0.86, alpha = null;
        try {
            for (let attempt = 0; attempt < 10; attempt++) {
                const w = Math.max(1, Math.round(bmp.width * scale)), h = Math.max(1, Math.round(bmp.height * scale));
                const canvas = document.createElement('canvas');
                canvas.width = w; canvas.height = h;
                const ctx = canvas.getContext('2d');
                if (!ctx) return { ok: false, error: 'This browser cannot prepare the image.' };
                ctx.imageSmoothingQuality = 'high';
                ctx.drawImage(bmp, 0, 0, w, h);
                if (alpha === null) {
                    alpha = false;
                    if (file.type !== 'image/jpeg') {
                        const px = ctx.getImageData(0, 0, w, h).data;
                        for (let i = 3; i < px.length; i += 4) if (px[i] < 255) { alpha = true; break; }
                    }
                }
                const kind = alpha ? 'png' : 'jpeg';
                const blob = await new Promise(r => canvas.toBlob(r, kind === 'png' ? 'image/png' : 'image/jpeg', kind === 'jpeg' ? quality : undefined));
                if (!blob) return { ok: false, error: 'This browser cannot prepare the image.' };
                if (blob.size <= IMG.maxBytes * 0.98) return { ok: true, blob, width: w, height: h, kind };
                if (kind === 'jpeg' && quality > 0.62) quality -= 0.08; else scale *= 0.82;
            }
        } finally { try { bmp.close(); } catch (_) { /* */ } }
        return { ok: false, error: 'This image cannot be made small enough for e-mail (1.5 MB).' };
    }

    async function upload(url, draftId, o) {
        const fd = new FormData();
        fd.append('draft_id', draftId);
        fd.append('file', o.blob, 'image.' + (o.kind === 'png' ? 'png' : 'jpg'));
        try {
            const r = await fetch(url, { method: 'POST', body: fd, credentials: 'same-origin' });
            const j = await r.json().catch(() => null);
            if (r.ok && j && j.ok && isImageId(j.id)) return { ok: true, id: j.id, width: j.width || o.width, height: j.height || o.height };
            return { ok: false, error: (j && j.error) || ('The image could not be stored (' + r.status + ').') };
        } catch (_) { return { ok: false, error: 'The image could not be uploaded (network).' }; }
    }

    /** Optimise + upload a file: { ok, id, width, height } or { ok:false, error }. */
    async function prepareAndUpload(url, draftId, file) {
        const o = await optimise(file);
        return o.ok ? upload(url, draftId, o) : o;
    }

    // ------------------------------------------------ e-mail frames (cid: → data:)
    const cache = new Map();
    function load(base, id) {
        let p = cache.get(id);
        if (!p) {
            p = fetch(base + encodeURIComponent(id), { credentials: 'same-origin', cache: 'default' }).then(async (r) => {
                if (!r.ok) return null;
                const blob = await r.blob();
                if (blob.type !== 'image/png' && blob.type !== 'image/jpeg') return null;
                return await new Promise((resolve) => {
                    const fr = new FileReader();
                    fr.onload = () => resolve(typeof fr.result === 'string' && /^data:image\/(png|jpeg);base64,[A-Za-z0-9+/=]+$/.test(fr.result) ? fr.result : null);
                    fr.onerror = () => resolve(null);
                    fr.readAsDataURL(blob);
                });
            }).catch(() => null);
            cache.set(id, p);
            p.then(v => { if (v === null) cache.delete(id); }); // a failure is retried next time
        }
        return p;
    }
    const cidIds = (html) => [...new Set([...String(html || '').matchAll(new RegExp('src="cid:nimg-(' + ID + ')"', 'g'))].map(m => m[1]))];

    /** Show an e-mail in a sandboxed frame with its inline images. Resolves to the number of
     *  images that could not be loaded (0 = all shown). */
    async function showEmail(iframe, html, opts) {
        const base = (opts && opts.imageBase) || '/api/notify/images/';
        const ids = cidIds(html);
        iframe.setAttribute('data-cid-images', String(ids.length));
        if (!ids.length) { iframe.srcdoc = html; iframe.setAttribute('data-cid-frame', 'ready'); return 0; }
        iframe.setAttribute('data-cid-frame', 'loading');
        iframe.srcdoc = html;
        const pairs = await Promise.all(ids.map(async id => [id, await load(base, id)]));
        let out = html, missing = 0;
        for (const [id, uri] of pairs) {
            if (uri) out = out.split('src="cid:nimg-' + id + '"').join('src="' + uri + '"');
            else missing++;
        }
        iframe.srcdoc = out;
        iframe.setAttribute('data-cid-frame', 'ready');
        iframe.setAttribute('data-cid-missing', String(missing));
        return missing;
    }

    window.NotifyImages = { IMG, isImageId, optimise, upload, prepareAndUpload, showEmail, cidIds };
})();
