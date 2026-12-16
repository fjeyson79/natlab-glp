'use strict';
// ============================================================================
// GLP Notify 2.2 — inline images: limits and the server's structural
// validation. Pure (no database, no storage). Generic: no laboratory name,
// colour, domain or credential in this file.
// ----------------------------------------------------------------------------
// Ported from the validated TOUCAN-MRSA implementation (lib/notify/images.ts at
// 491f580); no shared code or data.
//
// The browser optimises every image before upload (at most 1200 px wide; WebP
// converted; PNG kept for transparency, otherwise JPEG). The server trusts none
// of it: every upload is parsed here, independently.
//  - Only PNG and JPEG, recognised by their bytes (never a name or declared type).
//  - PNG: signature, every chunk's length and CRC-32, a valid IHDR, PLTE where
//    required, consecutive IDAT, IEND last and nothing after it. Animated PNG and
//    unknown critical chunks are refused. Ancillary chunks are removed except the
//    four that affect colour (tRNS, sRGB, gAMA, cHRM): text, EXIF, time go.
//  - JPEG: SOI, every segment's length, exactly one baseline / extended /
//    progressive Huffman frame (8-bit, 1, 3 or 4 components), entropy-coded data
//    walked to EOI, nothing after EOI. Arithmetic, lossless and hierarchical
//    frames are refused. APPn and COM segments are removed (EXIF, XMP, ICC,
//    thumbnails, comments) except APP14 (Adobe: how CMYK colours are read).
//  - At most 4000 px a side and 16 megapixels; at most 1.5 MB after cleaning.
//
// ACCEPTED LIMITATION (as in the reference): structural validation only. The
// compressed pixel data is not decoded on the server (no native image library),
// so a structurally valid file with corrupt pixel data would be accepted and
// display wrongly in the recipient's client. Only the PI can upload.
// ============================================================================

const IMAGE_LIMITS = Object.freeze({
    maxBytes: 1572864,         // 1.5 MB, one stored image after cleaning
    maxSide: 4000,
    maxPixels: 16000000,
    perMessage: 10,            // image elements in one message, the header image included
    messageBytes: 4194304,     // 4 MB: the distinct images of one message together
    storageBytes: 209715200,   // 200 MB: every distinct stored image together
    optimizedWidth: 1200,      // the browser's optimisation target
    minWidth: 80,              // display width in the e-mail, CSS px
    maxWidth: 552,
    altChars: 300,
});
const IMAGE_SIZES = Object.freeze({ small: 200, medium: 360, large: 480, full: 552 });
const CONTENT_TYPE = Object.freeze({ png: 'image/png', jpeg: 'image/jpeg' });
const EXTENSION = Object.freeze({ png: 'png', jpeg: 'jpg' });
const ERRORS = Object.freeze({
    empty: 'The file is empty.',
    'too-large': 'The image is larger than 1.5 MB after optimisation.',
    'too-many-pixels': 'The image is larger than 4000 px or 16 megapixels.',
    'unsupported-format': 'Only PNG and JPEG are stored (WebP is converted in the browser).',
    'not-an-image': 'This file is not a PNG or JPEG image.',
    corrupt: 'This image file is damaged or not a valid PNG / JPEG.',
    animated: 'Animated images are not supported in e-mail.',
    'unsupported-jpeg': 'This JPEG variant is not supported; save it again as a standard JPEG or PNG.',
});

// ------------------------------------------------------------- CRC-32 (PNG)
const CRC = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
})();
function crc32(b, start, end) {
    let c = 0xffffffff;
    for (let i = start; i < end; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
}
const u32 = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
const u16 = (b, i) => (b[i] << 8) | b[i + 1];
const dims = (w, h) => (w < 1 || h < 1 ? 'corrupt' : w > IMAGE_LIMITS.maxSide || h > IMAGE_LIMITS.maxSide || w * h > IMAGE_LIMITS.maxPixels ? 'too-many-pixels' : null);
const no = (error) => ({ ok: false, error });

// ---------------------------------------------------------------------- PNG
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PNG_KEEP = new Set(['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'sRGB', 'gAMA', 'cHRM']);
const PNG_DEPTHS = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] };

function checkPng(b) {
    let i = 8, width = 0, height = 0, colorType = -1, sawPlte = false, idat = 0, idatClosed = false, first = true, ended = false;
    const kept = [b.subarray(0, 8)], removed = [];
    while (i < b.length) {
        if (ended) return no('corrupt'); // bytes after IEND
        if (i + 12 > b.length) return no('corrupt');
        const len = u32(b, i);
        if (len > 0x7fffffff || i + 12 + len > b.length) return no('corrupt');
        const type = String.fromCharCode(b[i + 4], b[i + 5], b[i + 6], b[i + 7]);
        if (!/^[A-Za-z]{4}$/.test(type)) return no('corrupt');
        if (crc32(b, i + 4, i + 8 + len) !== u32(b, i + 8 + len)) return no('corrupt');
        const data = i + 8;
        if (first) {
            if (type !== 'IHDR' || len !== 13) return no('corrupt');
            width = u32(b, data); height = u32(b, data + 4);
            const depth = b[data + 8]; colorType = b[data + 9];
            if (!(PNG_DEPTHS[colorType] || []).includes(depth) || b[data + 10] !== 0 || b[data + 11] !== 0 || b[data + 12] > 1) return no('corrupt');
            const d = dims(width, height);
            if (d) return no(d);
            first = false;
        } else if (type === 'IHDR') return no('corrupt');
        if (type === 'acTL' || type === 'fcTL' || type === 'fdAT') return no('animated');
        if (type === 'PLTE') { if (idat) return no('corrupt'); sawPlte = true; }
        if (type === 'IDAT') {
            if (idatClosed) return no('corrupt');
            if (colorType === 3 && !sawPlte) return no('corrupt');
            idat++;
        } else if (idat) idatClosed = true;
        if (type === 'IEND') { if (len !== 0 || !idat) return no('corrupt'); ended = true; }
        const critical = type.charCodeAt(0) < 97;
        if (critical && !PNG_KEEP.has(type)) return no('corrupt');
        if (PNG_KEEP.has(type)) kept.push(b.subarray(i, i + 12 + len)); else removed.push(type);
        i += 12 + len;
    }
    if (!ended) return no('corrupt');
    return { ok: true, kind: 'png', width, height, bytes: Buffer.concat(kept), removed };
}

// --------------------------------------------------------------------- JPEG
function checkJpeg(b) {
    const kept = [b.subarray(0, 2)], removed = [];
    let i = 2, width = 0, height = 0, frames = 0, scans = 0;
    for (;;) {
        if (i >= b.length || b[i] !== 0xff) return no('corrupt');
        while (i < b.length && b[i] === 0xff) i++; // fill bytes
        if (i >= b.length) return no('corrupt');
        const m = b[i];
        i++;
        if (m === 0xd9) { // EOI
            if (!frames || !scans) return no('corrupt');
            if (i !== b.length) return no('corrupt'); // nothing may follow
            kept.push(Buffer.from([0xff, 0xd9]));
            return { ok: true, kind: 'jpeg', width, height, bytes: Buffer.concat(kept), removed };
        }
        if (m === 0x00 || m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) return no('corrupt');
        if (i + 2 > b.length) return no('corrupt');
        const len = u16(b, i);
        if (len < 2 || i + len > b.length) return no('corrupt');
        const body = i + 2;
        if (m >= 0xe0 && m <= 0xef) { // APPn
            if (m === 0xee) kept.push(Buffer.from([0xff, m]), b.subarray(i, i + len)); else removed.push('APP' + (m - 0xe0));
        } else if (m === 0xfe) removed.push('COM');
        else if (m === 0xc0 || m === 0xc1 || m === 0xc2) {
            if (++frames > 1 || len < 8) return no('corrupt');
            const precision = b[body], comps = b[body + 5];
            height = u16(b, body + 1); width = u16(b, body + 3);
            if (precision !== 8 || ![1, 3, 4].includes(comps) || len !== 8 + 3 * comps) return no('unsupported-jpeg');
            if (height === 0) return no('unsupported-jpeg'); // height defined later by DNL
            const d = dims(width, height);
            if (d) return no(d);
            kept.push(Buffer.from([0xff, m]), b.subarray(i, i + len));
        } else if (m >= 0xc3 && m <= 0xcf && m !== 0xc4 && m !== 0xc8) return no('unsupported-jpeg');
        else if (m === 0xc4 || m === 0xdb || m === 0xdd) kept.push(Buffer.from([0xff, m]), b.subarray(i, i + len)); // DHT, DQT, DRI
        else if (m === 0xda) { // SOS, then the entropy-coded data up to the next marker
            if (!frames) return no('corrupt');
            scans++;
            kept.push(Buffer.from([0xff, m]), b.subarray(i, i + len));
            let j = i + len;
            while (j < b.length) {
                if (b[j] !== 0xff) { j++; continue; }
                const n = b[j + 1];
                if (n === 0x00 || (n >= 0xd0 && n <= 0xd7)) { j += 2; continue; }
                break;
            }
            if (j >= b.length) return no('corrupt');
            kept.push(b.subarray(i + len, j));
            i = j;
            continue;
        } else return no('corrupt'); // DNL, JPGn, reserved and anything else
        i += len;
    }
}

/** Validate and clean an uploaded image. The bytes returned are what is stored (and hashed). */
function checkImage(input) {
    const b = Buffer.isBuffer(input) ? input : Buffer.from(input || []);
    if (!b.length) return no('empty');
    if (b.length > IMAGE_LIMITS.maxBytes * 1.25) return no('too-large');
    let r;
    if (b.length >= 8 && PNG_SIG.every((v, k) => b[k] === v)) r = checkPng(b);
    else if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) r = checkJpeg(b);
    else if (b.length >= 12 && b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return no('unsupported-format');
    else if (b.length >= 6 && /^GIF8[79]a$/.test(b.toString('latin1', 0, 6))) return no('unsupported-format');
    else return no('not-an-image');
    if (r.ok && r.bytes.length > IMAGE_LIMITS.maxBytes) return no('too-large');
    return r;
}

/** An image id as the database creates them (UUID): the only form an image reference may take. */
const isImageId = (x) => typeof x === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
/** The Content-ID of an image in an e-mail (and the token Preview / History replace). */
const cidOf = (id) => 'nimg-' + id;
const CID_SRC = /src="cid:nimg-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"/g;
/** The image ids an e-mail's HTML shows (cid:nimg-<id>), each once, in order of appearance. */
const cidsIn = (html) => [...new Set([...String(html || '').matchAll(CID_SRC)].map(m => m[1]))];

module.exports = { IMAGE_LIMITS, IMAGE_SIZES, CONTENT_TYPE, EXTENSION, ERRORS, checkImage, isImageId, cidOf, CID_SRC, cidsIn, crc32 };
