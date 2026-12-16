'use strict';
// ============================================================================
// GLP Notify 2 — formatted messages (generic: no laboratory name, colour,
// domain or credential in this file; the caller supplies style and fields).
// ----------------------------------------------------------------------------
// Ported from the validated TOUCAN-MRSA implementation (lib/notify/rich.ts at
// 491f580); no shared code or data. Extended for scientific writing with the
// marks superscript and subscript.
//
// A formatted message is stored in the existing `body` text as a VERSIONED
// document:  {"format":"notify-rich-v1","doc":{…}}  (TipTap's JSON, a strict
// subset). Anything else is a legacy plain-text message and keeps its own
// renderer, unchanged. A body that LOOKS formatted ({"format": …) but is not a
// valid notify-rich-v1 document is refused — it is never rendered or sent as
// raw JSON.
//
// No HTML is ever accepted from the browser: the document is REBUILT here from
// an allowlist and anything unknown is refused:
//   nodes  paragraph, heading (2, 3), bulletList, orderedList, listItem, text,
//          hardBreak
//   marks  bold, italic, underline, highlight, superscript, subscript, link
//          (https, mailto, or exactly one of the caller's link fields)
// The e-mail HTML is produced only by renderDoc: every value escaped, every
// style inline. The same function serves the preview and the frozen e-mail.
//
// GLP-NOTIFY 2.2 — version 2 (notify-rich-v2) adds, and ONLY v2 may contain:
//   * image blocks (top level, never inside a list): a reference to a stored
//     image by id only (never an address), display width 80–552 px (the aspect
//     ratio is the image's own), alignment, alternative text or "decorative",
//     an optional link;
//   * the message's e-mail header: {"mode":"standard"} (default, also when
//     absent), {"mode":"none"} or {"mode":"custom","image":{…}} — one image
//     that replaces the standard banner, for this message only.
//  {"format":"notify-rich-v2","header":{…},"doc":{…}}
// A document is stored as v1 whenever it has no image and the standard header,
// so every 2.1 document keeps its exact form. Releases before 2.2 refuse v2 as
// an unsupported format (rollback guard: never sent without its images).
// ============================================================================

const { IMAGE_LIMITS, isImageId } = require('./images');

const RICH_FORMAT = 'notify-rich-v1';
const RICH_FORMAT_V2 = 'notify-rich-v2';
const PREFIX = `{"format":"${RICH_FORMAT}"`;
const PREFIX_V2 = `{"format":"${RICH_FORMAT_V2}"`;
const STANDARD_HEADER = Object.freeze({ mode: 'standard' });
const ALIGNS = ['left', 'center', 'right'];

/** A message is a letter, not a document archive. */
const LIMITS = Object.freeze({ textChars: 20000, serialized: 200000, nodes: 5000, listDepth: 5, href: 2048 });

const MARK_ORDER = ['bold', 'italic', 'underline', 'highlight', 'superscript', 'subscript'];
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

function escapeHtml(value) {
    return String(value === undefined || value === null ? '' : value).replace(/[&<>"'`]/g, ch => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;',
    }[ch]));
}

/** A link target: https (a real host, no credentials), mailto (one address), or exactly one allowed field such as {{portal_link}}. */
function safeHref(raw, linkFields) {
    if (typeof raw !== 'string') return null;
    const h = raw.trim();
    const f = /^\{\{\s*([a-z_]+)\s*\}\}$/.exec(h);
    if (f) return (linkFields || []).includes(f[1]) ? `{{${f[1]}}}` : null;
    if (!h || h.length > LIMITS.href || /[\s"'<>\\`{}]/.test(h)) return null;
    if (/^mailto:/i.test(h)) {
        const addr = h.slice(7);
        return /^[^\s@?&#/:]+@[^\s@?&#/:]+\.[A-Za-z]{2,}$/.test(addr) ? `mailto:${addr}` : null;
    }
    if (!/^https:\/\//i.test(h)) return null;
    try {
        const u = new URL(h);
        if (u.protocol !== 'https:' || !u.hostname.includes('.') || u.username || u.password) return null;
        return h;
    } catch (_) { return null; }
}

const isRichBody = (body) => typeof body === 'string' && (body.startsWith(PREFIX) || body.startsWith(PREFIX_V2));
/** Anything that claims to be a formatted document (any version, any spacing). Such a body is
 *  either a valid notify-rich-v1 / v2 document or refused — never treated as plain text. */
const looksFormatted = (body) => typeof body === 'string' && /^\s*\{\s*"format"\s*:/.test(body);
const hasImages = (doc) => doc.content.some(b => b.type === 'image');
const isStandard = (h) => !h || h.mode === 'standard';
/** The stored form: v1 unless the document has an image or the header is not the standard one. */
const serializeDoc = (doc, header) => (hasImages(doc) || !isStandard(header)
    ? JSON.stringify(isStandard(header) ? { format: RICH_FORMAT_V2, doc } : { format: RICH_FORMAT_V2, header, doc })
    : JSON.stringify({ format: RICH_FORMAT, doc }));

const cleanAlt = (a, what) => {
    if (a.decorative !== undefined && typeof a.decorative !== 'boolean') throw new Error(`${what}'s decorative flag is not valid`);
    if (a.alt !== undefined && a.alt !== null && typeof a.alt !== 'string') throw new Error(`${what}'s alternative text is not valid`);
    const decorative = a.decorative === true;
    const alt = decorative ? '' : String(a.alt === undefined || a.alt === null ? '' : a.alt).replace(CONTROL, '').replace(/\s+/g, ' ').trim();
    if (alt.length > IMAGE_LIMITS.altChars) throw new Error(`${what}'s alternative text is longer than ${IMAGE_LIMITS.altChars} characters`);
    return { alt, decorative };
};
const cleanWidth = (w, what) => {
    if (typeof w !== 'number' || !Number.isInteger(w) || w < IMAGE_LIMITS.minWidth || w > IMAGE_LIMITS.maxWidth) throw new Error(`${what} width must be a whole number from ${IMAGE_LIMITS.minWidth} to ${IMAGE_LIMITS.maxWidth}`);
    return w;
};
const cleanAlign = (a, what) => { if (!ALIGNS.includes(a)) throw new Error(`${what} alignment must be left, center or right`); return a; };

/** A message's header setting (never trusted: rebuilt). Absent or null = the standard banner. */
function normalizeHeader(input) {
    try {
        if (input === undefined || input === null) return { ok: true, value: STANDARD_HEADER };
        if (typeof input !== 'object' || Array.isArray(input)) throw new Error('the header setting is not valid');
        if (input.mode === 'standard') return { ok: true, value: STANDARD_HEADER };
        if (input.mode === 'none') return { ok: true, value: { mode: 'none' } };
        if (input.mode !== 'custom') throw new Error('the header setting is not valid');
        const a = input.image && typeof input.image === 'object' && !Array.isArray(input.image) ? input.image : null;
        if (!a) throw new Error('a custom header needs an image');
        if (!isImageId(a.id)) throw new Error('the header image reference is not valid');
        const width = cleanWidth(a.width, 'the header image');
        const align = cleanAlign(a.align, 'the header image');
        const t = cleanAlt(a, 'the header image');
        return { ok: true, value: { mode: 'custom', image: { id: a.id, alt: t.alt, decorative: t.decorative, width, align } } };
    } catch (e) { return { ok: false, error: e.message }; }
}

/** Rebuild a document from untrusted input; only allowlisted types and attributes survive. */
function normalizeDoc(input, opts) {
    const linkFields = (opts && opts.linkFields) || [];
    const allowImages = !!(opts && opts.images); // v2 only
    let nodes = 0;
    const fail = (error) => { throw new Error(error); };
    const obj = (x) => (x && typeof x === 'object' && !Array.isArray(x) ? x : fail('not an object'));
    const arr = (x, what) => (x === undefined ? [] : Array.isArray(x) ? x : fail(`${what} is not a list`));
    const count = () => { if (++nodes > LIMITS.nodes) fail('too many elements'); };

    const marks = (x) => {
        const seen = new Map();
        for (const raw of arr(x, 'marks')) {
            const m = obj(raw);
            if (m.type === 'link') {
                const href = safeHref(obj(m.attrs === undefined ? {} : m.attrs).href, linkFields);
                if (!href) fail('a link must be https://…, mailto:…' + (linkFields.length ? ' or ' + linkFields.map(f => `{{${f}}}`).join(', ') : ''));
                seen.set('link', { type: 'link', attrs: { href } });
            } else if (typeof m.type === 'string' && MARK_ORDER.includes(m.type)) seen.set(m.type, { type: m.type });
            else fail(`unsupported formatting "${String(m.type)}"`);
        }
        if (seen.has('superscript') && seen.has('subscript')) fail('text cannot be superscript and subscript at once');
        const out = MARK_ORDER.filter(t => seen.has(t)).map(t => ({ type: t }));
        const link = seen.get('link');
        return link ? [link, ...out] : out;
    };

    const inline = (x) => {
        const out = [];
        for (const raw of arr(x, 'content')) {
            count();
            const n = obj(raw);
            if (n.type === 'hardBreak') { out.push({ type: 'hardBreak' }); continue; }
            if (n.type !== 'text' || typeof n.text !== 'string') fail(`unsupported inline element "${String(n.type)}"`);
            const ms = marks(n.marks);
            const parts = n.text.replace(CONTROL, '').replace(/\r\n?/g, '\n').split('\n');
            parts.forEach((t, i) => {
                if (i) out.push({ type: 'hardBreak' });
                if (t) out.push(ms.length ? { type: 'text', text: t, marks: ms } : { type: 'text', text: t });
            });
        }
        return out;
    };

    const block = (raw, depth) => {
        count();
        const n = obj(raw);
        switch (n.type) {
            case 'paragraph': { const c = inline(n.content); return c.length ? { type: 'paragraph', content: c } : { type: 'paragraph' }; }
            case 'heading': {
                const level = obj(n.attrs === undefined ? {} : n.attrs).level;
                if (level !== 2 && level !== 3) fail('only headings of level 2 and 3 are supported');
                const c = inline(n.content);
                return c.length ? { type: 'heading', attrs: { level }, content: c } : { type: 'heading', attrs: { level } };
            }
            case 'bulletList':
            case 'orderedList': {
                if (depth >= LIMITS.listDepth) fail('lists are nested too deeply');
                const items = arr(n.content, 'list').map((li) => {
                    count();
                    const l = obj(li);
                    if (l.type !== 'listItem') fail('a list may only contain list items');
                    const content = arr(l.content, 'list item').map(b => block(b, depth + 1));
                    return { type: 'listItem', content: content.length ? content : [{ type: 'paragraph' }] };
                });
                if (!items.length) fail('an empty list');
                if (n.type === 'bulletList') return { type: 'bulletList', content: items };
                const s = obj(n.attrs === undefined ? {} : n.attrs).start;
                const start = typeof s === 'number' && Number.isInteger(s) && s >= 1 && s <= 999 ? s : 1;
                return { type: 'orderedList', attrs: { start }, content: items };
            }
            case 'image': {
                if (!allowImages) return fail('unsupported element "image"');
                if (depth > 0) fail('an image cannot be placed inside a list');
                const a = obj(n.attrs === undefined ? {} : n.attrs);
                if (!isImageId(a.id)) fail('an image reference is not valid');
                const width = cleanWidth(a.width, 'an image');
                const align = cleanAlign(a.align, 'an image');
                const t = cleanAlt(a, 'an image');
                let href = null;
                if (a.href !== undefined && a.href !== null && a.href !== '') {
                    href = safeHref(a.href, linkFields);
                    if (!href) fail('an image link must be https://…, mailto:…' + (linkFields.length ? ' or ' + linkFields.map(f => `{{${f}}}`).join(', ') : ''));
                }
                return { type: 'image', attrs: { id: a.id, alt: t.alt, decorative: t.decorative, width, align, href } };
            }
            default:
                return fail(`unsupported element "${String(n.type)}"`);
        }
    };

    try {
        const d = obj(input);
        if (d.type !== 'doc') fail('not a document');
        const content = arr(d.content, 'document').map(b => block(b, 0));
        return { ok: true, value: { type: 'doc', content: content.length ? content : [{ type: 'paragraph' }] } };
    } catch (e) {
        return { ok: false, error: e instanceof Error ? e.message : 'invalid' };
    }
}

/** Read a stored or submitted formatted body (never trusts it: it is rebuilt).
 *  Result: { ok, value: doc, header } — header is the standard one for v1. */
function parseRichBody(body, opts) {
    if (!isRichBody(body)) return { ok: false, error: looksFormatted(body) ? 'unsupported message format (only ' + RICH_FORMAT + ' and ' + RICH_FORMAT_V2 + ' are supported)' : 'not a formatted message' };
    if (body.length > LIMITS.serialized) return { ok: false, error: 'the message is too large' };
    let v;
    try { v = JSON.parse(body); } catch (_) { return { ok: false, error: 'the formatted message is not readable' }; }
    if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, error: 'unknown message format' };
    const v2 = v.format === RICH_FORMAT_V2;
    if ((v.format !== RICH_FORMAT && !v2) || Object.keys(v).some(k => k !== 'format' && k !== 'doc' && !(v2 && k === 'header'))) return { ok: false, error: 'unknown message format' };
    const d = normalizeDoc(v.doc, Object.assign({}, opts, { images: v2 }));
    if (!d.ok) return d;
    const h = normalizeHeader(v2 ? v.header : undefined);
    if (!h.ok) return h;
    const n = d.value.content.filter(b => b.type === 'image').length + (h.value.mode === 'custom' ? 1 : 0);
    if (n > IMAGE_LIMITS.perMessage) return { ok: false, error: `a message can contain at most ${IMAGE_LIMITS.perMessage} images (the header image included)` };
    return { ok: true, value: d.value, header: h.value };
}

/** A legacy plain-text message as a document — its paragraphs (blank lines) and line breaks. */
function plainToDoc(text) {
    const paragraphs = String(text || '').replace(/\r\n/g, '\n').split(/\n{2,}/).map(p => p.replace(/[ \t]+$/gm, '').trim()).filter(Boolean);
    const content = paragraphs.map((p) => {
        const c = [];
        p.split('\n').forEach((line, i) => { if (i) c.push({ type: 'hardBreak' }); if (line) c.push({ type: 'text', text: line }); });
        return { type: 'paragraph', content: c };
    });
    return { type: 'doc', content: content.length ? content : [{ type: 'paragraph' }] };
}

/** Every text node, link target and image (for validation). */
function walk(doc) {
    const texts = [], hrefs = [], images = [];
    const inl = (c) => (c || []).forEach((n) => { if (n.type === 'text') { texts.push(n.text); (n.marks || []).forEach(m => m.type === 'link' && hrefs.push(m.attrs.href)); } });
    const blk = (b) => {
        if (b.type === 'image') { images.push(b.attrs); if (b.attrs.href) hrefs.push(b.attrs.href); }
        else if (b.type === 'paragraph' || b.type === 'heading') inl(b.content); else b.content.forEach(li => li.content.forEach(blk));
    };
    doc.content.forEach(blk);
    return { texts, hrefs, images };
}
/** The distinct image ids of a message: its text's images and its custom header image. */
const imageIds = (doc, header) => [...new Set([...walk(doc).images.map(i => i.id), ...(header && header.mode === 'custom' ? [header.image.id] : [])])];
/** The visible words of a document (for "is it empty?" and the length limit). */
const docText = (doc) => walk(doc).texts.join('');

// ------------------------------------------------------------- rendering
// Plain-text fallback for superscript / subscript: Unicode forms when every
// character has one (H₂O, 10⁻⁶, Ca²⁺), otherwise ^(…) / _(…).
const SUP = { 0: '⁰', 1: '¹', 2: '²', 3: '³', 4: '⁴', 5: '⁵', 6: '⁶', 7: '⁷', 8: '⁸', 9: '⁹', '+': '⁺', '-': '⁻', '−': '⁻', '=': '⁼', '(': '⁽', ')': '⁾', n: 'ⁿ', i: 'ⁱ' };
const SUB = { 0: '₀', 1: '₁', 2: '₂', 3: '₃', 4: '₄', 5: '₅', 6: '₆', 7: '₇', 8: '₈', 9: '₉', '+': '₊', '-': '₋', '−': '₋', '=': '₌', '(': '₍', ')': '₎',
    a: 'ₐ', e: 'ₑ', o: 'ₒ', x: 'ₓ', h: 'ₕ', k: 'ₖ', l: 'ₗ', m: 'ₘ', n: 'ₙ', p: 'ₚ', s: 'ₛ', t: 'ₜ' };
function scriptText(text, kind) {
    const map = kind === 'superscript' ? SUP : SUB;
    const chars = [...text];
    if (chars.length && chars.every(c => Object.prototype.hasOwnProperty.call(map, c))) return chars.map(c => map[c]).join('');
    return (kind === 'superscript' ? '^(' : '_(') + text + ')';
}

// https:// runs in unlinked text become links, exactly as in plain-text messages.
const URL_RE = /https:\/\/[A-Za-z0-9.-]+(?::\d{2,5})?(?:\/[A-Za-z0-9\-._~%!$&'()*+,;=:@/?#]*)?/g;
function autolinkHtml(text, linkStyle) {
    let out = '', last = 0;
    text.replace(URL_RE, (m, idx) => {
        const url = m.replace(/[.,;:!?)]+$/, '');
        out += escapeHtml(text.slice(last, idx)) + `<a href="${escapeHtml(url)}" style="${linkStyle}">${escapeHtml(url)}</a>`;
        last = idx + url.length; return m;
    });
    return out + escapeHtml(text.slice(last));
}

/** Neutral defaults; a laboratory passes its own (colours only — never content). */
const DEFAULT_STYLE = Object.freeze({
    p: 'margin:0 0 12px;',
    li: 'margin:0 0 6px;',
    liP: 'margin:6px 0 0;',
    list: 'margin:0 0 12px;padding:0 0 0 26px;',
    nestedList: 'margin:6px 0 0;padding:0 0 0 26px;',
    h2: 'margin:18px 0 8px;font-size:18px;line-height:1.35;font-weight:bold;',
    h3: 'margin:14px 0 6px;font-size:15px;line-height:1.4;font-weight:bold;',
    link: 'color:#1a365d;',
    highlight: 'background-color:#fff1a8;',
    sup: 'font-size:75%;line-height:0;vertical-align:super;',
    sub: 'font-size:75%;line-height:0;vertical-align:sub;',
});
const LIST_TYPES = { bulletList: ['disc', 'circle', 'square'], orderedList: ['decimal', 'lower-alpha', 'lower-roman'] };

/** E-mail-safe image markup: width attribute and CSS width (Outlook), max-width:100% (narrow
 *  screens), height:auto (the image's own proportions), alignment by the image's margins. */
function imageTag(a, s) {
    const h = Math.max(1, Math.round((a.width * s.height) / s.width));
    const margin = a.align === 'center' ? 'margin:0 auto;' : a.align === 'right' ? 'margin:0 0 0 auto;' : 'margin:0;';
    return `<img src="${escapeHtml(s.src)}" width="${a.width}" height="${h}" alt="${escapeHtml(a.alt)}" style="display:block;width:${a.width}px;max-width:100%;height:auto;border:0;outline:none;text-decoration:none;${margin}">`;
}

/**
 * The e-mail body of a document: an HTML fragment and plain-text blocks.
 *  fill(text)  fills personalisation fields in a text node (value already single-line)
 *  href(h)     resolves a link target (null = drop the link, keep its words)
 *  image(id)   { src, width, height } of a stored image (src = cid:… in every e-mail,
 *              preview and History), or null = not available (such a message is never sent)
 */
function renderDoc(doc, fill, href, style, image) {
    const S = Object.assign({}, DEFAULT_STYLE, style || {});
    const img = typeof image === 'function' ? image : () => null;
    const wrapMarks = (h, ms) => {
        for (const t of [...MARK_ORDER].reverse()) {
            if (!ms.some(m => m.type === t)) continue;
            h = t === 'bold' ? `<strong>${h}</strong>` : t === 'italic' ? `<em>${h}</em>` : t === 'underline' ? `<u>${h}</u>`
                : t === 'highlight' ? `<span style="${S.highlight}">${h}</span>` : t === 'superscript' ? `<sup style="${S.sup}">${h}</sup>` : `<sub style="${S.sub}">${h}</sub>`;
        }
        return h;
    };
    const inlineHtml = (c) => (c || []).map((n) => {
        if (n.type === 'hardBreak') return '<br>';
        const ms = n.marks || [];
        const link = ms.find(m => m.type === 'link');
        const target = link ? href(link.attrs.href) : null;
        const words = fill(n.text);
        if (target) return `<a href="${escapeHtml(target)}" style="${S.link}">${wrapMarks(escapeHtml(words), ms)}</a>`;
        return wrapMarks(autolinkHtml(words, S.link), ms);
    }).join('');
    const inlineText = (c) => (c || []).map((n) => {
        if (n.type === 'hardBreak') return '\n';
        const ms = n.marks || [];
        let words = fill(n.text);
        const script = ms.find(m => m.type === 'superscript' || m.type === 'subscript');
        if (script) words = scriptText(words, script.type);
        const link = ms.find(m => m.type === 'link');
        const target = link ? href(link.attrs.href) : null;
        if (!target) return words;
        const shown = target.replace(/^mailto:/i, '');
        return words.trim() === shown || words.trim() === target ? words : `${words} (${shown})`;
    }).join('');

    const blockHtml = (b, depth, inItem) => {
        switch (b.type) {
            case 'image': {
                // One full-width table row: alignment by the cell (Outlook) and the image's margins.
                const a = b.attrs, s = img(a.id);
                if (!s) return `<p style="${S.p}">[${escapeHtml(a.alt || 'image')} — unavailable]</p>`;
                let t = imageTag(a, s);
                const target = a.href ? href(a.href) : null;
                if (target) t = `<a href="${escapeHtml(target)}" style="text-decoration:none;">${t}</a>`;
                return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 14px 0;border-collapse:collapse;"><tr><td align="${a.align}" style="padding:0;">${t}</td></tr></table>`;
            }
            case 'paragraph': {
                const inner = inlineHtml(b.content) || '&nbsp;';
                if (inItem === 'first') return inner;
                return `<p style="${inItem ? S.liP : S.p}">${inner}</p>`;
            }
            case 'heading': return `<h${b.attrs.level} style="${b.attrs.level === 2 ? S.h2 : S.h3}">${inlineHtml(b.content) || '&nbsp;'}</h${b.attrs.level}>`;
            default: {
                const tag = b.type === 'bulletList' ? 'ul' : 'ol';
                const kind = LIST_TYPES[b.type][depth % 3];
                const start = b.type === 'orderedList' && b.attrs.start !== 1 ? ` start="${b.attrs.start}"` : '';
                const items = b.content.map(li => `<li style="${S.li}">${li.content.map((c, i) => blockHtml(c, depth + 1, i === 0 ? 'first' : 'rest')).join('')}</li>`).join('');
                return `<${tag}${start} style="${inItem ? S.nestedList : S.list}list-style-type:${kind};">${items}</${tag}>`;
            }
        }
    };
    const blockText = (b, depth) => {
        switch (b.type) {
            case 'image': {
                const target = b.attrs.href ? href(b.attrs.href) : null;
                return `[Image: ${b.attrs.alt}]` + (target ? ` (${target.replace(/^mailto:/i, '')})` : '');
            }
            case 'paragraph': case 'heading': return inlineText(b.content);
            default: {
                const pad = '   '.repeat(depth);
                return b.content.map((li, i) => {
                    const bullet = b.type === 'bulletList' ? '-' : `${b.attrs.start + i}.`;
                    return li.content.map((c, j) => {
                        const nested = c.type === 'bulletList' || c.type === 'orderedList';
                        const t = nested ? blockText(c, depth + 1) : blockText(c, depth).split('\n').map((l, k) => (k ? `${pad}${' '.repeat(bullet.length + 1)}${l}` : l)).join('\n');
                        return j === 0 ? `${pad}${bullet} ${t}` : nested ? t : `${pad}${' '.repeat(bullet.length + 1)}${t}`;
                    }).join('\n');
                }).join('\n');
            }
        }
    };
    // Leading and trailing empty paragraphs are not part of the letter.
    const empty = (b) => b.type === 'paragraph' && !(b.content || []).length;
    const blocks = [...doc.content];
    while (blocks.length && empty(blocks[0])) blocks.shift();
    while (blocks.length && empty(blocks[blocks.length - 1])) blocks.pop();
    // A decorative image has no words: it adds nothing to the plain-text version.
    return { html: blocks.map(b => blockHtml(b, 0, null)).join(''), text: blocks.filter(b => !(b.type === 'image' && b.attrs.decorative)).map(b => blockText(b, 0)) };
}

module.exports = {
    RICH_FORMAT, RICH_FORMAT_V2, STANDARD_HEADER, LIMITS, MARK_ORDER, DEFAULT_STYLE, escapeHtml, safeHref, isRichBody, looksFormatted, serializeDoc,
    normalizeDoc, normalizeHeader, parseRichBody, plainToDoc, walk, imageIds, hasImages, docText, renderDoc, imageTag, scriptText,
};
