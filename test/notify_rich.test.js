'use strict';
// GLP-NOTIFY 2.1 — formatted messages (server/notify2/rich.js) and their use by
// server/notifyCenter.js. No database, no network.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const rich = require('../server/notify2/rich');
const nc = require('../server/notifyCenter');

const OPTS = { linkFields: ['portal_link', 'zoom_link'] };
const P = (...content) => ({ type: 'paragraph', content });
const T = (text, ...marks) => (marks.length ? { type: 'text', text, marks: marks.map(m => (typeof m === 'string' ? { type: m } : m)) } : { type: 'text', text });
const doc = (...content) => ({ type: 'doc', content });
const body = (d) => rich.serializeDoc(d);
const link = (href) => ({ type: 'link', attrs: { href } });

// ------------------------------------------------------------ structure
test('allowlist: every supported element survives; output is rebuilt (unknown attributes dropped)', () => {
    const d = doc(
        { type: 'heading', attrs: { level: 2, id: 'x', class: 'evil' }, content: [T('Title')] },
        P(T('b', 'bold'), T('i', 'italic'), T('u', 'underline'), T('h', 'highlight'), T('2', 'superscript'), T('2', 'subscript'), { type: 'hardBreak' }, T('L', link('https://example.org'))),
        { type: 'bulletList', content: [{ type: 'listItem', content: [P(T('a')), { type: 'orderedList', attrs: { start: 3 }, content: [{ type: 'listItem', content: [P(T('n'))] }] }] }] });
    const r = rich.normalizeDoc(d, OPTS);
    assert.ok(r.ok, r.error);
    assert.deepStrictEqual(r.value.content[0], { type: 'heading', attrs: { level: 2 }, content: [{ type: 'text', text: 'Title' }] });
    assert.strictEqual(JSON.stringify(r.value).includes('evil'), false);
});

test('allowlist: unknown nodes, marks, images, HTML-ish types and malformed shapes are refused', () => {
    const bad = [
        doc({ type: 'image', attrs: { src: 'https://x.example/a.png' } }),
        doc({ type: 'codeBlock', content: [T('x')] }), doc({ type: 'blockquote', content: [P(T('x'))] }),
        doc({ type: 'heading', attrs: { level: 1 }, content: [T('x')] }), doc({ type: 'heading', attrs: { level: 4 } }),
        doc(P(T('x', 'strike'))), doc(P(T('x', 'textStyle'))), doc(P(T('x', { type: 'bold', attrs: { onclick: 'x' } }, 'code'))),
        doc(P({ type: 'html', text: '<script>alert(1)</script>' })), doc(P({ type: 'text', text: 5 })),
        doc(P(T('x', 'superscript', 'subscript'))),
        { type: 'notdoc', content: [] }, [], 'string', null, doc({ type: 'bulletList', content: [] }),
        doc({ type: 'bulletList', content: [P(T('x'))] }), doc(P({ type: 'text', text: 'x', marks: 'bold' })),
    ];
    for (const d of bad) assert.strictEqual(rich.normalizeDoc(d, OPTS).ok, false, JSON.stringify(d));
});

test('links: https (no credentials), mailto, and exactly the allowed fields; everything else refused', () => {
    const ok = ['https://glp.hernandezlab.com/x?y=1', 'mailto:pi@example.org', '{{portal_link}}', '{{ zoom_link }}'];
    const no = ['http://example.org', 'javascript:alert(1)', 'https://user:pw@example.org', 'https://localhost', 'data:text/html,x', '//example.org',
        'https://example.org/"onmouseover=x', 'mailto:a@b.c?bcc=x@y.z', '{{first_name}}', '{{password}}', 'https://exa mple.org', 'https://' + 'a'.repeat(2050) + '.org', 'vbscript:x'];
    for (const h of ok) assert.ok(rich.normalizeDoc(doc(P(T('x', link(h)))), OPTS).ok, h);
    for (const h of no) assert.strictEqual(rich.normalizeDoc(doc(P(T('x', link(h)))), OPTS).ok, false, h);
    assert.strictEqual(rich.normalizeDoc(doc(P(T('x', link('{{portal_link}}'))))).ok, false, 'fields only when the caller allows them');
});

test('limits: list depth, element count, serialized size; control characters removed', () => {
    let deep = P(T('x'));
    for (let i = 0; i < 6; i++) deep = { type: 'bulletList', content: [{ type: 'listItem', content: [deep] }] };
    assert.strictEqual(rich.normalizeDoc(doc(deep), OPTS).ok, false);
    const many = doc(...Array.from({ length: 5001 }, () => ({ type: 'paragraph' })));
    assert.strictEqual(rich.normalizeDoc(many, OPTS).ok, false);
    assert.strictEqual(rich.parseRichBody(body(doc(P(T('x'.repeat(200001))))), OPTS).ok, false);
    const r = rich.normalizeDoc(doc(P(T('a\u0000b\u0007c\r\nd'))), OPTS);
    assert.deepStrictEqual(r.value.content[0].content, [T('abc'), { type: 'hardBreak' }, T('d')]);
});

test('versioning: only notify-rich-v1 and v2 are accepted; anything that looks formatted but is not is refused', () => {
    const good = body(doc(P(T('x'))));
    assert.ok(rich.isRichBody(good) && rich.looksFormatted(good));
    for (const b of ['{"format":"notify-rich-v9","doc":{"type":"doc","content":[]}}', ' { "format" : "notify-rich-v1", "doc": {} }',
        '{"format":"notify-rich-v1","doc":{"type":"doc","content":[]},"html":"<b>x</b>"}', '{"format":"notify-rich-v1","doc":', '{"format":"notify-rich-v1"']) {
        assert.ok(rich.looksFormatted(b), b);
        assert.strictEqual(rich.parseRichBody(b, OPTS).ok, false, b);
    }
    for (const b of ['Dear all, {"format" is a word}', 'plain', '']) assert.strictEqual(rich.looksFormatted(b), false, b);
});

// ------------------------------------------------------------ rendering
const fill = (t) => nc.fill(t, { first_name: '<Eve>', zoom_link: 'https://zoom.us/j/1', portal_link: 'https://glp.example/di/access.html' });
const href = (h) => (h === '{{portal_link}}' ? 'https://glp.example/di/access.html' : h);

test('rendering: values and text escaped; marks, headings, lists inline-styled; https runs linked as in plain messages', () => {
    const d = rich.normalizeDoc(doc(
        { type: 'heading', attrs: { level: 3 }, content: [T('Result <1>')] },
        P(T('Hi {{first_name}} '), T('bold', 'bold'), T(' x', 'highlight'), T(' see https://example.org/a.'), T(' portal', link('{{portal_link}}'))),
        { type: 'orderedList', attrs: { start: 2 }, content: [{ type: 'listItem', content: [P(T('two')), { type: 'bulletList', content: [{ type: 'listItem', content: [P(T('sub'))] }] }] }] }), OPTS).value;
    const r = rich.renderDoc(d, fill, href);
    assert.ok(r.html.includes('Hi &lt;Eve&gt; ') && !r.html.includes('<Eve>'));
    assert.ok(r.html.includes('<h3 style="') && r.html.includes('Result &lt;1&gt;'));
    assert.ok(r.html.includes('<strong>bold</strong>') && r.html.includes('background-color:#fff1a8'));
    assert.ok(r.html.includes('<a href="https://example.org/a" style="color:#1a365d;">https://example.org/a</a>.'));
    assert.ok(r.html.includes('<a href="https://glp.example/di/access.html"'));
    assert.ok(r.html.includes('<ol start="2"') && r.html.includes('list-style-type:circle'));
    assert.deepStrictEqual(r.text, ['Result <1>', 'Hi <Eve> bold x see https://example.org/a. portal (https://glp.example/di/access.html)', '2. two\n   - sub']);
});

test('scientific formatting: superscript/subscript in HTML; Unicode forms (or ^() / _()) in the plain-text version', () => {
    const d = rich.normalizeDoc(doc(P(T('H'), T('2', 'subscript'), T('O, 10'), T('-6', 'superscript'), T(' M, Ca'), T('2+', 'superscript'), T(', k'), T('cat', 'subscript'), T(', x'), T('n+1', 'superscript'), T(' α-β ± µ Å 🧪'))), OPTS).value;
    const r = rich.renderDoc(d, (t) => t, (h) => h);
    assert.ok(r.html.includes('H<sub style="font-size:75%;line-height:0;vertical-align:sub;">2</sub>O'));
    assert.ok(r.html.includes('10<sup style="font-size:75%;line-height:0;vertical-align:super;">-6</sup>'));
    assert.strictEqual(r.text[0], 'H₂O, 10⁻⁶ M, Ca²⁺, k_(cat), xⁿ⁺¹ α-β ± µ Å 🧪');
});

test('renderFor: a formatted body uses the NAT-Lab shell (banner, footer) unchanged; meeting fields only from the server context', () => {
    const b = body(doc(P(T('Dear {{first_name}}, join '), T('here', link('{{zoom_link}}')), T(' — '), T('portal', 'bold', link('{{portal_link}}')))));
    const r = nc.renderFor({ name: '<img src=x> Ana', affiliation: 'LiU' }, 'Hello {{first_name}}', b, { meetingGroup: { name: 'LiU Weekly Meeting', zoom: 'https://liu-se.zoom.us/j/1' } });
    assert.ok(r.html.startsWith('<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;max-width:640px;margin:0 auto;color:#1f2937;">\n<div style="background:#1a365d;color:#fff;'));
    assert.ok(r.html.includes('>NAT-Lab | GLP</div>') && r.html.includes('Sent by the NAT-Lab PI through the NAT-Lab GLP portal.'));
    assert.ok(r.html.includes('<a href="https://liu-se.zoom.us/j/1"') && r.html.includes('&lt;img'));
    assert.ok(!r.html.includes('<img'));
    assert.strictEqual(r.subject, 'Hello <img');
    assert.ok(r.text.startsWith('Dear <img, join here (https://liu-se.zoom.us/j/1) — portal ('));
    const noGroup = nc.renderFor({ name: 'Ana', affiliation: '' }, 'S', b, {});
    assert.ok(!noGroup.html.includes('zoom.us') && noGroup.text.includes('join here —'), 'no Zoom link without the meeting-group context');
});

test('renderFor refuses (throws on) a body that looks formatted but is invalid: never rendered or sent as raw JSON', () => {
    for (const b of ['{"format":"notify-rich-v9","doc":{}}', '{"format":"notify-rich-v1","doc":{"type":"doc","content":[{"type":"image"}]}}', '{"format":"notify-rich-v1"']) {
        assert.throws(() => nc.renderFor({ name: 'A' }, 'S', b, {}), /formatted message refused/);
    }
});

// ------------------------------------------------------ content problems
const center = nc.createNotifyCenter({ pool: { query: async () => ({ rows: [] }) }, requirePI: (q, s, n) => n(), spacingMs: 0 });
const problems = (s, b, ctx) => center._internals.contentProblems(s, b, ctx || {});

test('content checks for formatted messages: same rules as plain text, per text run', () => {
    assert.deepStrictEqual(problems('S', body(doc(P(T('Hi {{first_name}}', 'bold'))))), []);
    assert.deepStrictEqual(problems('S', body(doc(P(), P()))), ['Message is empty.']);
    assert.deepStrictEqual(problems('S', body(doc(P(T('{{password}}'))))), ['Unknown variable(s): {{password}}']);
    assert.deepStrictEqual(problems('S', body(doc(P(T('{{first_'), T('name}}', 'bold'))))), ['Malformed variable braces.'], 'a field split by formatting is reported');
    assert.ok(problems('S', body(doc(P(T('x', link('{{zoom_link}}')))))).some(p => p.includes('exactly one meeting group')));
    assert.deepStrictEqual(problems('S', body(doc(P(T('x', link('{{zoom_link}}'))))), { meetingGroup: { name: 'G', zoom: 'https://z.example/1' } }), []);
    assert.deepStrictEqual(problems('S', body(doc(P(T('x'.repeat(20001)))))), ['Message is longer than 20000 characters.']);
    assert.deepStrictEqual(problems('', '{"format":"notify-rich-v9"}'), ['Subject is empty.', 'The formatted message cannot be used (unsupported message format (only notify-rich-v1 and notify-rich-v2 are supported)).']);
});

test('stored form: plain bodies are kept exactly; formatted bodies are rebuilt canonically; invalid ones refused', () => {
    const cb = center._internals.canonicalBody;
    assert.deepStrictEqual(cb('  plain\r\n{{first_name}}  '), { body: '  plain\r\n{{first_name}}  ' });
    const messy = JSON.stringify({ format: 'notify-rich-v1', doc: { type: 'doc', content: [{ type: 'paragraph', attrs: { x: 1 }, content: [{ type: 'text', text: 'a', marks: [{ type: 'italic' }, { type: 'bold' }] }] }] } });
    assert.strictEqual(cb(messy).body, '{"format":"notify-rich-v1","doc":{"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"a","marks":[{"type":"bold"},{"type":"italic"}]}]}]}}');
    assert.ok(cb('{"format":"x"}').error);
});

// ------------------------------------------------------------- rollback
test('rollback guard: the previous release (6946067) refuses every formatted body (it reports malformed braces)', (t) => {
    let src;
    try { src = execFileSync('git', ['show', '6946067:server/notifyCenter.js'], { cwd: path.join(__dirname, '..'), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); }
    catch (_) { t.skip('git history not available'); return; }
    const tmp = path.join(__dirname, '..', 'server', `.rollback-check-${process.pid}.js`);
    fs.writeFileSync(tmp, src);
    try {
        const old = require(tmp);
        const samples = [body(doc(P())), body(doc(P(T('Dear {{first_name}}')))), body(doc({ type: 'bulletList', content: [{ type: 'listItem', content: [P(T('{{portal_link}}', 'bold'))] }] }))];
        for (const b of samples) {
            assert.ok(b.endsWith('}}'), 'a serialized document always ends with "}}"');
            assert.strictEqual(old.variablesIn(b).malformed, true, 'old code: malformed braces -> not sendable');
        }
        const oldCenter = old.createNotifyCenter({ pool: { query: async () => ({ rows: [] }) }, requirePI: (q, s, n) => n(), spacingMs: 0 });
        for (const b of samples) assert.ok(oldCenter._internals.contentProblems('S', b, {}).includes('Malformed variable braces.'));
    } finally { fs.unlinkSync(tmp); }
});

// ------------------------------------------------------------- editor bundle
test('vendored editor bundle: bytes match the recorded SHA-256; build inputs pinned to TipTap 3.31.4', () => {
    const root = path.join(__dirname, '..');
    const file = path.join(root, 'public/js/vendor/notify-editor-3.31.4.js');
    const recorded = fs.readFileSync(file + '.sha256', 'utf8').split(/\s+/)[0];
    assert.strictEqual(crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'), recorded);
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'tools/notify-editor-build/package.json'), 'utf8'));
    for (const [k, v] of Object.entries(pkg.devDependencies)) if (k.startsWith('@tiptap/')) assert.strictEqual(v, '3.31.4', k);
    const lock = JSON.parse(fs.readFileSync(path.join(root, 'tools/notify-editor-build/package-lock.json'), 'utf8')).packages;
    for (const [k, v] of Object.entries(lock)) if (k.includes('node_modules/@tiptap/')) assert.strictEqual(v.version, '3.31.4', k);
    const prod = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    assert.ok(!Object.keys(prod.dependencies || {}).some(k => k.startsWith('@tiptap') || k === 'esbuild'), 'no runtime dependency added to the portal');
});

test('isolation: NAT-Lab Notify code carries no TOUCAN-MRSA identifiers, domains or provider workspaces', () => {
    const root = path.join(__dirname, '..');
    for (const f of ['server/notify2/rich.js', 'server/notifyCenter.js', 'server/notify.js', 'public/js/notify-pi.js', 'public/js/notify-editor.js']) {
        const s = fs.readFileSync(path.join(root, f), 'utf8').toLowerCase();
        for (const w of ['toucan-mrsa.com', 'nucworkai', 'portal@toucan', 'toucan-consortium']) assert.ok(!s.includes(w), `${f} mentions ${w}`);
    }
    const generic = fs.readFileSync(path.join(root, 'server/notify2/rich.js'), 'utf8');
    for (const w of ['NAT-Lab', 'hernandezlab', 'glp@', 'RESEND']) assert.ok(!generic.includes(w), 'generic module mentions ' + w);
});

void os;
