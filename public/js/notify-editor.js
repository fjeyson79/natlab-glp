/* GLP Notify 2 — the formatted-message editor (generic: no laboratory branding here).
 *
 * Built on the pinned, vendored TipTap 3.31.4 bundle (public/js/vendor/notify-editor-3.31.4.js,
 * reproducible from tools/notify-editor-build), loaded on demand with Subresource Integrity.
 * The editor hands its owner a versioned DOCUMENT  {"format":"notify-rich-v1","doc":…}  — never
 * HTML. The server rebuilds that document from its allowlist and renders the e-mail itself
 * (server/notify2/rich.js); nothing here is trusted by the server.
 *
 * Formatting: bold, italic, underline, highlight, headings (2, 3), bullet and numbered lists
 * with list indentation (Tab / Shift-Tab), links (https, mailto, permitted fields),
 * superscript and subscript, scientific symbols, Greek and accented letters, emoji, undo/redo.
 * A plain-text message that is opened and NOT changed is handed back exactly as it was, so it
 * keeps its plain-text rendering byte for byte.
 *
 * GLP-NOTIFY 2.2 — inline images (only when the owner passes `images`): Insert image, drag and
 * drop, paste; size, width, alignment, alternative text or decorative, optional link, replace,
 * remove. The image node stores ONLY an image id and its display settings — never an address.
 * Pasted or dropped HTML images from elsewhere match no rule and are dropped; only images
 * uploaded here (or copied within the editor) exist. A document with images is handed over as
 * notify-rich-v2. The server rebuilds and checks everything.
 */
(function () {
    'use strict';
    const BUNDLE = '/js/vendor/notify-editor-3.31.4.js';
    const INTEGRITY = 'sha384-auVT0KzbcOVYA1F3dauWD35M0WmmT6Va6Z8FFa00iRS/z4m1VXz1DDKjHAt1Gcb9';
    const FORMAT = 'notify-rich-v1';
    const FORMAT_V2 = 'notify-rich-v2';
    const MAX_TEXT = 20000;
    const IMG = { minWidth: 80, maxWidth: 552, perMessage: 10, sizes: { small: 200, medium: 360, large: 480, full: 552 } };

    let kitPromise = null;
    function loadKit() {
        if (window.NotifyEditorKit) return Promise.resolve(window.NotifyEditorKit);
        if (!kitPromise) {
            kitPromise = new Promise((resolve, reject) => {
                const s = document.createElement('script');
                s.src = BUNDLE; s.integrity = INTEGRITY; s.crossOrigin = 'anonymous'; s.async = true;
                s.onload = () => (window.NotifyEditorKit ? resolve(window.NotifyEditorKit) : reject(new Error('The editor could not be started.')));
                s.onerror = () => { kitPromise = null; s.remove(); reject(new Error('The editor could not be loaded.')); };
                document.head.appendChild(s);
            });
        }
        return kitPromise;
    }

    const isRich = (body) => typeof body === 'string' && (body.startsWith('{"format":"' + FORMAT + '"') || body.startsWith('{"format":"' + FORMAT_V2 + '"'));
    const looksFormatted = (body) => typeof body === 'string' && /^\s*\{\s*"format"\s*:/.test(body);
    function plainToDoc(text) {
        const paragraphs = String(text || '').replace(/\r\n/g, '\n').split(/\n{2,}/).map(p => p.replace(/[ \t]+$/gm, '').trim()).filter(Boolean);
        const content = paragraphs.map(p => {
            const c = [];
            p.split('\n').forEach((line, i) => { if (i) c.push({ type: 'hardBreak' }); if (line) c.push({ type: 'text', text: line }); });
            return { type: 'paragraph', content: c };
        });
        return { type: 'doc', content: content.length ? content : [{ type: 'paragraph' }] };
    }
    /** The same link rule as the server (server/notify2/rich.js → safeHref); the server decides. */
    function validHref(raw, fields) {
        const h = String(raw || '').trim();
        const f = /^\{\{\s*([a-z_]+)\s*\}\}$/.exec(h);
        if (f) return (fields || []).includes(f[1]) ? '{{' + f[1] + '}}' : null;
        if (!h || h.length > 2048 || /[\s"'<>\\`{}]/.test(h)) return null;
        if (/^mailto:/i.test(h)) return /^[^\s@?&#/:]+@[^\s@?&#/:]+\.[A-Za-z]{2,}$/.test(h.slice(7)) ? 'mailto:' + h.slice(7) : null;
        if (!/^https:\/\//i.test(h)) return null;
        try { const u = new URL(h); return u.protocol === 'https:' && u.hostname.includes('.') && !u.username && !u.password ? h : null; } catch (_) { return null; }
    }

    // Characters for scientific communication (inserted as plain Unicode text).
    const SYMBOLS = {
        'Greek': 'αβγδεζηθικλμνξοπρστυφχψωΓΔΘΛΞΠΣΦΨΩ',
        'Maths': '±×÷·−≈≠≡≤≥≪≫∞√∑∏∫∂∇∆∝∈∉⊂⊆∪∩∀∃¬∧∨⊥∥°′″‰',
        'Science': 'µÅ℃℉Ω⇌⇄→←↔↑↓⇒⇔ⅠⅡⅢⅣ½⅓¼¾⁰¹²³⁺⁻₀₁₂₃',
        'Letters': 'áàâäãåæçéèêëíìîïñóòôöõøœúùûüýÿßÁÀÂÄÃÅÆÇÉÈÊËÍÌÎÏÑÓÒÔÖÕØŒÚÙÛÜÝ',
        'Punctuation': '–—…•‘’“”«»¡¿§¶†‡©®™€£¥',
    };
    const EMOJI = {
        'Laboratory': ['🧪', '🔬', '🧬', '🧫', '⚗️', '🧲', '💊', '💉', '🩺', '🦠', '🧯', '🥼', '🥽', '🧤', '📊', '📈', '📉', '🧮'],
        'Planning': ['📅', '🗓️', '⏰', '⏳', '📌', '📎', '📝', '📚', '📄', '📁', '✉️', '📣', '💻', '🖥️', '📷', '🔔', '🔒', '🔑'],
        'Status': ['✅', '☑️', '✔️', '❌', '⚠️', '❗', '❓', '💡', '🔄', '➡️', '⬆️', '⬇️', '🟢', '🟡', '🔴', '⭐', '🏆', '🎯'],
        'People': ['🙂', '😊', '😀', '😃', '😉', '🤔', '🙏', '👏', '👍', '👋', '🤝', '💪', '🎉', '🎊', '🥳', '☕', '🍰', '🎓'],
        'Seasons': ['🌍', '🌞', '🌧️', '❄️', '🌸', '🍂', '🎄', '🎁', '🕯️', '✨', '🌟', '🔥', '🚀', '🌱', '🌊', '⛰️', '🇸🇪', '🇪🇸'],
    };

    const el = (tag, attrs, html) => { const e = document.createElement(tag); for (const k in attrs || {}) e.setAttribute(k, attrs[k]); if (html !== undefined) e.innerHTML = html; return e; };
    const isMac = () => /Mac|iPhone|iPad/.test(navigator.platform || '');

    /**
     * create(host, { body, linkFields, onChange }) → Promise<instance>
     * instance: getBody(), setBody(body), insertText(text), textLength(), focus(), setDisabled(b), destroy()
     */
    async function create(host, opts) {
        const o = opts || {};
        if (looksFormatted(o.body) && !isRich(o.body)) throw new Error('This message uses an unsupported format and cannot be edited.');
        const K = await loadKit();
        const fields = o.linkFields || [];
        const mod = isMac() ? '⌘' : 'Ctrl+';
        host.innerHTML = '';
        const wrap = el('div', { class: 'ne', 'data-notify-editor': '' });
        const bar = el('div', { class: 'ne-toolbar', role: 'toolbar', 'aria-label': 'Formatting' });
        const panel = el('div', { class: 'ne-panel', hidden: '' });
        const imgPanel = el('div', { class: 'ne-imgpanel', hidden: '', role: 'group', 'aria-label': 'Selected image', 'data-image-panel': '' });
        const imgNote = el('p', { class: 'ne-imgnote', hidden: '', 'data-image-note': '' });
        const surface = el('div', { class: 'ne-surface' });
        const foot = el('div', { class: 'ne-foot' });
        const fileIn = el('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp', multiple: '', class: 'ne-sr', tabindex: '-1', 'aria-hidden': 'true', 'data-image-input': '' });
        const replaceIn = el('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp', class: 'ne-sr', tabindex: '-1', 'aria-hidden': 'true', 'data-image-replace-input': '' });
        wrap.append(bar, panel, imgNote, imgPanel, surface, foot, fileIn, replaceIn); host.appendChild(wrap);

        const im = o.images && typeof o.images.upload === 'function' ? o.images : null;
        const TOOLS = [
            ['bold', 'B', 'Bold (' + mod + 'B)', 'b'], ['italic', 'I', 'Italic (' + mod + 'I)', 'i'], ['underline', 'U', 'Underline (' + mod + 'U)', 'u'], ['highlight', 'ab', 'Highlight', 'hl'], '|',
            ['paragraph', '¶', 'Normal text'], ['h2', 'H2', 'Heading'], ['h3', 'H3', 'Subheading'], '|',
            ['bullet', '•≡', 'Bullet list'], ['ordered', '1≡', 'Numbered list'], ['outdent', '⇤', 'Decrease list indent (Shift+Tab)'], ['indent', '⇥', 'Increase list indent (Tab)'], '|',
            ['superscript', 'x²', 'Superscript (' + mod + '.)'], ['subscript', 'x₂', 'Subscript (' + mod + ',)'], ['symbols', 'Ω', 'Symbols, Greek and accented letters'], ['emoji', '🙂', 'Emoji'], '|',
            ['link', '🔗', 'Link (' + mod + 'K)'], ['unlink', '⛓︎', 'Remove link'], '|',
            ...(im ? [['image', '🖼', 'Insert image (or drag and drop, or paste)'], '|'] : []),
            ['undo', '↶', 'Undo (' + mod + 'Z)'], ['redo', '↷', 'Redo (' + mod + (isMac() ? '⇧Z' : 'Y') + ')'],
        ];
        const btn = {};
        for (const t of TOOLS) {
            if (t === '|') { bar.appendChild(el('span', { class: 'ne-sep', 'aria-hidden': 'true' })); continue; }
            const b = el('button', { type: 'button', class: 'ne-tool' + (t[3] ? ' ne-' + t[3] : ''), 'data-tool': t[0], title: t[2], 'aria-label': t[2].replace(/ \(.*\)$/, '') }, '');
            b.textContent = t[1];
            b.addEventListener('mousedown', (e) => e.preventDefault()); // keep the selection
            b.addEventListener('click', () => run(t[0]));
            bar.appendChild(b); btn[t[0]] = b;
        }

        // The image as a block node: one image per line, text before and after it.
        const NotifyImage = im ? K.Image.extend({
            name: 'image', inline: false, group: 'block', draggable: true, selectable: true,
            addAttributes() {
                return {
                    id: { default: null, parseHTML: (e) => e.getAttribute('data-notify-image-id'), renderHTML: () => ({}) },
                    alt: { default: '', parseHTML: (e) => e.getAttribute('data-alt') || '', renderHTML: () => ({}) },
                    decorative: { default: false, parseHTML: (e) => e.getAttribute('data-decorative') === 'true', renderHTML: () => ({}) },
                    width: { default: IMG.sizes.medium, parseHTML: (e) => Number(e.getAttribute('data-width')) || IMG.sizes.medium, renderHTML: () => ({}) },
                    align: { default: 'center', parseHTML: (e) => (['left', 'center', 'right'].includes(e.getAttribute('data-align')) ? e.getAttribute('data-align') : 'center'), renderHTML: () => ({}) },
                    href: { default: null, parseHTML: (e) => e.getAttribute('data-href') || null, renderHTML: () => ({}) },
                };
            },
            // Only images of this editor (copied within it) are recognised; any other <img> is dropped.
            parseHTML() { return [{ tag: 'img[data-notify-image-id]' }]; },
            addInputRules() { return []; },
            addPasteRules() { return []; },
            renderHTML({ node, HTMLAttributes }) {
                const a = node.attrs;
                const margin = a.align === 'center' ? '0 auto' : a.align === 'right' ? '0 0 0 auto' : '0';
                return ['img', K.mergeAttributes(HTMLAttributes, Object.assign({
                    src: im.src(a.id), alt: a.alt, draggable: 'true',
                    'data-notify-image-id': a.id, 'data-alt': a.alt, 'data-decorative': String(!!a.decorative), 'data-width': String(a.width), 'data-align': a.align,
                    style: 'display:block;width:' + a.width + 'px;max-width:100%;height:auto;margin:' + margin + ';',
                }, a.href ? { 'data-href': a.href } : {}))];
            },
        }) : null;

        let baseline = null;
        let originalPlain = isRich(o.body) ? null : String(o.body || '');
        const initial = (body) => (isRich(body) ? JSON.parse(body).doc : plainToDoc(body));
        const editor = new K.Editor({
            element: surface,
            extensions: [
                K.StarterKit.configure({
                    blockquote: false, code: false, codeBlock: false, horizontalRule: false, strike: false,
                    heading: { levels: [2, 3] },
                    link: { openOnClick: false, autolink: false, linkOnPaste: true, // autolink off: TipTap makes links inclusive when it is on, so text typed after a link would join it; plain https text is still linked when the e-mail is rendered
                         protocols: ['mailto'], isAllowedUri: (url) => validHref(url, fields) !== null,
                        HTMLAttributes: { rel: 'noopener noreferrer nofollow', target: null } },
                }),
                K.Highlight.configure({ multicolor: false }),
                K.Subscript, K.Superscript,
                ...(NotifyImage ? [NotifyImage] : []),
                K.Extension.create({ name: 'ntShortcuts', addKeyboardShortcuts: () => ({ 'Mod-k': () => { openLink(); return true; } }) }),
            ],
            content: initial(o.body),
            editorProps: {
                attributes: { class: 'ne-prose', role: 'textbox', 'aria-multiline': 'true', 'aria-label': 'Message text', spellcheck: 'true' },
                // Image files dropped or pasted are optimised, uploaded and inserted (at the drop point / cursor).
                handleDrop: (view, event, _slice, moved) => {
                    if (!im || moved) return false;
                    const files = [...((event.dataTransfer && event.dataTransfer.files) || [])].filter(f => /^image\//.test(f.type));
                    if (!files.length) return false;
                    event.preventDefault();
                    const at = view.posAtCoords({ left: event.clientX, top: event.clientY });
                    insertFiles(files, at ? at.pos : undefined);
                    return true;
                },
                handlePaste: (_view, event) => {
                    if (!im) return false;
                    const files = [...((event.clipboardData && event.clipboardData.files) || [])].filter(f => /^image\//.test(f.type));
                    if (!files.length) return false;
                    event.preventDefault();
                    insertFiles(files);
                    return true;
                },
            },
            onUpdate: () => { refresh(); if (o.onChange) o.onChange(getBody()); },
            onSelectionUpdate: () => refresh(),
        });
        baseline = JSON.stringify(editor.getJSON());

        function imageCount() { let n = 0; editor.state.doc.descendants((node) => { if (node.type.name === 'image') n++; }); return n; }
        function getBody() {
            const j = editor.getJSON();
            if (originalPlain !== null && JSON.stringify(j) === baseline) return originalPlain;
            return JSON.stringify({ format: imageCount() ? FORMAT_V2 : FORMAT, doc: j });
        }
        function textLength() { return editor.state.doc.textBetween(0, editor.state.doc.content.size, '', '').length; }
        function refresh() {
            const a = (n, attrs) => editor.isActive(n, attrs);
            const set = (k, on) => { if (btn[k]) { btn[k].setAttribute('aria-pressed', on ? 'true' : 'false'); btn[k].classList.toggle('on', !!on); } };
            set('bold', a('bold')); set('italic', a('italic')); set('underline', a('underline')); set('highlight', a('highlight'));
            set('paragraph', a('paragraph') && !a('listItem')); set('h2', a('heading', { level: 2 })); set('h3', a('heading', { level: 3 }));
            set('bullet', a('bulletList')); set('ordered', a('orderedList')); set('superscript', a('superscript')); set('subscript', a('subscript')); set('link', a('link'));
            const can = editor.can();
            btn.outdent.disabled = !can.liftListItem('listItem'); btn.indent.disabled = !can.sinkListItem('listItem');
            btn.undo.disabled = !can.undo(); btn.redo.disabled = !can.redo(); btn.unlink.disabled = !a('link');
            const n = textLength();
            foot.textContent = n.toLocaleString('en-GB') + ' / ' + MAX_TEXT.toLocaleString('en-GB') + ' characters' + (im ? ' · ' + imageCount() + ' / ' + (IMG.perMessage - reserved()) + ' images' : '');
            foot.classList.toggle('over', n > MAX_TEXT);
            renderImagePanel();
        }
        const c = () => editor.chain().focus();
        function run(tool) {
            switch (tool) {
                case 'bold': return c().toggleBold().run();
                case 'italic': return c().toggleItalic().run();
                case 'underline': return c().toggleUnderline().run();
                case 'highlight': return c().toggleHighlight().run();
                case 'paragraph': return c().setParagraph().run();
                case 'h2': return c().toggleHeading({ level: 2 }).run();
                case 'h3': return c().toggleHeading({ level: 3 }).run();
                case 'bullet': return c().toggleBulletList().run();
                case 'ordered': return c().toggleOrderedList().run();
                case 'outdent': return c().liftListItem('listItem').run();
                case 'indent': return c().sinkListItem('listItem').run();
                case 'superscript': return c().toggleSuperscript().run();
                case 'subscript': return c().toggleSubscript().run();
                case 'undo': return c().undo().run();
                case 'redo': return c().redo().run();
                case 'unlink': return c().extendMarkRange('link').unsetLink().run();
                case 'link': return openLink();
                case 'symbols': return openPicker('symbols');
                case 'emoji': return openPicker('emoji');
                case 'image': return im && fileIn.click();
            }
        }

        // ---- images (2.2)
        let busy = false;
        const reserved = () => (im && typeof im.reserved === 'function' ? Number(im.reserved()) || 0 : 0); // e.g. the header image
        function note(tone, text) { imgNote.hidden = !text; imgNote.textContent = text || ''; imgNote.className = 'ne-imgnote ' + (tone || ''); imgNote.setAttribute('data-image-note', tone || ''); }
        function setBusy(b) { busy = b; if (btn.image) btn.image.disabled = b; if (b) note('busy', 'Preparing and uploading the image…'); }
        async function insertFiles(files, at) {
            if (!im || busy) return;
            const list = files.filter(f => /^image\//.test(f.type));
            if (!list.length) return;
            if (imageCount() + list.length > IMG.perMessage - reserved()) return note('error', 'A message can contain at most ' + IMG.perMessage + ' images' + (reserved() ? ' (the header image included)' : '') + '.');
            setBusy(true);
            let pos = at, lastError = null, done = 0;
            for (const f of list) {
                const u = await im.upload(f);
                if (!u.ok) { lastError = u.error; continue; }
                // Default: medium (360 px), centred — narrower only if the image itself is narrower.
                const node = { type: 'image', attrs: { id: u.id, alt: '', decorative: false, width: Math.max(IMG.minWidth, Math.min(IMG.sizes.medium, u.width)), align: 'center', href: null } };
                // a selected image is never replaced by an insertion: the new one goes after it
                const sel = editor.state.selection;
                if (pos === undefined && sel.node && sel.node.type.name === 'image') pos = sel.to;
                if (pos !== undefined) { editor.chain().focus().insertContentAt(pos, node).run(); pos = undefined; } else editor.chain().focus().insertContent(node).run();
                done++;
            }
            setBusy(false);
            if (lastError) note('error', lastError);
            else note('ok', (done === 1 ? 'Image inserted.' : done + ' images inserted.') + ' Describe ' + (done === 1 ? 'it' : 'each') + ' (alternative text) or mark ' + (done === 1 ? 'it' : 'them') + ' as decorative.');
        }
        async function replaceImage(file) {
            if (!im || busy || !editor.isActive('image')) return;
            setBusy(true);
            const u = await im.upload(file);
            setBusy(false);
            if (!u.ok) return note('error', u.error);
            editor.chain().focus().updateAttributes('image', { id: u.id }).run();
            note('ok', 'Image replaced (size, alignment, text and link kept).');
        }
        fileIn.addEventListener('change', () => { const f = [...(fileIn.files || [])]; fileIn.value = ''; if (f.length) insertFiles(f); });
        replaceIn.addEventListener('change', () => { const g = replaceIn.files && replaceIn.files[0]; replaceIn.value = ''; if (g) replaceImage(g); });
        const setImg = (attrs) => editor.chain().updateAttributes('image', attrs).run();
        let panelFor = null;
        function renderImagePanel() {
            const a = im && editor.isActive('image') ? editor.getAttributes('image') : null;
            if (!a) { imgPanel.hidden = true; imgPanel.innerHTML = ''; panelFor = null; return; }
            const key = JSON.stringify(a);
            if (panelFor === key) return; // keep focus while typing
            const active = document.activeElement;
            if (panelFor && active && imgPanel.contains(active) && active.tagName === 'INPUT' && active.type === 'text') { panelFor = key; return; }
            panelFor = key; imgPanel.hidden = false;
            const sizes = Object.entries(IMG.sizes).map(([k, w]) => `<button type="button" data-image-size="${k}" aria-pressed="${a.width === w}" class="${a.width === w ? 'on' : ''}">${k === 'full' ? 'Full width' : k[0].toUpperCase() + k.slice(1)}</button>`).join('');
            const aligns = ['left', 'center', 'right'].map(x => `<button type="button" data-image-align="${x}" aria-pressed="${a.align === x}" class="${a.align === x ? 'on' : ''}">${x}</button>`).join('');
            imgPanel.innerHTML = `<div class="ne-ip-row"><span class="ne-ip-l">Size</span>${sizes}<label class="ne-ip-w">Width <input type="number" min="${IMG.minWidth}" max="${IMG.maxWidth}" step="1" data-image-width> px</label><span class="ne-ip-hint">proportions always kept</span></div>
                <div class="ne-ip-row"><span class="ne-ip-l">Align</span>${aligns}</div>
                <div class="ne-ip-row"><label class="ne-ip-l" for="neImgAlt">Alt text</label><input id="neImgAlt" type="text" maxlength="300" data-image-alt placeholder="${a.decorative ? 'Decorative — no description' : 'Describe the image for screen readers'}" ${a.decorative ? 'disabled' : ''}>
                  <label class="ne-ip-chk"><input type="checkbox" data-image-decorative ${a.decorative ? 'checked' : ''}> Decorative</label></div>
                <div class="ne-ip-row"><label class="ne-ip-l" for="neImgHref">Link</label><input id="neImgHref" type="text" data-image-href placeholder="optional: https://… · mailto:…${fields.length ? ' · ' + fields.map(f => '{{' + f + '}}').join(' · ') : ''}">
                  <button type="button" data-image-replace>Replace…</button><button type="button" class="ne-ip-rm" data-image-remove>Remove</button></div>`;
            const q = (sel) => imgPanel.querySelector(sel);
            q('[data-image-width]').value = a.width; q('[data-image-alt]').value = a.alt || ''; q('[data-image-href]').value = a.href || '';
            imgPanel.querySelectorAll('button').forEach(b => b.addEventListener('mousedown', (e) => e.preventDefault()));
            imgPanel.querySelectorAll('[data-image-size]').forEach(b => b.addEventListener('click', () => setImg({ width: IMG.sizes[b.dataset.imageSize] })));
            imgPanel.querySelectorAll('[data-image-align]').forEach(b => b.addEventListener('click', () => setImg({ align: b.dataset.imageAlign })));
            const w = q('[data-image-width]');
            const applyW = () => { const v = Math.round(Number(w.value)); setImg({ width: Math.min(IMG.maxWidth, Math.max(IMG.minWidth, Number.isFinite(v) && v ? v : IMG.sizes.medium)) }); };
            w.addEventListener('change', applyW); w.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); applyW(); } });
            q('[data-image-alt]').addEventListener('input', (e) => setImg({ alt: e.target.value }));
            q('[data-image-decorative]').addEventListener('change', (e) => setImg(e.target.checked ? { decorative: true, alt: '' } : { decorative: false }));
            const hrefIn = q('[data-image-href]');
            const applyHref = () => {
                const v = hrefIn.value.trim();
                if (!v) { setImg({ href: null }); return; }
                const h = validHref(v, fields);
                if (h) { setImg({ href: h }); note('', ''); } else note('error', 'An image link must be a full https:// address, mailto:…' + (fields.length ? ' or ' + fields.map(f => '{{' + f + '}}').join(' / ') : '') + '.');
            };
            hrefIn.addEventListener('change', applyHref); hrefIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); applyHref(); } });
            q('[data-image-replace]').addEventListener('click', () => replaceIn.click());
            q('[data-image-remove]').addEventListener('click', () => { editor.chain().focus().deleteSelection().run(); note('ok', 'Image removed from the message (the stored image is kept).'); });
        }
        function insertText(text) { if (text) c().insertContent({ type: 'text', text: String(text) }).run(); }

        // ---- panels (one at a time): link, symbols, emoji
        let openPanel = null;
        function closePanel() { panel.hidden = true; panel.innerHTML = ''; openPanel = null; btn.symbols.classList.remove('open'); btn.emoji.classList.remove('open'); }
        function openLink() {
            if (openPanel === 'link') { closePanel(); return; }
            closePanel(); openPanel = 'link'; panel.hidden = false;
            const current = editor.getAttributes('link').href || '';
            panel.innerHTML = `<div class="ne-linkbar"><label class="ne-sr" for="neLink">Link address</label>
                <input id="neLink" class="ne-linkinput" placeholder="https://… · mailto:…${fields.length ? ' · ' + fields.map(f => '{{' + f + '}}').join(' · ') : ''}">
                <button type="button" class="ne-apply">Apply</button><button type="button" class="ne-cancel">Cancel</button><p class="ne-err" role="alert"></p></div>`;
            const input = panel.querySelector('input'); input.value = current;
            const apply = () => {
                const href = validHref(input.value, fields);
                if (!href) { panel.querySelector('.ne-err').textContent = 'Use a full https:// address or mailto:name@example.org' + (fields.length ? ', or ' + fields.map(f => '{{' + f + '}}').join(' / ') : '') + '.'; return; }
                if (editor.state.selection.empty && !editor.isActive('link')) c().insertContent({ type: 'text', text: href.replace(/^mailto:/, ''), marks: [{ type: 'link', attrs: { href } }] }).run();
                else c().extendMarkRange('link').setLink({ href }).run();
                closePanel();
            };
            panel.querySelector('.ne-apply').addEventListener('click', apply);
            panel.querySelector('.ne-cancel').addEventListener('click', () => { closePanel(); editor.commands.focus(); });
            input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); apply(); } if (e.key === 'Escape') { e.preventDefault(); closePanel(); editor.commands.focus(); } });
            requestAnimationFrame(() => input.focus());
        }
        function openPicker(kind) {
            if (openPanel === kind) { closePanel(); return; }
            closePanel(); openPanel = kind; panel.hidden = false; btn[kind].classList.add('open');
            const groups = kind === 'symbols' ? Object.entries(SYMBOLS).map(([g, s]) => [g, [...s]]) : Object.entries(EMOJI);
            panel.innerHTML = `<div class="ne-picker ne-${kind}" role="group" aria-label="${kind === 'symbols' ? 'Symbols' : 'Emoji'}">` + groups.map(([g, list]) =>
                `<div class="ne-group"><span class="ne-gname">${g}</span>${list.map(ch => `<button type="button" class="ne-ch" data-ch="${ch}" title="${ch}">${ch}</button>`).join('')}</div>`).join('') +
                `<button type="button" class="ne-close" aria-label="Close">×</button></div>`;
            panel.querySelectorAll('.ne-ch').forEach(b => { b.addEventListener('mousedown', (e) => e.preventDefault()); b.addEventListener('click', () => insertText(b.dataset.ch)); });
            panel.querySelector('.ne-close').addEventListener('click', () => { closePanel(); editor.commands.focus(); });
        }

        refresh();
        return {
            getBody, insertText, textLength, imageCount, insertFiles,
            focus: () => editor.commands.focus(),
            setBody(body) {
                if (looksFormatted(body) && !isRich(body)) throw new Error('This message uses an unsupported format and cannot be edited.');
                originalPlain = isRich(body) ? null : String(body || '');
                editor.commands.setContent(initial(body), { emitUpdate: false });
                baseline = JSON.stringify(editor.getJSON());
                refresh();
            },
            setDisabled(d) { editor.setEditable(!d, false); wrap.classList.toggle('disabled', !!d); bar.querySelectorAll('button').forEach(b => { b.disabled = !!d; }); if (!d) refresh(); },
            destroy() { editor.destroy(); host.innerHTML = ''; },
        };
    }

    window.NotifyEditor = { create, loadKit, isRich, looksFormatted, plainToDoc, validHref, FORMAT, FORMAT_V2, IMG };
})();
