/* NAT-Lab Notify (N2) — PI-only communication centre.
 * Compose · Templates · History · Automation. All data comes from /api/notify
 * (PI only on the server). Recipients are resolved by the server; this page
 * never supplies e-mail addresses. */
(function () {
    'use strict';
    const API = '/api/notify';
    const esc = (v) => String(v === undefined || v === null ? '' : v).replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
    const fmt = (d) => d ? new Date(d).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : '';
    async function api(path, method, body) {
        const r = await fetch(API + path, { method: method || 'GET', credentials: 'same-origin',
            headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
        let j = null; try { j = await r.json(); } catch (_) { j = null; }
        if (!r.ok) { const e = new Error((j && j.error) || ('Request failed (' + r.status + ')')); e.code = j && j.code; e.status = r.status; throw e; }
        return j;
    }
    const S = { root: null, view: 'compose', status: null, aud: null, tpl: null, compose: { groups: [], affiliation: '', individuals: [], subject: '', body: '', header: { mode: 'standard' }, header_dims: null, template_id: '', template_name: '', category: 'general', draft_id: null, revision: null, saved_at: null, dirty: false }, poll: null, editor: null, tEditor: null };
    // GLP-NOTIFY 2.2: inline images (public/js/notify-images.js); without it, images are not offered.
    const IMGS = window.NotifyImages || null;
    // An e-mail in a sandboxed frame, with its inline images (cid: → in-memory data: URI).
    function showEmail(iframe, html, onMissing) {
        if (!IMGS) { iframe.srcdoc = html; return; }
        IMGS.showEmail(iframe, html, { imageBase: API + '/images/' }).then(n => { if (n && onMissing) onMissing(n); });
    }
    // Formatted-message helpers even when the editor script is missing (never show raw JSON).
    const NotifyEditorSafe = window.NotifyEditor || { looksFormatted: (b) => typeof b === 'string' && /^\s*\{\s*"format"\s*:/.test(b), isRich: () => false };

    const STATUS_LABEL = { ACCEPTED: 'Accepted by Resend', DELIVERED: 'Delivered (confirmed)', FAILED: 'Failed', UNCERTAIN: 'Uncertain', SKIPPED: 'Skipped', QUEUED: 'Queued', SENDING: 'Sending', BOUNCED: 'Bounced' };
    const pill = (st) => `<span class="nt-pill nt-${esc(String(st).toLowerCase())}">${esc(STATUS_LABEL[st] || st)}</span>`;

    function msg(text, kind) {
        const el = S.root.querySelector('#ntMsg');
        if (!el) return;
        el.className = 'message show ' + (kind || 'info'); el.textContent = text;
        if (kind !== 'error') setTimeout(() => { if (el.textContent === text) el.className = 'message'; }, 6000);
    }

    // ------------------------------------------------------------- shell
    async function mount(root) {
        if (!root) return;
        if (!S.root) {
            S.root = root;
            root.innerHTML = `<div class="nt">
              <div id="ntStatus" class="nt-status"></div>
              <div class="nt-subnav">
                <button data-v="compose" class="active">Compose</button><button data-v="templates">Templates</button>
                <button data-v="history">History</button><button data-v="automation">Automation</button>
              </div>
              <div id="ntMsg" class="message"></div>
              <div id="ntView"></div></div>`;
            root.querySelectorAll('.nt-subnav button').forEach(b => b.addEventListener('click', () => show(b.dataset.v)));
        }
        await refreshStatus();
        await show(S.view);
    }
    async function refreshStatus() {
        try { S.status = await api('/status'); } catch (e) { S.root.querySelector('#ntStatus').innerHTML = `<div class="message error show">${esc(e.message)}</div>`; return; }
        const e = S.status.email, st = S.status.settings;
        const item = (ok, label, detail) => `<div class="nt-st ${ok ? 'on' : 'off'}"><b>${esc(label)}</b><span>${esc(detail)}</span></div>`;
        S.root.querySelector('#ntStatus').innerHTML =
            item(e.configured, 'E-mail service', e.configured ? 'Configured' : 'Not configured' + (e.missing.length ? ' — missing: ' + e.missing.join(', ') : '')) +
            item(e.sending_switch, 'Global sending switch', e.sending_switch ? 'ON (NOTIFY_SENDING_ENABLED)' : 'OFF — nothing can be sent') +
            item(st.manual_enabled, 'Manual sending', st.manual_enabled ? 'Enabled' : 'Disabled') +
            item(!st.paused, 'Emergency pause', st.paused ? 'PAUSED — all sending stopped' + (S.status.pending && S.status.pending.recipients ? ` · ${S.status.pending.recipients} pending e-mail(s) in ${S.status.pending.messages} message(s) — see History` : ' · nothing pending') : 'Not paused') +
            `<div class="nt-st meta"><b>Sender</b><span>${esc(e.from || '—')}</span></div>` +
            `<div class="nt-st meta"><b>Reply-To</b><span>${esc(e.reply_to || '—')}</span></div>` +
            `<div class="nt-st meta"><b>Test recipient</b><span>${esc(e.test_recipient || '—')}</span></div>`;
    }
    async function show(v) {
        if (S.view === 'compose' && S.editor) S.compose.body = S.editor.getBody(); // keep unsaved work across tabs
        dropEditors();
        S.view = v;
        if (S.poll) { clearInterval(S.poll); S.poll = null; }
        S.root.querySelectorAll('.nt-subnav button').forEach(b => b.classList.toggle('active', b.dataset.v === v));
        const view = S.root.querySelector('#ntView');
        view.innerHTML = '<div class="nt-loading">Loading…</div>';
        try {
            if (v === 'compose') await renderCompose(view);
            else if (v === 'templates') await renderTemplates(view);
            else if (v === 'history') await renderHistory(view);
            else await renderAutomation(view);
        } catch (e) { view.innerHTML = `<div class="message error show">${esc(e.message)}</div>`; }
    }

    // ------------------------------------------------------------ compose
    // GLP-NOTIFY 2.1: formatted editor (public/js/notify-editor.js, loaded on demand; plain-text
    // textarea as fallback), saved drafts and a per-recipient preview. Recipient selection,
    // eligibility, confirmation and sending are unchanged.
    const LINK_FIELDS = ['portal_link', 'zoom_link'];
    const emptyCompose = () => ({ groups: [], affiliation: '', individuals: [], subject: '', body: '', header: { mode: 'standard' }, header_dims: null, template_id: '', template_name: '', category: 'general', draft_id: null, revision: null, saved_at: null, dirty: false });
    const IMG_SIZES = { small: 200, medium: 360, large: 480, full: 552 };
    function dropEditors() {
        if (S.editor) { try { S.editor.destroy(); } catch (_) {} S.editor = null; }
        if (S.tEditor) { try { S.tEditor.destroy(); } catch (_) {} S.tEditor = null; }
    }
    // Upgrade a textarea to the formatted editor. A formatted body without the editor is never
    // shown as raw JSON: it is reported and the actions that would use it are disabled.
    function attachEditor(host, ta, note, body, onChange, onReady, onUnavailable, images) {
        if (!window.NotifyEditor) { if (onUnavailable) onUnavailable(new Error('The formatting editor is not available.')); return; }
        ta.hidden = true; host.innerHTML = '<div class="nt-loading">Loading the editor…</div>';
        NotifyEditor.create(host, { body, linkFields: LINK_FIELDS, onChange, images }).then(ed => {
            if (!document.body.contains(host)) { ed.destroy(); return; }
            onReady(ed);
        }).catch(err => {
            host.innerHTML = '';
            if (NotifyEditor.looksFormatted(body)) { note.className = 'message error show'; note.textContent = err.message + ' This formatted message cannot be edited or sent without the formatting editor.'; if (onUnavailable) onUnavailable(err, true); }
            else { ta.hidden = false; note.className = 'nt-hint'; note.textContent = err.message + ' Plain-text editing is used instead.'; if (onUnavailable) onUnavailable(err, false); }
        });
    }
    async function renderCompose(view) {
        dropEditors();
        let drafts;
        [S.aud, S.tpl, drafts] = await Promise.all([api('/audiences'), api('/templates'), api('/drafts').catch(() => ({ drafts: [] }))]);
        const c = S.compose, cnt = S.aud.counts;
        const box = (key, label) => `<label class="nt-check"><input type="checkbox" data-g="${key}" ${c.groups.includes(key) ? 'checked' : ''}> ${esc(label)} <span class="nt-count">${cnt[key] !== undefined ? cnt[key] : 0}</span></label>`;
        const gname = (code) => { const g = S.aud.groups.find(x => x.code === code); return g ? g.name : code; };
        const tpls = S.tpl.system.map(t => `<option value="${esc(t.id)}">${esc(t.name)} (built-in)</option>`).join('') +
            S.tpl.templates.filter(t => !t.archived_at).map(t => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('');
        const draftOpts = drafts.drafts.map(d => `<option value="${esc(d.id)}" ${d.id === c.draft_id ? 'selected' : ''}>${esc(d.subject || '(no subject)')} — ${fmt(d.updated_at)}${d.formatted ? ' · formatted' : ''}</option>`).join('');
        view.innerHTML = `<div class="nt-compose">
          <div class="panel"><div class="panel-header"><h2>Recipients</h2></div><div class="panel-content">
            <div class="nt-aud">
              ${box('all', 'All eligible NAT-Lab members')}${box('researchers', 'Researchers')}${box('supervisors', 'Supervisors')}
              ${box('gm:LIU', gname('LIU') + ' (Group Meetings)')}${box('gm:UNAV', gname('UNAV') + ' (Group Meetings)')}${box('gm:JOINT', gname('JOINT') + ' (Group Meetings)')}
            </div>
            <div class="form-group"><label>Institution filter (applies to the groups above)</label>
              <select id="ntAff"><option value="">Any institution</option>${['LiU', 'UNAV', 'EXTERNAL'].map(a => `<option ${c.affiliation === a ? 'selected' : ''}>${a}</option>`).join('')}</select></div>
            <div class="form-group"><label>Individual recipients</label>
              <input id="ntFind" placeholder="Search name…">
              <div class="nt-people" id="ntPeople">${S.aud.people.map(p => `<label class="nt-person" data-name="${esc(p.name.toLowerCase())}"><input type="checkbox" data-id="${esc(p.id)}" ${c.individuals.includes(p.id) ? 'checked' : ''}>
                ${esc(p.name)} <small>${esc(p.role)} · ${esc(p.affiliation || '')}${p.groups.length ? ' · ' + esc(p.groups.join('/')) : ''}${p.pi_alternate ? ' · not in group audiences' : ''}</small></label>`).join('')}</div></div>
            <p class="nt-hint">Eligible: active accounts with an active NAT-Lab membership (researchers and supervisors). Inactive, company, investor and AI accounts are never included. Each person receives an individual e-mail; addresses are never shared.</p>
          </div></div>
          <div class="panel"><div class="panel-header"><h2>Message</h2></div><div class="panel-content">
            <div class="nt-draftbar">
              <span id="ntDraftState" class="nt-draftstate"></span>
              <select id="ntDrafts" aria-label="Open a saved draft"><option value="">Saved drafts (${drafts.drafts.length})…</option>${draftOpts}</select>
              <button class="btn btn-sm btn-secondary" id="ntNew" type="button">New message</button>
              <button class="btn btn-sm btn-secondary" id="ntSave" type="button">Save draft</button>
            </div>
            <div class="form-group"><label>Template</label><select id="ntTpl"><option value="">— none —</option>${tpls}</select></div>
            <div class="form-group"><label>Subject</label><input id="ntSubject" maxlength="200" value="${esc(c.subject)}"></div>
            <div class="form-group nt-header" id="ntHeaderBox" hidden></div>
            <div class="form-group"><label>Message</label><div id="ntEditorHost" class="nt-editor-host"></div><textarea id="ntBody" rows="12">${NotifyEditorSafe.looksFormatted(c.body) ? '' : esc(c.body)}</textarea><p id="ntEditorNote" class="nt-hint"></p></div>
            <div class="nt-vars">Insert variable: ${Object.keys(S.status.variables).map(v => `<button type="button" class="nt-var" title="${esc(S.status.variables[v])}" data-var="${v}">{{${v}}}</button>`).join(' ')}</div>
            <div class="nt-actions">
              <button class="btn btn-secondary" id="ntPreview">Preview</button>
              <button class="btn btn-warning" id="ntTest">Send test to PI</button>
              <button class="btn btn-primary" id="ntPrepare">Prepare to send…</button>
            </div>
          </div></div>
          <div class="panel nt-preview-panel"><div class="panel-header"><h2>Preview</h2></div><div class="panel-content" id="ntPrev"><p class="nt-hint">Select recipients and press Preview.</p></div></div>
        </div>`;
        const ta = view.querySelector('#ntBody'), note = view.querySelector('#ntEditorNote');
        const stateEl = view.querySelector('#ntDraftState');
        const showState = () => {
            stateEl.textContent = c.draft_id ? `Saved draft · revision ${c.revision} · ${fmt(c.saved_at)}${c.dirty ? ' · unsaved changes' : ''}` : (c.dirty ? 'New message · not saved' : 'New message');
            stateEl.classList.toggle('dirty', !!c.dirty);
        };
        const markDirty = () => { if (!c.dirty) { c.dirty = true; showState(); } };
        showState();
        let bodyLocked = false;
        const sync = () => {
            c.groups = [...view.querySelectorAll('[data-g]:checked')].map(x => x.dataset.g);
            c.individuals = [...view.querySelectorAll('[data-id]:checked')].map(x => x.dataset.id);
            c.affiliation = view.querySelector('#ntAff').value;
            c.subject = view.querySelector('#ntSubject').value;
            if (S.editor) c.body = S.editor.getBody(); else if (!ta.hidden) c.body = ta.value;
        };
        // GLP-NOTIFY 2.2: images are uploaded for a SAVED draft; an unsaved message is saved first.
        // GLP-NOTIFY 2.4a: "custom header, image not chosen yet" is the very state in which the first
        // image is uploaded; that first save stores the standard banner instead (the server refuses a
        // custom header without an image, rightly). The editor keeps the custom choice; the chosen
        // image replaces it in the draft at the next save. Nothing is relaxed on the server.
        const ensureDraft = async () => {
            if (c.draft_id) return null;
            try {
                const body = payload();
                if (body.header && body.header.mode === 'custom' && !body.header.image) body.header = { mode: 'standard' };
                const r = await api('/drafts/save', 'POST', body);
                c.draft_id = r.id; c.revision = r.revision; c.saved_at = r.updated_at; showState();
                return null;
            } catch (e) { return e.message; }
        };
        const uploadImage = async (file) => {
            const err = await ensureDraft();
            if (err) return { ok: false, error: 'The draft could not be saved before the image upload: ' + err };
            return IMGS.prepareAndUpload(API + '/images', c.draft_id, file);
        };
        const imagesOpt = IMGS ? { upload: uploadImage, src: (id) => API + '/images/' + encodeURIComponent(id), reserved: () => (c.header.mode === 'custom' ? 1 : 0) } : null;
        attachEditor(view.querySelector('#ntEditorHost'), ta, note, c.body, () => markDirty(), (ed) => { S.editor = ed; if (IMGS) renderHeader(); },
            (err, locked) => { if (locked) { bodyLocked = true; ['#ntPreview', '#ntTest', '#ntPrepare', '#ntSave'].forEach(s => { view.querySelector(s).disabled = true; }); } }, imagesOpt);
        // ---- e-mail header of THIS message (2.2): standard banner, custom image, or none
        const hbox = view.querySelector('#ntHeaderBox');
        const hFile = document.createElement('input');
        Object.assign(hFile, { type: 'file', accept: 'image/png,image/jpeg,image/webp', hidden: true }); hFile.setAttribute('data-header-input', '');
        const renderHeader = () => {
            const h = c.header, img = h.mode === 'custom' ? h.image : null;
            hbox.hidden = false; hbox.setAttribute('data-email-header', h.mode);
            const opt = (m, label, hint) => `<label class="nt-hmode"><input type="radio" name="ntHeader" value="${m}" data-header-mode="${m}" ${h.mode === m ? 'checked' : ''}> ${label} <small>— ${hint}</small></label>`;
            hbox.innerHTML = `<label>E-mail header</label><div class="nt-hmodes" role="radiogroup" aria-label="E-mail header">
                ${opt('standard', 'Standard banner', 'the usual NAT-Lab | GLP banner (default)')}${opt('custom', 'Custom header image', 'your image replaces the banner in this message only')}${opt('none', 'No header', 'the e-mail starts directly with the text')}</div>
              ${h.mode === 'custom' ? `<div class="nt-hcustom" data-header-custom>${img ? `
                <div class="nt-hsample" data-header-sample><img src="${API}/images/${encodeURIComponent(img.id)}" alt="${esc(img.alt)}" data-header-image="${esc(img.id)}" style="display:block;width:${img.width}px;max-width:100%;height:auto;margin:${img.align === 'center' ? '0 auto' : img.align === 'right' ? '0 0 0 auto' : '0'};"></div>
                <div class="nt-hrow"><span>Size</span>${Object.entries(IMG_SIZES).map(([k, w]) => `<button type="button" class="nt-hbtn ${img.width === w ? 'on' : ''}" aria-pressed="${img.width === w}" data-header-size="${k}">${k === 'full' ? 'Full width' : k[0].toUpperCase() + k.slice(1)}</button>`).join('')}
                  <label>Width <input type="number" min="80" max="552" step="1" value="${img.width}" data-header-width> px</label><small>${c.header_dims ? `proportions kept (${c.header_dims.width} × ${c.header_dims.height} px stored)` : 'proportions always kept'}</small></div>
                <div class="nt-hrow"><span>Align</span>${['left', 'center', 'right'].map(a => `<button type="button" class="nt-hbtn ${img.align === a ? 'on' : ''}" aria-pressed="${img.align === a}" data-header-align="${a}">${a}</button>`).join('')}</div>
                <div class="nt-hrow"><span>Alt text</span><input type="text" maxlength="300" value="${esc(img.alt)}" ${img.decorative ? 'disabled' : ''} placeholder="${img.decorative ? 'Decorative — no description' : 'Describe the image for screen readers'}" data-header-alt>
                  <label><input type="checkbox" ${img.decorative ? 'checked' : ''} data-header-decorative> Decorative</label>
                  <button type="button" class="nt-hbtn" data-header-replace>Replace image…</button></div>` : `
                <button type="button" class="btn btn-sm btn-secondary" data-header-choose>Choose header image…</button>
                <p class="nt-hint">PNG, JPEG or WebP. The image is optimised in your browser (at most 1200 px wide) and checked on the server. Choose an image, or select another header option, before saving.</p>`}</div>` : ''}
              <p class="nt-hint" id="ntHeaderNote">Applies to this message only. Images in the text are not affected.</p>`;
            hbox.appendChild(hFile);
            const set = (patch) => { c.header = { mode: 'custom', image: Object.assign({}, c.header.image, patch) }; markDirty(); renderHeader(); };
            hbox.querySelectorAll('[data-header-mode]').forEach(r => r.addEventListener('change', () => {
                const m = r.value;
                if (m === 'custom') c.header = c.header.mode === 'custom' ? c.header : { mode: 'custom', image: c.last_header_image || null };
                else { if (c.header.mode === 'custom' && c.header.image) c.last_header_image = c.header.image; c.header = { mode: m }; }
                markDirty(); renderHeader(); if (S.editor) S.editor.focus();
            }));
            const q = (sel) => hbox.querySelector(sel);
            if (q('[data-header-choose]')) q('[data-header-choose]').addEventListener('click', () => hFile.click());
            if (q('[data-header-replace]')) q('[data-header-replace]').addEventListener('click', () => hFile.click());
            hbox.querySelectorAll('[data-header-size]').forEach(b => b.addEventListener('click', () => set({ width: IMG_SIZES[b.dataset.headerSize] })));
            hbox.querySelectorAll('[data-header-align]').forEach(b => b.addEventListener('click', () => set({ align: b.dataset.headerAlign })));
            if (q('[data-header-width]')) q('[data-header-width]').addEventListener('change', (e) => { const w = Math.round(Number(e.target.value)); set({ width: Math.min(552, Math.max(80, Number.isFinite(w) && w ? w : 360)) }); });
            if (q('[data-header-alt]')) q('[data-header-alt]').addEventListener('change', (e) => set({ alt: e.target.value }));
            if (q('[data-header-decorative]')) q('[data-header-decorative]').addEventListener('change', (e) => set(e.target.checked ? { decorative: true, alt: '' } : { decorative: false }));
        };
        hFile.addEventListener('change', async () => {
            const f = hFile.files && hFile.files[0]; hFile.value = '';
            if (!f) return;
            const noteEl = hbox.querySelector('#ntHeaderNote');
            if (noteEl) { noteEl.textContent = 'Preparing and uploading the image…'; noteEl.className = 'nt-hint'; }
            if (S.editor && c.header.mode === 'custom' && !c.header.image && S.editor.imageCount() >= 10) { if (noteEl) { noteEl.textContent = 'A message can contain at most 10 images (the header image included).'; noteEl.className = 'message error show'; } return; }
            const u = await uploadImage(f);
            if (!u.ok) { renderHeader(); const n2 = hbox.querySelector('#ntHeaderNote'); n2.textContent = u.error; n2.className = 'message error show'; return; }
            const old = c.header.mode === 'custom' ? c.header.image : null;
            // a new image starts centred, as wide as it is (at most the e-mail's width); a replaced one keeps its settings
            c.header = { mode: 'custom', image: { id: u.id, alt: old ? old.alt : '', decorative: old ? old.decorative : false, width: old ? old.width : Math.min(552, Math.max(80, u.width)), align: old ? old.align : 'center' } };
            c.header_dims = { width: u.width, height: u.height };
            markDirty(); renderHeader();
            const n3 = hbox.querySelector('#ntHeaderNote');
            n3.textContent = old ? 'Header image replaced (size, alignment and text kept).' : 'Header image added. Describe it (alternative text) or mark it as decorative, then save.';
            n3.className = 'nt-hint ok';
        });
        view.querySelectorAll('input, select, textarea').forEach(x => { if (x.id !== 'ntDrafts' && x.id !== 'ntTpl' && x.id !== 'ntFind') x.addEventListener('change', () => { sync(); markDirty(); }); });
        view.querySelector('#ntSubject').addEventListener('input', () => { sync(); markDirty(); });
        ta.addEventListener('input', () => { sync(); markDirty(); });
        view.querySelector('#ntFind').addEventListener('input', (e) => { const q = e.target.value.toLowerCase(); view.querySelectorAll('.nt-person').forEach(p => { p.style.display = p.dataset.name.includes(q) ? '' : 'none'; }); });
        view.querySelector('#ntTpl').addEventListener('change', (e) => {
            const id = e.target.value; if (!id) return;
            const t = S.tpl.system.concat(S.tpl.templates).find(x => x.id === id); if (!t) return;
            sync();
            if ((c.subject || (c.body && c.body !== emptyCompose().body)) && !confirm('Replace the current subject and message with this template?')) { e.target.value = ''; return; }
            c.subject = t.subject; c.body = t.body; c.template_id = t.id; c.template_name = t.name; c.category = t.category || 'general';
            view.querySelector('#ntSubject').value = t.subject;
            if (S.editor) { try { S.editor.setBody(t.body); } catch (err) { msg(err.message, 'error'); } }
            else if (NotifyEditorSafe.looksFormatted(t.body)) { show('compose'); return; }
            else ta.value = t.body;
            markDirty();
        });
        view.querySelectorAll('.nt-var').forEach(b => b.addEventListener('click', () => {
            const ins = '{{' + b.dataset.var + '}}';
            if (S.editor) { S.editor.insertText(ins); return; }
            if (ta.hidden) return;
            const s = ta.selectionStart || ta.value.length; ta.value = ta.value.slice(0, s) + ins + ta.value.slice(ta.selectionEnd || s); ta.focus(); sync(); markDirty();
        }));
        const payload = () => { sync(); return { audience: { groups: c.groups, affiliation: c.affiliation || null, individuals: c.individuals }, subject: c.subject, body: c.body,
            header: c.header, template_id: c.template_id || null, template_name: c.template_name || null, category: c.category, draft_id: c.draft_id || null, revision: c.draft_id ? c.revision : null }; };
        view.querySelector('#ntPreview').addEventListener('click', () => preview(payload()));
        view.querySelector('#ntTest').addEventListener('click', async (e) => {
            e.target.disabled = true;
            try { const r = await api('/test', 'POST', payload()); msg(r.status === 'ACCEPTED' ? 'Test e-mail accepted by Resend for delivery to the PI test address.' : 'Test e-mail not accepted: ' + (r.error || r.status), r.status === 'ACCEPTED' ? 'success' : 'error'); }
            catch (err) { msg(err.message, 'error'); } finally { e.target.disabled = bodyLocked; }
        });
        view.querySelector('#ntPrepare').addEventListener('click', () => prepareSend(payload()));
        view.querySelector('#ntSave').addEventListener('click', async (e) => {
            e.target.disabled = true;
            try {
                const r = await api('/drafts/save', 'POST', payload());
                c.draft_id = r.id; c.revision = r.revision; c.saved_at = r.updated_at; c.dirty = false;
                msg(r.problems.length ? 'Draft saved. Not ready to send yet: ' + r.problems.join(' ') : 'Draft saved.', r.problems.length ? 'info' : 'success');
                await show('compose');
            } catch (err) { msg(err.message, 'error'); e.target.disabled = false; }
        });
        view.querySelector('#ntNew').addEventListener('click', () => {
            sync();
            if (c.dirty && !confirm('Discard the unsaved changes of this message?')) return;
            dropEditors(); S.compose = emptyCompose(); show('compose'); // drop first: show() must not copy the old editor text into the new message
        });
        view.querySelector('#ntDrafts').addEventListener('change', (e) => { const id = e.target.value; if (id) openDraft(id); });
    }
    // Load a saved draft into Compose (recipient selection, subject, message, template).
    async function openDraft(id) {
        const c = S.compose;
        if (S.view === 'compose' && S.editor) c.body = S.editor.getBody();
        if (c.dirty && !confirm('Discard the unsaved changes of the current message?')) { if (S.view === 'compose') show('compose'); return; }
        try {
            const d = (await api('/drafts/' + encodeURIComponent(id))).draft;
            const a = d.audience || {};
            dropEditors(); // the editor still holds the previous message; show() must not copy it over the draft
            const hd = d.header && d.header.mode === 'custom' && d.images && d.images[d.header.image.id] ? { width: d.images[d.header.image.id].width, height: d.images[d.header.image.id].height } : null;
            S.compose = Object.assign(emptyCompose(), { groups: a.groups || [], affiliation: a.affiliation || '', individuals: a.individuals || [], subject: d.subject, body: d.body, header: d.header || { mode: 'standard' }, header_dims: hd,
                template_id: d.template_id || '', template_name: d.template_name || '', category: d.category || 'general', draft_id: d.id, revision: d.revision, saved_at: d.updated_at, dirty: false });
            await show('compose');
            msg('Draft opened.', 'info');
        } catch (e) { msg(e.message, 'error'); }
    }
    async function preview(p, forId) {
        const box = S.root.querySelector('#ntPrev');
        box.innerHTML = '<div class="nt-loading">Resolving recipients…</div>';
        try {
            const r = await api('/preview', 'POST', forId ? Object.assign({}, p, { preview_for: forId }) : p);
            const who = r.sample && r.count > 1 ? `<label class="nt-prevfor">Preview for <select id="ntPrevFor">${r.recipients.map(x => `<option value="${esc(x.id)}" ${x.id === r.sample_for_id ? 'selected' : ''}>${esc(x.name)} (${esc(x.affiliation || '')})</option>`).join('')}</select></label>` : '';
            box.innerHTML = `<div class="nt-count-big">${r.count} recipient${r.count === 1 ? '' : 's'}</div>
              ${r.problems.length ? `<div class="message error show">${r.problems.map(esc).join('<br>')}</div>` : ''}
              <details ${r.count <= 15 ? 'open' : ''}><summary>Recipients</summary><table class="data-table"><tr><th>Name</th><th>Address</th><th>Institution</th><th>Included as</th></tr>
                ${r.recipients.map(x => `<tr><td>${esc(x.name)}</td><td>${esc(x.email)}</td><td>${esc(x.affiliation || '')}</td><td>${esc(x.reason)}</td></tr>`).join('')}</table></details>
              ${r.excluded.length ? `<details><summary>Not included (${r.excluded.length})</summary><ul>${r.excluded.map(x => `<li>${esc(x.name)} — ${esc(x.reason)}</li>`).join('')}</ul></details>` : ''}
              ${r.sample ? `${who}<p class="nt-hint">Rendered for ${esc(r.sample.for)} — subject: <b>${esc(r.sample.subject)}</b></p><iframe class="nt-frame" sandbox="" referrerpolicy="no-referrer"></iframe>
                <details><summary>Plain-text version</summary><pre class="nt-pre" id="ntPrevText"></pre></details>` : ''}`;
            if (r.sample) {
                showEmail(box.querySelector('iframe'), r.sample.html, (n) => { const w = document.createElement('p'); w.className = 'message error show'; w.textContent = (n === 1 ? 'One image' : n + ' images') + ' of this e-mail could not be loaded for display.'; box.querySelector('iframe').after(w); });
                box.querySelector('#ntPrevText').textContent = r.sample.text;
                const sel = box.querySelector('#ntPrevFor');
                if (sel) sel.addEventListener('change', () => preview(p, sel.value));
            }
        } catch (e) { box.innerHTML = `<div class="message error show">${esc(e.message)}</div>`; }
    }
    async function prepareSend(p) {
        const c = S.compose;
        const saved = !!p.draft_id; // a saved draft is kept if this is cancelled or fails
        let d;
        try { d = await api('/drafts', 'POST', p); } catch (e) { msg(e.message, 'error'); return; }
        if (saved) { c.revision = d.revision; c.dirty = false; }
        const n = d.recipient_count;
        const ov = document.createElement('div'); ov.className = 'nt-modal-bg';
        ov.innerHTML = `<div class="nt-modal"><h3>Send ${n} individual e-mail${n === 1 ? '' : 's'}?</h3>
            <p><b>Subject:</b> ${esc(p.subject)}</p>
            <div class="nt-modal-list">${d.recipients.map(x => esc(x.name) + ' &lt;' + esc(x.email) + '&gt;').join('<br>')}</div>
            ${n > 10 ? `<div class="form-group"><label>Type the number of recipients (${n}) to confirm</label><input id="ntTyped" inputmode="numeric"></div>` : ''}
            <p class="nt-hint">Each recipient gets a separate e-mail. Recipients are checked again before each e-mail is sent.</p>
            <div class="nt-actions"><button class="btn btn-secondary" id="ntCancel">Cancel</button><button class="btn btn-primary" id="ntGo">Confirm and send</button></div></div>`;
        document.body.appendChild(ov);
        const close = () => ov.remove();
        const after = async (text, kind) => { if (saved) { msg(text + ' The saved draft is kept.', kind); if (S.view === 'compose') await show('compose'); } else { try { await api('/messages/' + d.id + '/discard', 'POST', {}); } catch (_) {} msg(text + ' (draft discarded).', kind); } };
        ov.querySelector('#ntCancel').addEventListener('click', async () => { close(); await after('Not sent', 'info'); });
        ov.querySelector('#ntGo').addEventListener('click', async (e) => {
            if (n > 10 && String((ov.querySelector('#ntTyped') || {}).value || '').trim() !== String(n)) { alert('Please type ' + n + ' to confirm.'); return; }
            e.target.disabled = true;
            try {
                await api('/messages/' + d.id + '/confirm', 'POST', { recipient_count: n, revision: d.revision });
                close();
                if (saved) { c.draft_id = null; c.revision = null; c.saved_at = null; }
                msg('Confirmed. Sending…', 'info'); await show('history'); openDetail(d.id);
            } catch (err) { close(); await after(err.message + ' — not sent', 'error'); }
        });
    }

    // ------------------------------------------------------------ history
    async function renderHistory(view) {
        const r = await api('/messages?limit=200');
        const c = (m, k) => (m.counts && m.counts[k]) || 0;
        view.innerHTML = `<div class="panel"><div class="panel-header"><h2>Sending history</h2><button class="btn btn-sm btn-secondary" id="ntRefresh">Refresh</button></div><div class="panel-content">
          <p class="nt-hint">"Accepted" means Resend accepted the e-mail for delivery. Delivery itself is not confirmed by NAT-Lab. "Uncertain" means the outcome is unknown (for example a timeout); such e-mails are never re-sent automatically.</p>
          <table class="data-table"><tr><th>Date</th><th>Type</th><th>Subject</th><th>Sent by</th><th>Recipients</th><th>Status</th></tr>
          ${r.messages.map(m => `<tr class="nt-row" data-id="${esc(m.id)}"><td>${fmt(m.confirmed_at || m.created_at)}</td><td>${esc(m.kind)}${m.kind === 'manual' ? '' : ' · ' + esc(m.category)}</td>
            <td>${esc(m.subject)}</td><td>${esc(m.created_by === 'system' ? 'System (' + (m.trigger_event || '') + ')' : m.created_by_name)}</td>
            <td>${m.recipient_count} <small>(${c(m, 'ACCEPTED') + c(m, 'DELIVERED')} accepted${c(m, 'FAILED') ? ', ' + c(m, 'FAILED') + ' failed' : ''}${c(m, 'UNCERTAIN') ? ', ' + c(m, 'UNCERTAIN') + ' uncertain' : ''}${c(m, 'SKIPPED') ? ', ' + c(m, 'SKIPPED') + ' skipped' : ''})</small></td>
            <td>${esc(m.status)}</td></tr>`).join('') || '<tr><td colspan="6">No messages yet.</td></tr>'}</table>
          <div id="ntDetail"></div></div></div>`;
        view.querySelector('#ntRefresh').addEventListener('click', () => show('history'));
        view.querySelectorAll('.nt-row').forEach(tr => tr.addEventListener('click', () => openDetail(tr.dataset.id)));
    }
    async function openDetail(id) {
        const outer = S.root.querySelector('#ntDetail'); if (!outer) return;
        if (S.poll) { clearInterval(S.poll); S.poll = null; }
        outer.innerHTML = '<div id="ntDLive"></div><div id="ntDSent"></div>';
        const box = outer.querySelector('#ntDLive');
        let sentShown = false;
        const load = async () => {
            let d; try { d = await api('/messages/' + id); } catch (e) { box.innerHTML = `<div class="message error show">${esc(e.message)}</div>`; return; }
            if (!sentShown && d.sample_html) { sentShown = true; renderSent(outer.querySelector('#ntDSent'), id, d); }
            const m = d.message, rs = d.recipients;
            const done = rs.filter(x => !['QUEUED', 'SENDING'].includes(x.status)).length;
            const canResend = m.kind !== 'test' && rs.some(x => x.status === 'FAILED' || x.status === 'UNCERTAIN') && !d.sending;
            box.innerHTML = `<div class="nt-detail"><h3>${esc(m.subject)}</h3>
              <p class="nt-hint">${esc(m.kind)} · ${esc(m.category)} · status ${esc(m.status)} · by ${esc(m.created_by === 'system' ? 'System' : m.created_by_name)} · confirmed ${fmt(m.confirmed_at)}${m.completed_at ? ' · finished ' + fmt(m.completed_at) : ''}</p>
              <div class="nt-progress"><div style="width:${rs.length ? Math.round(100 * done / rs.length) : 0}%"></div></div>
              ${m.status === 'QUEUED' && !d.sending ? '<div class="message info show">Queued — sending is held (global switch, manual sending or pause). It continues when sending is allowed again.</div>' : ''}
              <table class="data-table"><tr><th>Recipient</th><th>To / CC</th><th>Address</th><th>Status</th><th>Resend ID</th><th>Error / reason</th><th>Attempts</th><th>Last attempt</th></tr>
              ${rs.map(x => `<tr><td>${esc(x.name)}</td><td>${x.recipient_role === 'cc' ? 'CC (copy)' : 'To'}</td><td>${esc(x.email)}</td><td>${pill(x.status)}</td><td><code>${esc(x.provider_id || '')}</code></td>
                <td>${esc(x.error || x.skip_reason || '')}</td><td>${x.attempts}</td><td>${fmt(x.last_attempt_at)}</td></tr>`).join('')}</table>
              ${canResend ? `<div class="nt-actions"><label class="nt-check"><input type="checkbox" id="ntUnc"> also re-send UNCERTAIN e-mails (may duplicate if they were in fact delivered)</label>
                 <button class="btn btn-warning" id="ntResend">Re-send failed</button></div>` : ''}
              ${m.status === 'DRAFT' && m.kind === 'manual' ? `<div class="nt-actions"><button class="btn btn-secondary" id="ntOpenDraft">Open draft in Compose</button></div>` : ''}</div>`;
            const od = box.querySelector('#ntOpenDraft');
            if (od) od.addEventListener('click', async () => { if (S.poll) { clearInterval(S.poll); S.poll = null; } S.view = 'compose'; await openDraft(id); });
            const b = box.querySelector('#ntResend');
            if (b) b.addEventListener('click', async () => {
                const inc = box.querySelector('#ntUnc').checked;
                try { await api('/messages/' + id + '/resend', 'POST', { include_uncertain: inc }); }
                catch (e) {
                    if (e.code === 'duplicate_risk' && confirm(e.message + '\n\nRe-send anyway?')) { try { await api('/messages/' + id + '/resend', 'POST', { include_uncertain: inc, acknowledge_duplicate_risk: true }); } catch (e2) { msg(e2.message, 'error'); return; } }
                    else { msg(e.message, 'error'); return; }
                }
                msg('Re-sending…', 'info'); openDetail(id);
            });
            if (!d.sending && !rs.some(x => x.status === 'SENDING') && S.poll && m.status !== 'QUEUED') { clearInterval(S.poll); S.poll = null; }
        };
        await load();
        S.poll = setInterval(load, 2000);
        setTimeout(() => { if (S.poll) { clearInterval(S.poll); S.poll = null; } }, 5 * 60000);
    }

    // GLP-NOTIFY 2.1: the e-mail exactly as frozen for each recipient, in a fully sandboxed frame
    // (no scripts, no same-origin), with its plain-text version. Loaded once, not on every poll.
    function renderSent(el, id, d) {
        const rs = d.recipients;
        el.innerHTML = `<details class="nt-sent" open><summary>E-mail as sent</summary>
            ${rs.length > 1 ? `<label class="nt-prevfor">Recipient <select id="ntSentWho">${rs.map(r => `<option value="${esc(r.id)}" ${r.id === d.sample_recipient_id ? 'selected' : ''}>${esc(r.name)}${r.recipient_role === 'cc' ? ' (copy)' : ''}</option>`).join('')}</select></label>` : ''}
            <p class="nt-hint" id="ntSentSubj"></p><iframe class="nt-frame" sandbox="" referrerpolicy="no-referrer"></iframe>
            <details><summary>Plain-text version</summary><pre class="nt-pre" id="ntSentText"></pre></details></details>`;
        const put = (subject, html, text) => { el.querySelector('#ntSentSubj').textContent = 'Subject: ' + subject; showEmail(el.querySelector('iframe'), html, (n) => msg((n === 1 ? 'One image' : n + ' images') + ' of this e-mail could not be loaded for display.', 'error')); el.querySelector('#ntSentText').textContent = text; };
        put(d.sample ? d.sample.sent_subject : '', d.sample_html, d.sample ? d.sample.sent_text : '');
        const sel = el.querySelector('#ntSentWho');
        if (sel) sel.addEventListener('change', async () => {
            try { const r = (await api('/messages/' + id + '/sent/' + encodeURIComponent(sel.value))).sent; put(r.sent_subject, r.sent_html, r.sent_text); } catch (e) { msg(e.message, 'error'); }
        });
    }

    // ---------------------------------------------------------- templates
    async function renderTemplates(view) {
        S.tpl = await api('/templates');
        const row = (t, sys) => `<tr><td>${esc(t.name)}${t.archived_at ? ' <small>(archived)</small>' : ''}${NotifyEditorSafe.looksFormatted(t.body) ? ' <span class="nt-pill nt-formatted">formatted</span>' : ''}</td><td>${esc(t.category)}</td><td>${esc(t.subject)}</td><td class="nt-tactions">
            <button class="btn btn-sm btn-secondary" data-a="use" data-id="${esc(t.id)}">Use</button>
            ${sys ? '' : `<button class="btn btn-sm btn-secondary" data-a="edit" data-id="${esc(t.id)}">Edit</button>`}
            <button class="btn btn-sm btn-secondary" data-a="dup" data-id="${esc(t.id)}">Duplicate</button>
            ${sys ? '<small>built-in</small>' : `<button class="btn btn-sm btn-secondary" data-a="${t.archived_at ? 'unarchive' : 'archive'}" data-id="${esc(t.id)}">${t.archived_at ? 'Restore' : 'Archive'}</button>`}</td></tr>`;
        view.innerHTML = `<div class="panel"><div class="panel-header"><h2>Templates</h2><button class="btn btn-sm btn-primary" id="ntNewT">New template</button></div><div class="panel-content">
          <table class="data-table"><tr><th>Name</th><th>Category</th><th>Subject</th><th></th></tr>${S.tpl.system.map(t => row(t, true)).join('')}${S.tpl.templates.map(t => row(t, false)).join('')}</table>
          <div id="ntTEdit"></div></div></div>`;
        view.querySelector('#ntNewT').addEventListener('click', () => editTemplate(null));
        view.querySelectorAll('[data-a]').forEach(b => b.addEventListener('click', async () => {
            const id = b.dataset.id, a = b.dataset.a;
            const t = S.tpl.system.concat(S.tpl.templates).find(x => x.id === id);
            try {
                if (a === 'use') { Object.assign(S.compose, { subject: t.subject, body: t.body, template_id: t.id, template_name: t.name, category: t.category || 'general', dirty: true }); await show('compose'); return; }
                if (a === 'edit') return editTemplate(t);
                if (a === 'dup') { await api('/templates/' + encodeURIComponent(id) + '/duplicate', 'POST', {}); msg('Template duplicated.', 'success'); }
                if (a === 'archive' || a === 'unarchive') await api('/templates/' + id + '/archive', 'POST', { archived: a === 'archive' });
                await show('templates');
            } catch (e) { msg(e.message, 'error'); }
        }));
    }
    function editTemplate(t) {
        const box = S.root.querySelector('#ntTEdit');
        if (S.tEditor) { try { S.tEditor.destroy(); } catch (_) {} S.tEditor = null; }
        const cats = ['general', 'reminder', 'submission', 'review', 'group_meetings', 'supervisor'];
        const body0 = t ? t.body : '';
        box.innerHTML = `<div class="nt-detail"><h3>${t ? 'Edit template' : 'New template'}</h3>
          <div class="form-group"><label>Name</label><input id="ntTN" maxlength="120" value="${esc(t ? t.name : '')}"></div>
          <div class="form-group"><label>Category</label><select id="ntTC">${cats.map(c => `<option ${t && t.category === c ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
          <div class="form-group"><label>Subject</label><input id="ntTS" maxlength="200" value="${esc(t ? t.subject : '')}"></div>
          <div class="form-group"><label>Message</label><div id="ntTHost" class="nt-editor-host"></div><textarea id="ntTB" rows="10">${NotifyEditorSafe.looksFormatted(body0) ? '' : esc(body0)}</textarea><p id="ntTNote" class="nt-hint"></p></div>
          <div class="nt-vars">Insert variable: ${Object.keys(S.status.variables).map(v => `<button type="button" class="nt-var" data-var="${v}">{{${v}}}</button>`).join(' ')}</div>
          <div class="nt-actions"><button class="btn btn-secondary" id="ntTX">Cancel</button><button class="btn btn-primary" id="ntTSave">Save</button></div></div>`;
        const ta = box.querySelector('#ntTB');
        attachEditor(box.querySelector('#ntTHost'), ta, box.querySelector('#ntTNote'), body0, null, (ed) => { S.tEditor = ed; },
            (err, locked) => { if (locked) box.querySelector('#ntTSave').disabled = true; });
        box.querySelectorAll('.nt-var').forEach(b => b.addEventListener('click', () => {
            const ins = '{{' + b.dataset.var + '}}';
            if (S.tEditor) S.tEditor.insertText(ins);
            else if (!ta.hidden) { const s0 = ta.selectionStart || ta.value.length; ta.value = ta.value.slice(0, s0) + ins + ta.value.slice(ta.selectionEnd || s0); }
        }));
        const done = () => { if (S.tEditor) { try { S.tEditor.destroy(); } catch (_) {} S.tEditor = null; } box.innerHTML = ''; };
        box.querySelector('#ntTX').addEventListener('click', done);
        box.querySelector('#ntTSave').addEventListener('click', async () => {
            const body = { name: box.querySelector('#ntTN').value, category: box.querySelector('#ntTC').value, subject: box.querySelector('#ntTS').value,
                body: S.tEditor ? S.tEditor.getBody() : ta.value };
            try { if (t) await api('/templates/' + t.id, 'PUT', body); else await api('/templates', 'POST', body); msg('Template saved.', 'success'); done(); await show('templates'); }
            catch (e) { msg(e.message, 'error'); }
        });
    }

    // --------------------------------------------------------- automation
    async function renderAutomation(view) {
        await refreshStatus();
        const st = S.status.settings, e = S.status.email;
        view.innerHTML = `<div class="panel"><div class="panel-header"><h2>Sending controls</h2></div><div class="panel-content">
            <p><b>Global sending switch:</b> ${e.sending_switch ? 'ON' : 'OFF'} <small>(Railway variable NOTIFY_SENDING_ENABLED — changing it requires a restart)</small></p>
            <label class="nt-check"><input type="checkbox" id="ntManual" ${st.manual_enabled ? 'checked' : ''}> Manual sending from Compose enabled</label>
            <label class="nt-check nt-danger"><input type="checkbox" id="ntPause" ${st.paused ? 'checked' : ''}> Emergency pause — stop ALL sending immediately</label>
          </div></div>
          <div class="panel"><div class="panel-header"><h2>Automatic notifications</h2></div><div class="panel-content">
            <p class="nt-hint">Every category and option is off by default and is switched on individually. Once on, notifications are sent automatically after the operation has succeeded. Supervisor copies go only to supervisors currently assigned to the researcher; they never grant access to documents. E-mails contain no documents, filenames, approval comments, discard reasons or notes.</p>
            ${[...new Set(S.status.categories.map(c => c.group))].map(g => `<h3 class="nt-group">${esc(g)}</h3><table class="data-table"><tr><th>Notification</th><th>State</th></tr>
            ${S.status.categories.filter(c => c.group === g).map(c => `<tr><td>${esc(c.label)}</td><td>${c.implemented && !c.locked
                ? `<label class="nt-check"><input type="checkbox" data-cat="${esc(c.key)}" ${c.enabled ? 'checked' : ''}> ${c.enabled ? 'On' : 'Off'}</label>`
                : `<span class="nt-pill nt-skipped">${c.locked ? 'Not available' : 'Planned'}</span>`}</td></tr>`).join('')}</table>`).join('')}
            <h3 class="nt-group">Options</h3><table class="data-table"><tr><th>Option</th><th>State</th></tr>
            ${(S.status.options || []).map(o => `<tr><td>${esc(o.label)}</td><td><label class="nt-check"><input type="checkbox" data-opt="${esc(o.key)}" ${o.enabled ? 'checked' : ''}> ${o.enabled ? 'On' : 'Off'}</label></td></tr>`).join('')}</table>
          </div></div>`;
        const put = async (body, what) => {
            try { await api('/settings', 'PUT', body); msg(what + ' saved.', 'success'); } catch (err) { msg(err.message, 'error'); }
            await refreshStatus(); await show('automation');
        };
        view.querySelector('#ntManual').addEventListener('change', (ev) => put({ manual_enabled: ev.target.checked }, 'Manual sending'));
        view.querySelector('#ntPause').addEventListener('change', (ev) => {
            if (!ev.target.checked) {
                const p = S.status.pending || { messages: 0, recipients: 0 };
                const txt = p.recipients
                    ? `Resume sending?\n\n${p.recipients} pending e-mail(s) in ${p.messages} message(s) are listed in History with status "Queued".\nBefore each one is sent, its category setting and the recipient's eligibility (account, NAT-Lab membership, supervisor assignment) are checked again; anything no longer allowed is skipped.`
                    : 'Resume sending? Nothing is pending.';
                if (!confirm(txt)) { ev.target.checked = true; return; }
            }
            put({ paused: ev.target.checked }, 'Pause');
        });
        view.querySelectorAll('[data-opt]').forEach(x => x.addEventListener('change', (ev) => {
            if (ev.target.checked && !confirm('Switch on: "' + x.closest('tr').firstChild.textContent + '"?')) { ev.target.checked = false; return; }
            put({ options: { [x.dataset.opt]: ev.target.checked } }, 'Option');
        }));
        view.querySelectorAll('[data-cat]').forEach(x => x.addEventListener('change', (ev) => {
            if (ev.target.checked && !confirm('Switch on automatic e-mails for "' + x.closest('tr').firstChild.textContent + '"?')) { ev.target.checked = false; return; }
            put({ categories: { [x.dataset.cat]: ev.target.checked } }, 'Category');
        }));
    }

    window.NotifyPI = { mount };
})();
