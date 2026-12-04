/**
 * SOP Inventory — Group Documents → SOP Inventory (SOP-NAV 1.0).
 *
 * Mounted by public/upload.html into #sopInventoryContainer.
 *
 * Search / filter / sort run entirely client-side on the metadata already
 * returned by GET /api/di/sop-inventory (one request per load). The toolbar
 * (search box, researcher filter, sort, counter) is built ONCE; typing only
 * replaces the results list, so focus, cursor and the typed capitalization
 * are never lost.
 *
 * View opens the document in a full-screen overlay using the self-hosted
 * PDF.js viewer (/pdfjs/web/viewer.html, unmodified, stock toolbar: page
 * navigation, zoom, presentation/full screen, print, download). The PDF is
 * fetched only when View is selected, through the existing authorized route
 * GET /api/di/download/:id (same session auth, same docAccess guard, same
 * private R2 storage and no-store policy). PDF.js "Download" saves the copy
 * it already holds, so no second retrieval. Closing the overlay blanks the
 * iframe (releases the document) and returns focus to the control that
 * opened it; the inventory DOM is never touched, so query, filters, sort and
 * scroll position are preserved exactly.
 *
 * All metadata is rendered via textContent / DOM properties (no HTML string
 * interpolation of server data). No polling, timers or background work: the
 * cached list is re-fetched only by the Refresh button or when the user
 * returns to the view after CACHE_TTL_MS.
 */
(function (root, factory) {
    var api = factory(root);
    if (typeof module === 'object' && module.exports) module.exports = api;
    else root.SopInventory = api;
})(typeof window !== 'undefined' ? window : globalThis, function (root) {
    'use strict';

    var LIST_URL = '/api/di/sop-inventory';
    var VIEWER_PATH = '/pdfjs/web/viewer.html';
    var CACHE_TTL_MS = 10 * 60 * 1000;   // re-fetch on return to the view after 10 min (no timers)
    var SEQ_TOOLTIP = "Sequential number of this researcher's approved SOPs (not a document revision)";

    // ------------------------------------------------------------ pure helpers
    function fold(s) {
        // case- and accent-insensitive comparison key
        return String(s == null ? '' : s).normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
    }
    function tokenize(query) {
        var q = fold(query).trim();
        return q ? q.split(/\s+/) : [];
    }
    function haystackOf(sop) {
        return fold((sop.title || '') + ' ' + (sop.researcher || ''));
    }
    function timeOf(sop) {
        var t = sop && sop.approved_at ? Date.parse(sop.approved_at) : NaN;
        return isNaN(t) ? null : t;
    }
    function fileUrl(submissionId) {
        return '/api/di/download/' + encodeURIComponent(String(submissionId));
    }
    function viewerSrc(submissionId) {
        return VIEWER_PATH + '?file=' + encodeURIComponent(fileUrl(submissionId)) + '#pagemode=none';
    }
    function formatDate(iso) {
        var t = iso ? Date.parse(iso) : NaN;
        return isNaN(t) ? '—' : new Date(t).toLocaleDateString('sv-SE');   // YYYY-MM-DD
    }
    function seqLabel(sop) {
        var n = parseInt(sop && sop.version, 10);
        return n > 0 ? '#' + n : '';
    }

    /** Decorate rows once per load with a precomputed search key. */
    function index(sops) {
        return (Array.isArray(sops) ? sops : []).map(function (s) {
            return { sop: s, hay: haystackOf(s), t: timeOf(s), researcher: String(s.researcher || '') };
        });
    }

    /** Unique researcher names, locale-sorted. */
    function researchersOf(indexed) {
        var seen = {}, out = [];
        indexed.forEach(function (r) { if (r.researcher && !seen[r.researcher]) { seen[r.researcher] = 1; out.push(r.researcher); } });
        return out.sort(function (a, b) { return a.localeCompare(b); });
    }

    /**
     * state = { query, researcher ('' = all), sort ('newest' | 'oldest') }
     * Every query word must match the title or researcher (AND); undated rows sort last.
     */
    function filterAndSort(indexed, state) {
        var tokens = tokenize(state && state.query);
        var who = (state && state.researcher) || '';
        var dir = state && state.sort === 'oldest' ? 1 : -1;
        var out = indexed.filter(function (r) {
            if (who && r.researcher !== who) return false;
            for (var i = 0; i < tokens.length; i++) if (r.hay.indexOf(tokens[i]) === -1) return false;
            return true;
        });
        out.sort(function (a, b) {
            if (a.t === null && b.t === null) return String(a.sop.title || '').localeCompare(String(b.sop.title || ''));
            if (a.t === null) return 1;
            if (b.t === null) return -1;
            return a.t === b.t ? String(a.sop.title || '').localeCompare(String(b.sop.title || '')) : (a.t - b.t) * dir;
        });
        return out.map(function (r) { return r.sop; });
    }

    function counterText(shown, total) {
        if (!total) return '';
        var noun = total === 1 ? 'SOP' : 'SOPs';
        return shown === total ? total + ' ' + noun : 'Showing ' + shown + ' of ' + total + ' ' + noun;
    }

    var pure = {
        fold: fold, tokenize: tokenize, index: index, researchersOf: researchersOf,
        filterAndSort: filterAndSort, counterText: counterText, fileUrl: fileUrl,
        viewerSrc: viewerSrc, formatDate: formatDate, seqLabel: seqLabel,
        CACHE_TTL_MS: CACHE_TTL_MS, SEQ_TOOLTIP: SEQ_TOOLTIP
    };
    if (typeof document === 'undefined') return pure;

    // -------------------------------------------------------------- DOM layer
    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    }

    // One viewer overlay per page, created on first View.
    var viewer = null;
    function getViewer() {
        if (viewer) return viewer;
        var wrap = el('div', 'sopv-viewer');
        wrap.hidden = true;
        wrap.setAttribute('role', 'dialog');
        wrap.setAttribute('aria-modal', 'true');
        wrap.setAttribute('aria-labelledby', 'sopvViewerTitle');
        var bar = el('div', 'sopv-bar');
        var back = el('button', 'sopv-back', '← Back to inventory');
        back.type = 'button';
        var meta = el('div', 'sopv-meta');
        var title = el('div', 'sopv-vtitle');
        title.id = 'sopvViewerTitle';
        var sub = el('div', 'sopv-vsub');
        meta.appendChild(title); meta.appendChild(sub);
        bar.appendChild(back); bar.appendChild(meta);
        var frame = el('iframe', 'sopv-frame');
        frame.title = 'SOP document';
        frame.setAttribute('allow', 'fullscreen');
        frame.setAttribute('allowfullscreen', '');
        var failed = el('div', 'sopv-failed', 'This SOP could not be opened. You may not have access to it, or it is temporarily unavailable. Return to the inventory and try again later.');
        failed.setAttribute('role', 'alert');
        failed.hidden = true;
        // Focus sentinels (inside the fixed overlay, so focusing them never scrolls the page).
        function sentinel() { var x = el('span', 'sopv-sentinel'); x.tabIndex = 0; x.setAttribute('aria-hidden', 'true'); return x; }
        var startSentinel = sentinel(), endSentinel = sentinel();
        wrap.appendChild(startSentinel);
        wrap.appendChild(bar); wrap.appendChild(failed); wrap.appendChild(frame);
        wrap.appendChild(endSentinel);
        document.body.appendChild(wrap);

        // The stock PDF.js toolbar stays (page navigation, zoom, presentation/full
        // screen, print, download). Only the annotation-editing tools are hidden so
        // a download from this viewer is always the approved document as stored.
        function hideEditingTools() {
            try {
                var d = frame.contentDocument;
                if (!d || !d.head || d.getElementById('sopvViewerStyle')) return;
                var st = d.createElement('style');
                st.id = 'sopvViewerStyle';
                st.textContent = '#editorModeButtons,#editorModeSeparator{display:none!important}';
                d.head.appendChild(st);
            } catch (_) { /* same-origin expected; ignore otherwise */ }
        }

        // PDF.js announces itself to the embedding page ("webviewerloaded", before it
        // initializes); only events from this overlay's iframe are handled. A load
        // failure (e.g. 401/403/404 from the authorized route) is shown as a message
        // instead of an empty viewer. No retries.
        document.addEventListener('webviewerloaded', function (e) {
            var src = e.detail && e.detail.source;
            if (!src || src !== frame.contentWindow) return;
            try {
                var app = src.PDFViewerApplication;
                app.initializedPromise.then(function () {
                    hideEditingTools();
                    app.eventBus.on('documenterror', function () {
                        if (frame.contentWindow === src && !wrap.hidden) failed.hidden = false;
                    });
                });
            } catch (_) { /* viewer still works; only the friendly error message is lost */ }
        });

        var lastFocus = null, pageScroll = null;
        function open(sop, opener) {
            lastFocus = opener || document.activeElement;
            pageScroll = [root.scrollX, root.scrollY];
            title.textContent = sop.title || 'SOP';
            title.title = sop.title || '';
            sub.textContent = (sop.researcher || '—') + ' · Approved ' + formatDate(sop.approved_at);
            failed.hidden = true;
            frame.onload = hideEditingTools;
            frame.src = viewerSrc(sop.submission_id);   // the only document request
            wrap.hidden = false;
            back.focus();
        }
        function close() {
            if (wrap.hidden) return;
            wrap.hidden = true;
            failed.hidden = true;
            frame.onload = null;
            frame.src = 'about:blank';                   // release the document and PDF.js instance
            var f = lastFocus; lastFocus = null; pageScroll = null;
            if (f && f.isConnected && f.focus) f.focus({ preventScroll: true });
        }
        back.addEventListener('click', close);
        // Focus containment while open: Tab / Shift+Tab past either end of the viewer
        // lands on a sentinel and returns to "Back to inventory". Fallback: focus that
        // still reaches the page behind is returned, and the page scroll restored.
        startSentinel.addEventListener('focus', function () { back.focus(); });
        endSentinel.addEventListener('focus', function () { back.focus(); });
        document.addEventListener('focusin', function (e) {
            if (wrap.hidden || wrap.contains(e.target)) return;
            if (pageScroll) root.scrollTo(pageScroll[0], pageScroll[1]);
            back.focus({ preventScroll: true });
        });
        document.addEventListener('keydown', function (e) {
            if (e.key !== 'Escape' || wrap.hidden) return;
            if (document.fullscreenElement) return;      // browser leaves full screen first
            e.preventDefault();
            close();
        });
        viewer = { open: open, close: close, isOpen: function () { return !wrap.hidden; }, root: wrap, frame: frame };
        return viewer;
    }

    function mount(container, opts) {
        opts = opts || {};
        var fetchImpl = opts.fetch || function (u, o) { return root.fetch(u, o); };
        var now = opts.now || function () { return Date.now(); };
        var state = { query: '', researcher: '', sort: 'newest' };
        var indexed = [], byId = {}, loadedAt = 0, loading = null, loadedOnce = false;

        container.textContent = '';
        var toolbar = el('div', 'sopv-toolbar');
        var searchWrap = el('div', 'sopv-search');
        var input = el('input', 'sop-search-box');
        input.type = 'text';
        input.placeholder = 'Search SOP title or researcher…';
        input.setAttribute('aria-label', 'Search SOPs by title or researcher');
        input.autocomplete = 'off';
        input.spellcheck = false;
        var clear = el('button', 'sopv-clear', '×');
        clear.type = 'button';
        clear.title = 'Clear search';
        clear.setAttribute('aria-label', 'Clear search');
        clear.hidden = true;
        searchWrap.appendChild(input); searchWrap.appendChild(clear);

        var who = el('select', 'sopv-select');
        who.setAttribute('aria-label', 'Filter by researcher');
        var sort = el('select', 'sopv-select');
        sort.setAttribute('aria-label', 'Sort by approval date');
        [['newest', 'Newest first'], ['oldest', 'Oldest first']].forEach(function (o) {
            var opt = el('option', null, o[1]); opt.value = o[0]; sort.appendChild(opt);
        });
        var count = el('span', 'sopv-count');
        count.setAttribute('aria-live', 'polite');
        toolbar.appendChild(searchWrap); toolbar.appendChild(who); toolbar.appendChild(sort); toolbar.appendChild(count);

        var status = el('div', 'sopv-status');
        var list = el('div', 'sopv-list');
        container.appendChild(toolbar); container.appendChild(status); container.appendChild(list);

        function setStatus(text, isError) {
            status.textContent = text || '';
            status.className = 'sopv-status' + (isError ? ' sopv-error' : '');
            status.hidden = !text;
        }

        function fillResearchers() {
            var names = researchersOf(indexed);
            if (state.researcher && names.indexOf(state.researcher) === -1) names.push(state.researcher); // keep the active filter across refresh
            who.textContent = '';
            var all = el('option', null, 'All researchers'); all.value = ''; who.appendChild(all);
            names.forEach(function (n) { var o = el('option', null, n); o.value = n; who.appendChild(o); });
            who.value = state.researcher;
        }

        function renderList() {
            var rows = filterAndSort(indexed, state);
            var frag = document.createDocumentFragment();
            if (!rows.length) {
                frag.appendChild(el('p', 'sopv-empty', indexed.length ? 'No approved SOPs match the current search.' : 'No approved SOPs found'));
            } else {
                var box = el('div', 'sopv-rows');
                rows.forEach(function (sop) {
                    var row = el('div', 'sop-row');
                    var t = el('button', 'sop-col-title sopv-title', sop.title || '(untitled)');
                    t.type = 'button';
                    t.title = 'View ' + (sop.title || 'SOP');
                    t.dataset.sopvOpen = sop.submission_id;
                    var seq = el('span', 'sopv-seq', seqLabel(sop));
                    seq.title = SEQ_TOOLTIP;
                    var action = el('span', 'sop-col-action');
                    var view = el('button', 'sop-dl-btn', 'View');
                    view.type = 'button';
                    view.dataset.sopvOpen = sop.submission_id;
                    view.setAttribute('aria-label', 'View ' + (sop.title || 'SOP'));
                    action.appendChild(view);
                    row.appendChild(t);
                    row.appendChild(el('span', 'sop-col', sop.researcher || '—'));
                    row.appendChild(seq);
                    row.appendChild(el('span', 'sop-col', 'Approved ' + formatDate(sop.approved_at)));
                    row.appendChild(action);
                    box.appendChild(row);
                });
                frag.appendChild(box);
            }
            list.replaceChildren(frag);
            count.textContent = counterText(rows.length, indexed.length);
            clear.hidden = !input.value;
        }

        function load() {
            if (loading) return loading;
            setStatus(loadedOnce ? '' : 'Loading SOP inventory…');
            count.textContent = loadedOnce ? 'Refreshing…' : '';
            loading = fetchImpl(LIST_URL, { credentials: 'include' }).then(function (resp) {
                if (!resp.ok) throw new Error('HTTP ' + resp.status);
                return resp.json();
            }).then(function (data) {
                indexed = index(data && data.sops);
                byId = {};
                indexed.forEach(function (r) { byId[r.sop.submission_id] = r.sop; });
                loadedAt = now(); loadedOnce = true;
                setStatus('');
                fillResearchers();
                renderList();
            }).catch(function (err) {
                if (root.console) root.console.error('SOP inventory error:', err);
                setStatus(loadedOnce ? 'Could not refresh the SOP inventory; showing the previously loaded list.' : 'Error loading SOP inventory', true);
                if (loadedOnce) count.textContent = counterText(filterAndSort(indexed, state).length, indexed.length);
            }).then(function () { loading = null; });
            return loading;
        }

        input.addEventListener('input', function () { state.query = input.value; renderList(); });
        clear.addEventListener('click', function () { input.value = ''; state.query = ''; renderList(); input.focus(); });
        who.addEventListener('change', function () { state.researcher = who.value; renderList(); });
        sort.addEventListener('change', function () { state.sort = sort.value; renderList(); });
        list.addEventListener('click', function (e) {
            var btn = e.target.closest ? e.target.closest('[data-sopv-open]') : null;
            if (!btn || !list.contains(btn)) return;
            var sop = byId[btn.dataset.sopvOpen];
            if (sop) getViewer().open(sop, btn);
        });

        fillResearchers();
        setStatus('');

        return {
            /** Called whenever the SOP view becomes visible: loads once, re-fetches only if stale. */
            show: function () {
                if (!loadedOnce || now() - loadedAt > CACHE_TTL_MS) return load();
                return Promise.resolve();
            },
            /** Explicit Refresh: re-fetch, keeping query, filters and sort. */
            refresh: function () { return load(); },
            state: function () { return { query: state.query, researcher: state.researcher, sort: state.sort }; },
            viewer: function () { return viewer; }
        };
    }

    pure.mount = mount;
    return pure;
});
