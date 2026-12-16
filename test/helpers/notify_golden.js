'use strict';
// GLP-NOTIFY 2.0a — byte-for-byte regression baseline for every e-mail NAT-Lab
// renders today: Compose (plain text), the built-in templates, the automated
// notifications (N3 events and the legacy notify.js builders), group-meeting
// e-mails and the exact request NAT-Lab sends to Resend.
//
// Deterministic: fixed clock, fixed configuration, an in-memory stand-in for the
// database (events only) and a fetch stub (no network). Nothing is sent.
//
//   node test/helpers/notify_golden.js --write   (re)writes test/golden/notify-baseline.json
//   test/notify_golden.test.js                   compares the current output with it
//
// The baseline file was written from the unmodified code at 6946067 (main) before
// any GLP-NOTIFY 2 change; it must never be regenerated to make a change pass.
const fs = require('fs');
const path = require('path');

const GOLDEN = path.join(__dirname, '..', 'golden', 'notify-baseline.json');
const NOW = Date.parse('2026-12-16T10:30:00.000Z');

const ENV = {
    NOTIFY_ENABLED: '', NOTIFY_SENDING_ENABLED: 'true', RESEND_API_KEY: 're_golden_fake_key',
    NOTIFY_FROM: 'NAT-Lab GLP <glp@example.test>', NOTIFY_REPLY_TO: 'pi-reply@example.test',
    NOTIFY_PI_EMAIL: 'pi@example.test', NOTIFY_PORTAL_URL: 'https://glp.example.test',
    RESEND_API_URL: '', NOTIFY_TIMEOUT_MS: '', INVESTOR_MEETING_CEO_EMAIL: 'ceo@example.test', INVESTOR_MEETING_CSO_EMAIL: 'cso@example.test',
};

// Plain-text Compose bodies: every behaviour of the current renderer.
const PLAIN_BODIES = {
    simple: 'Dear {{first_name}},\n\nThe lab meeting moves to Thursday.\n\nBest regards,\nFrank',
    links: 'See https://glp.hernandezlab.com/di/access.html. Also (https://example.org/a?b=1&c=2), http://plain.example and javascript:alert(1).\nhttps://x.example/end,',
    escaping: '<script>alert(1)</script> & "quotes" \'single\' `tick` <b>bold</b>',
    unicode: 'Greek αβγδ ΔΩ µ, symbols ± × ÷ ≤ ≥ ≈ ∞ ° Å, accents é ñ ü ç, emoji 🧪🔬✅, sub/sup H₂O 10⁻⁶',
    paragraphs: 'Line one\nLine two\n\n\n\nAfter many blank lines\r\nCRLF line\n\n  indented  \n',
    variables: '{{full_name}} · {{affiliation}} · {{portal_link}} · {{today}} · {{first_name}}',
    meeting: 'The {{meeting_group}} meets on Monday. Zoom: {{zoom_link}}',
    empty_values: 'Hello {{first_name}} from {{affiliation}}.',
};
const RECIPIENTS = {
    regular: { name: 'Ana María Pérez-López', affiliation: 'UNAV' },
    hostile: { name: '<img src=x onerror=alert(1)> Eve\r\nBcc: x@evil.example', affiliation: 'LiU' },
    blank: { name: '', affiliation: '' },
};
const GROUP = { meetingGroup: { name: 'LiU Weekly Meeting', zoom: 'https://liu-se.zoom.us/j/123456789' } };

function withFixedWorld(fn) {
    const RealDate = Date;
    class FixedDate extends RealDate {
        constructor(...a) { if (a.length) super(...a); else super(NOW); }
        static now() { return NOW; }
    }
    const saved = {};
    for (const k of Object.keys(ENV)) { saved[k] = process.env[k]; process.env[k] = ENV[k]; }
    const realFetch = global.fetch;
    global.Date = FixedDate;
    const restore = () => {
        global.Date = RealDate; global.fetch = realFetch;
        for (const k of Object.keys(saved)) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    };
    return Promise.resolve().then(fn).finally(restore);
}

// fetch stub: records exactly what would have gone to Resend.
function captureFetch(sink) {
    global.fetch = async (url, init) => {
        sink.push({ url, method: init.method, headers: init.headers, redirect: init.redirect, body: JSON.parse(init.body) });
        return { ok: true, status: 200, arrayBuffer: async () => Buffer.from('{"id":"golden-id"}') };
    };
}

// In-memory stand-in for the queries notifyEvents.js makes.
function fakePool() {
    const people = {
        RES01: { researcher_id: 'RES01', name: 'Ana María Pérez-López', email: 'res01@example.test', role: 'researcher', active: true },
        SUP01: { researcher_id: 'SUP01', name: 'Sven Supervisor', email: 'sup01@example.test', role: 'supervisor', active: true },
        SUP02: { researcher_id: 'SUP02', name: 'Zoë Ødegaard', email: 'sup02@example.test', role: 'supervisor', active: true },
    };
    const created = new Date('2026-12-10T08:00:00.000Z');
    const subs = {
        S1: { submission_id: 'S1', researcher_id: 'RES01', file_type: 'SOP', created_at: created, workspace_type: 'LAB' },
        S2: { submission_id: 'S2', researcher_id: 'RES01', file_type: 'DATA', created_at: created, workspace_type: 'LAB' },
        S3: { submission_id: 'S3', researcher_id: 'RES01', file_type: 'PRESENTATION', created_at: created, workspace_type: 'LAB' },
        S4: { submission_id: 'S4', researcher_id: 'RES01', file_type: 'REPORT', created_at: created, workspace_type: 'LAB' },
    };
    const entries = {
        E1: { id: 'E1', training_type: 'Cell culture — BSL-2', supervisor_id: 'SUP01', certification_route: 'SUPERVISOR', status: 'PENDING', rejection_comment: null, certified_by: null, pack_id: 'P1', researcher_id: 'RES01' },
        E2: { id: 'E2', training_type: 'qPCR <basics> & "safety"', supervisor_id: null, certification_route: 'PI', status: 'PENDING', rejection_comment: null, certified_by: 'SUP01', pack_id: 'P1', researcher_id: 'RES01' },
        E3: { id: 'E3', training_type: 'Radioisotopes', supervisor_id: 'SUP01', certification_route: 'SUPERVISOR', status: 'REJECTED', rejection_comment: 'Please repeat the\nhands-on part <b>.', certified_by: null, pack_id: 'P1', researcher_id: 'RES01' },
    };
    const pack = { id: 'P1', researcher_id: 'RES01', status: 'SUBMITTED', version: 2, updated_at: new Date('2026-12-12T09:00:00.000Z'), revision_comments: 'Add the\nfume-hood training.', sealed_at: null };
    return {
        async query(sql, params) {
            const p = params || [];
            if (/FROM di_supervisor_researchers/.test(sql)) return { rows: p[0] === 'RES01' ? [people.SUP01, people.SUP02].map(x => ({ researcher_id: x.researcher_id, name: x.name, email: x.email })) : [] };
            if (/FROM di_allowlist s\s+WHERE s\.researcher_id = \$1/.test(sql)) { const x = people[p[0]]; return { rows: x && x.role === 'supervisor' ? [{ researcher_id: x.researcher_id, name: x.name, email: x.email }] : [] }; }
            if (/FROM di_allowlist WHERE researcher_id = \$1/.test(sql)) return { rows: people[p[0]] ? [people[p[0]]] : [] };
            if (/FROM di_submissions s LEFT JOIN workspaces/.test(sql)) return { rows: subs[p[0]] ? [subs[p[0]]] : [] };
            if (/FROM di_revision_requests/.test(sql)) return { rows: [{ id: 'RR1', created_at: new Date('2026-12-11T12:00:00.000Z'), pi_comment: 'Fix figure 2\n& the <legend>.' }] };
            if (/FROM di_training_entries e JOIN di_training_packs/.test(sql)) return { rows: entries[p[0]] ? [entries[p[0]]] : [] };
            if (/FROM di_training_entries WHERE id = \$1/.test(sql)) return { rows: entries[p[0]] ? [{ supervisor_id: entries[p[0]].supervisor_id }] : [] };
            if (/FROM di_training_packs p WHERE p\.id = \$1/.test(sql)) return { rows: p[0] === 'P1' ? [pack] : [] };
            throw new Error('fakePool: unexpected query: ' + sql.slice(0, 80));
        },
    };
}

async function eventsCases(optionsOn) {
    const { createNotifyEvents } = require('../../server/notifyEvents');
    const { CATEGORIES, OPTIONS } = require('../../server/notifyCenter');
    const out = [];
    const settings = { categories: Object.fromEntries(CATEGORIES.map(c => [c.key, true])), options: Object.fromEntries(OPTIONS.map(o => [o.key, optionsOn])) };
    const ev = createNotifyEvents({ pool: fakePool(), getSettings: async () => settings, enqueueEvent: async (e) => { out.push(e); return { ok: true }; }, bulkExcludedIds: () => [], log: () => {} });
    const fire = [
        ['submission.received', { submissionId: 'S1', researcherId: 'RES01', fileType: 'SOP' }],
        ['submission.received', { submissionId: 'S2', researcherId: 'RES01', fileType: 'DATA' }],
        ['submission.received', { submissionId: 'S3', researcherId: 'RES01', fileType: 'PRESENTATION' }],
        ['submission.received', { submissionId: 'S4', researcherId: 'RES01', fileType: 'REPORT' }],
        ['submission.received', { submissionId: 'S1', researcherId: 'RES01', fileType: 'SOP', resubmission: true }],
        ['decision', { submissionId: 'S1', decision: 'APPROVED' }],
        ['decision', { submissionId: 'S2', decision: 'REVISION_NEEDED' }],
        ['decision', { submissionId: 'S3', decision: 'DISCARDED' }],
        ['training.entry_created', { entryId: 'E1' }],
        ['training.entry_created', { entryId: 'E2' }],
        ['training.pack_submitted', { packId: 'P1' }],
        ['training.entry_certified', { entryId: 'E1', by: 'supervisor' }],
        ['training.entry_certified', { entryId: 'E2', by: 'pi' }],
        ['training.entry_rejected', { entryId: 'E3' }],
        ['training.pack_revision', { packId: 'P1' }],
        ['training.pack_sealed', { packId: 'P1' }],
    ];
    const result = {};
    for (const [type, payload] of fire) {
        out.length = 0;
        ev.emit(type, payload);
        await new Promise(r => setTimeout(r, 30));
        result[type + ' ' + JSON.stringify(payload)] = out.map(e => ({ category: e.category, event: e.event, list: e.list }));
    }
    result['recheck pi'] = await ev.recheck({ kind: 'pi' }, 'pi@example.test');
    result['recheck supervisor'] = await ev.recheck({ kind: 'supervisor', supervisor_id: 'SUP01', researcher_id: 'RES01', option: 'cc_decisions' }, 'sup01@example.test');
    return result;
}

async function legacyNotifyCases() {
    const notify = require('../../server/notify');
    const delivered = [];
    notify.setAutomation({ isCategoryEnabled: async () => true, deliver: async (m) => { delivered.push(m); return { ok: true }; } });
    const r = {};
    const wait = () => new Promise(res => setTimeout(res, 30));
    notify.notifySubmissionReceived({ submissionId: 'S1', researcherId: 'RES01', researcherName: 'Ana <María>', fileType: 'REPORT', reportSubcategory: 'MONTHLY_REPORT', uploadedByAutomation: true });
    await wait(); r.submission_received = delivered.splice(0);
    for (const decision of ['APPROVED', 'REVISION_NEEDED', 'DISCARDED']) {
        notify.notifyResearcherDecision({ decision, submission_id: 'S1', researcher_email: 'res01@example.test', researcher_id: 'RES01', researcher_name: 'Ana', approval_comment: 'SECRET', file_name: 'secret.pdf' },
            async () => ({ fileType: 'DATA', submittedAt: new Date('2026-12-10T08:00:00.000Z') }));
        await wait();
        // the decision key contains a random per-event UUID: compared without it
        r['decision_' + decision] = delivered.splice(0).map(m => ({ ...m, dedupeKey: m.dedupeKey.slice(0, 9) + '<random>' }));
    }
    notify.setAutomation(null);
    const sent = []; captureFetch(sent);
    notify.notifyInvestorBookingTeam({ bookingId: 'B1', teamText: 'Booking for <Investor>\nTuesday 10:00' });
    // the investor category is not installed (setAutomation(null)) -> nothing is sent (behaviour recorded)
    await wait(); r.investor_booking_without_category = sent.splice(0);
    notify.setAutomation({ isCategoryEnabled: async () => true });
    notify.notifyInvestorBookingTeam({ bookingId: 'B1', teamText: 'Booking for <Investor>\nTuesday 10:00' });
    await new Promise(res => setTimeout(res, 60)); r.investor_booking = sent.splice(0);
    notify.setAutomation(null);
    return r;
}

async function transportCases() {
    const notify = require('../../server/notify');
    const sent = []; captureFetch(sent);
    const r = {};
    r.deliver_result = await notify.deliver({ event: 'notify.manual', to: ' res01@example.test ', subject: 'Subject\r\nwith break', html: '<p>h</p>', text: 't', idempotencyKey: 'nm-abc' });
    r.deliver_request = sent.splice(0);
    r.batch_result = await notify.sendBatch({ event: 'meeting.invitation', idempotencyKey: 'meeting-k', messages: [{ to: 'a@example.test', subject: 'S1', html: '<p>1</p>', text: '1' }, { to: 'b@example.test', subject: 'S2', html: '<p>2</p>', text: '2' }] });
    r.batch_request = sent.splice(0);
    r.status = notify.status();
    return r;
}

function centerCases() {
    const nc = require('../../server/notifyCenter');
    const notify = require('../../server/notify');
    const r = { textToHtml: {}, renderFor: {}, system_templates: {}, variablesIn: {} };
    for (const [k, body] of Object.entries(PLAIN_BODIES)) {
        r.textToHtml[k] = nc.textToHtml(body);
        for (const [rk, rcpt] of Object.entries(RECIPIENTS)) {
            r.renderFor[k + '/' + rk] = nc.renderFor(rcpt, 'Subject {{first_name}} — ' + k, body, k === 'meeting' ? GROUP : {});
        }
        r.variablesIn[k] = nc.variablesIn(body);
    }
    for (const t of nc.SYSTEM_TEMPLATES) {
        r.system_templates[t.id] = { template: t, rendered: nc.renderFor(RECIPIENTS.regular, t.subject, t.body, t.category === 'group_meetings' ? GROUP : {}) };
    }
    r.constants = { CATEGORIES: nc.CATEGORIES, OPTIONS: nc.OPTIONS, VARIABLES: nc.VARIABLES, MAX_RECIPIENTS: nc.MAX_RECIPIENTS };
    r.meeting_messages = notify.buildMeetingMessages(
        { meeting_date: new Date(2026, 11, 21), meeting_time: '09:30', location_text: 'Room <Galaxy> & Zoom' },
        [{ name: 'Ana María', email: 'a@example.test', slot_type: 'DATA_DEEP' }, { name: 'Zoë <B>', email: 'b@example.test', slot_type: 'DATA_FLASH' }, { name: 'Ole', email: 'c@example.test', slot_type: 'OTHER' }]);
    r.wrap = notify.wrap('Title <x>', '#123456', '<p>body</p>');
    return r;
}

async function collect() {
    return withFixedWorld(async () => ({
        center: centerCases(),
        transport: await transportCases(),
        legacy_notify: await legacyNotifyCases(),
        events_options_off: await eventsCases(false),
        events_options_on: await eventsCases(true),
    }));
}

module.exports = { collect, GOLDEN };

if (require.main === module && process.argv.includes('--write')) {
    collect().then(r => {
        // JSON round trip: Dates become ISO strings exactly as in the comparison
        fs.writeFileSync(GOLDEN, JSON.stringify(JSON.parse(JSON.stringify(r)), null, 1) + '\n');
        console.log('written', GOLDEN, fs.statSync(GOLDEN).size, 'bytes');
    }).catch(e => { console.error(e); process.exit(1); });
}
