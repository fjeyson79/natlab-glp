// SOP-NAV 1.0 — SOP Inventory pure logic (no DOM, no network).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const sop = require('../public/js/sop-inventory.js');

const rows = [
    { submission_id: 'a1', title: 'PCR Setup Protocol', researcher: 'Ana Ström', version: 1, approved_at: '2026-03-01T10:00:00Z' },
    { submission_id: 'b2', title: 'Cell culture passaging', researcher: 'Bo Lind', version: 2, approved_at: '2026-06-15T10:00:00Z' },
    { submission_id: 'c3', title: 'PCR cleanup', researcher: 'Bo Lind', version: 1, approved_at: '2026-01-10T10:00:00Z' },
    { submission_id: 'd4', title: 'Undated SOP', researcher: 'Cy Öberg', version: 1, approved_at: null },
];
const ids = (list) => list.map(r => r.submission_id);
const run = (state) => ids(sop.filterAndSort(sop.index(rows), { query: '', researcher: '', sort: 'newest', ...state }));

test('default: all rows, newest approval first, undated last', () => {
    assert.deepStrictEqual(run({}), ['b2', 'a1', 'c3', 'd4']);
});

test('oldest-first sort keeps undated rows last', () => {
    assert.deepStrictEqual(run({ sort: 'oldest' }), ['c3', 'a1', 'b2', 'd4']);
});

test('search is case-insensitive and matches title or researcher', () => {
    assert.deepStrictEqual(run({ query: 'pcr' }), ['a1', 'c3']);
    assert.deepStrictEqual(run({ query: 'PCR' }), ['a1', 'c3']);
    assert.deepStrictEqual(run({ query: 'bo lind' }), ['b2', 'c3']);
});

test('multiple terms are ANDed across title and researcher', () => {
    assert.deepStrictEqual(run({ query: 'pcr bo' }), ['c3']);
    assert.deepStrictEqual(run({ query: '  Setup   ana ' }), ['a1']);
    assert.deepStrictEqual(run({ query: 'pcr zzz' }), []);
});

test('accent-insensitive matching (ö / Ö / o)', () => {
    assert.deepStrictEqual(run({ query: 'oberg' }), ['d4']);
    assert.deepStrictEqual(run({ query: 'STRÖM' }), ['a1']);
});

test('researcher filter combines with search', () => {
    assert.deepStrictEqual(run({ researcher: 'Bo Lind' }), ['b2', 'c3']);
    assert.deepStrictEqual(run({ researcher: 'Bo Lind', query: 'culture' }), ['b2']);
});

test('version number is not searchable (it is not a document revision)', () => {
    assert.deepStrictEqual(run({ query: 'version' }), []);
});

test('researcher list is unique and sorted', () => {
    assert.deepStrictEqual(sop.researchersOf(sop.index(rows)), ['Ana Ström', 'Bo Lind', 'Cy Öberg']);
});

test('counter text', () => {
    assert.strictEqual(sop.counterText(4, 4), '4 SOPs');
    assert.strictEqual(sop.counterText(1, 1), '1 SOP');
    assert.strictEqual(sop.counterText(2, 4), 'Showing 2 of 4 SOPs');
    assert.strictEqual(sop.counterText(0, 0), '');
});

test('sequence label is "#N" (never "Version N")', () => {
    assert.strictEqual(sop.seqLabel({ version: 3 }), '#3');
    assert.strictEqual(sop.seqLabel({ version: null }), '');
    assert.match(sop.SEQ_TOOLTIP, /not a document revision/);
});

test('viewer URL targets the existing authorized route, inline, through the hosted PDF.js viewer', () => {
    assert.strictEqual(sop.fileUrl('a1'), '/api/di/download/a1');
    assert.strictEqual(sop.viewerSrc('a1'), '/pdfjs/web/viewer.html?file=%2Fapi%2Fdi%2Fdownload%2Fa1#pagemode=none');
    // hostile ids stay inside the encoded file parameter
    assert.strictEqual(sop.viewerSrc('x?download=true&y=#z'),
        '/pdfjs/web/viewer.html?file=' + encodeURIComponent('/api/di/download/x%3Fdownload%3Dtrue%26y%3D%23z') + '#pagemode=none');
    assert.doesNotMatch(sop.viewerSrc('a1'), /download=true/);
});

test('module has no HTML-string rendering of data and no NAT-Lab-specific values', () => {
    const src = fs.readFileSync(path.join(__dirname, '../public/js/sop-inventory.js'), 'utf8');
    assert.doesNotMatch(src, /innerHTML|insertAdjacentHTML|outerHTML|document\.write/);
    assert.doesNotMatch(src, /FJH2|natlab|nat-lab|hernandez|setInterval|setTimeout/i);
});
