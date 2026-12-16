'use strict';
// GLP-NOTIFY 2.0a — every e-mail NAT-Lab renders today must stay byte-for-byte
// identical (plain-text Compose, built-in templates, automated notifications,
// group meetings, the Resend request). See test/helpers/notify_golden.js.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const { collect, GOLDEN } = require('./helpers/notify_golden');

test('Notify regression baseline: output is byte-identical to the 2.0a golden file', async () => {
    const expected = JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
    const actual = JSON.parse(JSON.stringify(await collect()));
    for (const section of Object.keys(expected)) {
        for (const key of Object.keys(expected[section])) {
            assert.deepStrictEqual(actual[section][key], expected[section][key], `${section} › ${key} changed`);
        }
    }
    assert.deepStrictEqual(Object.keys(actual).sort(), Object.keys(expected).sort());
});
