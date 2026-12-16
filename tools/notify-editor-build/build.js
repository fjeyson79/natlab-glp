'use strict';
// Reproducible build of public/js/vendor/notify-editor-3.31.4.js.
//   cd tools/notify-editor-build && npm ci --ignore-scripts && npm run build
// The versions are pinned exactly in package.json and package-lock.json; the same inputs give
// the same bytes (test/notify_rich.test.js checks the committed bundle against the recorded SHA-256).
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const esbuild = require('esbuild');

const OUT = path.join(__dirname, '..', '..', 'public', 'js', 'vendor', 'notify-editor-3.31.4.js');
esbuild.build({
    entryPoints: [path.join(__dirname, 'entry.js')],
    bundle: true, format: 'iife', platform: 'browser', target: ['es2020'], minify: true,
    legalComments: 'eof', charset: 'utf8', sourcemap: false, write: false,
    banner: { js: '/* NAT-Lab Notify editor — TipTap 3.31.4 (MIT), built by tools/notify-editor-build (see README.md). Do not edit. */' },
}).then((r) => {
    const bytes = r.outputFiles[0].contents;
    fs.mkdirSync(path.dirname(OUT), { recursive: true });
    fs.writeFileSync(OUT, bytes);
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(OUT + '.sha256', `${sha}  notify-editor-3.31.4.js\n`);
    console.log(`${path.relative(process.cwd(), OUT)}  ${bytes.length} bytes  sha256 ${sha}`);
}).catch((e) => { console.error(e); process.exit(1); });
