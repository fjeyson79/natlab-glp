# Notify editor bundle — reproducible build

The NAT-Lab portal has no frontend build step. The Notify composer's formatting editor
(TipTap) is therefore shipped as **one pre-built, pinned, committed file**:

| File | Purpose |
|---|---|
| `public/js/vendor/notify-editor-3.31.4.js` | IIFE bundle; defines `window.NotifyEditorKit` only |
| `public/js/vendor/notify-editor-3.31.4.js.sha256` | SHA-256 written by the build |

The bundle is **not** a runtime dependency of the server: nothing here is added to the
root `package.json`, and `node_modules/` of this folder is git-ignored.

## Pinned inputs

| Package | Version |
|---|---|
| @tiptap/core, @tiptap/pm, @tiptap/starter-kit | 3.31.4 |
| @tiptap/extension-highlight, -subscript, -superscript, -image | 3.31.4 |
| esbuild | 0.28.2 |

All transitive versions (ProseMirror etc.) are fixed in `package-lock.json`.
`@tiptap/extension-image` is bundled for GLP-NOTIFY 2.2 (inline images); the 2.1 editor
does not register it, so image nodes can be neither inserted nor pasted.

## Build

```sh
cd tools/notify-editor-build
npm ci --ignore-scripts      # exact versions from package-lock.json
npm run build                # writes the bundle and its .sha256
```

Expected result for 3.31.4 (verified by two independent builds, byte-identical):

- size: 400,274 bytes (127,501 gzipped)
- SHA-256: `4c1b2f05f758ab8ef7e38a2817262d16321f8f092ea38e697f81db2158f21573`
- Subresource Integrity: `sha384-auVT0KzbcOVYA1F3dauWD35M0WmmT6Va6Z8FFa00iRS/z4m1VXz1DDKjHAt1Gcb9`

`public/js/notify-editor.js` loads the bundle lazily with this SRI value, so a modified
file is refused by the browser; `test/notify_rich.test.js` checks the SHA-256 and the pins.

## Upgrading

1. Change every version in `package.json` together; `npm install --ignore-scripts`.
2. Rename the output (`notify-editor-<version>.js`) in `build.js`, `entry.js` and
   `public/js/notify-editor.js`.
3. Build twice from a clean `node_modules` and confirm identical SHA-256.
4. Compute the SRI: `openssl dgst -sha384 -binary <file> | openssl base64 -A`.
5. Update the SRI in `public/js/notify-editor.js`, the hashes above and in the test.
6. Re-run `npm test` and the browser validation (composer, paste, fallback).

Security: the editor is only an input aid. The server rebuilds every formatted message from
its own allowlist (`server/notify2/rich.js`), whatever the browser sends.
