# GLP-NOTIFY 2.0 — Architecture Assessment and Implementation Plan

Date: 2026-12-16 · Status: assessment only. No code changed, nothing pushed, deployed, migrated or sent.
NAT-Lab baseline: `natlab-glp` main `6946067` · Reference: `toucan-consortium` `491f580` (NOTIFY-IMG 1, 2, 3, H).

---

## 1. What exists today

### NAT-Lab Notify (N1–N3)

| Layer | File | Role |
|---|---|---|
| Transport | `server/notify.js` (365 lines) | The only Resend client: `deliver()` sends one address with an idempotency key, bounded timeout (≤15 s), one retry. Automated builders (`wrap()`, submission/decision/meeting mails). |
| Centre | `server/notifyCenter.js` (822 lines) | Schema (`ensureSchema` at startup, **not** the migrations folder), settings and gates, audiences, `renderFor()`, outbox worker, routes `/api/notify/*` (all `requirePI`). |
| Events | `server/notifyEvents.js` (272 lines) | N3 automatic categories. These are separate from Compose. |
| UI | `public/js/notify-pi.js` (310 lines, vanilla JS, no build step), `public/css/notify.css` | Compose, Templates, History and Automation, mounted in `pi-dashboard.html#tab-notify` |
| Tests | `test/notify.test.js`, `test/notify_center.test.js` (`node --test`) | Rendering, escaping, variables, categories |

Tables: `notify_settings`, `notify_templates`, `notify_messages`, `notify_recipients`. Messages and recipients are append-only (delete and truncate triggers). A frozen `sent_subject`, `sent_text` and `sent_html` is stored per recipient.

Facts that shape this plan:

1. **Body = plain text.** `renderFor()` (`notifyCenter.js:223`) escapes the text, auto-links `https://`, and wraps it in a fixed shell. That shell has a **navy text banner "NAT-Lab | GLP"** (no logo image) and a footer line. The `body` column carries `CHECK (length(body) <= 20000)` on both `notify_messages` and `notify_templates`.
2. **There are no persistent drafts.** Compose state lives only in browser memory (`S.compose`). `POST /drafts` creates a `DRAFT` row only at "Prepare to send". That row is then confirmed or discarded straight away. A page reload loses the compose.
3. **The preview** renders for the first resolved recipient only, inside `iframe sandbox=""`.
4. **History** shows only `sent_text` of the first recipient in a `<pre>`. `sent_html` is stored but never displayed.
5. **Request size.** `app.use(express.json())` (`server.js:58`) has the default 100 KB body limit.
6. **Same-origin guard.** A global `requireSameOrigin` already covers every state-changing route.
7. **R2.** There is one private bucket (`R2_BUCKET`). Every listing or export is prefix-scoped (`di/`, `latest/`, explicit prefixes). Nothing enumerates the bucket root, so a new `notify-images/` prefix is untouched by exports and storage stats.
8. **GLP Room** builds from a pinned NAT-Lab snapshot plus overlay (`glp-room-dist/rules/v0.7/pins.js`). It pins declarations in `notify.js`, such as `wrap`, `config`, `DEFAULT_PORTAL` and the exports. In `notifyCenter.js` it pins `CATEGORIES`, the header comment and several text anchors. A lab profile (S-13) supplies groups, templates and branding.

### TOUCAN-MRSA reference (Next.js 15 / React 19 / TypeScript / Prisma)

| Module | Lines | Nature |
|---|---|---|
| `lib/notify/rich.ts` | 322 | Pure. `notify-rich-v1` JSON document stored in `body`. The server **rebuilds** it from an allowlist and never accepts HTML. `renderDoc()` produces email-safe inline-styled HTML plus a plain-text version. Legacy plain bodies keep their old renderer. |
| `lib/notify/images.ts` | 197 | Pure. Byte-level PNG and JPEG validator and cleaner: chunk and CRC walk, metadata stripped, animation, WebP, GIF and SVG refused. Holds the limits. |
| `lib/notify/image-store.ts` | 129 | Content-addressed private R2 store `notify-images/<sha256>.<ext>`, put-if-absent, SHA re-verified on every read, `cid:` inline attachments. |
| `lib/notify/header.ts` | 71 | Pure. Header `standard` / `none` / `custom` per message (`params.header`). Absent means standard, byte for byte. |
| `lib/email/send.ts` | +16 | Adds `attachments[].content_id` for inline images and a 30 s timeout when images are present. |
| `RichEditor.tsx`, `image-client.ts`, `CidFrame.tsx`, `HeaderPicker.tsx` | 279 / 117 / 63 / 110 | TipTap 3.31.4 editor (React), browser optimisation (≤1200 px, WebP converted, metadata dropped), sandboxed preview with `cid:` resolved to `data:` URIs by the parent, header picker. |
| Migration `20261127120000_notify_images` | 31 | One table `NotifyImage`, CHECK constraints, triggers that refuse update, delete and truncate. |
| Verify scripts | ~1,000 | Unit tests and database tests for rich, images and header. |

## 2. What can be reused

The two stacks differ: NAT-Lab is Express with CommonJS and vanilla JS, and TOUCAN is Next, React and TypeScript. So **logic is ported and code is never shared**. Neither repo imports anything from the other.

| TOUCAN component | Reuse | NAT-Lab adaptation |
|---|---|---|
| `images.ts` (PNG/JPEG validator, limits, CID helpers) | **Port almost verbatim** (TS→JS) | Image id format: NAT-Lab uses UUIDs (`gen_random_uuid()`), not cuid, so `isImageId` and the `CID_SRC` regex change. This is the highest-value reuse: security-critical and already validated. |
| `rich.ts` (allowlist rebuild, `renderDoc`, `plainToDoc`, `safeHref`) | **Port, extend** | (a) Link field `{{portal_link}}` instead of `{{portalLink}}`; also `{{zoom_link}}` (allowed only with a single meeting group, which is the existing rule). (b) **New marks `superscript` and `subscript`** → `<sup>`/`<sub>`. (c) Colours come from the NAT-Lab brand (navy `#1a365d`) through an injected style object. |
| `header.ts` | **Port** | "Standard" is the existing NAT-Lab banner. "Custom" replaces the banner row. "None" removes it. Absent or `null` means standard. |
| `image-store.ts` | **Port, rewrite storage calls** | `pg` instead of Prisma. NAT-Lab `getR2Client()` with `PutObjectCommand` + `IfNoneMatch: '*'`, which gives put-if-absent. Console `[NOTIFY]` logs without addresses, in place of `workspaceAudit`. |
| `send.ts` inline attachments | **Small change to `notify.js#deliver`** | An optional `attachments` parameter. When it is absent, the JSON sent to Resend is **unchanged** (no `attachments` key). A separate timeout applies when images are present (`NOTIFY_TIMEOUT_IMAGES_MS`, default 30 s). |
| `image-client.ts` `optimise()` | **Port verbatim** | Browser APIs only (`createImageBitmap`, canvas). |
| `NotifyImage` TipTap node | **Port verbatim** | The image route becomes `/api/notify/images/:id`. |
| `CidFrame.tsx` | **Rewrite (~40 lines vanilla)** | Same rule: the frame stays `sandbox=""` and the parent swaps `cid:` for validated `data:image/(png\|jpeg)` URIs. |
| `RichEditor.tsx` toolbar and image panel, `HeaderPicker.tsx` | **Rewrite in vanilla JS**, same TipTap config | React cannot be reused. The extension configuration, paste rules and link validation are copied unchanged. |
| Verify scripts | **Port test cases** to `node:test` | Plus new cases for sub/superscript, emoji and symbols, and NAT-Lab variables. |
| Audiences, reminders, budget, readiness, institutions, actions | **Not reused** | Per §5 of the brief, the NAT-Lab recipient system stays exactly as it is. |

**Genuinely new**, not covered by TOUCAN's validation, so it gets full validation:

- Superscript and subscript marks.
- The special-character, Greek, scientific-symbol and emoji picker. It only inserts Unicode text, so no new schema element is needed.
- Variable chips in the editor.
- Persistent drafts.
- Per-recipient preview.
- HTML History view.

## 3. Key decisions and recommendations

**Editor technology: vendored TipTap bundle (recommended).** The alternative is a hand-written `contenteditable` editor, which relies on deprecated `execCommand`, cleans pastes poorly and duplicates validated work.

- Pin exactly TOUCAN's versions: `@tiptap/core`, `starter-kit`, `extension-highlight`, `extension-image` and `pm` at 3.31.4, plus `extension-subscript` and `extension-superscript` at the same version.
- Build **once** with esbuild into one self-contained file, `public/js/vendor/notify-editor-3.31.4.js` (estimated 250–350 KB minified, about 100 KB gzip). Commit it with its SHA-256.
- The build tooling lives in `tools/notify-editor-build/` with **its own** `package.json` and lockfile. The production `package.json` and the GLP Room require-graph rule (9a) are unaffected: **no new runtime dependency** on Railway.
- The bundle loads lazily, only when the Notify tab is opened.

**Document model: identical `notify-rich-v1` format.** It is stored in the existing `body` column. Any body not starting with `{"format":"notify-rich-v1"` is legacy plain text and **keeps using the current `renderFor`/`textToHtml` path unchanged**. That guarantees byte-identical output for plain messages and templates.

**Plain templates opened in the editor.** These are converted with `plainToDoc`, with `https://` runs turned into link marks so the current auto-link behaviour survives. If the PI does not change the document, the **original plain text is sent**. TOUCAN uses the same "unchanged baseline" pattern. So using a built-in template as-is still produces today's exact e-mail.

**Limits (keep TOUCAN's; they fit NAT-Lab).**

- 1.5 MB per image after cleaning, 4000 px a side, 16 MP.
- 10 images and 4 MB in total per message.
- Display width 80–552 px, preset sizes 200/360/480/552.
- 200 MB cap on unique stored Notify images.

The 200 MB cap is about 2% of R2's free 10 GB and negligible next to lab data. At most 60 recipients × 4 MB means ≤ 240 MB of upload to Resend per campaign: acceptable, with 600 ms spacing already in place. Scientific figures are optimised to 1200 px wide, which is plenty for e-mail at 552 px (2× retina).

**Header: per message only, never in templates or globally.** This follows the TOUCAN rule. Templates stay reusable content. *(Decision for Frank; see §9.)*

**Indentation.** TOUCAN supports list indentation (Tab / Shift-Tab, five levels). Paragraph indentation would be a new attribute (`indent` 0–3 → `margin-left`). *(Decision for Frank.)*

## 4. Database changes

All changes are additive and idempotent, applied in `ensureSchema()` (the existing Notify mechanism). This means **deploying is the schema change**, so it falls under the production-release approval in 2.4.

| Change | Detail |
|---|---|
| New table `notify_images` | `id UUID`, `sha256 CHAR(64) UNIQUE`, `object_key UNIQUE` with CHECK `= 'notify-images/'‖sha256‖'.png'\|'.jpg'`, `content_type IN ('image/png','image/jpeg')`, `bytes 1..1572864`, `width/height 1..4000`, `w*h ≤ 16e6`, `first_message_id`, `created_by`, `created_at`. Triggers refuse UPDATE, DELETE and TRUNCATE (immutable, like TOUCAN). |
| `notify_messages.header JSONB NULL` | `NULL` means standard header. Every existing row stays standard and renders unchanged. |
| Body length | The rich JSON is larger than its text. Replace the unnamed `CHECK (length(body) <= 20000)` on `notify_messages.body` and `notify_templates.body` with a named `≤ 200000` check. The **visible-text** limit stays 20,000 characters, enforced in code. |
| Nothing else | `notify_recipients` is unchanged: `sent_html` already holds the frozen HTML, which will contain `cid:` references. |

Request size: a path-scoped `express.json({ limit: '300kb' })` for `/api/notify`, registered before the global parser. Every other route keeps 100 KB.

## 5. Storage, delivery and security

- **Storage.** NAT-Lab's own R2 bucket, prefix `notify-images/`, private. The key is derived on the server from the SHA-256 of the cleaned bytes: content-addressed, deduplicated and written only if absent. Nothing is ever deleted automatically. Exports and listings ignore the prefix (verified: all are prefix-scoped).
- **Upload** `POST /api/notify/images`. `requirePI`, same-origin guard, multer memory storage limited to about 1.9 MB, one file. The draft must exist and still be a `DRAFT`. The browser's optimisation is never trusted: the server parses and cleans the bytes. The response carries the id and size only, never a storage address.
- **Read** `GET /api/notify/images/:id` (PI only, for the editor, preview and History). The SHA is re-verified. Headers: `Content-Security-Policy: default-src 'none'; sandbox`, `nosniff`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: private, immutable`. Any miss returns 404.
- **Delivery.** Images travel as **CID inline attachments**. Recipients never fetch anything, so there are no tracking pixels and no public URLs.
  - At confirm, every image is checked for existence and integrity **before anything is queued**.
  - Each delivery re-reads and verifies its images, cached per run. An unavailable image means `FAILED` (never `UNCERTAIN`), so "Re-send failed" works.
  - The test send attaches images the same way.
- **Content.** The browser never sends HTML. The document is rebuilt from the allowlist, every value is escaped and every style is inline. Variables are filled into text nodes after escaping and stay single-line. Links are `https://`, `mailto:`, `{{portal_link}}` or `{{zoom_link}}` only. Emoji, Greek and accented characters are plain UTF-8 text, as in subjects today.
- **Preview and History** use `iframe sandbox=""`. The parent swaps `cid:` for validated `data:` URIs, and stored HTML is never modified.
- **Isolation.** Separate code copies, the NAT-Lab bucket, database and Resend workspace `fjeyson` through the existing `RESEND_API_KEY` / `NOTIFY_FROM` (`glp@hernandezlab.com`) / `NOTIFY_REPLY_TO` / `NOTIFY_PI_EMAIL`. There is no new credential or variable except the optional image timeout. A guard test asserts that no TOUCAN identifiers, domains or workspace names appear in NAT-Lab Notify code.

## 6. Functional changes per area (what stays untouched)

| Area | Change | Untouched |
|---|---|---|
| Compose | Rich editor (bold, italic and underline; highlight; H2/H3; bullet and numbered lists with indent; links; sub/superscript; symbol, Greek and emoji picker; undo and redo; images), variable chips, header picker, **Save draft / Open draft** | Recipient panel (all, researchers, supervisors, LIU/UNAV/JOINT, institution filter, individuals), eligibility, dedup, bulk exclusions, `MAX_RECIPIENTS` 60 |
| Drafts | New: `PUT /drafts/:id` (DRAFT + manual only, lenient validation), a draft list (History filter `status=DRAFT`), auto-save on first image insert (images need a draft id) | Confirm → freeze → claim → worker, the typed-count confirmation for more than 10 recipients, idempotency keys, discard (status only, never deleted) |
| Preview | Renders rich body, header and images. A **recipient selector** shows any resolved recipient's personalised version | Server-side resolution; the browser never supplies addresses |
| Templates | The editor is available. Rich templates are stored in `notify-rich-v1`, and plain ones remain valid | Built-in `SYSTEM_TEMPLATES` (plain text, read-only), duplicate and archive |
| History | Shows the frozen `sent_html` per recipient in the sandboxed frame (with images), plus the plain text | Statuses, resend rules (FAILED, UNCERTAIN only with acknowledgement), polling, append-only |
| Automation and automatic e-mails | **None.** `notify.js` builders, `notifyEvents.js`, categories and options stay unchanged; no new automatic communication | All gates: global switch, manual switch, emergency pause, test recipient only for tests, rate limits |

## 7. GLP Room compatibility

- **New code goes in separate generic modules** under `server/notify2/`: `rich.js`, `images.js`, `imageStore.js`, `header.js`. They contain **no lab name, colour, domain or credential**. Branding (banner text, colour, footer) and storage come in through parameters. NAT-Lab defaults reproduce today's bytes exactly.
- **Edits to pinned files stay small and localized.**
  - `notify.js`: an optional parameter on `deliver`; `wrap`, `config` and `DEFAULT_PORTAL` are untouched.
  - `notifyCenter.js`: the render dispatch, the schema additions and the new routes. `CATEGORIES`, the header comment and the pinned text anchors are untouched.
- **Adoption path.** A future **GLP Room R0.8+** rules version re-pins the new baseline commit, adds the notify2 files to the manifest and adds the vendored bundle hash. It also maps the banner text and colour to the lab profile (S-13 already supplies templates and groups) and goes through the established build → validate → sign → release flow.
- **Frozen releases** (v0.7 and earlier, TALDEKI R0.7) are pinned to older baselines and are **not affected**. Nothing is deployed to TALDEKI.

## 8. Implementation sequence, validation and rollback

**2.0a: regression baseline (before any change).**

- Run `npm test`.
- Add **golden-file tests** capturing today's exact output of:
  - `renderFor` (plain bodies, all 7 built-in templates, meeting-group variables);
  - every automated builder (submission, decision ×3, training categories via `notifyEvents`, meeting messages);
  - the Resend request JSON produced by `deliver`.
- These must stay byte-identical through 2.1–2.3.

**2.1: rich-text composer** (branch `feature/notify-2`).

1. Port `rich.js` with sub/sup and NAT-Lab variables, plus unit tests.
2. Body-limit schema change and the path-scoped JSON limit.
3. Vendored editor bundle and build tool.
4. Vanilla editor UI: toolbar, symbol and emoji picker, variable chips.
5. Persistent drafts.
6. Per-recipient preview.
7. Rich templates.
8. HTML History view (no images yet).

**2.2: images and headers.**

1. Port `images.js` (validator) with TOUCAN's test corpus.
2. `notify_images` table and `imageStore.js` (put-if-absent).
3. Upload and read routes.
4. `deliver` attachments and timeout.
5. Pre-queue and per-delivery verification.
6. `cid` preview and History frame.
7. `header.js`, the `header` column and the picker.

**2.3: integrated validation.** Run the brief's §11 matrix:

- Unit and golden tests.
- Database tests against a **local disposable Postgres**: immutability triggers, append-only rules, dedup, the 200 MB cap, confirm races.
- R2 against a test prefix or a local S3 stub.
- A security pass: malformed and polyglot images, HTML/JS injection through the document, links and alt text, CSRF, oversize bodies.
- Rendering checks in Gmail web, Outlook (desktop and web) and Apple Mail, sent **only to `NOTIFY_PI_EMAIL`** through the test path.
- An isolation guard and a GLP Room pin-impact report.

**2.4: release.** Only after explicit approval: merge, deploy (which runs `ensureSchema`), production smoke test with the test recipient only, closure report.

**Rollback.**

- The schema is additive, so old code ignores `header` and `notify_images`, and the relaxed CHECK is harmless.
- **Risk:** old code would treat an open *rich* DRAFT or rich template as plain text and could send the raw JSON.
- The rollback runbook therefore first sets open rich drafts to `DISCARDED` and archives rich templates, then reverts the code.
- Sent history is safe either way: old code shows `sent_text`.
- R2 images remain (immutable, private, inert).

## 9. Decisions needed from Frank before 2.1

1. **Editor:** a vendored, pinned TipTap bundle (recommended) or a hand-made editor?
2. **Indentation:** list indentation only (as in TOUCAN), or also paragraph indentation?
3. **Header in templates:** per message only (as in TOUCAN, recommended), or may a template carry a header?
4. **Limits:** keep TOUCAN's image limits (recommended), or adjust them?
