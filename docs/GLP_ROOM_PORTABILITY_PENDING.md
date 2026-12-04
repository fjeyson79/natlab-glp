# GLP Room — pending portability issues

Issues in the shared portal code that must be resolved **before distributing future
GLP Room installation packages to independent laboratories**. Each entry stays open
until a fix is reviewed and approved; recording it here changes no behaviour.

| ID | Status | Area | Registered |
|---|---|---|---|
| GRP-001 | OPEN — blocks next external GLP Room package | SOP Inventory endpoint | 2026-12-04 (SOP-NAV 1.0) |

## GRP-001 — Hardcoded researcher exclusion in the SOP Inventory query

- **Where:** `server.js`, `GET /api/di/sop-inventory` — `WHERE ... AND s.researcher_id <> 'FJH2'`.
- **Problem:** a NAT-Lab-specific researcher ID is hardcoded. It is also present in the
  GLP Room build snapshot, so an independent installation would silently apply a NAT-Lab
  rule (and could hide a legitimate SOP if that ID were ever reused there).
- **Related observation (same query):** `version_number` is
  `ROW_NUMBER() OVER (PARTITION BY s.researcher_id ...)` — the Nth approved SOP of that
  researcher, not a document revision. Since SOP-NAV 1.0 the UI shows it only as `#N`
  with an explanatory tooltip and omits it from the viewer header.
- **Not fixed in SOP-NAV 1.0** by explicit instruction (no `server.js` / backend changes).
- **Resolution options (to be decided):** exclude by role (e.g. PI accounts) or by a
  per-installation configuration value instead of a literal ID; or drop the exclusion.
- **Exit criteria:** no installation-specific literals in the inventory query; NAT-Lab
  inventory contents unchanged after the fix; GLP Room build re-verified.
