# `sophosinfo` — Sophos Central ↔ GLPI asset correlation

**Status:** design, awaiting the user's approval. Names claimed and numbers allocated (hub §2, 2026-12-04).
**Date:** 2026-12-04 · **Session:** `sophos-info-c3` · **Suite plugin #16** · **Display name:** "Sophos Info"
**Hub:** `_pgn-glpi-suite.md` (§0 protocol, §2 registry, §5 contracts) and `_pgn-glpi-suite-patterns.md` (§4).
**Models:** `githubrepos` (connection, cache, correlation with locked human decisions, coverage page, asset
section) and `backupinfo` (per-asset status written onto the asset, policy/coverage, hourly sync).

---

## 1. Intent and why

Endpoint protection is managed in **Sophos Central** (Intercept X / XDR), and assets are managed in **GLPI**.
Nothing joins the two, so nobody can answer from GLPI:

- which Computers have Sophos installed, and which do not;
- whether the protection on a given asset is healthy, current and tamper-protected;
- how many licences are bought, how many are used, and when they end;
- which assets have open Sophos alerts.

The plugin reads Sophos Central and puts that information on the GLPI asset, where it can be searched,
filtered and reported like any other attribute.

## 2. Goals

1. **Licences:** per Sophos licence, the product, quantity, current usage, start and end date.
2. **Installed base:** the number of devices with the Sophos agent, by type (workstation / server), OS and
   health, and how many of them are matched to a GLPI Computer.
3. **Per-asset EDR/antivirus record:** for each matched Computer, the installed Sophos products and versions,
   health (overall / threats / services, with the names of services that are not running), tamper protection,
   isolation, online state, last seen, Sophos group. Shown in the asset's ICT Tools tab.
4. **Core Antivirus tab:** the plugin keeps **one row of its own** in the Computer's core *Antivirus* tab
   (`ItemAntivirus`) up to date (§9).
5. **Alerts:** the open Sophos alerts, on a list page and on each matched asset. Display only.
6. **Correlation:** each Sophos endpoint is matched to a GLPI Computer (§8), and a coverage page lists what does
   not match on either side.

## 3. Non-goals

- **No write to Sophos, ever.** Only `GET` calls (plus the OAuth token `POST`). No alert acknowledgement, no
  isolation, no scan, no policy change, even though the API offers them (`allowedActions`).
- No tickets and no riskregister `Finding` from alerts in this version (user decision D3). Noted in §12.
- No SIEM event history in this version (§12).
- Only `Computer` (D4). Network devices, firewalls and mobile devices are out of scope.
- No user manual written here: §0 rule 9 sends manuals to Copilot.

## 4. Anti-goals — what would make this a failure even if it ran

- **Reading or storing a tamper-protection password.** `GET /endpoint/v1/endpoints/{id}/tamper-protection`
  returns the endpoint's tamper password and its previous passwords (seen in the probe, §13). The client must
  never call it. A test pins the list of paths the client may call.
- **Taking over, or fighting, the GLPI Agent's antivirus rows.** Core inventory matches existing antivirus rows by
  (name, version), dynamic or not, and deletes dynamic rows it no longer reports
  (`src/Glpi/Inventory/Asset/Antivirus.php:117-158`, GLPI 11.0.13). The plugin's row must never look like an
  agent row, and the plugin never edits or deletes a row it did not create (§9).
- **A silent correlation:** "0 unprotected Computers" because the pull failed. A failed or partial pull changes
  nothing and does not refresh the "last synced" stamp (§4: a failed pull must not destroy or freshen the cache).
- **Leaking the client secret** into the page, `glpi_logs`, an error message or a URL.
- **A cross-entity disclosure.** Entities are separate companies (§4 entity rule 13).

## 5. Decisions the user made (2026-12-04)

| # | Decision | Chosen |
|---|---|---|
| D1 | "Antivirus field on the asset" | The **core Antivirus tab** (`ItemAntivirus`) on the Computer. Not a Fields-plugin container. |
| D2 | Match key, in order | **Hostname → serial number → MAC → IP.** |
| D3 | Alerts in v1 | **Display only** (asset section and a list page). No ticket, no Finding. |
| D4 | GLPI itemtype | **Computer only.** Workstations and servers alike. |
| D5 | Follow the pattern of | `backupinfo` and `githubrepos`. |
| D6 | Information wanted | Licences; total devices with the agent; per-asset EDR/antivirus record; alerts. |
| D7 | Endpoint list | **Split into Servers and Workstations** (non-server); the split also applies to the other pages where it fits (§11). |

## 6. Decisions I made (my call, open to correction)

| # | Decision | Why |
|---|---|---|
| C1 | **One connection per entity** (a Sophos Central *tenant* per subsidiary), with the client id, the encrypted client secret, entity and child-entities switch. Tenant id and data region are **read from `whoami`**, not typed. | §4 entity rule 3. `whoami` returns the tenant id and its regional API host, so the admin types only the two credentials and no URL ever travels in a form (§0 rule 11). |
| C2 | **Tenant credentials only** in v1. A credential whose `whoami` says `organization` or `partner` is refused with that reason. | Organisation/partner credentials need a tenant loop and the `X-Organization-ID` / `X-Partner-ID` headers; not needed for the tenant in hand. Deferred, §12. |
| C3 | HTTP through **`Toolbox::callCurl()`** with `$curl_info`, like `githubrepos`. | GLPI's proxy and `isUrlSafe()` apply, and the real HTTP status is available (§4). |
| C4 | Errors: read the **body**, not only the status. Sophos answers `{"error","message","correlationId"}`. 400/401/403/404/429/5xx each give a failed sync whose reason (message + correlation id, never the token) is shown in Setup. | §4: never trust a vendor's HTTP status alone. The correlation id is what Sophos support asks for. |
| C5 | The access token (1 h) is **kept in memory for one run only**, never stored. The refresh token in the token response is ignored. | Nothing to leak at rest. One token covers a run (~12 calls for ~4,300 endpoints). |
| C6 | **Hourly** cron, plus a "Sync now" button that queues the cron (never pulls inline). | Health and alerts change during the day; one run is about a dozen API calls. "Sync now" follows `githubrepos` C14 (~490 s web timeout). |
| C7 | IP is the **weakest** key: a match found **only** by IP is a *proposal* that a person accepts, not an automatic link. | Laptops move between networks and DHCP reuses addresses; an automatic IP link would attach one Computer's protection state to another. Hostname, serial and MAC matches are automatic. |
| C8 | A person's decision (accept, reject, link by hand, "deliberately not mapped") **locks** the row; changing the value sets the lock. | §4: an override that needs a separate tick is silently undone by the next sync. Same as `githubrepos` C2. |
| C9 | Several endpoints may point at one Computer (a re-imaged or cloned machine). The asset section lists all of them; the Antivirus row is written from the **most recently seen** one. | The probe shows ~35 endpoints flagged `cloned`. Hiding the extras would hide the problem. |
| C10 | The Antivirus row's **name is fixed: "Sophos Central"**, `is_dynamic = 0`, and the plugin remembers the row's **id** in its own table. | The agent reports names like "Sophos Intercept X" from Windows Security Center; a fixed, different name means core inventory never matches the row (D1, §4 anti-goal). Finding the row by id, not by name, means the plugin never touches a row a person made. |
| C11 | `is_uptodate` = health **services** are `good` **and** last seen within N days (Setup, default 7). `is_active` = a protection product (`endpointProtection` or `interceptX`) is `installed`. `signature_version` stays **empty**. | The API gives no virus-definition version; writing the agent version there would mislead. Services health includes the update service. |
| C12 | Licence end date → the Antivirus row's `date_expiration`. Which licence covers workstations and which covers servers is a **Setup choice per licence**, defaulted from the product name ("Server"). | The two licences in the probe are a user licence and a server licence; matching by name alone is a guess, so it is shown and overridable. |
| C13 | Store each Sophos record's **raw JSON** next to the derived columns. | §4: audit/log tables keep the source payload, so a misread field is fixed without a re-pull. |
| C14 | The asset display is a **section of the shared ICT Tools asset tab**, not a tab of its own. | §5 asset-tab contract. |
| C15 | Uninstall drops the plugin's tables, rights, cron and config, **and deletes the Antivirus rows the plugin created** (by remembered id). | Charter §7: uninstall removes what the plugin made; those rows would otherwise stay as stale "Sophos Central" entries. |
| C16 | First version is **`0.1.0-rc1`**. | §0 rule 8. |

## 7. Constraints

- GLPI 11.0.x (staging runs 11.0.13), PHP 8.2+, nginx + php-fpm with a ~490 s request timeout: sync runs only
  from cron.
- **Egress from the production GLPI server** to `id.sophos.com:443`, `api.central.sophos.com:443` and the tenant's
  regional host (`api-<region>.central.sophos.com:443`; the user's tenant is `us03`). Not yet requested. Step 1 of
  the runbook is a reachability test; if closed, the plugin installs and configures but syncs nothing.
- Suite rules from day one: `INT UNSIGNED` keys, `TIMESTAMP NULL` dates (vendor policy dates ≥ 2038-01-19
  stored as NULL, §4 rule 2e), shared `lib/pgnsuite/` files byte-identical with `-text`, ICT Tools menu, Setup
  section, Manual link, entity rule, no count badges, WAF-safe requests (§0 rule 11), zip from an allowlist.
- **Rate limits:** Sophos applies per-tenant request limits; on 429 the run stops, keeps the cache and reports it.

## 8. Correlation (D2)

**Scope:** a connection's own entity, its children when recursive, and any entities explicitly added to it
(§4 rule 3). Only non-deleted, non-template Computers in that scope are candidates.

Per endpoint:

0. **A locked row wins** and is never changed by a sync. If it now contradicts the data (e.g. the hostname no
   longer matches), the row is listed under "check" on the coverage page, not re-pointed.
1. **Hostname.** Sophos `hostname`, lower-case, domain suffix removed, against Computer `name` treated the same.
   One hit → linked (`match_method = hostname`).
2. **Serial number.** Sophos `serialNumber` against Computer `serial`, exact after trimming. Known placeholder
   serials ("To be filled by O.E.M.", "System Serial Number", "Default string", "0", empty) are ignored.
   One hit → linked (`serial`).
3. **MAC address.** Any Sophos `macAddresses` entry against `glpi_networkports.mac` of Computers. All-zero,
   broadcast and **any MAC that occurs on more than one Computer** (VPN and virtual adapters) are ignored.
   One Computer → linked (`mac`).
4. **IP address.** Any Sophos `ipv4Addresses` entry against `glpi_ipaddresses` of Computers. One Computer →
   **proposal** only (C7), accepted or rejected by a person.
5. **Ambiguity is never resolved silently.** Two or more candidates at a step → the endpoint is "ambiguous",
   listed with every candidate and its entity, and the later steps are not tried.
6. No hit at any step → "no GLPI Computer".

Every link says how it was made. Rows and counts on every page come from one restricted query (§4).

**Entity stamping (§4 rule 3):** an endpoint row takes the matched Computer's entity; an unmatched one stays with
the connection's entity. Licences belong to the connection's entity. An alert takes its endpoint's entity, or the
connection's when it has none (tenant-level alerts such as account health checks).

## 9. The core Antivirus row (D1)

For each Computer with at least one linked endpoint, after a **complete** pull:

| `ItemAntivirus` field | Value |
|---|---|
| `name` | `Sophos Central` (fixed, C10) |
| `manufacturers_id` | the Manufacturer chosen in Setup (default: an existing one named "Sophos"; 0 if none) |
| `antivirus_version` | version of the installed `endpointProtection` product, else `interceptX`, else the agent version |
| `signature_version` | empty (not provided by the API, C11) |
| `is_active` | 1 when `endpointProtection` or `interceptX` is `installed` |
| `is_uptodate` | 1 when services health is `good` and last seen ≤ N days (C11) |
| `date_expiration` | end date of the licence that covers this endpoint's type (C12) |
| `is_dynamic` | 0 |

- Written through `ItemAntivirus->add()` / `->update()`, **only when a value changed**, so the Computer's history
  shows real changes only.
- The row id is kept in the plugin's `assets` table (§10). When a Computer no longer has any linked endpoint (after
  a complete pull), the plugin deletes **its own** row by that id. Rows it did not create are never touched.
- Before writing, the plugin checks that the remembered row still exists and still belongs to that Computer; if a
  person deleted it, it is created again and the Setup page says how many were re-created in the last run.

## 10. Data model

All tables `glpi_plugin_sophosinfo_*`; `id` and `*_id` columns `INT UNSIGNED`; dates `TIMESTAMP NULL`.

| Table | Holds | Entity |
|---|---|---|
| `connections` | name, client id, client secret (encrypted with `GLPIKey`, listed in `secured_fields`), tenant id and region host (from `whoami`), `id_type`, active flag, last sync start/end, status, reason, counts | owns its entity (+ `is_recursive`) |
| `connections_entities` | additional entities a connection covers (§4 rule 3) | — |
| `endpoints` | one row per Sophos endpoint: Sophos id (UNIQUE per connection), hostname, type, OS platform/name/version, is_server, IPv4 list, MAC list, serial, agent version, products (code/version/status), health overall/threats/services, services not running, tamper enabled, isolation, online, group name, associated person login, cloned, last seen, registered at, raw JSON | stamped at ingest (§8) |
| `matches` | endpoint ↔ Computer: `computers_id` (0 = deliberately not mapped), `match_method` (`hostname`/`serial`/`mac`/`ip`/`manual`/`none`), `status` (`linked`/`proposed`/`ambiguous`/`rejected`), `is_locked`, decided by / at | the Computer's entity, else the connection's |
| `assets` | one row per Computer that has the plugin's Antivirus row: `computers_id` (UNIQUE), `itemantiviruses_id`, chosen endpoint, last written values hash | the Computer's entity |
| `alerts` | open alerts: Sophos alert id (UNIQUE per connection), endpoint Sophos id, category, type, severity, description, raised at, raw JSON | §8 |
| `licenses` | Sophos licence id, identifier, product code and name, type, quantity, usage count and its date, start/end date, perpetual, unlimited, covers (workstation/server/both, C12), raw JSON | the connection's |

- `endpoints`, `alerts` and `licenses` are a **cache of Sophos**: upserted on the Sophos id after every page of the
  pull succeeded, rows not returned are deleted in the same pass. `matches` holds human decisions and survives
  every sync, keyed on the Sophos endpoint id (a renamed device keeps its id).
- The Sophos alerts API returns only alerts that are still open, so `alerts` is the current set, not a history.
- Config context `plugin:sophosinfo`: stale-after days (7), proposals on/off for IP (on), placeholder serial list,
  Manufacturer for the Antivirus row.

## 11. What the user sees

1. **ICT Tools → Sophos Info** (shared sector `pgnsuite`), with **Manual** link:
   - **Overview:** licence cards (product, used / quantity, end date, days left), endpoint totals by type, OS and
     health, matched vs not matched, open alerts by severity. Each figure says which entities it covers and when
     the data was read.
   - **Endpoints, split in two (user, 2026-12-04): Servers and Workstations.** One page with a bordered
     `btn-group` switch **Servers | Workstations | All** (not `.nav-pills`, §4). Each button is a real URL with a
     short key (`?kind=server`, `?kind=workstation`, `?kind=all`; WAF-safe), so paging and sorting keep the chosen
     list (§4: the open tab lives in the URL). Default: **Servers**. The split is by the Sophos endpoint `type`
     (`server` / `computer`), which matched `os.isServer` on every endpoint in the probe; a mismatch, if one ever
     appears, is shown under Servers with a note. Each list is a GLPI search list (entity-owning itemtype, so
     `Search::show()` restricts) with a fixed type criterion, and its count says which list it is
     ("Servers: N"). Columns differ where it helps:
     - **Servers:** hostname, OS, health (overall / threats / services), services not running, tamper, isolation,
       last seen, linked Computer, Sophos group.
     - **Workstations:** hostname, OS, health, tamper, online, last seen, associated user login, linked Computer.
   - The same split runs through the other pages: the **Overview** shows servers and workstations as two
     blocks (totals, health, matched / not matched, and the licence that covers each type, C12); the
     **Coverage** lists (b) and (d) and the **Alerts** list carry the same Servers / Workstations / All switch.
     Coverage list (a), Computers with no Sophos endpoint, cannot use the Sophos type and is not split.
   - **Coverage:** (a) Computers in scope with no Sophos endpoint; (b) endpoints with no Computer; (c) proposals
     (IP) and ambiguous endpoints, with Accept / Reject / pick a Computer; (d) endpoints not seen for N days;
     (e) locked links that now contradict the data. Each list shows "N of M" and has a CSV export (formula
     injection guarded).
   - **Alerts:** open alerts with severity, category, type, raised at, endpoint and linked Computer.
2. **Computer form → ICT Tools tab → "Sophos" section:** the endpoint record(s) (§2 goal 3), how each was linked,
   and the newest alerts for it ("showing N of M", link to the Alerts page). No pager (§5).
3. **Core Antivirus tab** on the Computer: the "Sophos Central" row (§9).
4. **Setup → ICT Tools → Sophos Info** (wrench in Setup > Plugins): connections (client id, client secret written
   once and shown as "set / not set", entity, child entities, added entities), "Test connection" (token + `whoami`,
   shows tenant type and region, never the secret), last sync result and counts, licence coverage choice (C12),
   options.
5. **Search options on Computer** (core search and saved searches): Sophos health, Sophos last seen, Sophos link
   method.
6. **Dashboard cards** (group "Sophos"): licence usage, endpoint health. Right-checked, entity-restricted.

### Names and numbers (claimed and allocated 2026-12-04, hub §2)

| Resource | Value |
|---|---|
| Plugin key / directory | `sophosinfo` (source folder `plugins/Sophos Info`) |
| PSR-4 | `GlpiPlugin\Sophosinfo\` → `src/` |
| Tables | `glpi_plugin_sophosinfo_*` (§10) |
| Config context | `plugin:sophosinfo` |
| Rights | `plugin_sophosinfo_config` (READ/UPDATE: Setup, connections, Accept/Reject, Sync now) · `plugin_sophosinfo_view` (READ: pages, asset section, cards). Super-Admin full on every install. |
| Cron | `GlpiPlugin\Sophosinfo\Cron::Sync` (hourly, `MODE_EXTERNAL`; one connection's failure never stops the others) |
| Secured field | `glpi_plugin_sophosinfo_connections.client_secret` |
| Menu order | **95** (allocated by the orchestrator 2026-12-04) |
| ICT Tools config-tab order | **95** (allocated 2026-12-04) |
| AssetTab section | `sophosinfo-endpoint`, order **110**, band 110–119 (allocated 2026-12-04; backupinfo owns 100–109) |
| Search option IDs on Computer | **8400–8409** (allocated 2026-12-04) |

### Endpoints (§0 rule 11 / charter §5)

`front/overview.php`, `front/endpoint.php` (+ `endpoint.form.php`, read-only), `front/coverage.php`,
`front/decision.php` (POST: ids and a short action key), `front/alert.php`, `front/connection.php` /
`connection.form.php` (POST; secret in the body only), `front/pgnsuite.settings.php`, `front/manual.php`.
No URL, JSON or free text in any GET/POST parameter except the secret and the connection name, both POST.

## 12. Deliberately deferred

- **Tickets and riskregister Findings from alerts** (D3). The `alerts` table keeps severity, category and type so a
  later version can do it without a re-pull.
- **SIEM events** (`/siem/v1/events`): high-volume history (updates, web-control, reboots) with a short server-side
  window and a cursor. The common alerts API already covers the per-asset alerts asked for.
- Organisation / partner credentials (several tenants under one credential), C2.
- Other itemtypes (D4), the Sophos firewall and mobile products.
- Entity transfer of plugin rows: next major version (§4 rule 14).

## 13. Probe evidence (2026-12-04, read-only, test tenant, aggregate counts only)

Run from the developer laptop with the user's test credential; nothing written to Sophos.

- Token `POST https://id.sophos.com/api/v2/oauth2/token` (client credentials, `scope=token`): 200, `expires_in` 3600.
- `GET /whoami/v1`: `idType = tenant`, regional host `api-us03…`, matching the user's notes.
- `GET /endpoint/v1/endpoints?view=full&pageSize=500`: ~4,300 endpoints in 9 pages (`pageFromKey`/`nextKey`,
  max page size 500); ~600 servers; Windows / Linux / macOS. MAC present on 99.7%, serial on ~60%, IPv4 on 99.5%.
  Products seen: `coreAgent`, `endpointProtection`, `interceptX`, `xdr`, `mtr`, `deviceEncryption`, `ztna`, each
  with `installed` / `notInstalled`. Health values `good` / `bad` / `suspicious` / `unknown`.
  **No virus-definition version anywhere in the endpoint record** (hence C11).
- `GET /endpoint/v1/endpoints/{id}`: same keys as the list. `/{id}/tamper-protection` returns the tamper password
  (anti-goal, §4). `/{id}/scans`: 404.
- `GET /common/v1/alerts?pageSize=1000`: a few dozen open alerts; most carry `managedAgent.id` (= endpoint id);
  severities `high` / `medium`; categories protection, runtime detections, device health, policy, malware, PUA.
- `GET https://api.central.sophos.com/licenses/v1/licenses` (with `X-Tenant-ID`): two term licences (user and
  server), each with quantity, `usage.current.count`, start and end date (2027), `perpetual`, `unlimited`.
- `GET /siem/v1/events` needs `limit ≥ 200` (400 otherwise).
- `GET /account-health-check/v1/health-check`: 200 (not used in v1).

## 14. Verification plan

- Offline (`php tests/run_all.php`, no GLPI): hostname/serial/MAC/IP normalisers and the placeholder lists; the
  match order and the ambiguity rule; IP → proposal only; the lock rule; a partial pull changes nothing; the
  Antivirus value mapping (C11/C12) and "write only on change"; the 2038 clamp on licence dates; the error-body
  parser; the client's allowed-path list (no `tamper-protection`); every response field read through shape-tolerant
  helpers (§4); shared-file SHAs. Fixtures use invented data only (charter §6).
- Staging (`0.1.0-rc1`): install, Setup, Test connection against the real tenant, one sync, pages render, crawl
  clean, uninstall removes tables, rights, cron, config **and** the plugin's Antivirus rows only.
- Production (user runs it): egress test; install + activate; secret encrypted in DB and `********` in history;
  one sync; licence and totals against Sophos Central's own screens; a Computer with a GLPI-Agent antivirus row
  keeps that row and gains a separate "Sophos Central" row; after a second inventory run neither row has
  changed hands; a sub-entity user sees only its entity's rows.
- `cache:clear` in the deploy checklist (Twig templates).

---

**Nothing is built from this document until the user approves it.** After approval: implementation plan → handoff to OpenCode (§0 rule 10) or inline work for small parts →
`0.1.0-rc1` in this folder's own git repo.
