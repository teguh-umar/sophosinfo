# sophosinfo 0.1.0-rc1 — implementation plan

Spec: `docs/superpowers/specs/2026-12-04-sophosinfo-design.md` (approved by the user 2026-12-04).
Executor: the owning Claude session, inline (user decision 2026-12-04; exception to hub §0 rule 10).
Models: `plugins/Github` (githubrepos 0.2.0) and `plugins/Backup Info` (backupinfo 0.5.x).

## Global constraints (every task)

- Test first where the code is pure: failing check, code, passing check. One commit per task, English message,
  author Teguh DHAMAR.
- `php -l` on every changed PHP file; `php tests/run_all.php` ends with `SUITES OK`.
- Fixtures use invented data only (charter §6): `ep-0001`, `host-a.example.test`, `192.0.2.x`,
  `02:00:00:00:00:0x`, serials `SN-TEST-0001`. Never values from the probe or the user's notes file.
- Read-only toward Sophos: the client sends `POST /api/v2/oauth2/token` and `GET` on an allowlist of paths only.
  `tamper-protection` is never on the list.
- No secret in any output, log, exception message, fixture or page. Fixtures use the literal fake secret
  `secret-xyz` and token `token-xyz`; tests check that neither leaks.
- Keys `INT UNSIGNED`, dates `TIMESTAMP NULL`, vendor policy dates outside 1970-01-02 … 2038-01-18 stored NULL.
- Cron and CLI paths never apply entity restriction (§4 entity rule 10). Session reads always do.
- `lib/pgnsuite/*` and `front/pgnsuite.settings.php` are byte-identical copies of `shared/pgnsuite/`.

## Deviations from the spec decided while planning

- **Endpoint lists are the plugin's own report tables** (as `githubrepos`' repository page), not core
  `Search::show()`: the Servers / Workstations switch, per-kind columns, filters, paging and CSV need one
  restricted query anyway, and the page stays testable offline. Entity restriction is applied by the plugin
  (`getEntitiesRestrictCriteria` on `endpoints.entities_id`).
- The `assets` table carries `itemtype` + `items_id` (not `computers_id`) so the Computer search options can join
  it with core's `itemtype_item` join, as backupinfo's do; it also holds the derived health, last seen and link
  method of the chosen endpoint for those search options.

## Tasks

1. **Scaffold.** `setup.php` (version `0.1.0-rc1`, hooks wired as each class lands), `hook.php`, `composer.json`,
   governance files from `shared/governance` (LICENSE, NOTICE, CHARTER, SECURITY, CITATION, AGENTS, README
   skeleton), `CHANGELOG.md`, `lib/pgnsuite/*` + `front/pgnsuite.settings.php` copies, `install/pgnsuite.sha256`,
   tests harness (`bootstrap.php`, `run_all.php`, stubs), `setup_test` (version, hooks) and `shared_test` (SHAs).
2. **Rights, schema, install/uninstall.** `RightDefinition`, `RightSeeder`, `Profile`; `install.php` DDL for the
   seven tables, rights seeding (Super-Admin full every run), cron registration; `uninstall.php` (tables by prefix,
   the plugin's own `ItemAntivirus` rows by remembered id, cron, rights, config). `schema_test`, `rights_test`.
3. **Config, Connection.** `Config` (context `plugin:sophosinfo`, validation), `Connection` (CommonDBTM, entity,
   encrypted secret, never rendered), `ConnectionInput` (pure). `config_test`, `connection_test`.
4. **Sophos client.** `Sophos\Client` (token, whoami, paged endpoints/alerts, licences; path allowlist; error
   body parser; redaction; injectable transport), `Sophos\SophosException`, `Sophos\Shape` (shape-tolerant
   readers). `client_test`.
5. **Mappers.** `Sophos\EndpointMapper`, `AlertMapper`, `LicenseMapper` (date clamp, raw JSON kept,
   covers-default from product name). `mapper_test`.
6. **Matching.** `Matching\Normalize` (hostname, serial placeholders, MAC, IPv4), `Matching\Matcher` (pure:
   locks, order hostname → serial → MAC → IP-proposal, ambiguity stops the chain). `matcher_test`.
7. **Cache and match store.** `Sync\CacheDiff` (pure upsert/delete plan by Sophos id), `Sync\Store` (DB apply in
   one transaction), `Matching\ComputerIndex` (DB lookups in a connection's scope), `Sync\MatchService`
   (decisions survive, entity stamping). `cache_test`.
8. **Antivirus row.** `Antivirus\AvPlan` (pure: chosen endpoint, values, licence end date by type, change check),
   `Antivirus\AvWriter` (ItemAntivirus add/update/delete by remembered id, `assets` table). `antivirus_test`.
9. **Cron.** `Cron::cronSync` (per connection: fetch all → refuse empty-onto-full → apply caches → match →
   antivirus; failure keeps the cache and records the reason), `queueNow()`, `cronInfo()`. `cron_test` with fakes.
10. **Pages.** `Report` (restricted queries, kind filter, counts from the same where), `Kind` (pure switch),
    `Csv`; fronts `overview.php`, `endpoint.php` (Servers | Workstations | All), `coverage.php`, `alert.php`,
    `decision.php`; Twig templates. `report_test`, `template_test`.
11. **Asset section, Setup, menu, search options, manual.** `AssetSection` (order 110), `SearchOptions`
    (8400–8402), `Menu` (order 95), `SuiteConfig` (order 95) + `config.php` / `config.form.php` /
    `connection(.form).php`, `TestConnection`, `Manual` + `manual.php`. `menu_test`, `asset_section_test`.
12. **Release candidate.** `SelfCheck` + `tools/selfcheck.php`, `tools/build_zip.py` (allowlist + guards),
    README, CHANGELOG, build `sophosinfov0.1.0-rc1.zip`, tag `0.1.0-rc1` (local), hub §7 entry, staging install.
