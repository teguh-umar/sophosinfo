# Changelog

## 0.3.3 (2026-12-15)

The code of this release is the code of 0.3.3-rc1, unchanged (0.3.3-rc1 passed the upgrade test from 0.3.2 on
staging). This release ships the shared suite r9 (ConfigTab r9 and the shared settings page; Menu r3, AssetTab r3
and the loader unchanged), the `nosemgrep` marker with its reason on the outgoing call in `src/Sophos/Client.php`,
and the test that pins its URL safety argument. The user manual is updated to 0.3.3.

## 0.3.3-rc1 (unreleased)

- **Shared suite r9** (suite commit `6d07832`, cleared by the orchestrator): ConfigTab r9 fetches the suite manifest
  only if GLPI's server-side URL allowlist accepts it, and the shared settings page checks the login first. The
  sub-nav shows plugin names only. Menu r3, AssetTab r3 and the loader are unchanged. `install/pgnsuite.sha256` is
  updated to the r9 copy.
- **Security scan:** the outgoing call in `src/Sophos/Client.php` carries a `nosemgrep` marker for the rule
  `glpi-outgoing-http-without-url-allowlist`, with its reason. The call passes `true` as GLPI's URL safety check,
  so the finding is a false positive (reported upstream as parime/glpi-plugin-security#71). A new test in
  `tests/client_test.php` fails if that argument stops being the literal `true`.
- **Repository:** the suite CI files (`.github/`) are now kept in the repository too. They are not part of the zip.
- No change to the plugin's own behaviour, schema, Api or pages.

## 0.3.2 (2026-12-15)

The code of this release is the code of 0.3.2-rc2, unchanged. 0.3.2-rc1 was installed on the production server
before this release. By the owner's decision, the shared suite r8 rides this ordinary release and was not installed
on its own (0.3.2-rc2 passed the upgrade test on staging). This release ships the shared suite r8 (ConfigTab r8,
Menu r3, AssetTab r3 and the loader; rc2, replacing the ConfigTab r7 of rc1) and the GitHub-CI skip in
`shared_test.php` (rc1). The user manual is updated to 0.3.2.

## 0.3.2-rc2 (unreleased)

- **Shared suite r8** (approved by the owner on 2026-12-15; suite commit `282146f`): a small shared loader
  (`lib/pgnsuite/load.php`) picks the **newest copy** of each shared class (ConfigTab, Menu, AssetTab) among the
  active suite plugins, whichever plugin GLPI loads first. Until now the first plugin loaded supplied the class, so an
  older copy could hide newer features such as the "Plugin version" box. On any problem the loader falls back to this
  plugin's own copy, as before.
  - Ships ConfigTab r8, Menu r3, AssetTab r3, the loader and the shared settings page byte-identical to the suite's
    copies; `install/pgnsuite.sha256` lists all five.
  - `setup.php` loads the three classes through the loader instead of `class_exists` + `require_once`.
- No change to the plugin's own code, schema, Api or pages.

## 0.3.2-rc1 (unreleased)

- **Shared ConfigTab r7** (suite commit `f871b21`, approved by the user): a "Plugin version" box at the top of the
  PGN Suite settings page. `install/pgnsuite.sha256` is updated to the r7 copy.
- **Tests on the public GitHub repo:** `shared_test.php` compares the shared files with the suite folder
  `shared/pgnsuite`, which the public repo does not have. When that folder is absent **and** the tests run on GitHub
  Actions, the comparison is skipped (shown as SKIP); the pin in `install/pgnsuite.sha256` is still checked.
  Anywhere else a missing suite folder still fails, as before.
- No change to the plugin's own code, schema, Api or pages.

## 0.3.1 (2026-12-10)

The code of this release is the code of 0.3.1-rc1, unchanged. 0.3.1-rc1 was installed on the production server
before this release, and its selfcheck passed. This release contains the Antivirus row's `date_mod` refreshed on each
good sync (rc1). The user manual is updated to 0.3.1.

## 0.3.1-rc1 (unreleased)

- **The Antivirus row's `date_mod` is refreshed on every good sync** (the user's decision, for grcmanager's ISO A.8.7
  evidence; grcmanager treats an Antivirus row older than 7 days as stale).
  - Until now an unchanged "Sophos Central" row was left alone, so its `date_mod` showed the last real change.
  - Now, at the end of each sync run, every unchanged row of the plugin gets `date_mod` = now, but only when its
    endpoint comes from a connection that synchronised **successfully in that run**.
  - A row from a connection whose sync failed keeps its `date_mod`, so a stuck sync still shows as stale.
  - Only `date_mod` is written, directly. No value changed, so no line is added to the Computer's history and no
    hook runs.
  - Changed rows were already written through GLPI (with history), and that is unchanged.
  - The cron log line adds "(N date refreshed)".
- No change to the pages, the schema, the Api or the values written.

## 0.3.0 (2026-12-09)

The code of this release is the code of 0.3.0-rc2, unchanged. 0.3.0-rc2 was installed on the production server
before this release, and its selfcheck passed. This release contains:
- tickets created by hand from the five Sophos findings, which the user confirmed (rc1);
- coverage exceptions for Computers that cannot run Sophos (rc2);
- read API revision 3: `ticketSummary()` and `computers_excepted`.

The user manual is updated to 0.3.0.

## 0.3.0-rc2 (unreleased)

0.3.0-rc1 was installed on the production server and its selfcheck passed. The user confirmed the five findings and
asked for coverage exceptions.

- **Coverage exceptions**, for Computers that cannot run Sophos (for example an HCI host that may not get an
  EDR/AV agent).
  - **Marking a Computer:** on Coverage > "Computers without Sophos", a user with the Sophos Info configuration
    right marks a Computer as an exception. The mark needs:
    - a reason: HCI / hypervisor host, appliance or embedded system, operating system not supported by Sophos,
      vendor support forbids an agent, or other;
    - a short note, which is required.
  - **What changes:** the Computer leaves that list and appears on a new tab, **Exceptions**. That tab shows the
    reason, the note, who marked it and when, a "Remove exception" button and CSV export.
  - **The Computer's Sophos tab** shows the exception and its reason instead of "No Sophos endpoint is linked".
  - **The note is plain text, 3 to 200 characters**, checked on the server: letters, digits, spaces and `. , : ; ( ) /
    # & + ' _ -` only. Markup, quotes, URLs and code characters are refused, so the WAF has nothing to flag.
  - The POST carries the Computer id, an action key (`set` / `remove`), the reason key, the note and the CSRF token.
    The server checks the Sophos Info configuration right and that the Computer is readable, not deleted and not a
    template.
- **New table** `glpi_plugin_sophosinfo_exceptions`, one row per Computer. The Selfcheck checks it, and uninstall
  drops it.
- **Read API revision 3** (contract `Api::VERSION` still 1):
  - `coverageSummary()` no longer counts an excepted Computer in `computers_without_sophos`;
  - a new key, `computers_excepted`, gives their number;
  - `ticketSummary()` reports `revision: 3`.
  So the grcmanager coverage KRI no longer treats an HCI host as uncovered.

## 0.3.0-rc1 (unreleased)

- **Tickets from Sophos findings, created by hand.** No cron creates tickets. A person creates one with a button.
  - The five findings, judged per GLPI Computer at the last synchronisation:
    - health bad;
    - an open high-severity alert;
    - tamper protection off;
    - no protection package;
    - not seen for more than the configured days.
  - The judgement uses the Computer's most recently seen linked endpoint, like its Antivirus row. High-severity
    alerts count on every linked endpoint.
  - **Where:**
    - the Computer's Sophos tab has a "Findings" block before "Open alerts";
    - Coverage has a new list, "Findings and tickets", with one row per Computer and finding, a Finding filter, the
      Servers / Workstations / All switch and CSV export.
  - Each finding shows its open ticket as a link ("Ticket #N"). If there is none, a user with the Ticket CREATE
    right sees a "Create ticket" button.
  - **The button posts ids only** (Computer id, finding key) with the CSRF token, and disables itself on submit.
    The ticket title and text are built on the server.
  - **Before creating, the server checks:**
    - the Ticket CREATE right;
    - that the Computer is readable;
    - that the finding still holds;
    - that no open ticket from Sophos Info exists for the same Computer and finding. If one exists, the page opens
      that ticket and does not create a new one.
  - **The ticket:**
    - type Incident;
    - in the Computer's entity, with the Computer linked;
    - plain-text-like HTML: no style, no script, no links;
    - externalid `sophosinfo:<computer>:<finding>:<row>`.
  - **Ticket template:** an optional setting, "Ticket template for findings", in Settings.
    - Its predefined fields (category, technicians, group, urgency, ...) are applied to the ticket.
    - A mandatory field that is not predefined refuses the ticket with a message naming the field.
  - Sophos Info never edits, solves or closes a ticket. A ticket counts as open while its status is new, assigned,
    planned or waiting.
- **New table** `glpi_plugin_sophosinfo_tickets` (Computer, entity, finding, ticket, creator). The Selfcheck checks
  it, and uninstall drops it. The tickets themselves stay in GLPI.
- **Read API revision 2** (`Api::REVISION = 2`, contract `Api::VERSION` still 1).
  - It adds `ticketSummary(array $entityIds)`, which returns:
    - the open tickets per finding;
    - the total;
    - the list of open tickets (id, finding, opened at, status), newest first;
    - the sync time and state.
  - It returns ids and keys only and never throws.
  - Its first caller is grcbridge (grcmanager KRI "Sophos open tickets"). Callers guard with
    `method_exists(Api::class, 'ticketSummary') && Api::REVISION >= 2`.

## 0.2.0 (2026-12-09)

Its code is the code of 0.2.0-rc2, unchanged. 0.2.0-rc2 was installed on the production server before this release
and its selfcheck passed. This release contains the read API for grcbridge (rc1), ConfigTab r6 and the user manual
for 0.2.0 (rc2).

## 0.2.0-rc2 (unreleased)

- **ConfigTab r6** (the suite's shared settings page; byte-identical copy of the canonical file). Each plugin's
  entry in the ICT Tools settings sub-navigation shows its version, and a read-only "Versions" section lists every
  suite plugin's version and ConfigTab revision. The hook, the public methods and CONTRACT_VERSION 1 are unchanged.
- **User manual updated to 0.2.0:** filter buttons, "Seen within N days" with the GLPI Agent work list recipe, the
  Setup licence message, and the read API for administrators.

## 0.2.0-rc1 (unreleased)

- **Public read API for other suite plugins**, `GlpiPlugin\Sophosinfo\Api`, contract version 1. Its first caller is
  grcbridge, which fills grcmanager KRIs.
  - `coverageSummary(array $entityIds, string $kind = 'all')` gives figures over exactly the given entities: linked
    Computers, Computers without Sophos, health (good / suspicious / bad / unknown), stale, no package, tamper
    protection off, open alerts per severity, and the sync time and state.
  - `computerStatus(int $computersId)` gives one Computer's Sophos status, or null when it has no linked endpoint.
  - Both read the cache of the last sync only, with no Sophos call and no write.
  - They return counts and flags only: never a name, address, user or Sophos id.
  - A Computer is counted once, through its most recently seen linked endpoint.
  - Neither method throws: on an error they return null or zeros with `sync_ok = false`.
  - Callers guard with `Plugin::isPluginActive('sophosinfo') && class_exists(Api::class) && Api::VERSION >= 1`.
- No change to the pages, the schema or the sync.

## 0.1.2 (2026-12-09)

Its code is the code of 0.1.2-rc2, unchanged. 0.1.2-rc2 was installed on the production server before this release.
This release contains the "seen within N days" filter from rc1 and the filter buttons from rc2.

## 0.1.2-rc2 (unreleased)

- **Filters look like buttons.** Reported on rc1: the filter choices were plain links that did not look clickable.
  - Every filter group is now a small bordered button group, like the Servers / Workstations / All switch, with the
    chosen value highlighted. This covers Platform, Health, Link, Last seen, Seen within and Package on Endpoints,
    Platform and Seen within on Coverage, and Severity on Alerts.
  - Clicking the highlighted button removes that filter.

## 0.1.2-rc1 (unreleased)

- **"Seen within N days" filter** (1, 7, 30 or 90 days), the opposite of "not seen for N days":
  - Endpoints: a filter, which combines with the others, CSV included.
  - Coverage: on every endpoint list, next to the platform filter. On **Endpoints without a Computer** it gives the
    machines Sophos still sees but GLPI has no Computer for, which is the work list for the GLPI Agent rollout.
  - An endpoint never seen is left out. Only the four day counts are accepted in the URL.

## 0.1.1 (2026-12-08)

Its code is the code of 0.1.1-rc1, unchanged. 0.1.1-rc1 was installed on the production server before this release.

- **Setup > Licence coverage: the message for an empty list.** It said "No licence has been read yet" whenever
  no licence was visible. A user working from a sub-entity could then think the licences had never been read,
  although the sync had read them: licences belong to the entity that owns their connection. The page now says
  "No licence in the active entities…", the same as the Overview has said since 0.1.0-rc5.

## 0.1.0 (2026-12-06)

The first release. Its code is the code of 0.1.0-rc5, unchanged; this version only adds the user manual.

- **User manual** (`docs/manual.md`, opened from ICT Tools > Sophos Info > Manual), in Indonesian.
- **Checks passed by 0.1.0-rc5:**
  - On the production server: the selfcheck passed 7 of 7, and a page crawl with a read-only account found no
    broken page.
  - On staging: an upgrade from rc4 with a page crawl passed.
  - On the suite CI checks: hygiene, lint, tests and Semgrep passed.

## 0.1.0-rc5 (2026-12-04)

- **Platform filter** (Windows / Linux / macOS, from the endpoint's `os.platform`):
  - Endpoints: a filter, which combines with the others, and a CSV column.
  - Coverage: a filter on the endpoint lists.
  - Overview: endpoints per platform in each block, linking to the filtered list.
- **Overview explains its scope.** Figures cover the active entities only. An endpoint linked to a Computer belongs to
  that Computer's entity; an unlinked endpoint and the licences belong to the entity that owns the connection.
  "No licence has been read yet" now reads "No licence in the active entities", because the licences may well have
  been read and simply sit in another entity.

## 0.1.0-rc4 (unreleased)

Recent Sophos events per Computer, and requests that survive a stalled transfer.

- **Events.** After each connection's sync, its new SIEM events (`/siem/v1/events`, read-only) are read from where
  the last run stopped (cursor). Sophos keeps events for 24 hours only. Per endpoint the plugin keeps one row per
  event type, with the newest occurrence and the number read since the row was created; only the 5 most recent types
  stay. This way one noisy type (on the first tenant, 1,685 "unauthorized action" events from one endpoint in
  18 hours) cannot hide the others.
  - Shown on the Computer's Sophos section as **Recent events**.
  - Stored: type, message, severity, times, count. Not stored: user, location, IP or file hash.
  - A failure of the event step is shown on Setup and never fails the sync. At most 30 pages (30,000 events) per run;
    the rest is read by the next run.
- **Stalled transfers.** A request that has not received 1 KB/s for 30 s is aborted (it used to wait up to the full
  timeout). A GET that got no HTTP answer at all is tried twice more. On the first tenant one page stopped after
  1,613 of 637,508 bytes; the rc1 sync timeout was probably the same thing. An HTTP error is never retried, and the
  token request is never retried.
- New table `glpi_plugin_sophosinfo_events` and three columns on connections (`events_cursor`, `events_at`,
  `events_reason`), added by `install --force`.

## 0.1.0-rc3 (unreleased)

The protection package Sophos assigns to each endpoint (its licence package, such as "XDR" or "XDR Sensor"), read
from `deviceSoftware.protection` (or its twin `packages.protection`). The Sophos endpoint list has no signature or
threat-data version, so the Antivirus row's signature version stays empty.

- Three endpoint columns: package name, package status (`assigned` / `upgradable` / `unassigned`), and whether the
  assigned package is still one the tenant can assign. `install --force` adds them to an existing table; the next
  sync fills them.
- Endpoints: a Package column, a Package filter (none assigned / upgradable / no longer offered) and three CSV columns.
- Coverage: two new lists, **No protection package** and **Package to upgrade** (upgradable, or no longer offered),
  with the Servers / Workstations / All switch and CSV like the others.
- Overview: endpoints per package and status in each block, linking to the filtered list.
- Computer > Sophos section: a Protection package row.

## 0.1.0-rc2 (unreleased)

Found on the first real connection: Test connection said "Connected" while the sync then timed out on the data
region host (`api-<region>.central.sophos.com`), which the firewall treats apart from the global hosts.

- Test connection (and the selfcheck's connection check) now also reads one endpoint from the data region host, and
  reports that host by name when it cannot be reached. The whoami facts are still recorded.
- A failed request names the host and path it went to (never the query), so the error says which outbound rule to
  check.
- Requests: 15 s to connect, 120 s in all (was 60 s in all), so a blocked host fails fast and a slow full-view page
  of 500 endpoints has room.

## 0.1.0-rc1 (unreleased)

First release candidate.

- Sophos Central connections per entity (tenant credentials; client secret encrypted, never shown).
- Hourly automatic action `Sync`: endpoints, open alerts and licences, all-or-nothing per connection.
- Endpoint to Computer correlation: hostname, serial number, MAC address automatically; IP address as a
  proposal for a person to accept. Human decisions lock the link.
- One "Sophos Central" row in each matched Computer's core Antivirus tab, kept up to date; the GLPI Agent's own
  antivirus rows are never touched.
- Pages under ICT Tools > Sophos Info: Overview, Endpoints (Servers / Workstations / All), Coverage, Alerts.
- "Sophos" section on the Computer's ICT Tools tab; Computer search options 8400-8402.
- Setup > ICT Tools > Sophos Info: connections, Test connection (token + whoami only), options, licence coverage
  (which licence covers servers / workstations), Sync now.
- `tools/selfcheck.php`: rights, automatic action, tables, shared files, ownership of the Antivirus rows, and a
  token + whoami per active connection.

Differences from the design (2026-12-04):

- The endpoint, coverage and alert lists are the plugin's own report tables, not core search, so the
  Servers / Workstations switch, filters, paging and CSV share one entity-restricted query.
- No free-text search box on the lists (firewall rule: fixed keys only); filter by health, link and last seen.
- Not in this version: the read-only endpoint detail page (`endpoint.form.php`; the Computer section shows the same
  record) and the dashboard cards. Tickets / Findings from alerts, SIEM events, organisation and partner
  credentials and other itemtypes stay deferred as designed.
