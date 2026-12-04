# Changelog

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
