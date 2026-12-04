# Changelog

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
