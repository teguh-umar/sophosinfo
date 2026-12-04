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
