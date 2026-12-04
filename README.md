# Sophos Info for GLPI

GLPI 11 plugin (key `sophosinfo`) that correlates the endpoints of a **Sophos Central** account to GLPI
**Computers**. It reads Sophos, keeps a local copy, and answers: which Computers have Sophos antivirus / EDR, how
healthy each one is, which Computers have none, which Sophos endpoints have no Computer, which alerts are open, and
which licences cover servers and workstations. It keeps one "Sophos Central" row in the core **Antivirus** tab of
each matched Computer. It never writes to Sophos.

Part of a suite of GLPI plugins. The shared files in `lib/pgnsuite/` and `front/pgnsuite.settings.php` are common
to the suite and must stay identical in every suite plugin.

## What you get

| Page / place | What it shows |
|---|---|
| **Overview** | Servers and workstations as two blocks: total endpoints, protected, linked to a Computer, health (good / suspicious / bad / unknown), endpoints per protection package; the licences (product, quantity, usage, end date) and which kind of endpoint each covers. |
| **Endpoints** | The cached endpoints, switched between **Servers**, **Workstations** and **All**, with filters (platform, health, linked or not, not seen for N days, protection package), sort, paging and CSV export. |
| **Coverage** | Computers with no Sophos endpoint; endpoints with no Computer; proposals and ambiguous endpoints with Accept / Reject / pick a Computer; endpoints not seen for N days; locked links that the data now contradicts; endpoints with no protection package; endpoints whose package is upgradable or no longer offered. Each list shows "N of M" and exports to CSV. |
| **Alerts** | Open Sophos alerts (severity, category, type, raised at, endpoint, linked Computer), with the same Servers / Workstations / All switch. Display only. |
| **Computer > ICT Tools tab > Sophos** | The linked endpoint(s): health, protection package, protection products and versions, tamper protection, isolation, online, group, last user, last seen, how it was linked; the newest alerts with a link to the Alerts page; the recent events (the newest of each event type, repeats counted, 5 types at most). |
| **Computer > Antivirus tab** | One row named **Sophos Central**: version = protection version, active = protected, up to date = seen within N days with healthy services, expiration = end date of the licence that covers this kind of endpoint. Signature version stays empty: the Sophos endpoint API does not report one. |
| **Computer search** | Search options *Sophos health*, *Sophos last seen*, *Sophos link method* (ids 8400-8402), usable in saved searches. |

Every page counts the **active entities** only. An endpoint linked to a Computer belongs to that Computer's entity.
An endpoint with no Computer, and the licences, belong to the entity that owns the connection. To see the whole
tenant, work from the connection's entity with its sub-entities.

## How an endpoint is linked to a Computer

In this order, within the entities of the connection; the first method that finds exactly one Computer wins:

1. **Hostname** (short name, case-insensitive).
2. **Serial number** (placeholder serials such as `To be filled by O.E.M.` are ignored; more can be added in Setup).
3. **MAC address** (a MAC shared by several Computers is ignored).
4. **IP address**: only a **proposal**, which a person accepts or rejects on Coverage.

Several Computers for one value make the endpoint **ambiguous**: a person picks one. Accept, Reject and pick
**lock** the decision; a later sync never overrides it, and Coverage lists a locked link the data now contradicts.
Several endpoints on one Computer: the Antivirus row follows the one seen last, and the Sophos section says so.

## The Antivirus row and the GLPI Agent

The plugin owns exactly one row per Computer, named **Sophos Central** and not dynamic, and remembers it by id. It
never touches the rows the GLPI Agent inventories. When a Computer loses its link, its row is removed; when a
connection is purged or the plugin uninstalled, its rows are removed, each only if it is still the plugin's.

## Requirements

- GLPI **11.0** (up to 11.99), PHP **8.2** or newer.
- A Sophos Central **tenant** API credential (Global Settings > API Credentials Management), role
  **Service Principal Read-Only**. Organisation and partner credentials are not supported yet.
- Outbound HTTPS from the GLPI server to `id.sophos.com:443`, `api.central.sophos.com:443` and the data-region host
  of the tenant (`api-<region>.central.sophos.com:443`, shown by *Test connection*). The plugin uses GLPI's own
  transport, so the GLPI proxy settings apply.

## Install and upgrade

Never upgrade from the web UI. On the server, as the web user, in this order and back to back:

```
php bin/console glpi:plugin:install sophosinfo --force
php bin/console glpi:plugin:activate sophosinfo
php bin/console cache:clear
```

- `install --force` is the upgrade path: it only adds missing tables and columns and never drops data.
- `cache:clear` is needed whenever templates change.
- Then check the installation: `php plugins/sophosinfo/tools/selfcheck.php` (rights, automatic action, tables,
  shared files, ownership of the Antivirus rows, and per active connection a token, `whoami` and one endpoint read
  from the data region host).

## Configure

1. **Setup > ICT Tools > Sophos Info** (also the wrench in Setup > Plugins): add a connection (name, owner entity,
   child entities, client ID, client secret). The secret is stored encrypted and never shown again; leave the field
   blank on edit to keep it. Further entities can be added to a connection.
2. *Test connection*: a token, `whoami`, and one endpoint read from the data region host; shows the account type and
   data region. "Signed in, but the data region host ... could not be read" means the outbound rule for that host is
   missing.
3. Options: days after which an endpoint counts as not seen (7 by default), IP proposals on or off, extra placeholder
   serials, the manufacturer of the Antivirus row. **Licence coverage**: which licence covers servers, workstations or
   both (guessed from the product name until a person sets it).
4. **Rights** (Administration > Profiles, tab *Sophos Info*): *Configuration and link decisions* (read / update:
   Setup, connections, Accept / Reject, Sync now) and *Pages and Computer section* (read). Super-Admin gets both on every
   install.
5. **Automatic action `Sync`** runs hourly (external mode). *Sync now* only queues it.

## Behind a Firewall

Request-inspection rules often treat a URL or free text in a form field as an attack. This plugin posts only ids
and short fixed keys, plus the connection name and the secret in POST bodies. There is no free-text search box.

## Synchronisation

Per connection, everything is read first (endpoints, open alerts, licences), then applied in one transaction. A
failed or partial read keeps the previous copy untouched and records the reason; an empty answer never empties a
non-empty copy. One connection's failure never stops the others.

Then, per connection that synced, the new **events** are read from where the last run stopped. Sophos keeps events for
24 hours, so a gap longer than that loses events. Per endpoint one row is kept per event type (newest occurrence,
count since first seen), the 5 most recent types at most. A failure here is shown on Setup and does not fail the sync.

A request that stalls (less than 1 KB/s for 30 s) is aborted, and a read that got no answer is tried twice more.

## Privacy

- The client secret is encrypted with GLPI's key; the access token is kept in memory only.
- Sophos data kept: hostname, OS, IP and MAC addresses, serial, group, the **last logged-on user** of each endpoint
  as Sophos reports it, alerts (with their description), licences, and recent events (type, severity, times and
  the message, which can name a file or an account). No user id, location, IP address or file hash is kept from
  events. Users only see rows of the entities they can
  access.

## Development

```
php tests/run_all.php        # every tests/*_test.php in its own process; ends with SUITES OK
python -I tools/build_zip.py # sophosinfov<version>.zip from an allowlist, with guards
```

- Plain PHP tests with stubs and fake Sophos answers; no GLPI and no Sophos needed. Fixtures use invented data only.
- Every version is a release candidate first (`X.Y.Z-rcN`). A published tag is never moved.
- See `CHANGELOG.md` for the history and `docs/` for the design notes.

## Data it stores

`glpi_plugin_sophosinfo_connections`, `glpi_plugin_sophosinfo_connections_entities`, `glpi_plugin_sophosinfo_endpoints`,
`glpi_plugin_sophosinfo_matches`, `glpi_plugin_sophosinfo_assets`, `glpi_plugin_sophosinfo_alerts`,
`glpi_plugin_sophosinfo_licenses`, `glpi_plugin_sophosinfo_events`, and its own rows in `glpi_items_antiviruses`.

Uninstall removes these tables and its own Antivirus rows, with the plugin's rights, automatic action and settings.

## Contributing

Rules for contributors: [CHARTER.md](CHARTER.md) and [AGENTS.md](AGENTS.md).

## Licence

GPL-3.0-or-later, author Teguh DHAMAR. See [LICENSE](LICENSE) and [NOTICE](NOTICE). To cite this plugin, see
[CITATION.cff](CITATION.cff).
