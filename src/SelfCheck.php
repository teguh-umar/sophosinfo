<?php

namespace GlpiPlugin\Sophosinfo;

use GlpiPlugin\Sophosinfo\Antivirus\AvPlan;
use GlpiPlugin\Sophosinfo\Antivirus\AvWriter;
use GlpiPlugin\Sophosinfo\Sophos\Client;

/**
 * Runtime checks against the real GLPI + DB. Run on the VM through tools/selfcheck.php.
 * Each check throws on failure and returns nothing on success. Read-only: nothing is written to GLPI,
 * and toward Sophos only the "Test connection" calls (token, `whoami`, one endpoint) are sent.
 */
final class SelfCheck
{
    /** Table => the key columns that must be INT UNSIGNED. */
    public const TABLES = [
        'glpi_plugin_sophosinfo_connections'          => ['id', 'entities_id'],
        'glpi_plugin_sophosinfo_connections_entities' => ['id', 'connections_id', 'entities_id'],
        'glpi_plugin_sophosinfo_endpoints'            => ['id', 'connections_id', 'entities_id'],
        'glpi_plugin_sophosinfo_matches'              => ['id', 'connections_id', 'entities_id', 'computers_id'],
        'glpi_plugin_sophosinfo_assets'               => ['id', 'items_id', 'entities_id', 'itemantiviruses_id', 'endpoints_id'],
        'glpi_plugin_sophosinfo_alerts'               => ['id', 'connections_id', 'entities_id'],
        'glpi_plugin_sophosinfo_licenses'             => ['id', 'connections_id', 'entities_id'],
        'glpi_plugin_sophosinfo_events'               => ['id', 'connections_id', 'entities_id'],
        'glpi_plugin_sophosinfo_tickets'              => ['id', 'computers_id', 'entities_id', 'tickets_id', 'users_id'],
        'glpi_plugin_sophosinfo_exceptions'           => ['id', 'computers_id', 'entities_id', 'users_id'],
    ];

    /** @return array<string, callable(): void> */
    public static function checks(): array
    {
        return [
            'rights/registered' => static function (): void {
                $all = array_keys(\ProfileRight::getAllPossibleRights());
                $missing = array_diff(array_values(RightDefinition::names()), $all);
                self::assert($missing === [], 'rights not registered: ' . implode(', ', $missing));
            },
            'rights/super-admin-full' => static function (): void {
                global $DB;
                $seen = 0;
                foreach ($DB->request(['FROM' => 'glpi_profilerights', 'WHERE' => ['name' => 'config']]) as $row) {
                    if (((int) $row['rights'] & UPDATE) !== UPDATE) {
                        continue;
                    }
                    $seen++;
                    $mine = \ProfileRight::getProfileRights((int) $row['profiles_id'], array_values(RightDefinition::names()));
                    foreach (RightDefinition::ALL as $name => $mask) {
                        self::assert((int) ($mine[$name] ?? 0) === $mask, "profile {$row['profiles_id']} lacks the full {$name}");
                    }
                }
                self::assert($seen > 0, 'no profile holds UPDATE on core config, so no Super-Admin was found');
            },
            'cron/registered' => static function (): void {
                global $DB;
                $row = null;
                foreach ($DB->request(['FROM' => 'glpi_crontasks', 'WHERE' => ['itemtype' => Cron::class, 'name' => Cron::TASK]]) as $r) {
                    $row = $r;
                }
                self::assert($row !== null, "the automatic action '" . Cron::TASK . "' is not registered, so nothing will ever sync - run plugin:install --force");
                self::assert((int) ($row['state'] ?? 0) === 1, "the automatic action '" . Cron::TASK . "' is registered but disabled - enable it under Setup > Automatic actions");
                self::assert((int) ($row['frequency'] ?? 0) > 0, "the automatic action '" . Cron::TASK . "' has no frequency, so it will never run on its own");
            },
            'schema/tables-unsigned' => static function (): void {
                global $DB;
                foreach (self::TABLES as $table => $keys) {
                    self::assert($DB->tableExists($table), "{$table} is missing - run plugin:install --force");
                    $fields = $DB->listFields($table, false);
                    foreach ($keys as $key) {
                        self::assert(isset($fields[$key]), "{$table}.{$key} is missing");
                        self::assert(stripos((string) $fields[$key]['Type'], 'unsigned') !== false, "{$table}.{$key} is not unsigned (" . $fields[$key]['Type'] . ')');
                    }
                }
            },
            'lib/pgnsuite-shas' => static function (): void {
                $root   = dirname(__DIR__);
                $shared = dirname($root, 2) . '/shared/pgnsuite';
                $bad = self::pgnsuiteMismatches($root . '/lib/pgnsuite', is_dir($shared) ? $shared : null, $root . '/install/pgnsuite.sha256');
                self::assert($bad === [], 'lib/pgnsuite differs from the shared copies: ' . implode('; ', $bad));
            },
            'antivirus/rows-owned' => static function (): void {
                // Every Antivirus row the plugin remembers still belongs to it: same Computer, the
                // plugin's name, not an inventory row. A mismatch means someone (or the agent) reused it.
                global $DB;
                $bad = [];
                foreach ($DB->request(['FROM' => AvWriter::ASSETS, 'WHERE' => ['NOT' => ['itemantiviruses_id' => null]]]) as $a) {
                    $av = new \ItemAntivirus();
                    if (!$av->getFromDB((int) $a['itemantiviruses_id'])) {
                        $bad[] = "Computer {$a['items_id']}: remembered row {$a['itemantiviruses_id']} is gone";
                        continue;
                    }
                    if (!AvPlan::owned($av->fields, (int) $a['items_id'])) {
                        $bad[] = "Computer {$a['items_id']}: row {$a['itemantiviruses_id']} is no longer the plugin's";
                    }
                }
                self::assert($bad === [], implode('; ', array_slice($bad, 0, 10)) . (count($bad) > 10 ? ' (and ' . (count($bad) - 10) . ' more)' : ''));
            },
            'sophos/connection' => static function (): void {
                global $DB;
                $n = 0;
                foreach ($DB->request(['FROM' => Connection::TABLE, 'WHERE' => ['is_active' => 1]]) as $row) {
                    $n++;
                    $c = new Connection();
                    self::assert($c->getFromDB((int) $row['id']), "connection #{$row['id']} cannot be loaded");
                    $secret = $c->secret();
                    self::assert($secret !== '', "connection #{$row['id']}: no client secret stored, or it cannot be decrypted with this instance key");
                    // Same two calls as "Test connection"; messages are already redacted by the client.
                    $r = TestConnection::run((int) $row['id'], (string) $row['client_id'], $secret, new Client(), static fn () => null);
                    self::assert($r['ok'], "connection #{$row['id']}: " . $r['message']);
                }
                self::assert($n > 0, 'no active Sophos connection exists yet');
            },
        ];
    }

    /**
     * Runs the checks whose name contains $filter. Returns the exit code: 0 only when at least one
     * check ran and none failed. A filter that matches nothing is an error, never a pass.
     *
     * @param array<string, callable(): void> $checks
     * @param callable(string):void $out
     */
    public static function run(array $checks, string $filter, callable $out): int
    {
        $pass = $fail = 0;
        foreach ($checks as $name => $check) {
            if ($filter !== '' && !str_contains($name, $filter)) {
                continue;
            }
            try {
                $check();
                $pass++;
                $out("PASS {$name}\n");
            } catch (\Throwable $e) {
                $fail++;
                $out("FAIL {$name} -- " . $e->getMessage() . "\n");
            }
        }
        if ($pass + $fail === 0) {
            $out("ERROR no check matched the filter \"{$filter}\"; nothing was verified\n");
            return 2;
        }
        $out(($fail === 0 ? 'ALL PASS' : 'FAILED') . " ({$pass} passed, {$fail} failed)\n");
        return $fail === 0 ? 0 : 1;
    }

    /**
     * Pure. Compares each lib/pgnsuite/*.php with the shared copy when that directory is present
     * (a development tree), otherwise with the build manifest ("<sha256>  <file>" per line).
     * Hashes are over LF-normalised bytes. A missing reference or file is a problem, never a pass.
     *
     * @return list<string>
     */
    public static function pgnsuiteMismatches(string $libDir, ?string $sharedDir, string $manifest): array
    {
        $files = glob($libDir . '/*.php') ?: [];
        if ($files === []) {
            return ["no files in {$libDir}"];
        }
        $expected = [];
        if ($sharedDir !== null) {
            $shared = glob($sharedDir . '/*.php') ?: [];
            if ($shared === []) {
                return ["no files in {$sharedDir}"];
            }
            foreach ($shared as $f) {
                $expected[basename($f)] = self::lfHash($f);
            }
        } else {
            $text = is_file($manifest) ? file_get_contents($manifest) : false;
            if ($text === false) {
                return ['neither the shared directory nor the manifest is available'];
            }
            foreach (preg_split('/\r?\n/', $text, -1, PREG_SPLIT_NO_EMPTY) as $line) {
                // The manifest also lists front/pgnsuite.settings.php; only lib files are compared here.
                if (preg_match('/^([0-9a-f]{64})\s+(\S+)$/', trim($line), $m) && $m[2] !== 'pgnsuite.settings.php') {
                    $expected[$m[2]] = $m[1];
                }
            }
        }
        $bad = [];
        $present = array_map('basename', $files);
        foreach (array_keys($expected) as $name) {
            if (!in_array($name, $present, true)) {
                $bad[] = $name . ' (missing)';
            }
        }
        foreach ($files as $f) {
            $name = basename($f);
            $mine = self::lfHash($f);
            $want = $expected[$name] ?? null;
            if ($mine === null || $want === null || $mine !== $want) {
                $bad[] = $name;
            }
        }
        return $bad;
    }

    private static function lfHash(string $path): ?string
    {
        $c = is_file($path) ? file_get_contents($path) : false;
        return $c === false ? null : hash('sha256', str_replace("\r\n", "\n", $c));
    }

    private static function assert(bool $ok, string $message): void
    {
        if (!$ok) {
            throw new \RuntimeException($message);
        }
    }
}
