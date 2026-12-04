<?php

use GlpiPlugin\Sophosinfo\SelfCheck;

require __DIR__ . '/bootstrap.php';
load_src('SelfCheck');

// ---- run(): exit codes and filter
$out = '';
$w = static function (string $l) use (&$out): void { $out .= $l; };
$checks = ['a/ok' => static function (): void {}, 'b/bad' => static function (): void { throw new RuntimeException('boom'); }];
check('all pass: exit 0', SelfCheck::run(['a/ok' => $checks['a/ok']], '', $w) === 0 && str_contains($out, 'ALL PASS (1 passed'));
$out = '';
check('a failure: exit 1, message shown', SelfCheck::run($checks, '', $w) === 1 && str_contains($out, 'FAIL b/bad -- boom'));
$out = '';
check('filter selects', SelfCheck::run($checks, 'a/', $w) === 0 && !str_contains($out, 'b/bad'));
$out = '';
check('filter matching nothing is an error, not a pass', SelfCheck::run($checks, 'zzz', $w) === 2 && str_contains($out, 'nothing was verified'));

// ---- pgnsuiteMismatches(): against the shared tree when present, else the manifest
$root = SOPHOS_ROOT;
$shared = dirname($root, 2) . '/shared/pgnsuite';
check('lib/pgnsuite matches the manifest', SelfCheck::pgnsuiteMismatches($root . '/lib/pgnsuite', null, $root . '/install/pgnsuite.sha256') === []);
if (is_dir($shared)) {
    check('lib/pgnsuite matches shared/pgnsuite', SelfCheck::pgnsuiteMismatches($root . '/lib/pgnsuite', $shared, '') === []);
}
$tmp = sys_get_temp_dir() . '/sophosinfo-selfcheck-' . getmypid();
@mkdir($tmp . '/lib', 0777, true);
file_put_contents($tmp . '/lib/Menu.php', "<?php // changed\n");
file_put_contents($tmp . '/m.sha256', str_repeat('0', 64) . "  Menu.php\n" . str_repeat('1', 64) . "  AssetTab.php\n");
$bad = SelfCheck::pgnsuiteMismatches($tmp . '/lib', null, $tmp . '/m.sha256');
check('a changed file and a missing file are both reported', in_array('Menu.php', $bad, true) && in_array('AssetTab.php (missing)', $bad, true));
check('no reference at all is a problem', SelfCheck::pgnsuiteMismatches($tmp . '/lib', null, $tmp . '/none') !== []);
array_map('unlink', glob($tmp . '/lib/*') ?: []);
@rmdir($tmp . '/lib');
@unlink($tmp . '/m.sha256');
@rmdir($tmp);

// ---- the runtime checks are named, and cover the seven tables
$src = (string) file_get_contents($root . '/src/SelfCheck.php');
foreach (['rights/registered', 'rights/super-admin-full', 'cron/registered', 'schema/tables-unsigned', 'lib/pgnsuite-shas', 'antivirus/rows-owned', 'sophos/connection'] as $name) {
    check("runtime check present: $name", str_contains($src, "'$name' =>"));
}
require_once $root . '/install/install.php';
check('schema check covers every table the installer creates', array_keys(SelfCheck::TABLES) === array_keys(plugin_sophosinfo_schema_ddl('utf8mb4', 'utf8mb4_unicode_ci')));
check('self-check never writes', !preg_match('~->(add|update|delete|insert|updateOrInsert)\(~', $src));
check('self-check never prints the secret', !preg_match('~\$secret[^;]*\.\s*"|echo|print~', $src));

done();
