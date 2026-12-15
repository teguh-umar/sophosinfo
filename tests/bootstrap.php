<?php

// Offline test harness: no GLPI, no DB.
// Run one suite:  php tests/<name>_test.php
// Run all:        php tests/run_all.php   (last line must be SUITES OK)
// Count results with an ANCHORED grep ('^PASS'), never a bare 'PASS' (hub §4).
error_reporting(E_ALL);
ini_set('display_errors', '1');
date_default_timezone_set('Asia/Jakarta');

// Any warning or notice is a failure, not noise (hub §4: shape-tolerant readers are tested under this).
set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
    throw new ErrorException($str, 0, $no, $file, $line);
});

define('SOPHOS_ROOT', dirname(__DIR__));

// Suite shared files: an absent dir must make byte-identity checks FAIL, never skip.
// One exception: the public GitHub repo's CI, which has no suite folder (GITHUB_ACTIONS=true and the dir absent).
// There the pin (install/pgnsuite.sha256) still guards the bytes; the comparison with shared/ is skipped.
$__shared = realpath(SOPHOS_ROOT . '/../../shared/pgnsuite');
define('SHARED', $__shared !== false ? $__shared : SOPHOS_ROOT . '/../../shared/pgnsuite');
define('SHARED_SKIP', $__shared === false && getenv('GITHUB_ACTIONS') === 'true');

/** LF-normalised sha256 of a file, or null when unreadable. */
function lf_hash(string $path): ?string
{
    $c = is_file($path) ? file_get_contents($path) : false;
    return $c === false ? null : hash('sha256', str_replace("\r\n", "\n", $c));
}

// Real GLPI bit values: invented values let a wrong mask pass.
foreach (['READ' => 1, 'UPDATE' => 2, 'CREATE' => 4, 'DELETE' => 8, 'PURGE' => 16, 'ERROR' => 1, 'WARNING' => 2, 'INFO' => 0] as $name => $value) {
    if (!defined($name)) {
        define($name, $value);
    }
}

$GLOBALS['__sophos_pass'] = 0;
$GLOBALS['__sophos_fail'] = 0;

function check(string $label, bool $ok, string $detail = ''): void
{
    if ($ok) {
        $GLOBALS['__sophos_pass']++;
        echo "PASS {$label}\n";
        return;
    }
    $GLOBALS['__sophos_fail']++;
    echo "FAIL {$label}" . ($detail !== '' ? " -- {$detail}" : '') . "\n";
}

/** Runs $fn and reports whether it threw $class (and, optionally, a message containing $needle). */
function throws(callable $fn, string $class = Throwable::class, string $needle = ''): bool
{
    try {
        $fn();
    } catch (Throwable $e) {
        return $e instanceof $class && ($needle === '' || str_contains($e->getMessage(), $needle));
    }
    return false;
}

function done(): void
{
    $pass = $GLOBALS['__sophos_pass'];
    $fail = $GLOBALS['__sophos_fail'];
    echo ($fail === 0 ? 'ALL PASS' : 'FAILED') . " ({$pass} passed, {$fail} failed)\n";
    exit($fail === 0 ? 0 : 1);
}

/** Load src files by path relative to src/, in order (no autoloader offline). */
function load_src(string ...$files): void
{
    foreach ($files as $f) {
        require_once SOPHOS_ROOT . '/src/' . $f . '.php';
    }
}

// GLPI requires mbstring, so production always has it; a bare local PHP (no php.ini) may not.
if (!function_exists('mb_strlen')) {
    function mb_strlen($s, $enc = null) { return (int) preg_match_all('/./us', (string) $s); }
}
if (!function_exists('mb_substr')) {
    function mb_substr($s, $start, $len = null, $enc = null)
    {
        preg_match_all('/./us', (string) $s, $m);
        return implode('', array_slice($m[0], $start, $len));
    }
}
if (!function_exists('mb_strtolower')) {
    function mb_strtolower($s, $enc = null) { return strtolower((string) $s); }
}

if (!function_exists('__')) {
    function __($s, $d = null) { return $s; }
}
if (!function_exists('__s')) {
    function __s($s, $d = null) { return htmlspecialchars((string) $s, ENT_QUOTES); }
}
if (!function_exists('_n')) {
    function _n($s, $p, $n, $d = null) { return $n == 1 ? $s : $p; }
}
if (!function_exists('_sx')) {
    function _sx($ctx, $s, $d = null) { return htmlspecialchars((string) $s, ENT_QUOTES); }
}
if (!function_exists('_x')) {
    function _x($ctx, $s, $d = null) { return $s; }
}
if (!function_exists('htmlescape')) {
    function htmlescape($s) { return htmlspecialchars((string) $s, ENT_QUOTES); }
}
