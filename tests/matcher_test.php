<?php

use GlpiPlugin\Sophosinfo\Matching\Matcher;
use GlpiPlugin\Sophosinfo\Matching\Normalize;

require __DIR__ . '/bootstrap.php';
load_src('Matching/Normalize', 'Matching/Matcher');

// ---- Normalize
check('hostname: lower-case, domain removed', Normalize::hostname(' PC-001.Example.ORG ') === 'pc-001');
check('hostname: machine account $ dropped', Normalize::hostname('SRV01$') === 'srv01');
check('hostname: an IP is not a hostname', Normalize::hostname('192.0.2.5') === '');
check('hostname: junk is not a key', Normalize::hostname('') === '' && Normalize::hostname('my pc') === '' && Normalize::hostname('-x') === '');
check('serial: trimmed value kept as is', Normalize::serial(' VMW-42 ') === 'VMW-42');
check('serial: built-in placeholders ignored', Normalize::serial('To be filled by O.E.M.') === '' && Normalize::serial('System Serial Number') === ''
    && Normalize::serial('Default string') === '' && Normalize::serial('0') === '');
check('serial: repeated single character ignored', Normalize::serial('00000000') === '' && Normalize::serial('XXXXXX') === '');
check('serial: too short ignored', Normalize::serial('ab') === '');
check('serial: admin extra placeholders, case-insensitive', Normalize::serial('ACME-DEFAULT', ['acme-default']) === '');
check('mac: separators and case normalised', Normalize::mac('00-00-5E-00-53-01') === '00:00:5e:00:53:01' && Normalize::mac('00005e005301') === '00:00:5e:00:53:01');
check('mac: zero, broadcast, junk ignored', Normalize::mac('00:00:00:00:00:00') === '' && Normalize::mac('FF:FF:FF:FF:FF:FF') === ''
    && Normalize::mac('00:00:5e:00:53') === '' && Normalize::mac('zz:00:5e:00:53:01:00') === '');
check('ipv4: valid kept', Normalize::ipv4(' 192.0.2.7 ') === '192.0.2.7');
check('ipv4: loopback, link-local, any, broadcast, v6, junk ignored', Normalize::ipv4('127.0.0.1') === '' && Normalize::ipv4('169.254.1.1') === ''
    && Normalize::ipv4('0.0.0.0') === '' && Normalize::ipv4('255.255.255.255') === '' && Normalize::ipv4('2001:db8::1') === '' && Normalize::ipv4('300.1.1.1') === '');
check('listOf splits, normalises, de-duplicates', Normalize::listOf('192.0.2.1, 127.0.0.1,192.0.2.1,x', [Normalize::class, 'ipv4']) === ['192.0.2.1']);

// ---- Matcher
$index = [
    'name'   => ['pc-001' => [11], 'dup' => [21, 22], 'srv-a' => [31]],
    'serial' => ['SER-11' => [11], 'SER-DUP' => [41, 42], 'SER-51' => [51]],
    'mac'    => ['00:00:5e:00:53:01' => [61], '00:00:5e:00:53:02' => [62], '00:00:5e:00:53:99' => [71, 72]],
    'ip'     => ['192.0.2.81' => [81], '192.0.2.90' => [91, 92]],
];
$m = fn (array $e, ?array $ex = null, bool $ip = true) => Matcher::match($e, $ex, $index, $ip);

$r = $m(['hostname' => 'PC-001.example.org', 'serial' => 'SER-51']);
check('hostname wins first', $r['computers_id'] === 11 && $r['match_method'] === 'hostname' && $r['status'] === 'linked' && $r['is_locked'] === 0);
$r = $m(['hostname' => 'unknown', 'serial' => 'SER-51']);
check('serial when the hostname finds nothing', $r['computers_id'] === 51 && $r['match_method'] === 'serial' && $r['status'] === 'linked');
$r = $m(['hostname' => 'unknown', 'serial' => 'To be filled by O.E.M.', 'macs' => '00:00:5E:00:53:01']);
check('placeholder serial skipped, MAC links', $r['computers_id'] === 61 && $r['match_method'] === 'mac');
$r = $m(['hostname' => 'dup', 'serial' => 'SER-51']);
check('two hostname hits: ambiguous, later steps not tried', $r['status'] === 'ambiguous' && $r['computers_id'] === null
    && $r['candidates'] === [21, 22] && $r['match_method'] === 'hostname');
$r = $m(['serial' => 'SER-DUP']);
check('two serial hits: ambiguous', $r['status'] === 'ambiguous' && $r['candidates'] === [41, 42]);
$r = $m(['macs' => '00:00:5e:00:53:99,00:00:5e:00:53:02']);
check('a MAC shared by several Computers is ignored, the other MAC links', $r['computers_id'] === 62 && $r['status'] === 'linked');
$r = $m(['macs' => '00:00:5e:00:53:99']);
check('only a shared MAC: no link, no ambiguity', $r['status'] === 'none');
$r = $m(['macs' => '00:00:5e:00:53:01,00:00:5e:00:53:02']);
check('two MACs on two different Computers: ambiguous', $r['status'] === 'ambiguous' && $r['candidates'] === [61, 62]);
$r = $m(['ipv4' => '192.0.2.81']);
check('IP alone is a proposal, never a link (C7)', $r['status'] === 'proposed' && $r['computers_id'] === 81 && $r['match_method'] === 'ip');
$r = $m(['ipv4' => '192.0.2.81'], null, false);
check('IP proposals off: nothing', $r['status'] === 'none' && $r['computers_id'] === null);
$r = $m(['ipv4' => '192.0.2.90']);
check('two IP hits: ambiguous', $r['status'] === 'ambiguous' && $r['candidates'] === [91, 92]);
$r = $m(['hostname' => 'nothing', 'ipv4' => '127.0.0.1']);
check('no hit at all: none', $r === ['computers_id' => null, 'match_method' => 'none', 'status' => 'none', 'candidates' => [], 'is_locked' => 0, 'contradicts' => false]);
check('empty endpoint never warns', $m([])['status'] === 'none');

// Locks (C8)
$lock = fn (?int $cid, string $status = 'linked', string $method = 'manual') => ['computers_id' => $cid, 'match_method' => $method, 'status' => $status, 'is_locked' => 1];
$r = $m(['hostname' => 'pc-001'], $lock(99));
check('a locked row is kept as is', $r['computers_id'] === 99 && $r['match_method'] === 'manual' && $r['status'] === 'linked' && $r['is_locked'] === 1);
check('locked to another Computer than the data says: contradicts', $r['contradicts'] === true);
check('locked and the data agrees: no contradiction', $m(['hostname' => 'pc-001'], $lock(11))['contradicts'] === false);
check('locked and the data now finds nothing: contradicts', $m(['hostname' => 'gone'], $lock(11))['contradicts'] === true);
check('locked and ambiguous but naming the Computer: no contradiction', $m(['hostname' => 'dup'], $lock(22))['contradicts'] === false);
check('deliberately not mapped is never flagged', $m(['hostname' => 'pc-001'], $lock(null, 'manual'))['contradicts'] === false
    && $m(['hostname' => 'pc-001'], $lock(null, 'manual'))['computers_id'] === null);
$r = $m(['ipv4' => '192.0.2.81'], $lock(null, 'rejected', 'ip'));
check('a rejected proposal stays rejected', $r['status'] === 'rejected' && $r['computers_id'] === null && $r['is_locked'] === 1);
$r = $m(['hostname' => 'pc-001'], ['computers_id' => 55, 'match_method' => 'hostname', 'status' => 'linked', 'is_locked' => '0']);
check('an unlocked row follows the data', $r['computers_id'] === 11 && $r['is_locked'] === 0);

done();
