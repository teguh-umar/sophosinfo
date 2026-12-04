<?php

use GlpiPlugin\Sophosinfo\ConnectionInput;
use GlpiPlugin\Sophosinfo\Scope;

require __DIR__ . '/bootstrap.php';
load_src('ConnectionInput', 'Scope');

// Fictitious values only (charter): never a real client id or secret.
$cid = '00000000-0000-4000-8000-000000000001';
$enc = static fn (string $s): string => 'ENC(' . $s . ')';

// errors()
check('add: complete input is valid', ConnectionInput::errors(['name' => 'Tenant A', 'client_id' => $cid, 'client_secret' => 's3cret'], []) === []);
check('add: name required', count(ConnectionInput::errors(['name' => ' ', 'client_id' => $cid, 'client_secret' => 'x'], [])) === 1);
check('add: client id required', count(ConnectionInput::errors(['name' => 'A', 'client_secret' => 'x'], [])) === 1);
check('add: secret required', count(ConnectionInput::errors(['name' => 'A', 'client_id' => $cid, 'client_secret' => '  '], [])) === 1);
check('client id refuses a URL', ConnectionInput::errors(['name' => 'A', 'client_id' => 'https://example.org/x', 'client_secret' => 'x'], []) !== []);
check('client id refuses spaces and quotes', ConnectionInput::errors(['name' => 'A', 'client_id' => "abc def'gh", 'client_secret' => 'x'], []) !== []);
check('too-long secret refused', ConnectionInput::errors(['name' => 'A', 'client_id' => $cid, 'client_secret' => str_repeat('s', 513)], []) !== []);
$stored = ['name' => 'A', 'client_id' => $cid, 'client_secret' => 'ENC(old)', 'tenant_id' => 't-1', 'id_type' => 'tenant', 'region_host' => 'https://api-xx01.central.sophos.com'];
check('update: blank secret is fine when one is stored', ConnectionInput::errors(['client_secret' => ''], $stored) === []);
check('update: partial post filled from the stored row', ConnectionInput::errors(['is_active' => 0], $stored) === []);

// prepare()
$add = ConnectionInput::prepare(['name' => ' A ', 'client_id' => " $cid ", 'client_secret' => ' s3cret '], [], $enc);
check('add: values trimmed', $add['name'] === 'A' && $add['client_id'] === $cid);
check('add: secret encrypted, trimmed', $add['client_secret'] === 'ENC(s3cret)');

$keep = ConnectionInput::prepare(['name' => 'B', 'client_secret' => ''], $stored, $enc);
check('update: blank secret keeps the stored ciphertext', $keep['client_secret'] === 'ENC(old)');
check('update: unchanged credentials keep whoami facts', !array_key_exists('tenant_id', $keep) && !array_key_exists('region_host', $keep));

$new = ConnectionInput::prepare(['client_secret' => 'other'], $stored, $enc);
check('update: a new secret clears whoami facts', $new['tenant_id'] === '' && $new['id_type'] === '' && $new['region_host'] === '');
$moved = ConnectionInput::prepare(['client_id' => '00000000-0000-4000-8000-000000000002', 'client_secret' => ''], $stored, $enc);
check('update: a new client id clears whoami facts', $moved['tenant_id'] === '' && $moved['client_secret'] === 'ENC(old)');
$same = ConnectionInput::prepare(['client_id' => $cid], $stored, $enc);
check('update: the same client id is not a change', !array_key_exists('tenant_id', $same));

$forged = ConnectionInput::prepare(['name' => 'A', 'client_id' => $cid, 'client_secret' => 'x',
    'tenant_id' => 'evil', 'region_host' => 'https://example.org', 'id_type' => 'partner',
    'last_sync_status' => 'ok', 'last_sync_reason' => 'r', 'last_sync_start' => '2026-01-01', 'last_sync_end' => '2026-01-01', 'last_counts' => 'x'], [], $enc);
$leaked = array_intersect(array_keys($forged), ConnectionInput::SERVER_OWNED);
check('a form can never set tenant, region, id type or sync bookkeeping', $leaked === [], implode(',', $leaked));
check('null keys stay absent', !array_key_exists('name', ConnectionInput::prepare(['name' => null], $stored, $enc)));

// Scope
$sons = static fn (int $id): array => match ($id) { 1 => [1, 2, 3], 5 => [5, 6], default => [$id] };
check('own entity only', Scope::entities(['entities_id' => 1, 'is_recursive' => 0], [], $sons) === [1]);
check('own entity with children', Scope::entities(['entities_id' => 1, 'is_recursive' => 1], [], $sons) === [1, 2, 3]);
check('added entities, recursive or not',
    Scope::entities(['entities_id' => 1, 'is_recursive' => 0], [['entities_id' => 5, 'is_recursive' => 1], ['entities_id' => 9, 'is_recursive' => 0]], $sons) === [1, 5, 6, 9]);
check('duplicates collapse', Scope::entities(['entities_id' => 1, 'is_recursive' => 1], [['entities_id' => 2, 'is_recursive' => '0']], $sons) === [1, 2, 3]);

// Connection source (CommonDBTM: not loadable offline)
$c = (string) file_get_contents(SOPHOS_ROOT . '/src/Connection.php');
check('Connection never echoes the stored secret into a value attribute',
    !preg_match('~name="client_secret"[^>]*value=~', $c) && !str_contains($c, "\$f['client_secret'])"));
check('secret input is password with new-password autocomplete', str_contains($c, 'type="password" autocomplete="new-password"'));
check('secret decrypted in one place only', substr_count($c, '->decrypt(') === 1);
check('purge removes the cache, decisions and added entities',
    str_contains($c, 'OWNED_TABLES') && str_contains($c, "\$DB->delete(self::ENTITIES_TABLE, ['connections_id' => \$id])"));
check('rights: view needs config READ, edits need config UPDATE',
    str_contains($c, 'Session::haveRight(RightDefinition::CONFIG, READ)') && substr_count($c, 'Session::haveRight(RightDefinition::CONFIG, UPDATE)') === 3);
check('isEntityAssign is an instance method', str_contains($c, 'public function isEntityAssign()'));
check('sector details use the shared ICT Tools sector', str_contains($c, "[\\GlpiPlugin\\Pgnsuite\\Menu::SECTOR, 'sophosinfo', 'connection']"));

done();
