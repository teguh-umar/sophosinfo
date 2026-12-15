<?php

use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\Sophos\Shape;
use GlpiPlugin\Sophosinfo\Sophos\SophosException;

require __DIR__ . '/bootstrap.php';
load_src('Sophos/Shape', 'Sophos/SophosException', 'Sophos/Client');

// Fictitious values only (charter).
const T_CID    = '00000000-0000-4000-8000-0000000000c1';
const T_SECRET = 'fake-secret-value-123';
const T_TOKEN  = 'fake.jwt.token';
const T_TENANT = '11111111-2222-4333-8444-555555555555';
const T_REGION = 'https://api-xx01.central.sophos.com';

/** Scripted transport: each call pops the next answer; every request is recorded. */
function fake(array $answers, array &$log): callable
{
    return static function (string $method, string $url, array $headers, ?string $body) use (&$answers, &$log): array {
        $log[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];
        $next = array_shift($answers);
        if ($next instanceof Throwable) {
            throw $next;
        }
        return $next ?? ['status' => 0, 'body' => '', 'error' => 'no more answers'];
    };
}
function ok(array $data): array { return ['status' => 200, 'body' => json_encode($data), 'error' => '']; }
function caught(callable $fn): ?SophosException
{
    try { $fn(); } catch (SophosException $e) { return $e; }
    return null;
}

// ---- Shape
$d = ['a' => ['b' => ' x '], 'n' => '42', 'f' => 1.9, 'bad' => ['x'], 't' => 'true', 'list' => ['a', 3, ['o' => 1], ' ', 'b'],
    'when' => '2026-01-02T03:04:05.000Z', 'never' => '2099-12-31T00:00:00Z', 'old' => '1900-01-01T00:00:00Z', 'junk' => 'not a date'];
check('Shape::str trims and walks a path', Shape::str($d, 'a.b') === 'x');
check('Shape::str missing or array gives default', Shape::str($d, 'a.c', 'd') === 'd' && Shape::str($d, 'bad') === '');
check('Shape::str caps length', Shape::str(['s' => str_repeat('é', 300)], 's', '', 10) === str_repeat('é', 10));
check('Shape::int reads int-like values only', Shape::int($d, 'n') === 42 && Shape::int($d, 'f') === 1 && Shape::int($d, 'a') === null && Shape::int(['x' => '1e3'], 'x') === null);
check('Shape::bool', Shape::bool($d, 't') === true && Shape::bool(['x' => false], 'x') === false && Shape::bool(['x' => 'yes'], 'x') === null && Shape::bool($d, 'zz') === null);
check('Shape::objects keeps arrays only', Shape::objects($d, 'list') === [['o' => 1]] && Shape::objects($d, 'n') === []);
check('Shape::strings keeps non-blank strings', Shape::strings($d, 'list') === ['a', 'b']);
check('Shape::get through a scalar is null', Shape::get($d, 'n.x') === null);
$utc = (new DateTimeImmutable('2026-01-02 03:04:05', new DateTimeZone('UTC')))->setTimezone(new DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
check('Shape::time converts UTC to the GLPI timezone', Shape::time($d, 'when') === $utc, (string) Shape::time($d, 'when'));
check('Shape::time: 2038+ is NULL, never clamped', Shape::time($d, 'never') === null);
check('Shape::time: before 1970 and junk are NULL', Shape::time($d, 'old') === null && Shape::time($d, 'junk') === null && Shape::time($d, 'n') === null);

// ---- url() allowlist
check('url builds an allowed path', Client::url(T_REGION, '/endpoint/v1/endpoints', ['view' => 'full', 'pageSize' => 500]) === T_REGION . '/endpoint/v1/endpoints?view=full&pageSize=500');
check('url refuses the tamper-protection path', throws(fn () => Client::url(T_REGION, '/endpoint/v1/endpoints/abc/tamper-protection'), SophosException::class));
check('url refuses any other path', throws(fn () => Client::url(T_REGION, '/endpoint/v1/endpoints/abc'), SophosException::class)
    && throws(fn () => Client::url(T_REGION, '/endpoint/v1/settings'), SophosException::class));
check('url refuses a host that is not Sophos Central', throws(fn () => Client::url('https://example.org', '/whoami/v1'), SophosException::class)
    && throws(fn () => Client::url('https://api-xx01.central.sophos.com.example.org', '/whoami/v1'), SophosException::class)
    && throws(fn () => Client::url('http://api-xx01.central.sophos.com', '/whoami/v1'), SophosException::class));
check('url encodes the page key', str_contains(Client::url(T_REGION, '/common/v1/alerts', ['pageFromKey' => 'a b&c=d']), 'pageFromKey=a%20b%26c%3Dd'));
$src = (string) file_get_contents(SOPHOS_ROOT . '/src/Sophos/Client.php');
check('no tamper-protection call anywhere in the client', !preg_match('~[\'"]/[^\'"]*tamper~i', $src));
// The nosemgrep on the callCurl line rests on the 5th argument staying the literal true (GLPI's URL safety check).
check('callCurl runs once, with GLPI\'s URL safety check on (5th argument literal true)',
    preg_match_all('~\\\\Toolbox::callCurl\(~', $src) === 1
    && preg_match('~\\\\Toolbox::callCurl\(\$url, \$opts, \$msgerr, \$curlError, true, \$info\);~', $src) === 1);
$named = [];
foreach (['src', 'front', 'templates', 'tools'] as $dir) {
    if (!is_dir(SOPHOS_ROOT . '/' . $dir)) {
        continue;
    }
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(SOPHOS_ROOT . '/' . $dir, FilesystemIterator::SKIP_DOTS)) as $f) {
        if (preg_match('~[\'"][^\'"]*/tamper-protection~i', (string) file_get_contents((string) $f))) {
            $named[] = $dir . '/' . $f->getFilename();
        }
    }
}
check('no shipped file names the tamper-protection path', $named === [], implode(', ', $named));

// ---- errors
check('reasonFor', Client::reasonFor(401) === 'auth' && Client::reasonFor(403) === 'forbidden' && Client::reasonFor(404) === 'not_found'
    && Client::reasonFor(429) === 'rate_limited' && Client::reasonFor(503) === 'server' && Client::reasonFor(418) === 'http');
check('errorFrom reads message and correlation id',
    Client::errorFrom(403, '{"error":"forbidden","message":"Not allowed","correlationId":"abc-123"}') === 'Sophos answered HTTP 403: Not allowed (correlation id abc-123)');
check('errorFrom reads the token endpoint shape', Client::errorFrom(401, '{"errorCode":"customer.validation","message":"Invalid client"}') === 'Sophos answered HTTP 401: Invalid client');
check('errorFrom on a non-JSON body says only the status', Client::errorFrom(502, '<html>bad gateway</html>') === 'Sophos answered HTTP 502');
check('errorFrom drops a correlation id that is not an id', !str_contains(Client::errorFrom(400, '{"message":"m","correlationId":"<script>"}'), 'script'));
check('errorFrom strips control characters', !str_contains(Client::errorFrom(400, json_encode(['message' => "a\x1b[31mb"])), "\x1b"));
check('redact removes raw and encoded secrets', Client::redact('x fake-secret-value-123 y ' . rawurlencode('a b+c'), T_SECRET, 'a b+c') === 'x [redacted] y [redacted]');

// ---- token
$log = [];
$c = new Client(fake([ok(['access_token' => T_TOKEN, 'refresh_token' => 'r', 'expires_in' => 3600])], $log));
check('token returns the access token', $c->token(T_CID, T_SECRET) === T_TOKEN);
check('token is a POST to the Sophos id host', $log[0]['method'] === 'POST' && $log[0]['url'] === Client::TOKEN_URL);
check('the secret is in the body, never in the URL or headers',
    str_contains((string) $log[0]['body'], 'client_secret=' . urlencode(T_SECRET))
    && !str_contains($log[0]['url'], T_SECRET) && !str_contains(implode("\n", $log[0]['headers']), T_SECRET));
check('token body asks for client_credentials and scope token', str_contains((string) $log[0]['body'], 'grant_type=client_credentials') && str_contains((string) $log[0]['body'], 'scope=token'));

$log = [];
$e = caught(fn () => (new Client(fake([['status' => 401, 'body' => '{"errorCode":"x","message":"bad client ' . T_SECRET . '"}', 'error' => '']], $log)))->token(T_CID, T_SECRET));
check('token 401 is an auth failure', $e !== null && $e->reason() === 'auth' && $e->status() === 401);
check('a secret echoed by Sophos is redacted', $e !== null && !str_contains($e->getMessage(), T_SECRET) && str_contains($e->getMessage(), '[redacted]'));
$e = caught(fn () => (new Client(fake([new RuntimeException('curl failed for ' . T_SECRET)], $log)))->token(T_CID, T_SECRET));
check('a transport exception is redacted', $e !== null && $e->reason() === 'transport' && !str_contains($e->getMessage(), T_SECRET));
$e = caught(fn () => (new Client(fake([['status' => 0, 'body' => '', 'error' => 'Could not resolve host']], $log)))->token(T_CID, T_SECRET));
check('no HTTP status is a transport failure', $e !== null && $e->reason() === 'transport' && str_contains($e->getMessage(), 'Could not resolve host'));
check('a transport failure names host and path, never the query', $e !== null && str_contains($e->getMessage(), 'id.sophos.com/api/v2/oauth2/token') && !str_contains($e->getMessage(), '?'));
$e = caught(fn () => (new Client(fake([ok(['token_type' => 'bearer'])], $log)))->token(T_CID, T_SECRET));
check('a token answer without a token fails', $e !== null && $e->reason() === 'response');

// ---- whoami
$log = [];
$who = (new Client(fake([ok(['id' => T_TENANT, 'idType' => 'tenant', 'apiHosts' => ['global' => Client::GLOBAL_HOST, 'dataRegion' => T_REGION . '/']])], $log)))->whoami(T_TOKEN);
check('whoami reads tenant id, type and region', $who === ['id' => T_TENANT, 'id_type' => 'tenant', 'region_host' => T_REGION]);
check('whoami is a GET with a bearer token, on the global host', $log[0]['method'] === 'GET' && $log[0]['url'] === Client::GLOBAL_HOST . '/whoami/v1'
    && in_array('Authorization: Bearer ' . T_TOKEN, $log[0]['headers'], true));
$e = caught(fn () => (new Client(fake([ok(['id' => T_TENANT, 'idType' => 'partner', 'apiHosts' => []])], $log)))->whoami(T_TOKEN));
check('partner credentials are refused (C2)', $e !== null && $e->reason() === 'not_tenant' && str_contains($e->getMessage(), 'partner'));
$e = caught(fn () => (new Client(fake([ok(['id' => T_TENANT, 'idType' => 'tenant', 'apiHosts' => ['dataRegion' => 'https://evil.example.org']])], $log)))->whoami(T_TOKEN));
check('a region host that is not Sophos is refused', $e !== null && $e->reason() === 'region');
$e = caught(fn () => (new Client(fake([ok(['idType' => 'tenant', 'apiHosts' => ['dataRegion' => T_REGION]])], $log)))->whoami(T_TOKEN));
check('a missing tenant id is refused', $e !== null && $e->reason() === 'response');

// ---- paged lists
$log = [];
$c = new Client(fake([
    ok(['items' => [['id' => 'e1'], ['id' => 'e2'], 'junk'], 'pages' => ['nextKey' => 'K2']]),
    ok(['items' => [['id' => 'e3']], 'pages' => ['fromKey' => 'K2']]),
], $log));
$items = $c->endpoints(T_TOKEN, T_TENANT, T_REGION);
check('endpoints: every page read, non-objects dropped', array_column($items, 'id') === ['e1', 'e2', 'e3']);
check('endpoints: full view, page size 500, region host', $log[0]['url'] === T_REGION . '/endpoint/v1/endpoints?view=full&pageSize=500');
check('endpoints: second page carries the key', $log[1]['url'] === T_REGION . '/endpoint/v1/endpoints?view=full&pageSize=500&pageFromKey=K2');
check('endpoints: X-Tenant-ID sent', in_array('X-Tenant-ID: ' . T_TENANT, $log[0]['headers'], true));
check('all requests are GET', array_unique(array_column($log, 'method')) === ['GET']);

$log = [];
$e = caught(fn () => (new Client(fake([ok(['items' => [], 'pages' => ['nextKey' => 'A']]), ok(['items' => [], 'pages' => ['nextKey' => 'A']])], $log)))->endpoints(T_TOKEN, T_TENANT, T_REGION));
check('a repeated page key stops the pull as incomplete', $e !== null && $e->reason() === 'incomplete');
$e = caught(fn () => (new Client(fake([ok(['items' => [['id' => 'a']], 'pages' => ['nextKey' => 'B']]), ['status' => 429, 'body' => '{"message":"slow down"}', 'error' => '']], $log)))->endpoints(T_TOKEN, T_TENANT, T_REGION));
check('a failed later page fails the whole list (no partial result)', $e !== null && $e->reason() === 'rate_limited');
$e = caught(fn () => (new Client(fake([ok(['data' => []])], $log)))->alerts(T_TOKEN, T_TENANT, T_REGION));
check('a list without items is an unexpected shape', $e !== null && $e->reason() === 'response');
$e = caught(fn () => (new Client(fake([['status' => 200, 'body' => '[1,2]', 'error' => '']], $log)))->alerts(T_TOKEN, T_TENANT, T_REGION));
check('a JSON list instead of an object is refused', $e !== null && $e->reason() === 'response');
$log = [];
$e = caught(fn () => (new Client(fake([], $log)))->endpoints(T_TOKEN, 'bad tenant!', T_REGION));
check('a bad tenant id is refused before any request', $e !== null && $log === []);
$n = 0;
$many = static function () use (&$n): array { $n++; return ok(['items' => [], 'pages' => ['nextKey' => 'k' . $n]]); };
$e = caught(fn () => (new Client($many))->alerts(T_TOKEN, T_TENANT, T_REGION));
check('more than MAX_PAGES pages is incomplete, not truncated', $e !== null && $e->reason() === 'incomplete' && $n === Client::MAX_PAGES);

$log = [];
$c = new Client(fake([ok(['items' => [['id' => 'a1']], 'pages' => []])], $log));
check('alerts: one page', array_column($c->alerts(T_TOKEN, T_TENANT, T_REGION), 'id') === ['a1']);
check('alerts: page size 1000 on the region host', $log[0]['url'] === T_REGION . '/common/v1/alerts?pageSize=1000');

// ---- licences
$log = [];
$lic = (new Client(fake([ok(['licenses' => [['id' => 'L1'], ['id' => 'L2']]])], $log)))->licenses(T_TOKEN, T_TENANT);
check('licences read from the global host with the tenant header', array_column($lic, 'id') === ['L1', 'L2']
    && $log[0]['url'] === Client::GLOBAL_HOST . '/licenses/v1/licenses' && in_array('X-Tenant-ID: ' . T_TENANT, $log[0]['headers'], true));
$e = caught(fn () => (new Client(fake([ok(['other' => []])], $log)))->licenses(T_TOKEN, T_TENANT));
check('a licences answer without the list is refused', $e !== null && $e->reason() === 'response');

done();
