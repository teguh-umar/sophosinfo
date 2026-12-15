<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

use SensitiveParameter;

/**
 * Read-only Sophos Central API client (spec C1-C5).
 *
 * - Only the paths in ALLOWED_PATHS are ever requested. In particular the endpoint
 *   tamper-protection path, which returns the tamper password, is never called: url() refuses any
 *   path not on the list, and an endpoint id is never put into a path.
 * - Every method is a GET except the OAuth token request (a POST whose body carries the secret).
 * - The access token lives only in the caller's memory for one run (C5); the refresh token in the
 *   token answer is ignored.
 * - Errors read the body (`{"error","message","correlationId"}` or `{"errorCode","message"}`), and
 *   every message is redacted of the token and the secret before it leaves this class (C4).
 * - Paged lists are returned whole or not at all: a missing page, a repeated page key or too many
 *   pages throws, so the caller never applies a partial pull.
 *
 * Transport: GLPI's Toolbox::callCurl (proxy and URL safety checks included). Note that callCurl
 * follows a redirect itself with the same headers; Sophos does not redirect these calls.
 */
final class Client
{
    public const TOKEN_URL   = 'https://id.sophos.com/api/v2/oauth2/token';
    public const GLOBAL_HOST = 'https://api.central.sophos.com';
    /** whoami's dataRegion host must look like this before anything is sent to it. */
    public const REGION_PATTERN = '~^https://api-[a-z]{2}[0-9]{2}\.central\.sophos\.com$~';

    public const ALLOWED_PATHS = [
        '/whoami/v1',
        '/endpoint/v1/endpoints',
        '/common/v1/alerts',
        '/licenses/v1/licenses',
        '/siem/v1/events',
    ];

    public const PAGE_ENDPOINTS = 500;
    public const PAGE_ALERTS    = 1000;
    public const MAX_PAGES      = 200;
    /** Whole request, seconds: a full-view page of 500 endpoints can be slow. */
    public const TIMEOUT        = 120;
    /** TCP + TLS only, seconds: a blocked host fails fast and says so. */
    public const CONNECT_TIMEOUT = 15;
    /** A transfer slower than LOW_SPEED_LIMIT bytes/s for LOW_SPEED_TIME s is aborted (a stalled connection), then retried. */
    public const LOW_SPEED_LIMIT = 1024;
    public const LOW_SPEED_TIME  = 30;
    /** Extra attempts for a GET that failed without any HTTP answer (stall, reset, timeout). GETs only: they change nothing. */
    public const GET_RETRIES = 2;
    public const PAGE_EVENTS = 1000;

    /** @var callable(string, string, list<string>, ?string): array{status:int, body:string, error:string} */
    private $transport;

    private int $retryDelayMs;

    /**
     * @param (callable(string $method, string $url, list<string> $headers, ?string $body): array{status:int, body:string, error:string})|null $transport
     */
    public function __construct(?callable $transport = null, int $retryDelayMs = 2000)
    {
        $this->transport = $transport ?? [self::class, 'glpiTransport'];
        $this->retryDelayMs = max(0, $retryDelayMs);
    }

    /** Short reason key for an HTTP status. */
    public static function reasonFor(int $status): string
    {
        return match (true) {
            $status === 400, $status === 401 => 'auth',
            $status === 403                  => 'forbidden',
            $status === 404                  => 'not_found',
            $status === 429                  => 'rate_limited',
            $status >= 500                   => 'server',
            default                          => 'http',
        };
    }

    /**
     * Builds a request URL on an allowed path. The query holds only fixed keys and Sophos's own page key.
     *
     * @param array<string, string|int> $query
     */
    public static function url(string $host, string $path, array $query = []): string
    {
        if (!in_array($path, self::ALLOWED_PATHS, true)) {
            throw new SophosException('Refused to call a Sophos path that is not on the read-only list', 0, 'response');
        }
        if ($host !== self::GLOBAL_HOST && !preg_match(self::REGION_PATTERN, $host)) {
            throw new SophosException('Refused to call a host that is not a Sophos Central API host', 0, 'region');
        }
        return $host . $path . ($query === [] ? '' : '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }

    /**
     * Sophos's error body as one line: message and correlation id, never anything else from the body.
     */
    public static function errorFrom(int $status, string $body): string
    {
        $data = json_decode($body, true);
        $msg = '';
        $cid = '';
        if (is_array($data)) {
            $msg = Shape::str($data, 'message', '', 300);
            if ($msg === '') {
                $msg = Shape::str($data, 'error', '', 100);
            }
            if ($msg === '') {
                $msg = Shape::str($data, 'errorCode', '', 100);
            }
            $cid = Shape::str($data, 'correlationId', '', 64);
            if (!preg_match('/^[A-Za-z0-9-]*$/', $cid)) {
                $cid = '';
            }
        }
        // Never echo arbitrary bytes: keep printable characters only.
        $msg = trim((string) preg_replace('/[^\P{C}]+/u', ' ', $msg));
        return 'Sophos answered HTTP ' . $status
            . ($msg !== '' ? ': ' . $msg : '')
            . ($cid !== '' ? ' (correlation id ' . $cid . ')' : '');
    }

    /** Replaces every secret value in $text. */
    public static function redact(string $text, #[SensitiveParameter] string ...$secrets): string
    {
        foreach ($secrets as $s) {
            if ($s !== '') {
                $text = str_replace([$s, rawurlencode($s), urlencode($s)], '[redacted]', $text);
            }
        }
        return $text;
    }

    /** OAuth client-credentials token. The secret travels in the POST body only. */
    public function token(string $clientId, #[SensitiveParameter] string $secret): string
    {
        $body = http_build_query([
            'grant_type'    => 'client_credentials',
            'client_id'     => $clientId,
            'client_secret' => $secret,
            'scope'         => 'token',
        ], '', '&', PHP_QUERY_RFC1738);
        $data = $this->send('POST', self::TOKEN_URL, ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'], $body, [$secret]);
        $token = Shape::str($data, 'access_token', '', 8192);
        if ($token === '') {
            throw new SophosException('Sophos token answer has no access token', 200, 'response');
        }
        return $token;
    }

    /**
     * Who the credentials belong to. Only a tenant is accepted in v1 (spec C2); the region host is
     * checked against REGION_PATTERN before anything else is sent to it.
     *
     * @return array{id: string, id_type: string, region_host: string}
     */
    public function whoami(#[SensitiveParameter] string $token): array
    {
        $data = $this->send('GET', self::url(self::GLOBAL_HOST, '/whoami/v1'), self::authHeaders($token), null, [$token]);
        $type = Shape::str($data, 'idType', '', 32);
        $id   = Shape::str($data, 'id', '', 64);
        $host = rtrim(Shape::str($data, 'apiHosts.dataRegion', '', 255), '/');
        if ($type !== 'tenant') {
            throw new SophosException(
                'These credentials belong to a Sophos ' . ($type !== '' ? preg_replace('/[^a-z]/', '', $type) : 'unknown account type')
                . '; only tenant credentials are supported in this version',
                200,
                'not_tenant'
            );
        }
        if (!preg_match('/^[A-Za-z0-9-]{8,64}$/', $id)) {
            throw new SophosException('Sophos whoami answer has no usable tenant id', 200, 'response');
        }
        if (!preg_match(self::REGION_PATTERN, $host)) {
            throw new SophosException('Sophos whoami answer has no usable data region', 200, 'region');
        }
        return ['id' => $id, 'id_type' => $type, 'region_host' => $host];
    }

    /** @return list<array<mixed>> every endpoint, full view */
    public function endpoints(#[SensitiveParameter] string $token, string $tenantId, string $region): array
    {
        return $this->paged($token, $tenantId, $region, '/endpoint/v1/endpoints', ['view' => 'full', 'pageSize' => self::PAGE_ENDPOINTS]);
    }

    /**
     * One endpoint from the data region host, to prove it can be reached (Test connection). The
     * global host answering says nothing about the region host, which the firewall sees separately.
     */
    public function probeRegion(#[SensitiveParameter] string $token, string $tenantId, string $region): void
    {
        $data = $this->send('GET', self::url($region, '/endpoint/v1/endpoints', ['pageSize' => 1]), self::tenantHeaders($token, $tenantId), null, [$token]);
        if (!is_array(Shape::get($data, 'items'))) {
            throw new SophosException('Sophos list answer has an unexpected shape', 200, 'response');
        }
    }

    /**
     * One page of SIEM events (the last 24 hours at most; Sophos keeps no more). Start with a time
     * (`from_date`, unix seconds) or continue with the cursor of the previous page.
     *
     * @return array{items: list<array<mixed>>, next: string, more: bool}
     */
    public function eventsPage(#[SensitiveParameter] string $token, string $tenantId, string $region, string $cursor, int $fromDate): array
    {
        $q = $cursor !== '' ? ['limit' => self::PAGE_EVENTS, 'cursor' => $cursor] : ['limit' => self::PAGE_EVENTS, 'from_date' => $fromDate];
        $data = $this->send('GET', self::url($region, '/siem/v1/events', $q), self::tenantHeaders($token, $tenantId), null, [$token]);
        if (!is_array(Shape::get($data, 'items'))) {
            throw new SophosException('Sophos events answer has an unexpected shape', 200, 'response');
        }
        return [
            'items' => Shape::objects($data, 'items'),
            'next'  => Shape::str($data, 'next_cursor', '', 4096),
            'more'  => Shape::bool($data, 'has_more') === true,
        ];
    }

    /** @return list<array<mixed>> every open alert */
    public function alerts(#[SensitiveParameter] string $token, string $tenantId, string $region): array
    {
        return $this->paged($token, $tenantId, $region, '/common/v1/alerts', ['pageSize' => self::PAGE_ALERTS]);
    }

    /** @return list<array<mixed>> the tenant's licences (global host, not the region) */
    public function licenses(#[SensitiveParameter] string $token, string $tenantId): array
    {
        $data = $this->send('GET', self::url(self::GLOBAL_HOST, '/licenses/v1/licenses'), self::tenantHeaders($token, $tenantId), null, [$token]);
        if (!is_array(Shape::get($data, 'licenses'))) {
            throw new SophosException('Sophos licences answer has an unexpected shape', 200, 'response');
        }
        return Shape::objects($data, 'licenses');
    }

    /**
     * @param array<string, string|int> $query
     * @return list<array<mixed>>
     */
    private function paged(#[SensitiveParameter] string $token, string $tenantId, string $region, string $path, array $query): array
    {
        $items = [];
        $seen = [];
        $key = null;
        for ($page = 1; $page <= self::MAX_PAGES; $page++) {
            $q = $query;
            if ($key !== null) {
                $q['pageFromKey'] = $key;
            }
            $data = $this->send('GET', self::url($region, $path, $q), self::tenantHeaders($token, $tenantId), null, [$token]);
            if (!is_array(Shape::get($data, 'items'))) {
                throw new SophosException('Sophos list answer has an unexpected shape', 200, 'response');
            }
            foreach (Shape::objects($data, 'items') as $item) {
                $items[] = $item;
            }
            $next = Shape::str($data, 'pages.nextKey', '', 4096);
            if ($next === '') {
                return $items;
            }
            if (isset($seen[$next])) {
                throw new SophosException('Sophos returned the same page key twice; the list was not read completely', 200, 'incomplete');
            }
            $seen[$next] = true;
            $key = $next;
        }
        throw new SophosException('Sophos list has more than ' . self::MAX_PAGES . ' pages; the list was not read completely', 200, 'incomplete');
    }

    /** @return list<string> */
    private static function authHeaders(#[SensitiveParameter] string $token): array
    {
        return ['Authorization: Bearer ' . $token, 'Accept: application/json'];
    }

    /** @return list<string> */
    private static function tenantHeaders(#[SensitiveParameter] string $token, string $tenantId): array
    {
        if (!preg_match('/^[A-Za-z0-9-]{8,64}$/', $tenantId)) {
            throw new SophosException('The connection has no usable tenant id; run Test connection', 0, 'response');
        }
        return [...self::authHeaders($token), 'X-Tenant-ID: ' . $tenantId];
    }

    /**
     * @param list<string> $headers
     * @param list<string> $secrets values to redact from any message
     * @return array<mixed> the decoded JSON object
     */
    private function send(string $method, string $url, #[SensitiveParameter] array $headers, #[SensitiveParameter] ?string $body, #[SensitiveParameter] array $secrets): array
    {
        // Host and path only (never the query, which may hold a page key): says which firewall rule to check.
        $where = (string) parse_url($url, PHP_URL_HOST) . (string) parse_url($url, PHP_URL_PATH);
        // A GET that got no HTTP answer at all (a stalled or reset transfer) is tried again: it
        // changes nothing at Sophos. An HTTP answer, even an error, is never retried here.
        $attempts = $method === 'GET' ? 1 + self::GET_RETRIES : 1;
        for ($try = 1; ; $try++) {
            try {
                $res = ($this->transport)($method, $url, $headers, $body);
            } catch (\Throwable $e) {
                $res = ['status' => 0, 'body' => '', 'error' => $e->getMessage()];
            }
            $status = (int) ($res['status'] ?? 0);
            if ($status !== 0 || $try >= $attempts) {
                break;
            }
            if ($this->retryDelayMs > 0) {
                usleep($this->retryDelayMs * 1000 * $try);
            }
        }
        $text = (string) ($res['body'] ?? '');
        if ($status === 0) {
            $err = self::redact(trim((string) ($res['error'] ?? '')), ...$secrets);
            throw new SophosException('Sophos request to ' . $where . ' failed'
                . ($attempts > 1 ? ' (' . $attempts . ' attempts)' : '') . ($err !== '' ? ': ' . $err : ''), 0, 'transport');
        }
        if ($status !== 200) {
            throw new SophosException(self::redact(self::errorFrom($status, $text), ...$secrets), $status, self::reasonFor($status));
        }
        $data = json_decode($text, true);
        if (!is_array($data) || ($data !== [] && array_is_list($data))) {
            throw new SophosException('Sophos answer is not a JSON object', $status, 'response');
        }
        return $data;
    }

    /**
     * Default transport: GLPI core (proxy, User-Agent, isUrlSafe).
     *
     * @param list<string> $headers
     * @return array{status:int, body:string, error:string}
     */
    public static function glpiTransport(string $method, string $url, #[SensitiveParameter] array $headers, #[SensitiveParameter] ?string $body): array
    {
        $msgerr = '';
        $curlError = '';
        $info = [];
        $opts = [CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => self::TIMEOUT, CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_LOW_SPEED_LIMIT => self::LOW_SPEED_LIMIT, CURLOPT_LOW_SPEED_TIME => self::LOW_SPEED_TIME];
        if ($method === 'POST') {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = (string) $body;
        }
        // 5th argument true = GLPI checks the URL with isUrlSafe() in doCallCurl (GLPI 11.0.13 Toolbox.php:1478); pinned by tests/client_test.php.
        $text = \Toolbox::callCurl($url, $opts, $msgerr, $curlError, true, $info); // nosemgrep: glpi-outgoing-http-without-url-allowlist
        return [
            'status' => (int) ($info['http_code'] ?? 0),
            'body'   => (string) $text,
            'error'  => trim((string) $curlError . ' ' . (string) $msgerr),
        ];
    }
}
