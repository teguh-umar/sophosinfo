<?php

require __DIR__ . '/bootstrap.php';

$templates = glob(SOPHOS_ROOT . '/templates/*.twig') ?: [];
check('templates exist', count($templates) >= 6);

foreach ($templates as $t) {
    $name = basename($t);
    $s = (string) file_get_contents($t);
    check("$name: no |raw (Twig autoescape stays on)", !str_contains($s, '|raw'));
    check("$name: no .nav-pills (hub §4)", !str_contains($s, 'nav-pills'));
    check("$name: no count badges (hub §4)", !preg_match('~class="[^"]*\bbadge\b~', $s));
    if (preg_match_all('~<form[^>]*method="post"[^>]*>(.*?)</form>~is', $s, $m)) {
        foreach ($m[1] as $i => $body) {
            check("$name: POST form #$i carries the CSRF token", str_contains($body, 'csrf_token()'));
        }
    }
    check("$name: no inline script", !preg_match('~<script~i', $s));
    check("$name: strings use the sophosinfo domain or core", !preg_match("~__\('[^']+',\s*'(?!sophosinfo')~", $s));
}

$kind = (string) file_get_contents(SOPHOS_ROOT . '/templates/_kind.html.twig');
check('kind switch is a bordered btn-group of links', str_contains($kind, 'class="btn-group') && str_contains($kind, 'btn btn-outline-secondary'));

// Front pages: rights first, fixed GET keys only (WAF-safe: no URL, JSON or free text).
$fronts = ['overview.php', 'endpoint.php', 'coverage.php', 'alert.php', 'decision.php'];
$allowedGet = ['kind', 'health', 'link', 'stale', 'sort', 'dir', 'start', 'export', 'severity', 'list', 'platform', 'seen'];
foreach ($fronts as $fr) {
    $s = (string) file_get_contents(SOPHOS_ROOT . '/front/' . $fr);
    check("$fr: checks a right before any output", preg_match('~Session::checkRight\(RightDefinition::(VIEW|CONFIG), (READ|UPDATE)\)~', $s) === 1
        && strpos($s, 'Session::checkRight') < (strpos($s, 'Html::header') ?: PHP_INT_MAX));
    preg_match_all('~\$_GET\[\'([a-z_]+)\'\]~', $s, $m);
    $extra = array_diff(array_unique($m[1]), $allowedGet);
    check("$fr: reads only fixed GET keys", $extra === [], implode(',', $extra));
    check("$fr: no q / search parameter", !preg_match('~\$_(GET|POST)\[\'q\'\]~', $s));
}
$d = (string) file_get_contents(SOPHOS_ROOT . '/front/decision.php');
check('decision: POST only, CONFIG UPDATE', str_contains($d, "Session::checkRight(RightDefinition::CONFIG, UPDATE)") && str_contains($d, "REQUEST_METHOD"));
check('decision: entity access to the link checked', str_contains($d, "Session::haveAccessToEntity((int) \$row['entities_id'])"));
check('decision: chosen Computer readable and inside the connection scope', str_contains($d, '$c->can($target, READ)') && str_contains($d, '$conn->scopeEntities()'));
check('decision: posts only ids and an allowlisted action', preg_match_all('~\$_POST\[\'([a-z_]+)\'\]~', $d, $pm) > 0
    && array_diff(array_unique($pm[1]), ['match_id', 'action', 'computers_id']) === []);
check('decision: who and when recorded', str_contains($d, "'users_id_decided'") && str_contains($d, "'decided_at'"));

done();
