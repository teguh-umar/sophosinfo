<?php

use GlpiPlugin\Sophosinfo\AssetSection;
use GlpiPlugin\Sophosinfo\Exceptions;

require __DIR__ . '/bootstrap.php';
load_src('Exceptions');

// Coverage exceptions (0.3.0-rc2): Computers that cannot run Sophos. Fictitious values only.

check('every reason has a label', array_keys(Exceptions::reasonLabels()) === Exceptions::REASONS);

$ok = Exceptions::validate('hci', "  HCI node,  no agent allowed (vendor) \n ");
check('valid: reason kept, spaces collapsed and trimmed', $ok['ok'] && $ok['reason'] === 'hci' && $ok['note'] === 'HCI node, no agent allowed (vendor)');
check('valid: letters of any language', Exceptions::validate('other', 'Server HCI tidak bisa dipasang EDR - lihat #42')['ok']
    && Exceptions::validate('other', 'Nœud de virtualisation')['ok']);
check('unknown reason refused', !Exceptions::validate('bogus', 'HCI node')['ok'] && !Exceptions::validate(null, 'HCI node')['ok']
    && !Exceptions::validate(['hci'], 'HCI node')['ok']);
check('note required', !Exceptions::validate('hci', '')['ok'] && !Exceptions::validate('hci', '  ')['ok'] && !Exceptions::validate('hci', null)['ok']
    && !Exceptions::validate('hci', ['x'])['ok']);
check('note too short or too long', !Exceptions::validate('hci', 'ab')['ok'] && !Exceptions::validate('hci', str_repeat('a', 201))['ok']
    && Exceptions::validate('hci', str_repeat('a', 200))['ok']);
foreach (['<b>x</b>', 'a "quoted" note', 'see http://192.0.2.1/x', 'x = 1', 'path C:\\Windows', 'a;DROP{x}', 'name%20', 'back`tick', '$var here'] as $bad) {
    check('markup, URL and code characters refused: ' . $bad, !Exceptions::validate('other', $bad)['ok']);
}
check('a refusal says why', Exceptions::validate('hci', '<x>')['error'] !== '' && Exceptions::validate('hci', '<x>')['note'] === '');

// The Computer's Sophos tab says why a Computer has no endpoint, escaped.
load_src('Report', 'AssetSection');
$html = AssetSection::body([], null, [], 0, '/x', 7, [], '', 'Marked as a coverage exception: HCI <b>');
check('asset tab: the exception text instead of the Coverage pointer, escaped',
    str_contains($html, 'Marked as a coverage exception: HCI &lt;b&gt;') && !str_contains($html, '<b>'));
check('asset tab: no exception keeps the pointer', str_contains(AssetSection::body([], null, [], 0, '/x', 7), 'Coverage'));

// The Coverage page and the POST target.
$f = (string) file_get_contents(SOPHOS_ROOT . '/front/exception.php');
check('exception.php: CONFIG UPDATE right first, POST only', str_contains($f, 'Session::checkRight(RightDefinition::CONFIG, UPDATE)')
    && strpos($f, 'Session::checkRight') < strpos($f, 'Exceptions::') && str_contains($f, 'REQUEST_METHOD'));
check('exception.php: Computer readable, not deleted, not a template', str_contains($f, '$c->can($computerId, READ)')
    && str_contains($f, "is_deleted") && str_contains($f, "is_template"));
check('exception.php: reason and note validated on the server', str_contains($f, 'Exceptions::validate('));
check('exception.php: reads no GET key; posts only the known keys', !str_contains($f, '$_GET') && preg_match_all('~\$_POST\[\'([a-z_]+)\'\]~', $f, $m) > 0
    && array_diff(array_unique($m[1]), ['computers_id', 'action', 'reason', 'note']) === []);
check('exception.php: action allowlisted', str_contains($f, "in_array(\$_POST['action'], ['set', 'remove'], true)"));

$cov = (string) file_get_contents(SOPHOS_ROOT . '/templates/coverage.html.twig');
check('coverage: two exception forms (mark, remove) with the CSRF token',
    preg_match_all('~<form method="post" action="\{\{ exception_action \}\}"[^>]*>(.*?)</form>~s', $cov, $xf) === 2
    && str_contains($xf[1][0], 'csrf_token()') && str_contains($xf[1][1], 'csrf_token()'));
check('coverage: the note field is bounded', str_contains($cov, 'minlength="3" maxlength="{{ note_max }}"'));
$front = (string) file_get_contents(SOPHOS_ROOT . '/front/coverage.php');
check('coverage: exceptions list registered, no kind switch on it', str_contains($front, "'findings', 'exceptions'];")
    && str_contains($front, "in_array(\$list, ['nosophos', 'exceptions'], true)"));
$rep = (string) file_get_contents(SOPHOS_ROOT . '/src/Report.php');
check('without Sophos leaves exceptions out', str_contains($rep, "['NOT' => ['c.id' => Exceptions::subQuery()]]"));
$api = (string) file_get_contents(SOPHOS_ROOT . '/src/Api.php');
check('Api leaves exceptions out of computers_without_sophos and counts them apart',
    str_contains($api, "['NOT' => ['c.id' => Exceptions::subQuery()]]") && str_contains($api, 'Exceptions::countInEntities($ids)'));

done();
