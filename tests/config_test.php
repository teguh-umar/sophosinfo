<?php

use GlpiPlugin\Sophosinfo\Config;

require __DIR__ . '/bootstrap.php';
load_src('Config');

check('context', Config::CONTEXT === 'plugin:sophosinfo');
check('defaults', Config::DEFAULTS === ['stale_days' => '7', 'ip_proposals' => '1', 'placeholder_serials' => '', 'manufacturers_id' => '0', 'tickets_template' => '0']);

$d = Config::merge([]);
check('merge of nothing is the defaults', $d === Config::DEFAULTS);
check('merge replaces a non-string by its default', Config::merge(['stale_days' => 9])['stale_days'] === '7');
check('staleDays default', Config::staleDays($d) === 7);
check('staleDays reads a stored value', Config::staleDays(['stale_days' => '14']) === 14);
check('staleDays falls back on junk', Config::staleDays(['stale_days' => 'x']) === 7 && Config::staleDays(['stale_days' => '0']) === 7);
check('ipProposals on by default, off only on 0', Config::ipProposals($d) && !Config::ipProposals(['ip_proposals' => '0']) && Config::ipProposals(['ip_proposals' => '']));
check('manufacturerId', Config::manufacturerId($d) === 0 && Config::manufacturerId(['manufacturers_id' => '12']) === 12 && Config::manufacturerId(['manufacturers_id' => '-3']) === 0);
check('extraSerials splits lines, trims, drops blanks and case-duplicates',
    Config::extraSerials(['placeholder_serials' => " ABC \n\nabc\r\nNone\n"]) === ['ABC', 'None']);

$ok = Config::validate(['stale_days' => ' 30 ', 'ip_proposals' => '0', 'placeholder_serials' => "x1\nx2", 'manufacturers_id' => '5', 'tickets_template' => ' 4 '], []);
check('valid input: no errors', $ok['errors'] === []);
check('valid input: values normalised', $ok['values'] === ['stale_days' => '30', 'ip_proposals' => '0', 'placeholder_serials' => "x1\nx2", 'manufacturers_id' => '5', 'tickets_template' => '4']);

$keep = Config::validate([], ['stale_days' => '10', 'ip_proposals' => '0', 'placeholder_serials' => 'q', 'manufacturers_id' => '3', 'tickets_template' => '2']);
check('a POST that omits keys keeps what is stored', $keep['values'] === ['stale_days' => '10', 'ip_proposals' => '0', 'placeholder_serials' => 'q', 'manufacturers_id' => '3', 'tickets_template' => '2']);

check('stale days out of range refused', Config::validate(['stale_days' => '0'], [])['errors'] !== []
    && Config::validate(['stale_days' => '366'], [])['errors'] !== []
    && Config::validate(['stale_days' => '1.5'], [])['errors'] !== []);
$bad = Config::validate(['stale_days' => 'abc'], ['stale_days' => '12']);
check('a refused value keeps the stored one', $bad['values']['stale_days'] === '12');
check('checkbox: anything but 1 is off', Config::validate(['ip_proposals' => 'yes'], [])['values']['ip_proposals'] === '0');
check('too many serials refused', Config::validate(['placeholder_serials' => implode("\n", range(1, 51))], [])['errors'] !== []);
check('a too-long serial refused', Config::validate(['placeholder_serials' => str_repeat('a', 65)], [])['errors'] !== []);
check('manufacturer must be a number', Config::validate(['manufacturers_id' => 'Sophos'], [])['errors'] !== []);
check('ticket template must be a number', Config::validate(['tickets_template' => 'Default'], [])['errors'] !== []);
check('blank ticket template means none (0)', Config::validate(['tickets_template' => ''], [])['values']['tickets_template'] === '0');
check('ticketTemplate', Config::ticketTemplate(['tickets_template' => '7']) === 7 && Config::ticketTemplate(['tickets_template' => '-1']) === 0 && Config::ticketTemplate([]) === 0);
check('blank manufacturer means automatic (0)', Config::validate(['manufacturers_id' => ''], [])['values']['manufacturers_id'] === '0');

done();
