<?php

use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\RightSeeder;

require __DIR__ . '/bootstrap.php';
load_src('RightDefinition', 'RightSeeder');

check('right names', RightDefinition::names() === ['config' => 'plugin_sophosinfo_config', 'view' => 'plugin_sophosinfo_view']);
check('super-admin masks', RightDefinition::ALL === ['plugin_sophosinfo_config' => READ | UPDATE, 'plugin_sophosinfo_view' => READ]);
check('config matrix has Read and Update', array_keys(RightDefinition::rightsMatrix(RightDefinition::CONFIG)) === [READ, UPDATE]);
check('view matrix has Read only', array_keys(RightDefinition::rightsMatrix(RightDefinition::VIEW)) === [READ]);
check('unknown right has no columns', RightDefinition::rightsMatrix('other') === []);

$profiles = [
    4 => ['interface' => 'central', 'config' => READ | UPDATE, 'computer' => 127],      // Super-Admin (by right)
    3 => ['interface' => 'central', 'config' => READ, 'computer' => READ | UPDATE],    // Admin-like
    2 => ['interface' => 'central', 'config' => 0, 'computer' => READ],                 // Observer
    6 => ['interface' => 'central', 'config' => 0, 'computer' => 0],                    // no Computer access
    1 => ['interface' => 'helpdesk', 'config' => 0, 'computer' => READ],                // Self-Service
];

$first = RightSeeder::seed([], $profiles);
check('first install: super-admin full', $first[4] === RightDefinition::ALL);
check('first install: config right copies config READ only (no UPDATE)', $first[3][RightDefinition::CONFIG] === READ);
check('first install: view follows Computer READ', $first[3][RightDefinition::VIEW] === READ && $first[2][RightDefinition::VIEW] === READ);
check('first install: no Computer access, no view', $first[6] === [RightDefinition::CONFIG => 0, RightDefinition::VIEW => 0]);
check('first install: helpdesk profiles untouched', !isset($first[1]));

$again = RightSeeder::seed(array_values(RightDefinition::names()), $profiles);
check('upgrade: super-admin still receives the full mask', $again === [4 => RightDefinition::ALL]);

$partial = RightSeeder::seed([RightDefinition::CONFIG], $profiles);
check('a right added later: ordinary profiles get only the new one', $partial[2] === [RightDefinition::VIEW => READ]);

$none = RightSeeder::seed([], [2 => $profiles[2]]);
check('no profile holds config UPDATE: nobody gets the full mask', $none === [2 => [RightDefinition::CONFIG => 0, RightDefinition::VIEW => READ]]);

$prof = (string) file_get_contents(SOPHOS_ROOT . '/src/Profile.php');
check('Profile::getTabNameForItem is an instance method', str_contains($prof, 'public function getTabNameForItem(CommonGLPI $item'));
check('Profile tab compares withtemplate as int', str_contains($prof, '(int) $withtemplate === 0'));
check('Profile form posts to core profile form', str_contains($prof, '\Profile::getFormURL()'));

done();
