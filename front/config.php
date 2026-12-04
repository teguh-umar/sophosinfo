<?php

use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\SuiteConfig;

include('../../../inc/includes.php');

Session::checkRight(RightDefinition::CONFIG, READ);

// Users who may open Setup get the shared ICT Tools tab; others get the same section here.
if (Session::haveRight('config', READ)) {
    Html::redirect(\GlpiPlugin\Pgnsuite\ConfigTab::getReturnUrl('sophosinfo'));
}

Html::header(__('Sophos Info', 'sophosinfo'), '', \GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'connection');
\GlpiPlugin\Pgnsuite\Menu::renderSubNav('sophosinfo', 'connection');
SuiteConfig::render(false);
Html::footer();
