<?php

use GlpiPlugin\Sophosinfo\Manual;
use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

// The user manual (suite rule 2026-11-09). Anyone who may see the plugin's pages may read it.
Session::checkRight(RightDefinition::VIEW, READ);

Html::header(__('Manual', 'sophosinfo'), '', \GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'manual');
\GlpiPlugin\Pgnsuite\Menu::renderSubNav('sophosinfo', 'manual');

echo '<div class="card"><div class="card-body">';
echo Manual::body(Manual::read(), PLUGIN_SOPHOSINFO_VERSION);
echo '</div></div>';

Html::footer();
