<?php

use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

Session::checkRight(RightDefinition::CONFIG, READ);

// Connections are listed, added, tested and edited on the Setup section of this plugin.
// This address is kept for the links core builds from Connection::getSearchURL().
Html::redirect(Html::getPrefixedUrl('/plugins/sophosinfo/front/config.php'));
