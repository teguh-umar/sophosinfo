<?php

require __DIR__ . '/bootstrap.php';

// The shared suite files must be byte-identical to the canonical copies (charter §8).
$pinned = [];
foreach (file(SOPHOS_ROOT . '/install/pgnsuite.sha256', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
    [$sha, $name] = preg_split('/\s+/', trim($line), 2);
    $pinned[$name] = $sha;
}

$files = [
    'AssetTab.php'          => ['lib/pgnsuite/AssetTab.php', 'AssetTab.php'],
    'ConfigTab.php'         => ['lib/pgnsuite/ConfigTab.php', 'ConfigTab.php'],
    'Menu.php'              => ['lib/pgnsuite/Menu.php', 'Menu.php'],
    'load.php'              => ['lib/pgnsuite/load.php', 'load.php'],
    'pgnsuite.settings.php' => ['front/pgnsuite.settings.php', 'front/pgnsuite.settings.php'],
];
foreach ($files as $name => [$local, $canon]) {
    $raw = @file_get_contents(SOPHOS_ROOT . '/' . $local);
    $mine = $raw === false ? null : hash('sha256', $raw);
    check("{$name}: raw bytes match the pin", $mine !== null && $mine === ($pinned[$name] ?? ''), (string) $mine);
    if (SHARED_SKIP) {
        echo "SKIP {$name}: matches shared/pgnsuite (GitHub CI, no suite folder; the pin above still applies)\n";
        continue;
    }
    check("{$name}: matches shared/pgnsuite", $mine !== null && $mine === lf_hash(SHARED . '/' . $canon));
}

// .gitattributes keeps the copies byte-identical on any checkout.
$attr = (string) @file_get_contents(SOPHOS_ROOT . '/.gitattributes');
check('.gitattributes marks lib/pgnsuite -text', str_contains($attr, 'lib/pgnsuite/*.php -text'));
check('.gitattributes marks the settings page -text', str_contains($attr, 'front/pgnsuite.settings.php -text'));

// The user's notes file (a live credential) can never be committed.
$ignore = (string) @file_get_contents(SOPHOS_ROOT . '/.gitignore');
check('.gitignore excludes the notes file', preg_match('~^/Sophos$~m', $ignore) === 1);

done();
