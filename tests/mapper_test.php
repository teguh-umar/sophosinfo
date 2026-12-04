<?php

use GlpiPlugin\Sophosinfo\Sophos\AlertMapper;
use GlpiPlugin\Sophosinfo\Sophos\EndpointMapper;
use GlpiPlugin\Sophosinfo\Sophos\LicenseMapper;

require __DIR__ . '/bootstrap.php';
load_src('Sophos/Shape', 'Sophos/EndpointMapper', 'Sophos/AlertMapper', 'Sophos/LicenseMapper');

// Fictitious records shaped like the API (charter: RFC 5737 addresses, example.org, invented ids).
$server = [
    'id' => 'aaaaaaaa-0000-4000-8000-000000000001',
    'type' => 'server',
    'hostname' => 'SRV-APP01',
    'tenant' => ['id' => 't'],
    'online' => true,
    'health' => [
        'overall' => 'suspicious',
        'threats' => ['status' => 'good'],
        'services' => ['status' => 'bad', 'serviceDetails' => [
            ['name' => 'Sophos File Scanner', 'status' => 'running'],
            ['name' => 'Sophos MCS Agent', 'status' => 'stopped'],
            ['name' => 'Sophos Device Control', 'status' => 'missing'],
            'junk',
        ]],
    ],
    'os' => ['isServer' => true, 'platform' => 'windows', 'name' => 'Windows Server 2022 Standard', 'majorVersion' => 10, 'minorVersion' => 0, 'build' => 20348],
    'ipv4Addresses' => ['192.0.2.10', '192.0.2.10', 198],
    'macAddresses' => ['00:00:5E:00:53:01'],
    'serialNumber' => ' VMW-0001 ',
    'associatedPerson' => ['name' => 'EXAMPLE\\svc', 'viaLogin' => 'EXAMPLE\\svc'],
    'tamperProtectionEnabled' => true,
    'assignedProducts' => [
        ['code' => 'coreAgent', 'version' => '2024.3.1.1', 'status' => 'installed'],
        ['code' => 'interceptX', 'version' => '2024.3.2.5', 'status' => 'installed'],
        ['code' => 'endpointProtection', 'version' => '10.8.15', 'status' => 'installed'],
        ['code' => 'xdr', 'version' => '', 'status' => 'notInstalled'],
    ],
    'lastSeenAt' => '2026-12-01T10:00:00.123Z',
    'group' => ['name' => 'Servers DC'],
    'isolation' => ['status' => 'notIsolated'],
    'cloned' => ['isCloned' => true],
];
$row = EndpointMapper::map($server);
check('endpoint id, hostname, type', $row['sophos_id'] === $server['id'] && $row['hostname'] === 'SRV-APP01' && $row['type'] === 'server');
check('is_server from os.isServer', $row['is_server'] === 1);
check('os fields', $row['os_platform'] === 'windows' && $row['os_name'] === 'Windows Server 2022 Standard' && $row['os_version'] === '10.0.20348');
check('ipv4 de-duplicated, non-strings dropped', $row['ipv4'] === '192.0.2.10');
check('mac and serial (trimmed)', $row['macs'] === '00:00:5E:00:53:01' && $row['serial'] === 'VMW-0001');
check('protected by endpointProtection, its version preferred', $row['is_protected'] === 1 && $row['protection_version'] === '10.8.15');
check('agent version falls back to coreAgent', $row['agent_version'] === '2024.3.1.1');
check('products listed code:version:status', str_starts_with($row['products'], 'coreAgent:2024.3.1.1:installed;interceptX:'));
check('health three parts', $row['health_overall'] === 'suspicious' && $row['health_threats'] === 'good' && $row['health_services'] === 'bad');
check('services not running listed by name', $row['services_down'] === 'Sophos MCS Agent, Sophos Device Control');
check('tamper, isolation, online, group, login', $row['tamper_enabled'] === 1 && $row['isolation'] === 'notIsolated'
    && $row['is_online'] === 1 && $row['group_name'] === 'Servers DC' && $row['person_login'] === 'EXAMPLE\\svc');
check('cloned object read', $row['is_cloned'] === 1);
check('last seen converted, registered absent is NULL', is_string($row['last_seen_at']) && $row['registered_at'] === null);
check('raw JSON kept and decodable (C13)', json_decode($row['raw'], true)['id'] === $server['id']);
check('kind server, no mismatch', EndpointMapper::kindOf($row) === 'server' && !EndpointMapper::typeMismatch($row));

$ws = ['id' => 'bbbbbbbb-0000-4000-8000-000000000002', 'type' => 'computer', 'hostname' => 'pc-001.example.org',
    'os' => ['isServer' => false], 'assignedProducts' => [['code' => 'interceptX', 'version' => '2024.1', 'status' => 'installed']], 'cloned' => false];
$w = EndpointMapper::map($ws);
check('workstation kind', EndpointMapper::kindOf($w) === 'workstation' && $w['is_server'] === 0);
check('interceptX alone protects', $w['is_protected'] === 1 && $w['protection_version'] === '2024.1');
check('unknown tamper / online stay NULL, not 0', $w['tamper_enabled'] === null && $w['is_online'] === null);
check('missing health is empty, not a warning', $w['health_overall'] === '' && $w['services_down'] === '');
check('cloned false', $w['is_cloned'] === 0);

$bare = EndpointMapper::map(['id' => 'cccccccc-0000-4000-8000-000000000003', 'type' => 'computer',
    'assignedProducts' => [['code' => 'coreAgent', 'version' => '1.0', 'status' => 'installed'], ['code' => 'endpointProtection', 'version' => '9', 'status' => 'notInstalled']]]);
check('agent only: not protected, version from coreAgent', $bare['is_protected'] === 0 && $bare['protection_version'] === '1.0');
check('no os.isServer: is_server follows type', $bare['is_server'] === 0
    && EndpointMapper::map(['id' => 'x1', 'type' => 'server'])['is_server'] === 1);
check('type / isServer mismatch detected', EndpointMapper::typeMismatch(['type' => 'computer', 'is_server' => 1]));
check('record without an id is skipped', EndpointMapper::map(['hostname' => 'x']) === null);
check('record with an unsafe id is skipped', EndpointMapper::map(['id' => '../tamper-protection']) === null && EndpointMapper::map(['id' => ['x']]) === null);
check('wrong-typed fields never warn', is_array(EndpointMapper::map(['id' => 'x2', 'hostname' => ['a'], 'os' => 'win', 'health' => 3, 'ipv4Addresses' => 'x', 'assignedProducts' => 'y', 'lastSeenAt' => 5])));
$many = EndpointMapper::map(['id' => 'x3', 'ipv4Addresses' => array_map(fn ($i) => '198.51.100.' . ($i % 250), range(1, 200))]);
check('long address lists cut at a whole entry within the column', mb_strlen($many['ipv4']) <= 1024 && !str_ends_with($many['ipv4'], ','));

// ---- protection package (rc3): shapes as seen on a real tenant, invented ids
$offer = [['id' => 'pkg-0001', 'name' => 'XDR'], ['id' => 'pkg-0002', 'name' => 'XDR Sensor']];
$pk = EndpointMapper::map(['id' => 'p1', 'deviceSoftware' => ['protection' => ['name' => 'XDR', 'status' => 'assigned', 'assignedId' => 'pkg-0001', 'available' => $offer]]]);
check('package: name, status, offered', $pk['package_name'] === 'XDR' && $pk['package_status'] === 'assigned' && $pk['is_package_offered'] === 1);
$pk = EndpointMapper::map(['id' => 'p2', 'deviceSoftware' => ['protection' => ['name' => 'XDR Sensor', 'status' => 'upgradable', 'assignedId' => 'pkg-0002', 'available' => $offer]]]);
check('package: sensor-only is upgradable', $pk['package_name'] === 'XDR Sensor' && $pk['package_status'] === 'upgradable');
$pk = EndpointMapper::map(['id' => 'p3', 'deviceSoftware' => ['protection' => ['name' => 'Endpoint', 'status' => 'assigned', 'assignedId' => 'pkg-0009', 'available' => $offer]]]);
check('package: assigned id not offered any more', $pk['is_package_offered'] === 0);
$pk = EndpointMapper::map(['id' => 'p4', 'deviceSoftware' => ['protection' => ['status' => 'unassigned', 'available' => $offer]]]);
check('package: unassigned has no name and no offered flag', $pk['package_name'] === '' && $pk['package_status'] === 'unassigned' && $pk['is_package_offered'] === null);
$pk = EndpointMapper::map(['id' => 'p5', 'packages' => ['protection' => ['name' => 'XDR', 'status' => 'assigned', 'assignedId' => 'pkg-0001', 'available' => $offer]]]);
check('package: older "packages" key read when deviceSoftware is absent', $pk['package_name'] === 'XDR' && $pk['is_package_offered'] === 1);
$pk = EndpointMapper::map(['id' => 'p6']);
check('package: absent is empty, offered NULL', $pk['package_name'] === '' && $pk['package_status'] === '' && $pk['is_package_offered'] === null);
$pk = EndpointMapper::map(['id' => 'p7', 'deviceSoftware' => ['protection' => ['name' => ['x'], 'status' => 5, 'assignedId' => 'a', 'available' => 'junk']]]);
check('package: wrong-typed fields never warn', $pk['package_name'] === '' && $pk['is_package_offered'] === null);

// ---- alerts
$al = AlertMapper::map(['id' => 'dddddddd-0000-4000-8000-000000000004', 'category' => 'malware', 'type' => 'Event::Endpoint::Threat::Detected',
    'severity' => 'High', 'description' => "Malware detected: 'EICAR-AV-Test'", 'raisedAt' => '2026-12-02T08:00:00Z', 'product' => 'endpoint',
    'managedAgent' => ['id' => $server['id'], 'name' => 'SRV-APP01', 'type' => 'server'], 'person' => ['id' => 'p']]);
check('alert fields', $al['sophos_id'] === 'dddddddd-0000-4000-8000-000000000004' && $al['category'] === 'malware' && $al['severity'] === 'high'
    && $al['endpoint_sophos_id'] === $server['id'] && $al['endpoint_name'] === 'SRV-APP01' && $al['product'] === 'endpoint');
check('alert raised_at and raw', is_string($al['raised_at']) && json_decode($al['raw'], true)['category'] === 'malware');
check('alert kind from endpoint type', AlertMapper::kindOf($al) === 'server' && AlertMapper::kindOf(['endpoint_type' => 'computer']) === 'workstation');
$tenant = AlertMapper::map(['id' => 'eeeeeeee-0000-4000-8000-000000000005', 'severity' => 'critical', 'category' => 'general']);
check('tenant-level alert: no endpoint, kind other', $tenant['endpoint_sophos_id'] === '' && AlertMapper::kindOf($tenant) === 'other');
check('unknown severity is "other", not dropped', $tenant['severity'] === 'other');
check('alert with an unsafe endpoint id keeps no endpoint', AlertMapper::map(['id' => 'a1', 'managedAgent' => ['id' => 'x/y']])['endpoint_sophos_id'] === '');
check('alert without id skipped', AlertMapper::map(['category' => 'x']) === null);
check('long description capped', mb_strlen(AlertMapper::map(['id' => 'a2', 'description' => str_repeat('d', 5000)])['description']) === 2000);

// ---- licences
$lic = LicenseMapper::map(['id' => 'ffffffff-0000-4000-8000-000000000006', 'licenseIdentifier' => 'EXMPL-1', 'type' => 'term',
    'product' => ['code' => 'CIXA', 'genericCode' => 'CIXA', 'name' => 'Central Intercept X Advanced'], 'quantity' => 500,
    'usage' => ['current' => ['count' => 480, 'date' => '2026-12-03', 'collectedAt' => '2026-12-03T01:00:00Z']],
    'startDate' => '2025-07-01', 'endDate' => '2027-06-30', 'perpetual' => false, 'unlimited' => false]);
check('licence fields', $lic['identifier'] === 'EXMPL-1' && $lic['product_code'] === 'CIXA' && $lic['quantity'] === 500 && $lic['usage_count'] === 480);
check('licence dates are calendar days, not shifted', $lic['start_at'] === '2025-07-01 00:00:00' && $lic['end_at'] === '2027-06-30 00:00:00' && $lic['usage_at'] === '2026-12-03 00:00:00');
check('licence default covers workstation', $lic['covers'] === 'workstation');
$srv = LicenseMapper::map(['id' => 'L2', 'product' => ['name' => 'Central Intercept X Advanced for Server'], 'endDate' => '2099-01-01', 'perpetual' => true, 'quantity' => -1]);
check('a Server product defaults to server', $srv['covers'] === 'server');
check('end date 2038+ stored as NULL', $srv['end_at'] === null);
check('perpetual flag; negative quantity is unknown', $srv['is_perpetual'] === 1 && $srv['quantity'] === null);
check('impossible date is NULL', LicenseMapper::map(['id' => 'L3', 'endDate' => '2027-02-30'])['end_at'] === null);
check('licence without id skipped', LicenseMapper::map(['product' => []]) === null);

done();
