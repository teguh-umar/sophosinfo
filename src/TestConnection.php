<?php

namespace GlpiPlugin\Sophosinfo;

use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\Sophos\SophosException;

/**
 * "Test connection" in Setup: a token and `whoami`, nothing else (spec §11). Shows the account type
 * and the data region; never the secret, never the token. Records the whoami facts on success, so
 * the next sync can start without a separate step.
 */
final class TestConnection
{
    /**
     * @param (callable(int, string, string, string): void)|null $record defaults to Connection::recordWhoami
     * @return array{ok: bool, message: string}
     */
    public static function run(int $id, string $clientId, #[\SensitiveParameter] string $secret, ?Client $client = null, ?callable $record = null): array
    {
        if ($clientId === '' || $secret === '') {
            return ['ok' => false, 'message' => __('No client ID or client secret is stored for this connection.', 'sophosinfo')];
        }
        $client ??= new Client();
        try {
            $token = $client->token($clientId, $secret);
            $who = $client->whoami($token);
        } catch (SophosException $e) {
            return ['ok' => false, 'message' => sprintf(__('Sophos refused or could not be reached (%1$s): %2$s', 'sophosinfo'), $e->reason(), $e->getMessage())];
        } catch (\Throwable $e) {
            return ['ok' => false, 'message' => __('The test failed before Sophos answered.', 'sophosinfo')];
        }
        ($record ?? [Connection::class, 'recordWhoami'])($id, $who['id'], $who['id_type'], $who['region_host']);
        return ['ok' => true, 'message' => sprintf(
            __('Connected: Sophos %1$s, data region %2$s. The next synchronisation will read its endpoints, alerts and licences.', 'sophosinfo'),
            $who['id_type'],
            $who['region_host']
        )];
    }
}
