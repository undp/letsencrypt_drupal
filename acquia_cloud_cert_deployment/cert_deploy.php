#!/usr/bin/env php
<?php

/**
 * Uploads and optionally activates an existing certificate using Acquia OAuth.
 * After activation, deactivates and deletes older same-pipeline certificates.
 * CLI positional arguments and --activate/--label-prefix remain compatible.
 */

require_once __DIR__ . '/vendor/autoload.php';
require_once __DIR__ . '/CloudApi.php';

/**
 * @param string $path Existing certificate or private-key file.
 * @return string Nonempty contents; file errors fail explicitly.
 */
function deployment_read_file(string $path): string
{
    if (!is_file($path) || !is_readable($path)) {
        throw new RuntimeException('Certificate input file is missing or unreadable.');
    }
    $contents = file_get_contents($path);
    if ($contents === false || $contents === '') {
        throw new RuntimeException('Certificate input file is empty or could not be read.');
    }
    return $contents;
}

/**
 * @param AcquiaCloudApi $api Authenticated on demand using secrets-file credentials.
 * @param string $environment Exact target environment ID.
 * @param array $files Nonempty certificate, private_key and ca_certificates PEMs.
 * @param string $label Unique deployment label.
 * @param bool $activate Whether to activate after installation completes.
 * @return void Uploads once, waits for tasks, and retires older same-prefix certificates after activation.
 */
function deploy_certificate(AcquiaCloudApi $api, string $environment, array $files, string $label, bool $activate): void
{
    $collection = AcquiaCloudApi::collection($environment);
    foreach ($api->inventory($environment) as $item) {
        if ($item['label'] === $label) {
            throw new RuntimeException('Certificate label already exists; reconcile inventory before retrying deployment.');
        }
    }
    $result = AcquiaCloudApi::decode($api->request('POST', $collection,
        ['form_params' => $files + ['label' => $label]]));
    echo "Certificate upload accepted; waiting for installation.\n";
    $api->waitForOperation($result);
    echo "Certificate installation completed.\n";
    if (!$activate) {
        return;
    }
    $matches = array_values(array_filter($api->inventory($environment), function (array $item) use ($label): bool {
        return $item['label'] === $label;
    }));
    if (count($matches) !== 1 || !preg_match('/\A[A-Za-z0-9-]+\z/', (string) $matches[0]['id'])) {
        throw new RuntimeException('Installed certificate cannot be uniquely identified; activation was not attempted.');
    }
    $result = AcquiaCloudApi::decode($api->request('POST',
        $collection . '/' . rawurlencode((string) $matches[0]['id']) . '/actions/activate'));
    echo "Certificate activation accepted; waiting for completion.\n";
    $api->waitForOperation($result);
    echo "Certificate activation completed. Verify live TLS separately.\n";
    deployment_retire_certificates($api, $environment, (string) $matches[0]['id'], $label);
}

/**
 * @param string $label Pipeline label.
 * @param string $prefix Exact label prefix, without the separating underscore.
 * @return int|null Canonical UTC label timestamp, or null for a nonmatching label.
 */
function deployment_label_timestamp(string $label, string $prefix): ?int
{
    if (!preg_match('/\A' . preg_quote($prefix, '/') .
        '_(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00)\z/', $label, $matches)) {
        return null;
    }
    $date = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:sP', $matches[1]);
    return $date !== false && $date->format('c') === $matches[1] ? $date->getTimestamp() : null;
}

/**
 * @param AcquiaCloudApi $api OAuth client.
 * @param string $collection Target environment's certificate collection.
 * @param string $id Exact certificate ID.
 * @param string $label Expected label from reconciled inventory.
 * @return bool Confirmed flags.active state; missing/changed identities fail closed.
 */
function deployment_certificate_active(AcquiaCloudApi $api, string $collection, string $id, string $label): bool
{
    if (!preg_match('/\A[0-9]+\z/', $id)) {
        throw new RuntimeException('Invalid certificate ID; cleanup stopped.');
    }
    $certificate = AcquiaCloudApi::decode($api->request('GET', $collection . '/' . $id));
    if ((string) ($certificate['id'] ?? '') !== $id || ($certificate['label'] ?? null) !== $label ||
        !isset($certificate['flags']['active']) || !is_bool($certificate['flags']['active'])) {
        throw new RuntimeException('Certificate identity or flags.active is unconfirmed; cleanup stopped.');
    }
    return $certificate['flags']['active'];
}

/**
 * @param AcquiaCloudApi $api OAuth client.
 * @param string $environment Exact target environment ID.
 * @param string $currentId Newly installed and activated certificate ID.
 * @param string $currentLabel Canonical prefix_<UTC ISO-8601 timestamp> label.
 * @return void Deactivates all older matching certificates before deleting any.
 * Preserves unrelated labels and the new certificate; any uncertain state fails.
 */
function deployment_retire_certificates(AcquiaCloudApi $api, string $environment, string $currentId, string $currentLabel): void
{
    $separator = strrpos($currentLabel, '_');
    $prefix = $separator === false ? '' : substr($currentLabel, 0, $separator);
    $currentTimestamp = deployment_label_timestamp($currentLabel, $prefix);
    if ($prefix === '' || $currentTimestamp === null) {
        throw new RuntimeException('Current label does not follow pipeline naming conventions; cleanup stopped.');
    }
    $collection = AcquiaCloudApi::collection($environment);
    if (!deployment_certificate_active($api, $collection, $currentId, $currentLabel)) {
        throw new RuntimeException('New certificate is not confirmed active; old certificates were not changed.');
    }
    $previous = [];
    foreach ($api->inventory($environment) as $item) {
        $id = (string) $item['id'];
        if ($id === $currentId) {
            if ($item['label'] !== $currentLabel) {
                throw new RuntimeException('Current certificate identity changed; cleanup stopped.');
            }
            continue;
        }
        $timestamp = deployment_label_timestamp($item['label'], $prefix);
        if ($timestamp === null) {
            continue;
        }
        if ($timestamp >= $currentTimestamp) {
            throw new RuntimeException('An equally recent or newer pipeline certificate exists; cleanup stopped without retiring certificates.');
        }
        if (!preg_match('/\A[0-9]+\z/', $id) || isset($previous[$id])) {
            throw new RuntimeException('Ambiguous old certificate inventory; cleanup stopped.');
        }
        $previous[$id] = $item['label'];
    }
    foreach ($previous as $id => $label) {
        $url = $collection . '/' . $id;
        if (deployment_certificate_active($api, $collection, (string) $id, $label)) {
            if (!deployment_certificate_active($api, $collection, $currentId, $currentLabel)) {
                throw new RuntimeException('New certificate is no longer active; cleanup stopped.');
            }
            $result = AcquiaCloudApi::decode($api->request('POST', $url . '/actions/deactivate'));
            $api->waitForOperation($result);
            if (deployment_certificate_active($api, $collection, (string) $id, $label)) {
                throw new RuntimeException('Old certificate remains active after deactivation; no certificates were deleted.');
            }
        }
        echo 'Old pipeline certificate confirmed inactive: ' . $id . ".\n";
    }
    // Keep a barrier between deactivation and deletion of the entire old set.
    foreach ($previous as $id => $label) {
        if (!deployment_certificate_active($api, $collection, $currentId, $currentLabel)) {
            throw new RuntimeException('New certificate is no longer active; deletion stopped.');
        }
        if (deployment_certificate_active($api, $collection, (string) $id, $label)) {
            throw new RuntimeException('Old certificate is active again; deletion stopped.');
        }
        $result = AcquiaCloudApi::decode($api->request('DELETE', $collection . '/' . $id));
        $api->waitForOperation($result);
        echo 'Old pipeline certificate deletion task completed: ' . $id . ".\n";
    }
    if ($previous !== []) {
        foreach ($api->inventory($environment) as $item) {
            if (isset($previous[(string) $item['id']])) {
                throw new RuntimeException('Old certificate still exists after deletion; reconcile Acquia activity.');
            }
        }
        if (!deployment_certificate_active($api, $collection, $currentId, $currentLabel)) {
            throw new RuntimeException('New certificate is not active after cleanup; review Acquia immediately.');
        }
    }
    echo 'Old pipeline certificates deactivated and removed: ' . count($previous) . ".\n";
}

/**
 * @param array $arguments CLI arguments excluding the script name.
 * @return array Positional values and existing short/long options; rejects unknown input.
 */
function deployment_options(array $arguments): array
{
    $options = ['activate' => false, 'label-prefix' => 'cert', 'arguments' => [], 'help' => false];
    $positionalOnly = false;
    while ($arguments !== []) {
        $argument = array_shift($arguments);
        if ($positionalOnly) {
            $options['arguments'][] = $argument;
        } elseif ($argument === '--') {
            $positionalOnly = true;
        } elseif (in_array($argument, ['-h', '--help'], true)) {
            $options['help'] = true;
        } elseif (in_array($argument, ['-a', '--activate'], true)) {
            $options['activate'] = true;
        } elseif (in_array($argument, ['-p', '--label-prefix'], true)) {
            $value = array_shift($arguments);
            if ($value === null || $value === '' || $value[0] === '-') {
                throw new RuntimeException('Missing label-prefix value.');
            }
            $options['label-prefix'] = $value;
        } elseif (strpos($argument, '--label-prefix=') === 0) {
            $value = substr($argument, strlen('--label-prefix='));
            if ($value === '') {
                throw new RuntimeException('Missing label-prefix value.');
            }
            $options['label-prefix'] = $value;
        } elseif (isset($argument[0]) && $argument[0] === '-') {
            throw new RuntimeException('Unknown deployment option. Use --help.');
        } else {
            $options['arguments'][] = $argument;
        }
    }
    if (!$options['help'] && count($options['arguments']) !== 5) {
        throw new RuntimeException('Expected ENVIRONMENT KEYFILE FULLCHAINFILE CHAINFILE TIMESTAMP. Use --help.');
    }
    return $options;
}

/**
 * @param array $arguments CLI arguments excluding the script name.
 * @return int CLI exit status. Reads secrets and deploys only after CLI validation.
 */
function certificate_deployment_main(array $arguments): int
{
    $options = deployment_options($arguments);
    if ($options['help']) {
        echo "Usage: php cert_deploy.php ENVIRONMENT KEYFILE FULLCHAINFILE CHAINFILE TIMESTAMP [options]\n";
        echo "  -a, --activate             Activate, then deactivate and delete older same-prefix certificates\n";
        echo "  -p, --label-prefix PREFIX  Label prefix (default: cert)\n";
        echo "  -h, --help                 Show help without loading secrets or making requests\n";
        return 0;
    }
    list($environment, $keyfile, $fullchain, $chain, $timestamp) = $options['arguments'];
    AcquiaCloudApi::collection($environment);
    $timestamp = filter_var($timestamp, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
    if ($timestamp === false) {
        throw new RuntimeException('Timestamp must be a nonnegative Unix timestamp.');
    }
    $prefix = $options['label-prefix'];
    $files = ['certificate' => deployment_read_file($fullchain),
        'private_key' => deployment_read_file($keyfile),
        'ca_certificates' => deployment_read_file($chain)];
    $certificate = openssl_x509_read($files['certificate']);
    $privateKey = openssl_pkey_get_private($files['private_key'], '');
    if ($certificate === false || $privateKey === false || !openssl_x509_check_private_key($certificate, $privateKey)) {
        throw new RuntimeException('Certificate and unencrypted private key are invalid or do not match.');
    }
    $api = new AcquiaCloudApi(AcquiaCloudApi::loadCredentials());
    deploy_certificate($api, $environment, $files, $prefix . '_' . gmdate('c', $timestamp), $options['activate']);
    return 0;
}

if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    ini_set('display_errors', '0');
    ini_set('log_errors', '0');
    set_error_handler(function ($severity) {
        if (!(error_reporting() & $severity)) {
            return false;
        }
        throw new ErrorException('PHP runtime warning (details withheld to protect secrets).', 0, $severity);
    });
    try {
        exit(certificate_deployment_main(array_slice($argv, 1)));
    } catch (RuntimeException $error) {
        fwrite(STDERR, 'FAIL: ' . $error->getMessage() . PHP_EOL);
        exit(1);
    } catch (Throwable $error) {
        fwrite(STDERR, 'FAIL: ' . get_class($error) . ' (details withheld to protect secrets).' . PHP_EOL);
        exit(1);
    }
}
