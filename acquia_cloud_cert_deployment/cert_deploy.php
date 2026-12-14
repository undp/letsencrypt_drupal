#!/usr/bin/env php
<?php

/**
 * Uploads and optionally activates an existing certificate using Acquia OAuth.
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
 * @return void Uploads once, waits for tasks, and throws on any unverified stage.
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
        echo "  -a, --activate             Activate after installation completes\n";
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
