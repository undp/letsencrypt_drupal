#!/usr/bin/env php
<?php

/**
 * Production diagnostics and explicitly approved recovery for Acquia SSL.
 *
 * Credentials stay in memory. No renewal, Drupal changes, or automatic POST
 * retries are performed. See README.md before using upload or activate.
 */

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../CloudApi.php';

use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use Psr\Http\Message\ResponseInterface;

/**
 * Bounded API diagnostics with fixed destinations and sanitized output.
 */
final class AcquiaSslDiagnostics
{
    private $api;

    /**
     * @param array $credentials Token and secret loaded from trusted storage.
     * @param callable|null $handler Optional offline HTTP handler for tests.
     * @return void No network requests are made by construction.
     */
    public function __construct(array $credentials, ?callable $handler = null)
    {
        $this->api = new AcquiaCloudApi($credentials, $handler, function ($response, $method, $url) {
            $this->report($response, $method, $url);
        });
    }

    /**
     * @param string|null $scope Federated organization scope, if needed.
     * @return void Exchanges credentials; never prints the bearer token.
     */
    public function authenticate(?string $scope): void
    {
        $this->api->authenticate($scope);
    }

    /**
     * @param string $environment Target environment UUID.
     * @return array Complete, paginated certificate inventory; GETs only.
     */
    public function inventory(string $environment): array
    {
        return $this->api->inventory($environment);
    }

    /**
     * @param string $environment Target environment UUID.
     * @param array $items Inventory from inventory().
     * @return void Prints IDs, labels, and activation metadata, not PEM data.
     */
    public function printInventory(string $environment, array $items): void
    {
        $summary = [];
        foreach ($items as $item) {
            $entry = ['id' => $item['id'], 'label' => $this->redact($item['label'])];
            foreach (['active', 'is_active', 'status', 'created_at', 'expires_at'] as $field) {
                if (isset($item[$field]) && is_scalar($item[$field])) {
                    $entry[$field] = is_string($item[$field]) ? $this->redact($item[$field]) : $item[$field];
                }
            }
            $summary[] = $entry;
        }
        diagnostic_output(['environment' => $environment, 'certificates' => $summary]);
    }

    /**
     * @param string $environment Target environment UUID.
     * @param array $options Explicit approval and existing certificate paths.
     * @return void Uploads once; does not activate or claim task completion.
     */
    public function upload(string $environment, array $options): void
    {
        diagnostic_write_gate($environment, $options);
        $label = diagnostic_required($options, 'label');
        if (!preg_match('/^diagnostic_[A-Za-z0-9_.:-]{1,100}$/', $label)) {
            throw new RuntimeException('Use a unique label beginning diagnostic_.');
        }
        $fullchain = diagnostic_read(diagnostic_required($options, 'fullchain'));
        $chain = diagnostic_read(diagnostic_required($options, 'chain'));
        $key = diagnostic_read(diagnostic_required($options, 'key'));
        $leaf = openssl_x509_read($fullchain);
        $private = openssl_pkey_get_private($key, '');
        $parsed = $leaf === false ? false : openssl_x509_parse($leaf);
        if ($leaf === false || $private === false || $parsed === false ||
            !openssl_x509_check_private_key($leaf, $private) ||
            $parsed['validFrom_time_t'] > time() || $parsed['validTo_time_t'] <= time()) {
            throw new RuntimeException('Invalid, encrypted, mismatched, or expired certificate/key.');
        }
        if (!preg_match('/-----BEGIN CERTIFICATE-----/', $chain)) {
            throw new RuntimeException('Intermediate chain contains no certificate.');
        }
        $fingerprint = openssl_x509_fingerprint($leaf, 'sha256');
        if ($fingerprint !== diagnostic_fingerprint(diagnostic_required($options, 'expected-fingerprint'))) {
            throw new RuntimeException('Local certificate fingerprint does not match the approval.');
        }
        foreach ($this->inventory($environment) as $item) {
            if ($item['label'] === $label) {
                throw new RuntimeException('Label already exists. Reconcile inventory; do not repeat the upload.');
            }
        }
        $response = $this->request('POST', $this->collection($environment), ['form_params' => [
            'certificate' => $fullchain,
            'private_key' => $key,
            'ca_certificates' => $chain,
            'label' => $label,
        ]]);
        $this->decode($response);
        diagnostic_output(['state' => 'upload_accepted_not_verified', 'label' => $label,
            'next' => 'Check task/activity and inventory before activation. Never retry an ambiguous POST blindly.']);
    }

    /**
     * @param string $environment Target environment UUID.
     * @param array $options Exact certificate/rollback IDs and write approval.
     * @return void Activates once; does not deactivate or delete certificates.
     */
    public function activate(string $environment, array $options): void
    {
        diagnostic_write_gate($environment, $options);
        $id = diagnostic_required($options, 'certificate-id');
        $previous = diagnostic_required($options, 'previous-certificate-id');
        foreach ([$id, $previous] as $value) {
            if (!preg_match('/^[A-Za-z0-9-]+$/', $value)) {
                throw new RuntimeException('Invalid certificate ID.');
            }
        }
        if ($id === $previous) {
            throw new RuntimeException('Target and rollback certificate IDs must differ.');
        }
        $byId = [];
        foreach ($this->inventory($environment) as $item) {
            $byId[(string) $item['id']] = $item;
        }
        if (!isset($byId[$id], $byId[$previous]) ||
            $byId[$id]['label'] !== diagnostic_required($options, 'expected-label')) {
            throw new RuntimeException('Target label or target/rollback inventory IDs do not match approval.');
        }
        $response = $this->request('POST', $this->collection($environment) . '/' . rawurlencode($id) . '/actions/activate');
        $this->decode($response);
        diagnostic_output(['state' => 'activation_accepted_not_verified', 'certificate_id' => $id,
            'rollback_certificate_id' => $previous,
            'next' => 'Confirm task completion and run certificate_checks.sh tls for every production domain.']);
    }

    /**
     * @param string $environment Target environment UUID.
     * @return string Fixed certificate collection endpoint.
     */
    private function collection(string $environment): string
    {
        return AcquiaCloudApi::collection($environment);
    }

    /**
     * @param string $method GET or explicitly approved POST.
     * @param string $url Internally constructed, fixed-destination URL.
     * @param array $options Request body options.
     * @return ResponseInterface Logs metadata; retries transient GETs only.
     */
    private function request(string $method, string $url, array $options = []): ResponseInterface
    {
        return $this->api->request($method, $url, $options);
    }

    /**
     * @param ResponseInterface $response Server response.
     * @param string $method Request method.
     * @param string $url Request URL (not printed with its query).
     * @return void Prints allowlisted metadata, never raw bodies or headers.
     */
    private function report(ResponseInterface $response, string $method, string $url): void
    {
        $summary = ['method' => $method, 'path' => (new Uri($url))->getPath(),
            'http_status' => $response->getStatusCode(),
            'content_type' => $this->redact($response->getHeaderLine('Content-Type'))];
        foreach (['X-Request-ID', 'X-Correlation-ID'] as $header) {
            if ($response->hasHeader($header)) {
                $summary[$header] = $this->redact($response->getHeaderLine($header));
            }
        }
        if ($response->hasHeader('Location')) {
            $location = UriResolver::resolve(new Uri($url), new Uri($response->getHeaderLine('Location')));
            $summary['location'] = $this->redact($location->getHost() . $location->getPath());
        }
        if ($response->getStatusCode() >= 400) {
            $body = json_decode((string) $response->getBody(), true);
            if (is_array($body)) {
                foreach (['message', 'error_description'] as $field) {
                    $message = $body[$field] ?? null;
                    if (is_string($message)) {
                        $summary[$field] = $this->redact($message);
                    }
                }
                $error = $body['error'] ?? null;
                if (is_string($error)) {
                    $summary['error'] = $this->redact($error);
                } elseif (is_array($error)) {
                    foreach (['code', 'message'] as $field) {
                        if (isset($error[$field]) && is_string($error[$field])) {
                            $summary['error_' . $field] = $this->redact($error[$field]);
                        }
                    }
                }
            }
        }
        diagnostic_output($summary);
    }

    /**
     * @param ResponseInterface $response Successful JSON response.
     * @return array Parsed JSON object; malformed/error payloads fail loudly.
     */
    private function decode(ResponseInterface $response): array
    {
        return AcquiaCloudApi::decode($response);
    }

    /**
     * @param string $text Allowlisted response text.
     * @return string Bounded text with credentials, PEM, and emails removed.
     */
    private function redact(string $text): string
    {
        $text = $this->api->redact($text);
        $text = preg_replace('/-----BEGIN .*?-----.*?(?:-----END .*?-----|$)/s', '[PEM REDACTED]', $text);
        $text = preg_replace('/Bearer\s+\S+/i', 'Bearer [REDACTED]', $text);
        $text = preg_replace('/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i', '[EMAIL REDACTED]', $text);
        return substr($text, 0, 500);
    }
}

/**
 * @param array $data Allowlisted output.
 * @return void Writes one JSON record to stdout.
 */
function diagnostic_output(array $data): void
{
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . PHP_EOL;
}

/**
 * @param array $options CLI options.
 * @param string $name Required option name.
 * @return string Nonempty option; otherwise throws without printing input.
 */
function diagnostic_required(array $options, string $name): string
{
    if (!isset($options[$name]) || !is_string($options[$name]) || $options[$name] === '') {
        throw new RuntimeException('Missing --' . $name . '.');
    }
    return $options[$name];
}

/**
 * @param string $environment Acquia environment UUID, optionally prefixed by a numeric ID.
 * @return void Rejects malformed IDs before loading credentials or making requests.
 */
function diagnostic_validate_environment(string $environment): void
{
    AcquiaCloudApi::collection($environment);
}

/**
 * @param string $path Explicitly selected local file.
 * @return string File contents; read errors are not ignored.
 */
function diagnostic_read(string $path): string
{
    if (!is_file($path) || !is_readable($path)) {
        throw new RuntimeException('Required input file is missing or unreadable.');
    }
    $contents = file_get_contents($path);
    if ($contents === false || $contents === '') {
        throw new RuntimeException('Required input file is empty or could not be read.');
    }
    return $contents;
}

/**
 * @param string $fingerprint Expected SHA-256 certificate fingerprint.
 * @return string Normalized hex; malformed approvals fail closed.
 */
function diagnostic_fingerprint(string $fingerprint): string
{
    $fingerprint = strtolower(str_replace(':', '', $fingerprint));
    if (!preg_match('/^[a-f0-9]{64}$/', $fingerprint)) {
        throw new RuntimeException('Expected fingerprint must be a SHA-256 certificate fingerprint.');
    }
    return $fingerprint;
}

/**
 * @param string $environment Target UUID.
 * @param array $options CLI approval options.
 * @return void Refuses writes without both independent confirmation flags.
 */
function diagnostic_write_gate(string $environment, array $options): void
{
    if (($options['allow-write'] ?? false) !== true ||
        ($options['confirm-environment'] ?? null) !== $environment ||
        ($options['checks-passed'] ?? false) !== true) {
        throw new RuntimeException('Writes require --allow-write --checks-passed --confirm-environment <same environment ID>.');
    }
}

/**
 * @param array $arguments CLI arguments excluding script path.
 * @return array Strictly parsed action/options; unknown/duplicate input fails.
 */
function diagnostic_options(array $arguments): array
{
    $options = ['action' => array_shift($arguments) ?? 'help'];
    $flags = ['allow-write', 'checks-passed'];
    $values = ['environment', 'scope', 'confirm-environment', 'label', 'key', 'fullchain',
        'chain', 'expected-fingerprint', 'certificate-id', 'previous-certificate-id', 'expected-label'];
    while ($arguments !== []) {
        $name = array_shift($arguments);
        if (substr($name, 0, 2) !== '--') {
            throw new RuntimeException('Options must use --name value syntax.');
        }
        $name = substr($name, 2);
        if (isset($options[$name])) {
            throw new RuntimeException('Duplicate option: --' . $name);
        }
        if (in_array($name, $flags, true)) {
            $options[$name] = true;
        } elseif (in_array($name, $values, true) && $arguments !== [] &&
            substr($arguments[0], 0, 2) !== '--') {
            $options[$name] = array_shift($arguments);
        } else {
            throw new RuntimeException('Unknown option or missing value.');
        }
    }
    return $options;
}

/**
 * @return array Credentials from the exact environment used by cert_deploy.php.
 * Executes only the existing trusted secrets file, suppressing its output.
 */
function diagnostic_credentials(): array
{
    return AcquiaCloudApi::loadCredentials();
}

/**
 * @param array $arguments CLI arguments excluding script path.
 * @return int Zero means a probe completed or POST was accepted, not live TLS.
 */
function diagnostic_main(array $arguments): int
{
    $options = diagnostic_options($arguments);
    $action = $options['action'];
    if ($action === 'help' || $action === '--help') {
        echo "Usage: php api.php <inventory|upload|activate> --environment ID [options]\n";
        echo "Read diagnostics/README.md. upload/activate require explicit write approval.\n";
        return 0;
    }
    if (!in_array($action, ['inventory', 'upload', 'activate'], true)) {
        throw new RuntimeException('Unknown action. Use help.');
    }
    $environment = diagnostic_required($options, 'environment');
    diagnostic_validate_environment($environment);
    if (in_array($action, ['upload', 'activate'], true)) {
        diagnostic_write_gate($environment, $options);
    } elseif (isset($options['confirm-environment']) || isset($options['allow-write']) ||
        isset($options['checks-passed'])) {
        throw new RuntimeException('Do not supply write flags to a read-only action.');
    }
    $diagnostics = new AcquiaSslDiagnostics(diagnostic_credentials());
    $diagnostics->authenticate($options['scope'] ?? null);
    if ($action === 'inventory') {
        $diagnostics->printInventory($environment, $diagnostics->inventory($environment));
    } else {
        $diagnostics->$action($environment, $options);
    }
    return 0;
}

if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    // Never emit exception messages/stack traces from credential-loading code.
    ini_set('display_errors', '0');
    ini_set('log_errors', '0');
    set_error_handler(function ($severity) {
        if (!(error_reporting() & $severity)) {
            return false;
        }
        throw new ErrorException('PHP runtime warning (details withheld).', 0, $severity);
    });
    try {
        exit(diagnostic_main(array_slice($argv, 1)));
    } catch (RuntimeException $error) {
        fwrite(STDERR, 'FAIL: ' . $error->getMessage() . PHP_EOL);
        exit(1);
    } catch (Throwable $error) {
        fwrite(STDERR, 'FAIL: ' . get_class($error) . ' (details withheld to protect credentials).' . PHP_EOL);
        exit(1);
    }
}
