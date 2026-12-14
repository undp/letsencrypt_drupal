#!/usr/bin/env php
<?php

/**
 * Offline diagnostic regression tests. Uses Guzzle mocks and ephemeral keys,
 * never production secrets, network calls, or Acquia writes.
 */
require_once __DIR__ . '/api.php';

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;

/**
 * @param bool $condition Expected test invariant.
 * @param string $message Safe failure description.
 * @return void Throws when a behavior is incorrect.
 */
function diagnostic_assert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

/**
 * @param callable $operation Operation expected to fail.
 * @param string $message Expected non-sensitive exception substring.
 * @return void Asserts explicit failure, not a success-shaped fallback.
 */
function diagnostic_expect_failure(callable $operation, string $message): void
{
    try {
        $operation();
    } catch (RuntimeException $error) {
        diagnostic_assert(strpos($error->getMessage(), $message) !== false, 'Unexpected failure category.');
        return;
    }
    throw new RuntimeException('Expected operation to fail.');
}

$environment = '00000000-0000-4000-8000-000000000001';
$credentials = ['token' => bin2hex(random_bytes(24)), 'secret' => bin2hex(random_bytes(32))];
$bearer = bin2hex(random_bytes(32));
$oauth = new Response(200, [], json_encode(['access_token' => $bearer, 'token_type' => 'Bearer']));
$empty = new Response(200, [], '{"_embedded":{"items":[]}}');
$tests = [];

$tests['write gates reject before any request'] = function () use ($environment, $credentials) {
    $mock = new MockHandler([]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    diagnostic_expect_failure(function () use ($client, $environment) {
        $client->upload($environment, []);
    }, 'Writes require');
    diagnostic_expect_failure(function () use ($client, $environment) {
        $client->activate($environment, ['allow-write' => true, 'checks-passed' => true,
            'confirm-environment' => 'different']);
    }, 'Writes require');
    diagnostic_assert($mock->getLastRequest() === null, 'Write gate performed network I/O.');
};

$tests['OAuth failures expose HTTP metadata without secrets'] = function () use ($environment, $credentials, $oauth) {
    $mock = new MockHandler([$oauth, new Response(403, ['Content-Type' => 'application/json', 'X-Request-ID' => 'test-request'],
        json_encode(['error' => ['code' => 'access_denied', 'message' => $credentials['secret']]]))]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    ob_start();
    $client->authenticate(null);
    diagnostic_expect_failure(function () use ($client, $environment) {
        $client->inventory($environment);
    }, 'HTTP 403');
    $output = ob_get_clean();
    diagnostic_assert(strpos($output, '"http_status":403') !== false, 'Missing original HTTP status.');
    diagnostic_assert(strpos($output, 'access_denied') !== false, 'Missing API error code.');
    diagnostic_assert(strpos($output, $credentials['secret']) === false, 'Secret leaked into output.');
    diagnostic_assert($mock->getLastRequest()->getMethod() === 'GET', 'Inventory probe was not read-only.');
};

$tests['legacy HMAC action is rejected before credential loading'] = function () use ($environment) {
    diagnostic_expect_failure(function () use ($environment) {
        diagnostic_main(['hmac', '--environment', $environment]);
    }, 'Unknown action');
};

$tests['OAuth form encoding and secret-free output'] = function () use ($environment, $credentials, $bearer, $empty) {
    $special = $credentials;
    $special['secret'] .= '+&%\\';
    $mock = new MockHandler([
        function ($request) use ($special, $bearer) {
            parse_str((string) $request->getBody(), $form);
            diagnostic_assert($form['client_secret'] === $special['secret'], 'OAuth form corrupted special characters.');
            return new Response(200, [], json_encode(['access_token' => $bearer, 'token_type' => 'Bearer']));
        },
        function ($request) use ($bearer, $empty) {
            diagnostic_assert($request->getHeaderLine('Authorization') === 'Bearer ' . $bearer, 'Bearer header missing.');
            return $empty;
        },
    ]);
    $client = new AcquiaSslDiagnostics($special, $mock);
    ob_start();
    $client->authenticate(null);
    $client->printInventory($environment, $client->inventory($environment));
    $output = ob_get_clean();
    foreach ([$special['token'], $special['secret'], $bearer] as $secret) {
        diagnostic_assert(strpos($output, $secret) === false, 'Credential leaked into output.');
    }
    diagnostic_assert($mock->getLastOptions()['allow_redirects'] === false, 'Redirects enabled.');
    diagnostic_assert($mock->getLastOptions()['verify'] === true, 'TLS verification disabled.');
};

$tests['malformed and unsuccessful OAuth responses fail explicitly'] = function () use ($credentials) {
    foreach (['not JSON', '{"access_token":null,"token_type":"Bearer"}', '{"error":"invalid_client"}'] as $body) {
        $client = new AcquiaSslDiagnostics($credentials, new MockHandler([new Response(200, [], $body)]));
        diagnostic_expect_failure(function () use ($client) {
            $client->authenticate(null);
        }, $body === 'not JSON' ? 'not valid JSON' : ($body === '{"error":"invalid_client"}' ? 'API error' : 'no valid bearer'));
    }
    $client = new AcquiaSslDiagnostics($credentials, new MockHandler([new Response(400, [],
        json_encode(['error' => 'invalid_client', 'error_description' => $credentials['secret']]))]));
    ob_start();
    diagnostic_expect_failure(function () use ($client) {
        $client->authenticate(null);
    }, 'HTTP 400');
    $output = ob_get_clean();
    diagnostic_assert(strpos($output, 'invalid_client') !== false, 'OAuth failure code missing.');
    diagnostic_assert(strpos($output, $credentials['secret']) === false, 'OAuth failure leaked a secret.');
};

$tests['pagination collects all pages and refuses foreign hosts'] = function () use ($environment, $credentials, $oauth) {
    $path = '/api/environments/' . $environment . '/ssl/certificates';
    $first = new Response(200, [], json_encode(['_embedded' => ['items' => [['id' => 1, 'label' => 'first']]],
        '_links' => ['next' => ['href' => $path . '?page=2']]]));
    $second = new Response(200, [], '{"_embedded":{"items":[{"id":2,"label":"second"}]}}');
    $mock = new MockHandler([$oauth, $first, $second]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    $client->authenticate(null);
    diagnostic_assert(count($client->inventory($environment)) === 2, 'Incomplete inventory.');
    $mock = new MockHandler([$oauth, new Response(200, [], json_encode(['_embedded' => ['items' => []],
        '_links' => ['next' => ['href' => 'https://example.invalid/steal']]]))]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    $client->authenticate(null);
    diagnostic_expect_failure(function () use ($client, $environment) {
        $client->inventory($environment);
    }, 'outside the');
    diagnostic_assert($mock->getLastRequest()->getUri()->getHost() === 'cloud.acquia.com', 'Bearer sent to another host.');
};

$tests['pagination loops and malformed inventory fail closed'] = function () use ($environment, $credentials, $oauth) {
    foreach ([
        new Response(200, [], '{"items":[]}'),
        new Response(200, [], json_encode(['_embedded' => ['items' => []],
            '_links' => ['next' => ['href' => '/api/environments/' . $environment . '/ssl/certificates']]])),
    ] as $index => $response) {
        $client = new AcquiaSslDiagnostics($credentials, new MockHandler([$oauth, $response]));
        $client->authenticate(null);
        diagnostic_expect_failure(function () use ($client, $environment) {
            $client->inventory($environment);
        }, $index === 0 ? 'inventory shape' : 'Pagination loop');
    }
};

$tests['activation posts exactly once and never deactivates rollback'] = function () use ($environment, $credentials, $oauth) {
    $mock = new MockHandler([$oauth, new Response(200, [], '{"_embedded":{"items":[' .
        '{"id":1,"label":"previous"},{"id":2,"label":"approved"}]}}'),
        new Response(202, [], '{"message":"Activating the certificate."}')]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    $client->authenticate(null);
    $client->activate($environment, ['allow-write' => true, 'checks-passed' => true,
        'confirm-environment' => $environment, 'certificate-id' => '2',
        'previous-certificate-id' => '1', 'expected-label' => 'approved']);
    diagnostic_assert($mock->getLastRequest()->getMethod() === 'POST', 'Activation was not a POST.');
    diagnostic_assert(substr($mock->getLastRequest()->getUri()->getPath(), -19) === '/2/actions/activate', 'Wrong activation target.');
    diagnostic_assert(count($mock) === 0, 'Unexpected activation request count.');
};

$tests['ambiguous activation POST is not retried'] = function () use ($environment, $credentials, $oauth) {
    $mock = new MockHandler([$oauth, new Response(200, [], '{"_embedded":{"items":[' .
        '{"id":1,"label":"previous"},{"id":2,"label":"approved"}]}}'),
        new ConnectException('test connection failure', new Request('POST', 'https://cloud.acquia.com/')),
        new Response(202)]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    $client->authenticate(null);
    diagnostic_expect_failure(function () use ($client, $environment) {
        $client->activate($environment, ['allow-write' => true, 'checks-passed' => true,
            'confirm-environment' => $environment, 'certificate-id' => '2',
            'previous-certificate-id' => '1', 'expected-label' => 'approved']);
    }, 'Transport failure');
    diagnostic_assert(count($mock) === 1, 'Ambiguous POST was retried.');
};

$tests['activation label mismatch fails without an activation POST'] = function () use ($environment, $credentials, $oauth) {
    $mock = new MockHandler([$oauth, new Response(200, [], '{"_embedded":{"items":[' .
        '{"id":1,"label":"previous"},{"id":2,"label":"unapproved"}]}}')]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    $client->authenticate(null);
    diagnostic_expect_failure(function () use ($client, $environment) {
        $client->activate($environment, ['allow-write' => true, 'checks-passed' => true,
            'confirm-environment' => $environment, 'certificate-id' => '2',
            'previous-certificate-id' => '1', 'expected-label' => 'approved']);
    }, 'do not match approval');
    diagnostic_assert($mock->getLastRequest()->getMethod() === 'GET', 'Unapproved certificate was activated.');
};

$tests['transient GET retries are bounded and observable'] = function () use ($environment, $credentials, $oauth, $empty) {
    $mock = new MockHandler([$oauth, new Response(503), $empty]);
    $client = new AcquiaSslDiagnostics($credentials, $mock);
    $client->authenticate(null);
    ob_start();
    diagnostic_assert($client->inventory($environment) === [], 'GET recovery returned incorrect inventory.');
    $output = ob_get_clean();
    diagnostic_assert(strpos($output, '"http_status":503') !== false, 'Initial transient failure was hidden.');
    diagnostic_assert(count($mock) === 0, 'Unexpected retry request count.');
};

$tests['approved upload validates fingerprint, blocks duplicates, and never activates'] =
    function () use ($environment, $credentials, $oauth, $empty) {
    $key = openssl_pkey_new(['private_key_bits' => 2048]);
    diagnostic_assert($key !== false, 'Cannot generate disposable test key.');
    $csr = openssl_csr_new(['commonName' => 'diagnostic.invalid'], $key);
    diagnostic_assert($csr !== false, 'Cannot generate disposable CSR.');
    $cert = openssl_csr_sign($csr, null, $key, 1);
    diagnostic_assert($cert !== false, 'Cannot generate disposable certificate.');
    diagnostic_assert(openssl_pkey_export($key, $keyPem), 'Cannot export disposable key.');
    diagnostic_assert(openssl_x509_export($cert, $certPem), 'Cannot export disposable certificate.');
    $paths = [];
    try {
        foreach (['key' => $keyPem, 'fullchain' => $certPem, 'chain' => $certPem] as $name => $contents) {
            $path = tempnam(sys_get_temp_dir(), 'acquia-diagnostic-test-');
            diagnostic_assert($path !== false, 'Cannot create test fixture.');
            $paths[$name] = $path;
            diagnostic_assert(file_put_contents($path, $contents) !== false, 'Cannot write test fixture.');
        }
        $options = $paths + ['allow-write' => true, 'checks-passed' => true,
            'confirm-environment' => $environment, 'label' => 'diagnostic_offline_test',
            'expected-fingerprint' => openssl_x509_fingerprint($cert, 'sha256')];
        $mock = new MockHandler([$oauth, $empty, new Response(202, [], '{"message":"Installing the certificate."}')]);
        $client = new AcquiaSslDiagnostics($credentials, $mock);
        $client->authenticate(null);
        $client->upload($environment, $options);
        $request = $mock->getLastRequest();
        diagnostic_assert($request->getMethod() === 'POST', 'Upload was not POST.');
        diagnostic_assert(substr($request->getUri()->getPath(), -17) === '/ssl/certificates', 'Wrong upload endpoint.');
        parse_str((string) $request->getBody(), $form);
        diagnostic_assert($form['private_key'] === $keyPem && $form['certificate'] === $certPem, 'Upload files corrupted.');
        diagnostic_assert(count($mock) === 0, 'Upload attempted activation or unexpected extra request.');

        $mock = new MockHandler([$oauth, new Response(200, [],
            '{"_embedded":{"items":[{"id":3,"label":"diagnostic_offline_test"}]}}')]);
        $client = new AcquiaSslDiagnostics($credentials, $mock);
        $client->authenticate(null);
        diagnostic_expect_failure(function () use ($client, $environment, $options) {
            $client->upload($environment, $options);
        }, 'Label already exists');
        diagnostic_assert($mock->getLastRequest()->getMethod() === 'GET', 'Duplicate label uploaded.');

        $mock = new MockHandler([]);
        $client = new AcquiaSslDiagnostics($credentials, $mock);
        $wrong = $options;
        $wrong['expected-fingerprint'] = str_repeat('0', 64);
        diagnostic_expect_failure(function () use ($client, $environment, $wrong) {
            $client->upload($environment, $wrong);
        }, 'fingerprint does not match');
        diagnostic_assert($mock->getLastRequest() === null, 'Wrong fingerprint caused network I/O.');

        $mock = new MockHandler([$oauth, $empty, new Response(202, [], 'not JSON'), new Response(202)]);
        $client = new AcquiaSslDiagnostics($credentials, $mock);
        $client->authenticate(null);
        diagnostic_expect_failure(function () use ($client, $environment, $options) {
            $client->upload($environment, $options);
        }, 'not valid JSON');
        diagnostic_assert(count($mock) === 1, 'Malformed upload response triggered a retry.');
    } finally {
        foreach ($paths as $path) {
            if (!unlink($path)) {
                throw new RuntimeException('Cannot remove disposable test fixture.');
            }
        }
    }
};

$tests['plain and numeric-prefix environment IDs preserve exact API targets'] =
    function () use ($environment, $credentials, $oauth, $empty) {
    foreach ([$environment, '5849-4610b146-aa5a-4aa8-aeaf-d5eead668301'] as $id) {
        $mock = new MockHandler([$oauth, $empty]);
        $client = new AcquiaSslDiagnostics($credentials, $mock);
        $client->authenticate(null);
        diagnostic_assert($client->inventory($id) === [], 'Valid environment ID rejected.');
        diagnostic_assert($mock->getLastRequest()->getUri()->getPath() ===
            '/api/environments/' . $id . '/ssl/certificates', 'Environment ID altered in API path.');
        diagnostic_expect_failure(function () use ($id) {
            diagnostic_main(['upload', '--environment', $id]);
        }, 'Writes require');
    }
};

$tests['malformed environment IDs fail before credentials or network access'] =
    function () use ($environment, $credentials) {
    foreach (['prefix-' . $environment, '5849-' . $environment . "\n",
        '5849-' . $environment . '/ssl', '5849-' . $environment . '?page=1', '5849-invalid'] as $id) {
        $mock = new MockHandler([]);
        $client = new AcquiaSslDiagnostics($credentials, $mock);
        diagnostic_expect_failure(function () use ($client, $id) {
            $client->inventory($id);
        }, 'Environment must be');
        diagnostic_assert($mock->getLastRequest() === null, 'Invalid environment caused network access.');
        diagnostic_expect_failure(function () use ($id) {
            diagnostic_main(['inventory', '--environment', $id]);
        }, 'Environment must be');
    }
};

$tests['unknown and duplicate CLI flags fail before credential loading'] = function () use ($environment) {
    foreach ([
        ['inventory', '--unknown'],
        ['inventory', '--environment', $environment, '--environment', $environment],
        ['upload', '--environment', $environment],
        ['inventory', '--environment', $environment, '--allow-write'],
    ] as $index => $arguments) {
        diagnostic_expect_failure(function () use ($arguments) {
            diagnostic_main($arguments);
        }, ['Unknown option', 'Duplicate option', 'Writes require', 'Do not supply write flags'][$index]);
    }
};

$failed = 0;
foreach ($tests as $name => $test) {
    $level = ob_get_level();
    ob_start();
    try {
        $test();
        ob_end_clean();
        echo 'PASS: ' . $name . PHP_EOL;
    } catch (Throwable $error) {
        while (ob_get_level() > $level) {
            ob_end_clean();
        }
        fwrite(STDERR, 'FAIL: ' . $name . ': ' . $error->getMessage() . PHP_EOL);
        $failed++;
    }
}
exit($failed === 0 ? 0 : 1);
