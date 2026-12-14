#!/usr/bin/env php
<?php

/**
 * Offline OAuth deployment regressions using Guzzle's built-in mock handler.
 * No production secrets, network requests, or certificate changes are used.
 */
require_once __DIR__ . '/../cert_deploy.php';

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;

/**
 * @param bool $condition Expected invariant.
 * @param string $message Non-sensitive failure description.
 * @return void Throws on regression.
 */
function oauth_assert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

/**
 * @param callable $operation Operation expected to fail.
 * @param string $message Expected safe error substring.
 * @return void Asserts explicit failure.
 */
function oauth_expect_failure(callable $operation, string $message): void
{
    try {
        $operation();
    } catch (RuntimeException $error) {
        oauth_assert(strpos($error->getMessage(), $message) !== false, 'Unexpected failure: ' . $error->getMessage());
        return;
    }
    throw new RuntimeException('Expected an explicit failure.');
}

$environment = '5849-4610b146-aa5a-4aa8-aeaf-d5eead668301';
$collection = AcquiaCloudApi::collection($environment);
$notification = 'https://cloud.acquia.com/api/notifications/00000000-0000-4000-8000-000000000001';
$credentials = ['token' => bin2hex(random_bytes(24)), 'secret' => bin2hex(random_bytes(32)) . '+&%'];
$bearer = bin2hex(random_bytes(32));
$token = new Response(200, [], json_encode(['access_token' => $bearer, 'token_type' => 'Bearer', 'expires_in' => 300]));
$empty = new Response(200, [], '{"_embedded":{"items":[]}}');
$installed = new Response(200, [], '{"_embedded":{"items":[{"id":42,"label":"approved"}]}}');
$accepted = new Response(202, [], json_encode(['message' => 'Accepted',
    '_links' => ['notification' => ['href' => $notification]]]));
$completed = new Response(200, [], '{"status":"completed"}');
$files = ['certificate' => 'offline-certificate', 'private_key' => bin2hex(random_bytes(32)),
    'ca_certificates' => 'offline-chain'];
$tests = [];

$tests['cron CLI arguments and short/long flags remain compatible'] = function () use ($environment) {
    foreach ([
        [$environment, 'key.pem', 'fullchain.pem', 'chain.pem', '1797238806',
            '--activate', '--label-prefix', 'letsencrypt_drupal'],
        ['-a', '-p', 'letsencrypt_drupal', $environment, 'key.pem', 'fullchain.pem', 'chain.pem', '1797238806'],
        [$environment, 'key.pem', 'fullchain.pem', 'chain.pem', '1797238806',
            '--label-prefix=letsencrypt_drupal', '--activate'],
    ] as $arguments) {
        $options = deployment_options($arguments);
        oauth_assert($options['activate'] && $options['label-prefix'] === 'letsencrypt_drupal' &&
            $options['arguments'] === [$environment, 'key.pem', 'fullchain.pem', 'chain.pem', '1797238806'],
            'Existing CLI form rejected or altered.');
    }
    foreach ([[], ['--unknown'], ['--label-prefix']] as $arguments) {
        oauth_expect_failure(function () use ($arguments) {
            deployment_options($arguments);
        }, $arguments === [] ? 'Expected ENVIRONMENT' : ($arguments[0] === '--unknown' ? 'Unknown deployment' : 'Missing label-prefix'));
    }
    oauth_assert(certificate_deployment_main(['--help']) === 0, 'Help needs credentials or network.');
};

$tests['OAuth form encoding, scope, and bearer deployment without HMAC'] =
    function () use ($environment, $collection, $notification, $credentials, $bearer, $empty,
        $accepted, $completed, $installed, $files) {
    $requests = [];
    $label = 'letsencrypt_drupal_2026-12-14T09:00:06+00:00';
    $pipelineInventory = new Response(200, [], json_encode(['_embedded' => ['items' => [['id' => 42, 'label' => $label]]]]));
    $active = new Response(200, [], json_encode(['id' => 42, 'label' => $label, 'flags' => ['active' => true]]));
    $scope = 'organization:00000000-0000-4000-8000-000000000002';
    $mock = new MockHandler([
        function ($request, $options) use (&$requests, $credentials, $scope, $bearer) {
            $requests[] = $request;
            parse_str((string) $request->getBody(), $form);
            oauth_assert($form === ['grant_type' => 'client_credentials', 'client_id' => $credentials['token'],
                'client_secret' => $credentials['secret'], 'scope' => $scope], 'OAuth form encoding/scope mismatch.');
            oauth_assert(!$request->hasHeader('Authorization'), 'Token endpoint received an authorization header.');
            oauth_assert($options['verify'] === true && $options['allow_redirects'] === false, 'Unsafe TLS/redirect options.');
            return new Response(200, [], json_encode(['access_token' => $bearer, 'token_type' => 'Bearer']));
        },
    ]);
    foreach ([$empty, $accepted, $completed, $pipelineInventory, $accepted, $completed, $active, $pipelineInventory] as $response) {
        $mock->append(function ($request) use (&$requests, $response, $bearer) {
            $requests[] = $request;
            oauth_assert($request->getHeaderLine('Authorization') === 'Bearer ' . $bearer, 'Bearer authorization missing.');
            oauth_assert(!$request->hasHeader('X-Authorization-Timestamp'), 'Legacy HMAC header found.');
            return $response;
        });
    }
    $api = new AcquiaCloudApi($credentials + ['scope' => $scope], $mock);
    deploy_certificate($api, $environment, $files, $label, true);
    $sequence = array_map(function ($request) {
        return $request->getMethod() . ' ' . (string) $request->getUri();
    }, $requests);
    oauth_assert($sequence === [
        'POST https://accounts.acquia.com/api/auth/oauth/token',
        'GET ' . $collection, 'POST ' . $collection, 'GET ' . $notification,
        'GET ' . $collection, 'POST ' . $collection . '/42/actions/activate', 'GET ' . $notification,
        'GET ' . $collection . '/42', 'GET ' . $collection,
    ], 'Unexpected deployment request order.');
    parse_str((string) $requests[2]->getBody(), $payload);
    oauth_assert($payload === $files + ['label' => $label], 'Upload payload changed.');
};

$tests['upload-only mode waits for installation and never activates'] =
    function () use ($environment, $credentials, $token, $empty, $accepted, $completed, $files) {
    $mock = new MockHandler([$token, $empty, $accepted, $completed]);
    deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', false);
    oauth_assert(count($mock) === 0 && $mock->getLastRequest()->getMethod() === 'GET', 'Unexpected activation request.');
};

$tests['duplicate label prevents a second upload'] =
    function () use ($environment, $credentials, $token, $installed, $files) {
    $mock = new MockHandler([$token, $installed]);
    oauth_expect_failure(function () use ($mock, $environment, $credentials, $files) {
        deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', true);
    }, 'label already exists');
    oauth_assert($mock->getLastRequest()->getMethod() === 'GET', 'Duplicate upload was attempted.');
};

$tests['upload failure is never retried or followed by activation'] =
    function () use ($environment, $credentials, $token, $empty, $files) {
    foreach ([new Response(403, [], '{"error":"unauthorized"}'),
        new Response(503), new Response(202, [], 'invalid JSON'),
        new ConnectException('offline failure', new Request('POST', 'https://cloud.acquia.com/'))] as $index => $failure) {
        $mock = new MockHandler([$token, $empty, $failure, new Response(202)]);
        oauth_expect_failure(function () use ($mock, $environment, $credentials, $files) {
            deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', true);
        }, ['HTTP 403', 'HTTP 503', 'not valid JSON', 'Transport failure'][$index]);
        oauth_assert(count($mock) === 1, 'Failed/ambiguous upload was retried.');
    }
};

$tests['installation failure or missing task link prevents activation'] =
    function () use ($environment, $credentials, $token, $empty, $accepted, $files) {
    foreach (['failed', 'unexpected'] as $status) {
        $mock = new MockHandler([$token, $empty, $accepted, new Response(200, [], json_encode(['status' => $status]))]);
        oauth_expect_failure(function () use ($mock, $environment, $credentials, $files) {
            deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', true);
        }, $status === 'failed' ? 'operation failed' : 'Unexpected Acquia notification');
        oauth_assert($mock->getLastRequest()->getMethod() === 'GET', 'Failed install was activated.');
    }
    $mock = new MockHandler([$token, $empty, new Response(202, [], '{"message":"Accepted"}')]);
    oauth_expect_failure(function () use ($mock, $environment, $credentials, $files) {
        deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', true);
    }, 'without a valid notification link');
};

$tests['missing or ambiguous certificate label fails instead of silent success'] =
    function () use ($environment, $credentials, $token, $empty, $accepted, $completed, $files) {
    foreach ([$empty, new Response(200, [], '{"_embedded":{"items":[' .
        '{"id":42,"label":"approved"},{"id":43,"label":"approved"}]}}')] as $inventory) {
        $mock = new MockHandler([$token, $empty, $accepted, $completed, $inventory]);
        oauth_expect_failure(function () use ($mock, $environment, $credentials, $files) {
            deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', true);
        }, 'cannot be uniquely identified');
        oauth_assert($mock->getLastRequest()->getMethod() === 'GET', 'Ambiguous certificate was activated.');
    }
};

$tests['failed activation task returns failure rather than success'] =
    function () use ($environment, $credentials, $token, $empty, $accepted, $completed, $installed, $files) {
    $mock = new MockHandler([$token, $empty, $accepted, $completed, $installed, $accepted,
        new Response(200, [], '{"status":"failed"}')]);
    oauth_expect_failure(function () use ($mock, $environment, $credentials, $files) {
        deploy_certificate(new AcquiaCloudApi($credentials, $mock), $environment, $files, 'approved', true);
    }, 'operation failed');
};

$tests['expired bearer tokens refresh before the next request'] =
    function () use ($environment, $credentials, $token, $empty) {
    $mock = new MockHandler([new Response(200, [], json_encode(['access_token' => bin2hex(random_bytes(32)),
        'token_type' => 'Bearer', 'expires_in' => 1])), $token, $empty]);
    $api = new AcquiaCloudApi($credentials, $mock);
    $api->authenticate();
    oauth_assert($api->inventory($environment) === [] && count($mock) === 0, 'Token was not refreshed before expiry.');
};

$tests['invalid OAuth response and redirects fail without leaking secrets'] =
    function () use ($credentials, $bearer) {
    foreach ([new Response(400, [], json_encode(['error_description' => $credentials['secret']])),
        new Response(302, ['Location' => 'https://example.invalid/']),
        new Response(200, [], 'not JSON'),
        new Response(200, [], json_encode(['access_token' => $bearer, 'token_type' => 'Bearer', 'expires_in' => 0]))] as $response) {
        $mock = new MockHandler([$response]);
        $api = new AcquiaCloudApi($credentials, $mock);
        try {
            $api->authenticate();
            throw new LogicException('Invalid token response accepted.');
        } catch (RuntimeException $error) {
            oauth_assert(strpos($error->getMessage(), $credentials['secret']) === false, 'Secret leaked.');
            oauth_assert(strpos($error->getMessage(), $bearer) === false, 'Bearer leaked.');
        }
        oauth_assert(count($mock) === 0, 'Unexpected OAuth retry.');
    }
};

$tests['foreign notification URLs are rejected before sending bearer tokens'] =
    function () use ($credentials) {
    $mock = new MockHandler([]);
    oauth_expect_failure(function () use ($mock, $credentials) {
        (new AcquiaCloudApi($credentials, $mock))->waitForOperation([
            '_links' => ['notification' => ['href' => 'https://example.invalid/steal']]]);
    }, 'without a valid notification link');
    oauth_assert($mock->getLastRequest() === null, 'Foreign notification was requested.');
};

$tests['in-progress notifications are polled until completed'] =
    function () use ($credentials, $token, $accepted, $completed, $notification) {
    $mock = new MockHandler([$token, new Response(200, [], '{"status":"in-progress"}'), $completed]);
    $api = new AcquiaCloudApi($credentials, $mock);
    $api->waitForOperation(AcquiaCloudApi::decode($accepted));
    oauth_assert(count($mock) === 0 && (string) $mock->getLastRequest()->getUri() === $notification,
        'In-progress notification was not polled to completion.');
};

$tests['GET retries stop after three attempts and do not conceal failure'] =
    function () use ($credentials, $token, $environment) {
    $mock = new MockHandler([$token, new Response(503), new Response(503), new Response(503), new Response(200)]);
    $api = new AcquiaCloudApi($credentials, $mock);
    oauth_expect_failure(function () use ($api, $environment) {
        $api->inventory($environment);
    }, 'HTTP 503');
    oauth_assert(count($mock) === 1, 'GET retry bound was not respected.');
};

$failed = 0;
foreach ($tests as $name => $test) {
    ob_start();
    try {
        $test();
        ob_end_clean();
        echo 'PASS: ' . $name . PHP_EOL;
    } catch (Throwable $error) {
        ob_end_clean();
        fwrite(STDERR, 'FAIL: ' . $name . ': ' . $error->getMessage() . PHP_EOL);
        $failed++;
    }
}
exit($failed === 0 ? 0 : 1);
