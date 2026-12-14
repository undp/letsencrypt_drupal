#!/usr/bin/env php
<?php

/**
 * Offline certificate-retirement tests with a stateful in-memory Acquia API.
 * No credentials, real certificates, or production endpoints are accessed.
 */
require_once __DIR__ . '/../cert_deploy.php';

use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;

/**
 * @param bool $condition Required safety property.
 * @param string $message Non-sensitive failure description.
 * @return void Throws on regression.
 */
function retirement_assert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

/**
 * @param array $certificates Initial certificate state keyed by integer IDs.
 * @param array $requests Captures method/path pairs for ordering assertions.
 * @param array $behavior Optional simulated platform failures.
 * @return AcquiaCloudApi Client whose requests are handled exclusively in memory.
 */
function retirement_api(array $certificates, array &$requests, array $behavior = []): AcquiaCloudApi
{
    $operation = '';
    $reads = [];
    $notification = 'https://cloud.acquia.com/api/notifications/00000000-0000-4000-8000-000000000001';
    $handler = function ($request) use (&$certificates, &$requests, &$operation, &$reads, $notification, $behavior) {
        $method = $request->getMethod();
        $path = $request->getUri()->getPath();
        $requests[] = $method . ' ' . $path;
        $mock = new MockHandler([function () use ($request, $method, $path, &$certificates, &$operation, &$reads, $notification, $behavior) {
            if ($path === '/api/auth/oauth/token') {
                return new Response(200, [], json_encode(['access_token' => bin2hex(random_bytes(32)), 'token_type' => 'Bearer']));
            }
            if (strpos($path, '/api/notifications/') === 0) {
                return new Response(200, [], json_encode([
                    'status' => ($behavior['failed-task'] ?? null) === $operation ? 'failed' : 'completed']));
            }
            if (substr($path, -17) === '/ssl/certificates') {
                retirement_assert($method === 'GET', 'Unexpected collection write.');
                return new Response(200, [], json_encode(['_embedded' => ['items' => array_values($certificates)]]));
            }
            if (!preg_match('~/certificates/([0-9]+)(/actions/deactivate)?\z~', $path, $matches)) {
                throw new LogicException('Unexpected fixture request.');
            }
            $id = (int) $matches[1];
            retirement_assert(isset($certificates[$id]), 'Request targeted a missing certificate.');
            $deactivate = isset($matches[2]);
            if ($method === 'GET' && !$deactivate) {
                $reads[$id] = ($reads[$id] ?? 0) + 1;
                if (($behavior['reactivate-before-delete'] ?? null) === $id && $reads[$id] >= 3) {
                    $certificates[$id]['flags']['active'] = true;
                }
                return new Response(200, [], json_encode($certificates[$id]));
            }
            retirement_assert($id !== 42, 'New certificate was modified or deleted.');
            if ($method === 'POST' && $deactivate) {
                $operation = 'deactivate-' . $id;
                if (($behavior['deactivation-http-failure'] ?? null) === $id) {
                    return new Response(403);
                }
                if (($behavior['stuck-active'] ?? null) !== $id) {
                    $certificates[$id]['flags']['active'] = false;
                }
                if (($behavior['new-inactive-after-deactivation'] ?? false)) {
                    $certificates[42]['flags']['active'] = false;
                }
            } elseif ($method === 'DELETE' && !$deactivate) {
                retirement_assert($certificates[$id]['flags']['active'] === false, 'Active certificate was deleted.');
                $operation = 'delete-' . $id;
                if (($behavior['deletion-http-failure'] ?? null) === $id) {
                    return new Response(503);
                }
                if (($behavior['deletion-transport-failure'] ?? null) === $id) {
                    throw new GuzzleHttp\Exception\ConnectException('Offline ambiguous deletion', $request);
                }
                if (($behavior['delete-not-removed'] ?? null) !== $id) {
                    unset($certificates[$id]);
                }
            } else {
                throw new LogicException('Unexpected write in fixture.');
            }
            return new Response(202, [], json_encode(['_links' => ['notification' => ['href' => $notification]]]));
        }]);
        return $mock($request, []);
    };
    return new AcquiaCloudApi(['token' => bin2hex(random_bytes(24)), 'secret' => bin2hex(random_bytes(32))], $handler);
}

/**
 * @param array $requests Captured request method/path pairs.
 * @return array Only destructive requests, preserving order.
 */
function retirement_writes(array $requests): array
{
    return array_values(array_filter($requests, function (string $request): bool {
        return strpos($request, 'DELETE ') === 0 ||
            (strpos($request, 'POST ') === 0 && strpos($request, '/actions/deactivate') !== false);
    }));
}

/**
 * @param callable $operation Operation expected to stop.
 * @param string $message Expected safe failure substring.
 * @return void Asserts fail-closed behavior.
 */
function retirement_expect_failure(callable $operation, string $message): void
{
    try {
        $operation();
    } catch (RuntimeException $error) {
        retirement_assert(strpos($error->getMessage(), $message) !== false, 'Unexpected failure: ' . $error->getMessage());
        return;
    }
    throw new RuntimeException('Expected cleanup to fail.');
}

$environment = '5849-4610b146-aa5a-4aa8-aeaf-d5eead668301';
$path = '/api/environments/' . $environment . '/ssl/certificates';
$label = 'letsencrypt_drupal_2026-12-14T09:00:06+00:00';
$current = ['id' => 42, 'label' => $label, 'flags' => ['active' => true]];
$old = ['id' => 1, 'label' => 'letsencrypt_drupal_2026-11-09T09:00:06+00:00', 'flags' => ['active' => true]];
$older = ['id' => 2, 'label' => 'letsencrypt_drupal_2026-10-12T09:00:06+00:00', 'flags' => ['active' => true]];
$tests = [];

$tests['all old certificates are deactivated before any deletion; unrelated labels survive'] =
    function () use ($environment, $path, $label, $current, $old, $older) {
    $certificates = [42 => $current, 1 => $old, 2 => $older];
    foreach (['acquia.example.invalid', 'letsencrypt_drupal_other_2026-10-01T09:00:06+00:00',
        'cert_2026-10-01T09:00:06+00:00', 'letsencrypt_drupal_manual',
        'letsencrypt_drupal_2026-02-30T09:00:06+00:00'] as $index => $other) {
        $id = 100 + $index;
        $certificates[$id] = ['id' => $id, 'label' => $other, 'flags' => ['active' => true]];
    }
    $requests = [];
    deployment_retire_certificates(retirement_api($certificates, $requests), $environment, '42', $label);
    retirement_assert(retirement_writes($requests) === [
        'POST ' . $path . '/1/actions/deactivate', 'POST ' . $path . '/2/actions/deactivate',
        'DELETE ' . $path . '/1', 'DELETE ' . $path . '/2',
    ], 'Scope or deactivation/deletion ordering changed.');
};

$tests['already inactive old certificates skip deactivation but are verified before deletion'] =
    function () use ($environment, $path, $label, $current, $old) {
    $old['flags']['active'] = false;
    $requests = [];
    deployment_retire_certificates(retirement_api([42 => $current, 1 => $old], $requests), $environment, '42', $label);
    retirement_assert(retirement_writes($requests) === ['DELETE ' . $path . '/1'], 'Inactive certificate was deactivated again.');
    retirement_assert(count(array_filter($requests, function ($request) use ($path) {
        return $request === 'GET ' . $path . '/1';
    })) === 2, 'Inactive state was not confirmed before deletion.');
};

$tests['new inactive or unconfirmed certificate prevents all retirement'] =
    function () use ($environment, $label, $current, $old) {
    foreach ([false, null] as $active) {
        $current['flags']['active'] = $active;
        $requests = [];
        $api = retirement_api([42 => $current, 1 => $old], $requests);
        retirement_expect_failure(function () use ($api, $environment, $label) {
            deployment_retire_certificates($api, $environment, '42', $label);
        }, $active === false ? 'not confirmed active' : 'flags.active is unconfirmed');
        retirement_assert(retirement_writes($requests) === [], 'Cleanup occurred without confirmed active replacement.');
    }
};

$tests['newer or equally recent pipeline certificates prevent all retirement'] =
    function () use ($environment, $label, $current, $old) {
    foreach ([$label, 'letsencrypt_drupal_2027-01-11T09:00:06+00:00'] as $newerLabel) {
        $requests = [];
        $api = retirement_api([42 => $current, 1 => $old,
            3 => ['id' => 3, 'label' => $newerLabel, 'flags' => ['active' => true]]], $requests);
        retirement_expect_failure(function () use ($api, $environment, $label) {
            deployment_retire_certificates($api, $environment, '42', $label);
        }, 'equally recent or newer');
        retirement_assert(retirement_writes($requests) === [], 'Newer/equally recent certificate was retired.');
    }
};

$tests['unconfirmed or failed deactivation prevents deletion of every old certificate'] =
    function () use ($environment, $label, $current, $old, $older) {
    foreach ([
        ['stuck-active' => 2],
        ['failed-task' => 'deactivate-2'],
        ['deactivation-http-failure' => 2],
    ] as $behavior) {
        $requests = [];
        $api = retirement_api([42 => $current, 1 => $old, 2 => $older], $requests, $behavior);
        retirement_expect_failure(function () use ($api, $environment, $label) {
            deployment_retire_certificates($api, $environment, '42', $label);
        }, isset($behavior['stuck-active']) ? 'remains active' :
            (isset($behavior['failed-task']) ? 'operation failed' : 'HTTP 403'));
        retirement_assert(count(array_filter(retirement_writes($requests), function ($request) {
            return strpos($request, 'DELETE ') === 0;
        })) === 0, 'Deletion occurred before all deactivations were confirmed.');
    }
};

$tests['unknown old activation state prevents destructive requests'] =
    function () use ($environment, $label, $current, $old) {
    unset($old['flags']);
    $requests = [];
    $api = retirement_api([42 => $current, 1 => $old], $requests);
    retirement_expect_failure(function () use ($api, $environment, $label) {
        deployment_retire_certificates($api, $environment, '42', $label);
    }, 'flags.active is unconfirmed');
    retirement_assert(retirement_writes($requests) === [], 'Unknown active state was treated as inactive.');
};

$tests['replacement becoming inactive stops deletion'] =
    function () use ($environment, $label, $current, $old) {
    $requests = [];
    $api = retirement_api([42 => $current, 1 => $old], $requests, ['new-inactive-after-deactivation' => true]);
    retirement_expect_failure(function () use ($api, $environment, $label) {
        deployment_retire_certificates($api, $environment, '42', $label);
    }, 'no longer active');
    retirement_assert(count(retirement_writes($requests)) === 1, 'Deletion proceeded after replacement became inactive.');
};

$tests['old certificate reactivated after confirmation is never deleted'] =
    function () use ($environment, $label, $current, $old) {
    $requests = [];
    $api = retirement_api([42 => $current, 1 => $old], $requests, ['reactivate-before-delete' => 1]);
    retirement_expect_failure(function () use ($api, $environment, $label) {
        deployment_retire_certificates($api, $environment, '42', $label);
    }, 'active again');
    retirement_assert(count(retirement_writes($requests)) === 1, 'Reactivated certificate was deleted.');
};

$tests['failed or ambiguous deletion is not retried and stops subsequent deletion'] =
    function () use ($environment, $label, $current, $old, $older) {
    foreach ([['deletion-http-failure' => 1], ['failed-task' => 'delete-1'], ['deletion-transport-failure' => 1]] as $behavior) {
        $old['flags']['active'] = false;
        $older['flags']['active'] = false;
        $requests = [];
        $api = retirement_api([42 => $current, 1 => $old, 2 => $older], $requests, $behavior);
        retirement_expect_failure(function () use ($api, $environment, $label) {
            deployment_retire_certificates($api, $environment, '42', $label);
        }, isset($behavior['deletion-http-failure']) ? 'HTTP 503' :
            (isset($behavior['deletion-transport-failure']) ? 'Transport failure' : 'operation failed'));
        retirement_assert(count(retirement_writes($requests)) === 1, 'Failed deletion was retried or another certificate deleted.');
    }
};

$tests['completed deletion must also remove the certificate from inventory'] =
    function () use ($environment, $label, $current, $old) {
    $requests = [];
    $api = retirement_api([42 => $current, 1 => $old], $requests, ['delete-not-removed' => 1]);
    retirement_expect_failure(function () use ($api, $environment, $label) {
        deployment_retire_certificates($api, $environment, '42', $label);
    }, 'still exists after deletion');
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
