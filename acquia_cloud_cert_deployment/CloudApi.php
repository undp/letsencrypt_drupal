<?php

/**
 * OAuth client for Acquia certificate deployment and read-only diagnostics.
 */

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use Psr\Http\Message\ResponseInterface;

/**
 * Uses fixed TLS endpoints, bounded GET retries, and no automatic write retries.
 */
final class AcquiaCloudApi
{
    private const API = 'https://cloud.acquia.com/api/';
    private const TOKEN = 'https://accounts.acquia.com/api/auth/oauth/token';
    private $client;
    private $credentials;
    private $bearer;
    private $expiresAt = 0;
    private $scope;
    private $observer;

    /**
     * @param array $credentials Nonempty token and secret from secure storage.
     * @param callable|null $handler Offline HTTP handler for tests.
     * @param callable|null $observer Receives method, URL, response for diagnostics.
     * @return void Constructs a client without network requests.
     */
    public function __construct(array $credentials, ?callable $handler = null, ?callable $observer = null)
    {
        foreach (['token', 'secret'] as $name) {
            if (!isset($credentials[$name]) || !is_string($credentials[$name]) ||
                $credentials[$name] === '' || trim($credentials[$name]) !== $credentials[$name]) {
                throw new RuntimeException('Missing or whitespace-corrupted credential: ' . $name);
            }
        }
        $this->credentials = $credentials;
        $this->scope = $credentials['scope'] ?? null;
        $this->observer = $observer;
        $options = ['connect_timeout' => 5, 'timeout' => 25, 'allow_redirects' => false,
            'http_errors' => false, 'verify' => true, 'headers' => ['Accept' => 'application/json']];
        if ($handler !== null) {
            $options['handler'] = GuzzleHttp\HandlerStack::create($handler);
        }
        $this->client = new Client($options);
    }

    /**
     * @param string $environment Plain UUID or Acquia numeric-prefix UUID.
     * @return string Fixed collection URL; rejects path/query injection.
     */
    public static function collection(string $environment): string
    {
        if (!preg_match('/\A(?:[0-9]+-)?[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z/i', $environment)) {
            throw new RuntimeException('Environment must be a UUID or a numeric-prefix UUID.');
        }
        return self::API . 'environments/' . $environment . '/ssl/certificates';
    }

    /**
     * @return array Loads credentials and optional scope from the cron secrets file.
     * Executes trusted PHP only; suppresses output and exception details.
     */
    public static function loadCredentials(): array
    {
        foreach (['AH_SITE_GROUP', 'AH_SITE_ENVIRONMENT'] as $name) {
            if (empty($_ENV[$name]) || !preg_match('/\A[A-Za-z0-9_-]+\z/', $_ENV[$name])) {
                throw new RuntimeException('Missing/invalid $_ENV[' . $name . ']; check cron PHP configuration.');
            }
        }
        $path = sprintf('/mnt/files/%s.%s/secrets.settings.php', $_ENV['AH_SITE_GROUP'], $_ENV['AH_SITE_ENVIRONMENT']);
        if (!is_file($path) || !is_readable($path)) {
            throw new RuntimeException('The cron-selected secrets.settings.php is missing or unreadable.');
        }
        ob_start();
        try {
            require $path;
        } catch (Throwable $error) {
            throw new RuntimeException('Secrets file could not be loaded; details withheld.');
        } finally {
            $output = ob_get_clean();
        }
        if ($output !== '') {
            throw new RuntimeException('Secrets file emitted output; it was withheld.');
        }
        return ['token' => $acquia_cloud_token ?? null, 'secret' => $acquia_cloud_secret ?? null,
            'scope' => $acquia_cloud_scope ?? null];
    }

    /**
     * @param string|null $scope Optional federated organization:<UUID> scope.
     * @return void Exchanges credentials and keeps the short-lived token in memory.
     */
    public function authenticate(?string $scope = null): void
    {
        $this->scope = $scope ?? $this->scope;
        $form = ['grant_type' => 'client_credentials', 'client_id' => $this->credentials['token'],
            'client_secret' => $this->credentials['secret']];
        if ($this->scope !== null) {
            if (!is_string($this->scope) ||
                !preg_match('/\Aorganization:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z/i', $this->scope)) {
                throw new RuntimeException('Scope must be organization:<UUID>.');
            }
            $form['scope'] = $this->scope;
        }
        $data = self::decode($this->send('POST', self::TOKEN, ['form_params' => $form]));
        if (!isset($data['access_token'], $data['token_type']) || !is_string($data['access_token']) ||
            $data['access_token'] === '' || !is_string($data['token_type']) ||
            strcasecmp($data['token_type'], 'Bearer') !== 0 ||
            (isset($data['expires_in']) && (!is_numeric($data['expires_in']) || $data['expires_in'] <= 0))) {
            throw new RuntimeException('OAuth response has no valid bearer token or lifetime.');
        }
        $this->bearer = $data['access_token'];
        $this->expiresAt = time() + (int) ($data['expires_in'] ?? 300) - 30;
    }

    /**
     * @param string $method GET, POST or DELETE.
     * @param string $url Fixed-origin API URL.
     * @param array $options Form body, if applicable.
     * @return ResponseInterface Refreshes expiring tokens before requests, never replays writes.
     */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        $uri = new Uri($url);
        if (!in_array($method, ['GET', 'POST', 'DELETE'], true) || $uri->getScheme() !== 'https' ||
            $uri->getHost() !== 'cloud.acquia.com' || $uri->getPort() !== null ||
            $uri->getUserInfo() !== '' || $uri->getFragment() !== '' ||
            strpos($uri->getPath(), '/api/') !== 0) {
            throw new RuntimeException('Refusing request outside the Acquia API.');
        }
        if ($this->bearer === null || time() >= $this->expiresAt) {
            $this->authenticate();
        }
        $options['headers']['Authorization'] = 'Bearer ' . $this->bearer;
        return $this->send($method, $url, $options);
    }

    /**
     * @param string $environment Exact environment ID.
     * @return array Full inventory with origin/path-restricted pagination.
     */
    public function inventory(string $environment): array
    {
        $collection = self::collection($environment);
        $url = $collection;
        $visited = [];
        $items = [];
        while ($url !== null) {
            $uri = new Uri($url);
            if ($uri->getPath() !== (new Uri($collection))->getPath()) {
                throw new RuntimeException('Refusing pagination outside the target certificate collection.');
            }
            if (isset($visited[$url]) || count($visited) >= 100) {
                throw new RuntimeException('Pagination loop or 100-page limit reached; inventory is incomplete.');
            }
            $visited[$url] = true;
            $data = self::decode($this->request('GET', $url));
            if (!isset($data['_embedded']['items']) || !is_array($data['_embedded']['items'])) {
                throw new RuntimeException('Unexpected certificate inventory shape.');
            }
            foreach ($data['_embedded']['items'] as $item) {
                if (!is_array($item) || !isset($item['id'], $item['label']) ||
                    !is_scalar($item['id']) || !is_string($item['label'])) {
                    throw new RuntimeException('Unexpected certificate item shape.');
                }
                $items[] = $item;
            }
            $next = $data['_links']['next'] ?? null;
            if ($next !== null && (!is_array($next) || !isset($next['href']) || !is_string($next['href']))) {
                throw new RuntimeException('Unexpected pagination link shape.');
            }
            $url = $next === null ? null : (string) UriResolver::resolve(new Uri($url), new Uri($next['href']));
        }
        return $items;
    }

    /**
     * @param array $result Accepted API operation body.
     * @return void Waits at most 60 polls for a documented notification to complete.
     */
    public function waitForOperation(array $result): void
    {
        $url = $result['_links']['notification']['href'] ?? null;
        if (!is_string($url) || !preg_match(
            '~\Ahttps://cloud\.acquia\.com/api/notifications/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z~i', $url)) {
            throw new RuntimeException('Operation accepted without a valid notification link; reconcile Acquia activity before retry.');
        }
        for ($attempt = 0; $attempt < 60; $attempt++) {
            $notification = self::decode($this->request('GET', $url));
            $status = $notification['status'] ?? null;
            if ($status === 'completed') {
                return;
            }
            if ($status === 'failed') {
                throw new RuntimeException('Acquia operation failed. Review the notification in Acquia activity.');
            }
            if ($status !== 'in-progress') {
                throw new RuntimeException('Unexpected Acquia notification status; reconcile activity before retry.');
            }
            if ($attempt < 59) {
                sleep(5);
            }
        }
        throw new RuntimeException('Acquia operation did not complete within 60 polls; reconcile activity before retry.');
    }

    /**
     * @param ResponseInterface $response HTTP response.
     * @return array Valid JSON object; error bodies and raw data are never printed.
     */
    public static function decode(ResponseInterface $response): array
    {
        try {
            $data = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $error) {
            throw new RuntimeException('Response is not valid JSON; raw body intentionally withheld.');
        }
        if (!is_array($data) || isset($data['error'])) {
            throw new RuntimeException('Unexpected JSON response or API error payload.');
        }
        return $data;
    }

    /**
     * @param string $text Allowlisted diagnostic response text.
     * @return string Removes credentials and bearer token, including encoded forms.
     */
    public function redact(string $text): string
    {
        foreach ([$this->credentials['token'], $this->credentials['secret'], $this->bearer] as $secret) {
            if ($secret !== null && $secret !== '') {
                $text = str_replace([$secret, rawurlencode($secret), urlencode($secret)], '[REDACTED]', $text);
            }
        }
        return $text;
    }

    /**
     * @param string $method HTTP method.
     * @param string $url Internally validated destination.
     * @param array $options Request options.
     * @return ResponseInterface Bounded GET retries; write outcomes are never retried.
     */
    private function send(string $method, string $url, array $options): ResponseInterface
    {
        for ($attempt = 1; $attempt <= 3; $attempt++) {
            try {
                $response = $this->client->request($method, $url, $options);
            } catch (GuzzleException $error) {
                if ($method !== 'GET' || $attempt === 3) {
                    throw new RuntimeException('Transport failure. POST/DELETE outcomes must be reconciled before retry.');
                }
                fwrite(STDERR, "Transient GET transport failure; retrying.\n");
                sleep($attempt);
                continue;
            }
            if ($this->observer !== null) {
                ($this->observer)($response, $method, $url);
            }
            $status = $response->getStatusCode();
            if ($method === 'GET' && in_array($status, [429, 502, 503, 504], true) && $attempt < 3) {
                fwrite(STDERR, 'Transient GET HTTP ' . $status . "; retrying.\n");
                sleep($attempt);
                continue;
            }
            if ($status < 200 || $status >= 300) {
                $id = $this->redact($response->getHeaderLine('X-Request-ID'));
                $id = preg_replace('/[^A-Za-z0-9, _-]/', '', substr($id, 0, 200));
                throw new RuntimeException('Acquia HTTP ' . $status . ($id !== '' ? ' (request ID: ' . $id . ')' : '') .
                    '. No redirect followed or write retried; reconcile failed writes before retry.');
            }
            return $response;
        }
        throw new RuntimeException('Read-only request attempts exhausted.');
    }
}
