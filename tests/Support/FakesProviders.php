<?php

namespace Doppar\OAuthic\Tests\Support;

use Doppar\Axios\Http\Axios;
use Doppar\Axios\Http\SymfonyHttpClient;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/FakeSession.php';

trait FakesProviders
{
    private array $requests = [];

    private array $credentials = [
        'client_id' => 'test_client',
        'client_secret' => 'test_secret',
        'redirect' => 'http://localhost/callback',
    ];

    protected function setUp(): void
    {
        FakeSession::reset();

        $_GET = [];
    }

    protected function tearDown(): void
    {
        (new \ReflectionProperty(Axios::class, 'impl'))->setValue(null, null);

        $_GET = [];
    }

    /**
     * Answer every request by its path instead of going to the network
     *
     * @param array $answers
     * @return void
     */
    private function fakeHttp(array $answers): void
    {
        $this->requests = [];

        $client = new SymfonyHttpClient();

        (new \ReflectionProperty($client, 'client'))->setValue($client, new MockHttpClient(
            function (string $method, string $url, array $options) use ($answers): MockResponse {
                $path = (string) parse_url($url, PHP_URL_PATH);

                $this->requests[] = [
                    'method' => $method,
                    'url' => $url,
                    'headers' => implode("\n", $options['headers']),
                    'body' => $options['body'] ?? '',
                ];

                [$status, $body] = $answers[$path] ?? [200, []];

                return new MockResponse(is_string($body) ? $body : json_encode($body), ['http_code' => $status]);
            }
        ));

        (new \ReflectionProperty(Axios::class, 'impl'))->setValue(null, $client);
    }

    /**
     * Put the callback of a sign-in in place, with the state of the given redirect
     *
     * @param string $url
     * @return void
     */
    private function comeBackFrom(string $url): void
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        $_GET = ['code' => 'test_code', 'state' => $query['state'] ?? null];
    }
}
