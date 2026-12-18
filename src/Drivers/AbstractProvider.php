<?php

namespace Doppar\OAuthic\Drivers;

use Doppar\OAuthic\User;
use Doppar\OAuthic\Exceptions\InvalidStateException;
use Doppar\OAuthic\Exceptions\AuthException;
use Doppar\OAuthic\Contracts\UserInterface;
use Doppar\OAuthic\Contracts\ProviderInterface;
use Doppar\Axios\Http\Contracts\Httpor;
use Doppar\Axios\Http\Axios;

/**
 * Class AbstractProvider
 *
 * An abstract base class for OAuth providers implementing the ProviderInterface.
 * Handles the common OAuth 2.0 flow: redirecting, handling the callback, exchanging
 * authorization codes for access tokens, and retrieving user data.
 *
 * Concrete providers must implement methods to:
 *  - Build the auth URL
 *  - Define the token endpoint
 *  - Fetch user data using the token
 *  - Map user data into a standard User object
 *
 * @package Doppar\OAuthic\Drivers
 */
abstract class AbstractProvider implements ProviderInterface
{
    /**
     * The OAuth provider configuration (client ID, secret, redirect URL, etc.).
     *
     * @var array
     */
    protected array $config;

    /**
     * Indicates whether the provider should skip state validation (stateless mode).
     *
     * @var bool
     */
    protected bool $stateless = false;

    /**
     * AbstractProvider constructor.
     *
     * @param array $config Provider-specific configuration.
     */
    public function __construct(array $config)
    {
        $this->config = $config;
    }

    /**
     * Get the authorization URL to redirect the user to.
     *
     * @return string
     */
    abstract public function getAuthUrl(): string;

    /**
     * Get the access token endpoint URL.
     *
     * @return string
     */
    abstract public function getTokenUrl(): string;

    /**
     * Retrieve the user's raw data from the provider using the access token.
     *
     * @param string $token
     * @return array
     */
    abstract public function getUserByToken(string $token): array;

    /**
     * Map the raw user data to a UserInterface-compliant object.
     *
     * @param array $user
     * @return \Doppar\OAuthic\Contracts\UserInterface
     */
    abstract public function mapUserToObject(array $user): UserInterface;

    /**
     * Enable stateless mode for the OAuth flow (no session/state validation).
     *
     * @return $this
     */
    public function stateless(): self
    {
        $this->stateless = true;

        return $this;
    }

    /**
     * Get the authorization URL for redirection, signed with a one-time state.
     *
     * @return string
     */
    public function redirect()
    {
        $url = $this->getAuthUrl();

        if ($this->stateless) {
            return $url;
        }

        $state = bin2hex(random_bytes(20));

        session()->put($this->getStateKey(), $state);

        $url = rtrim((string) preg_replace('/([?&])state=[^&#]*&?/', '$1', $url), '?&');

        return $url . (str_contains($url, '?') ? '&' : '?') . 'state=' . $state;
    }

    /**
     * Retrieve the authenticated user from the provider after the callback.
     *
     * @return \Doppar\OAuthic\Contracts\UserInterface
     * @throws \Doppar\OAuthic\Exceptions\AuthException
     */
    public function user()
    {
        if (isset($_GET["error"])) {
            throw new AuthException(
                is_string($_GET["error"]) ? $_GET["error"] : "Invalid error response"
            );
        }

        if (!$this->stateless) {
            $this->verifyState();
        }

        if (!isset($_GET["code"]) || !is_string($_GET["code"]) || $_GET["code"] === "") {
            throw new AuthException("No authorization code provided");
        }

        $token = $this->getAccessToken($_GET["code"]);
        $raw = $this->getUserByToken($token);
        $user = $this->mapUserToObject($raw);

        if ($user instanceof User) {
            $user->setRaw($raw)->setProviderName($this->getName());
        }

        return $user;
    }

    /**
     * Check that the callback belongs to the sign-in this session started.
     *
     * @return void
     * @throws \Doppar\OAuthic\Exceptions\InvalidStateException
     */
    private function verifyState(): void
    {
        $expected = session()->pull($this->getStateKey());
        $state = $_GET["state"] ?? null;

        if (
            !is_string($expected) || $expected === ""
            || !is_string($state) || !hash_equals($expected, $state)
        ) {
            throw new InvalidStateException("Invalid or expired OAuth state");
        }
    }

    /**
     * Get the session key that holds the state of this provider.
     *
     * @return string
     */
    private function getStateKey(): string
    {
        return "oauthic_state_" . $this->getName();
    }

    /**
     * Exchange the authorization code for an access token.
     *
     * @param string $code
     * @return string
     * @throws \Doppar\OAuthic\Exceptions\AuthException
     */
    protected function getAccessToken(#[\SensitiveParameter] string $code): string
    {
        $headers = $this->getTokenHeaders();

        if (!isset(array_change_key_case($headers)["content-type"])) {
            $headers["Content-Type"] = "application/x-www-form-urlencoded";
        }

        $data = $this->decode(
            fn(): Httpor => $this->client()
                ->to($this->getTokenUrl())
                ->withHeaders($headers)
                ->post($this->getTokenFields($code))
        );

        if (!isset($data["access_token"]) || !is_string($data["access_token"])) {
            throw new AuthException("Invalid access token response" . $this->describeError($data));
        }

        return $data["access_token"];
    }

    /**
     * Send a GET request with the access token and decode the JSON response.
     *
     * @param string $url
     * @param string $token
     * @return array<array-key, mixed>
     * @throws \Doppar\OAuthic\Exceptions\AuthException
     */
    protected function getWithToken(string $url, #[\SensitiveParameter] string $token): array
    {
        return $this->decode(
            fn(): Httpor => $this->client()
                ->to($url)
                ->withHeaders([
                    "Authorization" => "Bearer " . $token,
                    "Accept" => "application/json",
                ])
                ->get()
        );
    }

    /**
     * Get the email address, or null when the provider says it is not verified.
     *
     * @param array<array-key, mixed> $user
     * @return string|null
     */
    protected function getVerifiedEmail(array $user): ?string
    {
        $verified = $user["email_verified"] ?? $user["verified_email"] ?? true;

        return filter_var($verified, FILTER_VALIDATE_BOOLEAN) ? ($user["email"] ?? null) : null;
    }

    /**
     * Get an HTTP client that shares nothing with the other requests of the application.
     *
     * @return \Doppar\Axios\Http\Contracts\Httpor
     */
    private function client(): Httpor
    {
        return Axios::withoutHttp2()
            ->to([])
            ->async(false)
            ->retry(0)
            ->withOptions([
                "headers" => [],
                "query" => [],
                "body" => "",
                "json" => null,
                "extra" => [],
                "auth_basic" => null,
                "auth_bearer" => null,
            ]);
    }

    /**
     * Send a request and decode its JSON response.
     *
     * @param \Closure(): Httpor $send
     * @return array<array-key, mixed>
     * @throws \Doppar\OAuthic\Exceptions\AuthException
     */
    private function decode(\Closure $send): array
    {
        $provider = ucfirst($this->getName());

        try {
            $response = $send();

            if ($response->successful()) {
                return $response->json();
            }

            $status = $response->status();
            $body = "";

            $response->catch(function ($failed) use (&$body): void {
                $body = $failed->getContent(false);
            });
        } catch (\Exception $e) {
            throw new AuthException("{$provider} did not give a usable response", 0, $e);
        }

        $error = json_decode($body, true);

        throw new AuthException(
            "{$provider} returned status {$status}" . $this->describeError(is_array($error) ? $error : [])
        );
    }

    /**
     * Describe the error of a provider response.
     *
     * @param array<array-key, mixed> $data
     * @return string
     */
    private function describeError(array $data): string
    {
        $parts = array_filter(
            [$data["error"] ?? null, $data["error_description"] ?? $data["message"] ?? null],
            fn(mixed $part): bool => is_string($part) && $part !== ""
        );

        return $parts === [] ? "" : ": " . implode(" - ", $parts);
    }

    /**
     * Get the POST fields required for the token request.
     *
     * @param string $code
     * @return array
     */
    protected function getTokenFields(#[\SensitiveParameter] string $code): array
    {
        return [
            "client_id" => $this->config["client_id"],
            "client_secret" => $this->config["client_secret"],
            "code" => $code,
            "redirect_uri" => $this->config["redirect"],
            "grant_type" => "authorization_code",
        ];
    }

    /**
     * Get the headers required for the token request.
     *
     * @return array
     */
    protected function getTokenHeaders(): array
    {
        return [
            "Accept" => "application/json",
        ];
    }

    /**
     * Get the name of the provider based on the class name, such as "google".
     * This is used to set the provider name in the User object.
     *
     * @return string
     */
    protected function getName(): string
    {
        $providerName = (new \ReflectionClass($this))->getShortName();

        return strtolower((string) preg_replace('/(?<=.)Provider$/', '', $providerName));
    }
}
