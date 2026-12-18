<?php

namespace Doppar\OAuthic\Drivers;

use Doppar\OAuthic\User;
use Doppar\OAuthic\Exceptions\AuthException;

/**
 * Class LinkedinProvider
 *
 * OAuth provider implementation for Linkedin.
 * Handles the OAuth 2.0 authentication flow: building authorization URL,
 * exchanging code for token, retrieving user info, and mapping it to a User object.
 *
 * @package Doppar\OAuthic\Drivers
 */
class LinkedinProvider extends AbstractProvider
{
    /**
     * Separator used when joining multiple scopes.
     *
     * @var string
     */
    protected string $scopeSeparator = ' ';

    /**
     * Get the Linkedin authorization URL to redirect the user to.
     *
     * @return string
     */
    #[\Override]
    public function getAuthUrl(): string
    {
        return 'https://www.linkedin.com/oauth/v2/authorization?' . http_build_query([
            'client_id' => $this->config['client_id'],
            'redirect_uri' => $this->config['redirect'],
            'scope' => $this->getScopes(),
            'response_type' => 'code',
        ]);
    }

    /**
     * Get the Linkedin token endpoint URL.
     *
     * @return string
     */
    #[\Override]
    public function getTokenUrl(): string
    {
        return 'https://www.linkedin.com/oauth/v2/accessToken';
    }

    /**
     * Get the fields required to request an access token from Linkedin.
     *
     * @param string $code The authorization code received from Linkedin.
     * @return array
     */
    protected function getTokenFields(#[\SensitiveParameter] string $code): array
    {
        return [
            'client_id' => $this->config['client_id'],
            'client_secret' => $this->config['client_secret'],
            'code' => $code,
            'redirect_uri' => $this->config['redirect'],
            'grant_type' => 'authorization_code',
        ];
    }

    /**
     * Get the headers required for the token request.
     *
     * @return array
     */
    #[\Override]
    protected function getTokenHeaders(): array
    {
        return [
            'Content-Type' => 'application/x-www-form-urlencoded',
            'Accept' => 'application/json'
        ];
    }

    /**
     * Get the scope string for the authorization URL.
     *
     * @return string
     */
    protected function getScopes(): string
    {
        return implode($this->scopeSeparator, $this->config['scopes'] ?? [
            "openid",
            "profile",
            "email",
        ]);
    }

    /**
     * Fetch the authenticated user's data from Linkedin using the access token.
     *
     * @param string $token
     * @return array
     */
    #[\Override]
    public function getUserByToken(#[\SensitiveParameter] string $token): array
    {
        $userInfo = $this->getWithToken('https://api.linkedin.com/v2/userinfo', $token);

        if (!isset($userInfo['sub'])) {
            throw new AuthException('LinkedIn did not return a user');
        }

        return [
            'id' => $userInfo['sub'],
            'first_name' => $userInfo['given_name'] ?? null,
            'last_name' => $userInfo['family_name'] ?? null,
            'name' => $userInfo['name'] ?? null,
            'avatar' => $userInfo['picture'] ?? null,
            'email' => $userInfo['email'] ?? null,
        ] + $userInfo;
    }

    /**
     * Map the raw Linkedin user array to a standardized User object.
     *
     * @param array $user
     * @return \Doppar\OAuthic\User
     */
    #[\Override]
    public function mapUserToObject(array $user): User
    {
        return new User([
            'id' => $user['id'],
            'name' => $user['name'] ?? null,
            'email' => $this->getVerifiedEmail($user),
            'avatar' => $user['avatar'] ?? null,
            'first_name' => $user['first_name'] ?? null,
            'last_name' => $user['last_name'] ?? null,
        ]);
    }
}
