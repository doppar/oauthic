<?php

use Doppar\OAuthic\Tests\Support\FakeSession;

if (!function_exists('session')) {
    function session(): FakeSession
    {
        return FakeSession::instance();
    }
}

if (!function_exists('config')) {
    function config(string $key): mixed
    {
        return $GLOBALS['oauthic_test_config'][$key] ?? null;
    }
}
