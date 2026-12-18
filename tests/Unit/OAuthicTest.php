<?php

namespace Doppar\OAuthic\Tests\Unit;

require_once __DIR__ . '/../Support/helpers.php';

use Doppar\OAuthic\Drivers\GithubProvider;
use Doppar\OAuthic\Drivers\GoogleProvider;
use Doppar\OAuthic\Exceptions\AuthException;
use Doppar\OAuthic\OAuthic;
use Doppar\OAuthic\User;
use PHPUnit\Framework\TestCase;

class OAuthicTest extends TestCase
{
    private array $credentials = ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => 'http://localhost'];

    protected function tearDown(): void
    {
        foreach (['instance' => null, 'config' => null, 'customDrivers' => []] as $property => $value) {
            (new \ReflectionProperty(OAuthic::class, $property))->setValue(null, $value);
        }

        unset($GLOBALS['oauthic_test_config']);
    }

    public function testItReadsTheConfigFile(): void
    {
        $GLOBALS['oauthic_test_config'] = ['oauthic' => ['github' => $this->credentials]];

        $this->assertInstanceOf(GithubProvider::class, OAuthic::driver('github'));
    }

    public function testConfigureBeforeTheFirstDriverIsKept(): void
    {
        $GLOBALS['oauthic_test_config'] = ['oauthic' => ['github' => $this->credentials]];

        OAuthic::configure(['google' => $this->credentials]);

        $this->assertInstanceOf(GoogleProvider::class, OAuthic::driver('google'));
    }

    public function testCustomDriversWork(): void
    {
        OAuthic::configure(['sso' => $this->credentials]);
        OAuthic::extend('sso', GithubProvider::class);

        $this->assertInstanceOf(GithubProvider::class, OAuthic::driver('sso'));
    }

    public function testAMissingConfigFileIsAnAuthException(): void
    {
        $this->expectException(AuthException::class);
        $this->expectExceptionMessage('Configuration for driver [google] not found.');

        OAuthic::driver('google');
    }

    public function testAnUnknownDriverIsAnAuthException(): void
    {
        OAuthic::configure(['nope' => $this->credentials]);

        $this->expectException(AuthException::class);
        $this->expectExceptionMessage('Driver [nope] not supported.');

        OAuthic::driver('nope');
    }

    public function testACustomDriverMustBeAProvider(): void
    {
        OAuthic::configure(['sso' => $this->credentials]);
        OAuthic::extend('sso', \stdClass::class);

        $this->expectException(AuthException::class);
        $this->expectExceptionMessage('Driver [sso] not supported.');

        OAuthic::driver('sso');
    }

    public function testAUserWithoutAProviderHasAnEmptyProviderName(): void
    {
        $this->assertSame('', (new User([]))->getProviderName());
    }
}
