<?php

namespace Doppar\OAuthic\Tests\Unit;

require_once __DIR__ . '/../Support/FakesProviders.php';

use Doppar\Axios\Http\Axios;
use Doppar\OAuthic\Contracts\UserInterface;
use Doppar\OAuthic\Drivers\AbstractProvider;
use Doppar\OAuthic\Drivers\GithubProvider;
use Doppar\OAuthic\Drivers\GoogleProvider;
use Doppar\OAuthic\Drivers\LinkedinProvider;
use Doppar\OAuthic\Exceptions\AuthException;
use Doppar\OAuthic\Exceptions\InvalidStateException;
use Doppar\OAuthic\Tests\Support\FakeSession;
use Doppar\OAuthic\Tests\Support\FakesProviders;
use Doppar\OAuthic\User;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class SignInTest extends TestCase
{
    use FakesProviders;

    public static function providers(): array
    {
        $person = ['name' => 'Mia', 'email' => 'mia@example.com', 'locale' => 'en'];

        return [
            'github' => [GithubProvider::class, '/login/oauth/access_token', '/user', ['id' => 7, 'avatar_url' => 'http://pic'] + $person],
            'google' => [GoogleProvider::class, '/token', '/oauth2/v1/userinfo', ['id' => 7, 'picture' => 'http://pic', 'verified_email' => true] + $person],
            'linkedin' => [LinkedinProvider::class, '/oauth/v2/accessToken', '/v2/userinfo', ['sub' => 7, 'picture' => 'http://pic', 'email_verified' => true] + $person],
        ];
    }

    #[DataProvider('providers')]
    public function testItSignsAUserIn(string $class, string $tokenPath, string $userPath, array $person): void
    {
        $this->fakeHttp([$tokenPath => [200, ['access_token' => 'TOKEN']], $userPath => [200, $person]]);

        $this->comeBackFrom((new $class($this->credentials))->redirect());

        $user = (new $class($this->credentials))->user();

        $this->assertSame(7, $user->getId());
        $this->assertSame('Mia', $user->getName());
        $this->assertSame('mia@example.com', $user->getEmail());
        $this->assertSame('http://pic', $user->getAvatar());
        $this->assertSame('en', $user->getRaw()['locale']);
        $this->assertSame('http://pic', $user->getRaw()['avatar']);
        $this->assertSame(strtolower(substr(strrchr($class, '\\'), 1, -8)), $user->getProviderName());

        $this->assertSame('POST', $this->requests[0]['method']);
        $this->assertStringContainsString('client_secret=test_secret', $this->requests[0]['body']);
        $this->assertStringContainsString('code=test_code', $this->requests[0]['body']);
        $this->assertStringContainsString('application/x-www-form-urlencoded', $this->requests[0]['headers']);
        $this->assertSame('GET', $this->requests[1]['method']);
        $this->assertStringContainsString('Authorization: Bearer TOKEN', $this->requests[1]['headers']);
        $this->assertSame('', $this->requests[1]['body']);
    }

    #[DataProvider('providers')]
    public function testItRefusesACallbackItDidNotStart(string $class, string $tokenPath, string $userPath, array $person): void
    {
        $this->fakeHttp([]);

        $url = (new $class($this->credentials))->redirect();
        $state = current(FakeSession::instance()->data);

        $this->assertStringContainsString('state=' . $state, $url);
        $this->assertSame(1, substr_count($url, 'state='));

        foreach ([['state' => 'forged'], [], ['state' => ''], ['state' => [$state]]] as $query) {
            FakeSession::instance()->data = ['oauthic_state_' . strtolower(substr(strrchr($class, '\\'), 1, -8)) => $state];
            $_GET = ['code' => 'test_code'] + $query;

            try {
                (new $class($this->credentials))->user();
                $this->fail('The callback was accepted');
            } catch (InvalidStateException) {
                $this->assertSame([], $this->requests);
            }
        }
    }

    public function testAStateWorksOnlyOnce(): void
    {
        $this->fakeHttp(['/token' => [200, ['access_token' => 'T']], '/oauth2/v1/userinfo' => [200, ['id' => 1]]]);

        $this->comeBackFrom((new GoogleProvider($this->credentials))->redirect());

        (new GoogleProvider($this->credentials))->user();

        $this->expectException(InvalidStateException::class);

        (new GoogleProvider($this->credentials))->user();
    }

    public function testAnEmptySessionIsNotMatchedByAnEmptyState(): void
    {
        $_GET = ['code' => 'test_code', 'state' => ''];

        $this->expectException(InvalidStateException::class);

        (new GoogleProvider($this->credentials))->user();
    }

    #[DataProvider('providers')]
    public function testStatelessModeNeverTouchesTheSession(string $class, string $tokenPath, string $userPath, array $person): void
    {
        $this->fakeHttp([$tokenPath => [200, ['access_token' => 'TOKEN']], $userPath => [200, $person]]);

        $this->assertStringNotContainsString('state=', (new $class($this->credentials))->stateless()->redirect());
        $this->assertSame([], FakeSession::instance()->data);

        $_GET = ['code' => 'test_code'];

        $this->assertSame(7, (new $class($this->credentials))->stateless()->user()->getId());
    }

    #[DataProvider('providers')]
    public function testNothingLeaksIntoOtherRequests(string $class, string $tokenPath, string $userPath, array $person): void
    {
        $this->fakeHttp([$tokenPath => [200, ['access_token' => 'TOKEN']], $userPath => [200, $person]]);

        Axios::to('https://other.example/before')->withBearerToken('APP')->withHeaders(['X-App' => 'private'])->withQuery(['q' => 'app'])->post(['app' => 'data']);

        $_GET = ['code' => 'test_code'];
        (new $class($this->credentials))->stateless()->user();

        Axios::to('https://other.example/after')->get();

        foreach ([$this->requests[1], $this->requests[2]] as $ours) {
            $this->assertStringNotContainsString('private', $ours['headers']);
            $this->assertStringNotContainsString('Bearer APP', $ours['headers']);
            $this->assertStringNotContainsString('q=app', $ours['url']);
        }

        $this->assertStringNotContainsString('TOKEN', end($this->requests)['headers']);
        $this->assertStringNotContainsString('test_secret', end($this->requests)['body']);
    }

    #[DataProvider('providers')]
    public function testFailuresAreAuthExceptions(string $class, string $tokenPath, string $userPath, array $person): void
    {
        $_GET = ['code' => 'test_code'];
        $token = [200, ['access_token' => 'TOKEN']];

        $cases = [
            'invalid_grant - Bad code' => [$tokenPath => [400, ['error' => 'invalid_grant', 'error_description' => 'Bad code']]],
            'Invalid access token response: expired' => [$tokenPath => [200, ['error' => 'expired']]],
            'did not give a usable response' => [$tokenPath => [503, 'down']],
            'usable response' => [$tokenPath => [200, '<html>']],
            'returned status 401' => [$tokenPath => $token, $userPath => [401, ['error' => ['code' => 401]]]],
            'did not return a user' => [$tokenPath => $token, $userPath => [200, ['name' => 'x']]],
        ];

        foreach ($cases as $message => $answers) {
            $this->fakeHttp($answers);

            try {
                (new $class($this->credentials))->stateless()->user();
                $this->fail("Expected: {$message}");
            } catch (AuthException $e) {
                $this->assertStringContainsString($message, $e->getMessage());
                $this->assertStringNotContainsString('test_secret', $e->getMessage());
            }
        }
    }

    public function testBadCallbackValuesAreAuthExceptions(): void
    {
        $messages = [];

        foreach ([['error' => 'access_denied'], ['error' => ['x']], ['code' => ['x']], ['code' => ''], []] as $_GET) {
            try {
                (new GoogleProvider($this->credentials))->stateless()->user();
            } catch (AuthException $e) {
                $messages[] = $e->getMessage();
            }
        }

        $this->assertSame([
            'access_denied',
            'Invalid error response',
            'No authorization code provided',
            'No authorization code provided',
            'No authorization code provided',
        ], $messages);
    }

    public function testUnverifiedEmailsAreLeftOut(): void
    {
        foreach ([false, 'false', 0] as $no) {
            $this->assertNull((new GoogleProvider($this->credentials))->mapUserToObject(['id' => 1, 'email' => 'a@b.c', 'verified_email' => $no])->getEmail());
            $this->assertNull((new LinkedinProvider($this->credentials))->mapUserToObject(['id' => 1, 'email' => 'a@b.c', 'email_verified' => $no])->getEmail());
        }

        $this->assertSame('a@b.c', (new LinkedinProvider($this->credentials))->mapUserToObject(['id' => 1, 'email' => 'a@b.c', 'email_verified' => 'true'])->getEmail());
    }

    public function testGithubReadsThePrivateEmail(): void
    {
        $_GET = ['code' => 'test_code'];
        $token = ['/login/oauth/access_token' => [200, ['access_token' => 'T']], '/user' => [200, ['id' => 1, 'login' => 'mia', 'email' => null]]];

        $this->fakeHttp($token + ['/user/emails' => [200, [
            ['email' => 'old@example.com', 'primary' => false, 'verified' => true],
            ['email' => 'mia@example.com', 'primary' => true, 'verified' => true],
        ]]]);
        $this->assertSame('mia@example.com', (new GithubProvider($this->credentials))->stateless()->user()->getEmail());

        $this->fakeHttp($token + ['/user/emails' => [200, [['email' => 'mia@example.com', 'primary' => true, 'verified' => false]]]]);
        $this->assertNull((new GithubProvider($this->credentials))->stateless()->user()->getEmail());

        $this->fakeHttp($token + ['/user/emails' => [404, ['message' => 'Not Found']]]);
        $user = (new GithubProvider($this->credentials))->stateless()->user();
        $this->assertNull($user->getEmail());
        $this->assertSame('mia', $user->getName());
    }

    public function testCustomProvidersGetTheStateAndAStandardTokenRequest(): void
    {
        $this->fakeHttp(['/token' => [200, ['access_token' => 'T']]]);

        $this->assertStringEndsWith('/authorize?state=' . $this->stateAfter(new CustomProvider(['url' => 'https://sso.example/authorize'] + $this->credentials), $url), $url);

        $provider = new CustomProvider(['url' => 'https://sso.example/authorize?state=mine&a=1'] + $this->credentials);
        $this->assertStringEndsWith('/authorize?a=1&state=' . $this->stateAfter($provider, $url), $url);

        $this->comeBackFrom($url);

        $user = $provider->user();

        $this->assertSame('custom', $user->getProviderName());
        $this->assertStringContainsString('grant_type=authorization_code', $this->requests[0]['body']);
    }

    private function stateAfter(AbstractProvider $provider, ?string &$url): string
    {
        $url = $provider->redirect();

        return FakeSession::instance()->data['oauthic_state_custom'];
    }
}

class CustomProvider extends AbstractProvider
{
    public function getAuthUrl(): string
    {
        return $this->config['url'];
    }

    public function getTokenUrl(): string
    {
        return 'https://sso.example/token';
    }

    public function getUserByToken(string $token): array
    {
        return ['id' => 1];
    }

    public function mapUserToObject(array $user): UserInterface
    {
        return new User($user);
    }
}
