<?php

namespace Doppar\OAuthic\Tests\Support;

class FakeSession
{
    private static ?self $instance = null;

    public array $data = [];

    public static function instance(): self
    {
        return self::$instance ??= new self();
    }

    public static function reset(): void
    {
        self::$instance = null;
    }

    public function put(string $key, mixed $value): void
    {
        $this->data[$key] = $value;
    }

    public function pull(string $key): mixed
    {
        $value = $this->data[$key] ?? null;

        unset($this->data[$key]);

        return $value;
    }
}
