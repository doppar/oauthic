<?php

namespace Doppar\OAuthic;

use Doppar\OAuthic\Contracts\ProviderInterface;
use Doppar\OAuthic\Exceptions\AuthException;

/**
 * Class OAuthic
 *
 * Main entry point for interacting with the OAuthic authentication system.
 * This class provides a singleton interface to configure OAuth providers,
 * manage custom drivers, and instantiate provider-specific authentication flows.
 *
 * @package Doppar\OAuthic
 */
class OAuthic
{
    /**
     * The singleton instance of OAuthic.
     *
     * @var OAuthic|null
     */
    private static ?OAuthic $instance = null;

    /**
     * Configuration set by configure(), or null to use the "oauthic" config file.
     *
     * @var array|null
     */
    private static ?array $config = null;

    /**
     * Array of custom driver class mappings.
     *
     * @var array
     */
    private static array $customDrivers = [];

    /**
     * OAuthic constructor.
     */
    private function __construct() {}

    /**
     * Get the singleton instance of OAuthic.
     *
     * @return self
     */
    public static function getInstance(): self
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    /**
     * Set the global configuration for all providers.
     *
     * @param array $config
     */
    public static function configure(array $config): void
    {
        self::$config = $config;
    }

    /**
     * Register a custom driver.
     *
     * @param string $driver The name of the driver.
     * @param string $class Fully-qualified class name of the driver implementation.
     */
    public static function extend(string $driver, string $class): void
    {
        self::$customDrivers[$driver] = $class;
    }

    /**
     * Get an instance of a provider driver.
     *
     * @param string $driver The name of the provider (e.g., "google", "github").
     * @return ProviderInterface
     *
     * @throws AuthException
     */
    public static function driver(string $driver): ProviderInterface
    {
        return self::getInstance()->createDriver($driver);
    }

    /**
     * Create a driver instance (either custom or built-in).
     *
     * @param string $driver
     * @return ProviderInterface
     * @throws AuthException
     */
    private function createDriver(string $driver): ProviderInterface
    {
        $config = $this->getDriverConfig($driver);

        $class = self::$customDrivers[$driver]
            ?? "Doppar\\OAuthic\\Drivers\\" . ucfirst($driver) . "Provider";

        if (!is_subclass_of($class, ProviderInterface::class)) {
            throw new AuthException("Driver [{$driver}] not supported.");
        }

        return new $class($config);
    }

    /**
     * Retrieve configuration for a specific driver.
     *
     * @param string $driver
     * @return array
     * @throws AuthException
     */
    private function getDriverConfig(string $driver): array
    {
        $config = self::$config ?? (array) config("oauthic");

        if (!isset($config[$driver])) {
            throw new AuthException(
                "Configuration for driver [{$driver}] not found.",
            );
        }

        return $config[$driver];
    }

    /**
     * Dynamically handle static method calls.
     *
     * @param string $method
     * @param array $arguments
     * @return mixed
     */
    public static function __callStatic(string $method, array $arguments)
    {
        return self::getInstance()->$method(...$arguments);
    }
}
