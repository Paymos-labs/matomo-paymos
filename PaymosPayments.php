<?php

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments;

use Piwik\Plugin;
use Piwik\Plugins\PaymosPayments\Client\PaymosClient;

if (!class_exists(PaymosClient::class)) {
    require_once __DIR__ . '/Client/PaymosClient.php';
}

/**
 * PaymosPayments plugin descriptor for Matomo 5.
 */
class PaymosPayments extends Plugin
{
    public const PLUGIN_NAME = 'PaymosPayments';
    public const PLUGIN_VERSION = PaymosClient::VERSION;

    public function isTrackerPlugin(): bool
    {
        return false;
    }

    /**
     * @return array<string, string>
     */
    public function registerEvents(): array
    {
        return [
            'Translate.getClientSideTranslationKeys' => 'getClientSideTranslationKeys',
        ];
    }

    /**
     * @param list<string> $translationKeys
     */
    public function getClientSideTranslationKeys(array &$translationKeys): void
    {
        $translationKeys[] = 'PaymosPayments_PluginDescription';
        $translationKeys[] = 'PaymosPayments_ApiKeyTitle';
        $translationKeys[] = 'PaymosPayments_WebhookSecretTitle';
    }

    /**
     * @return array<string, mixed>
     */
    public static function getPluginMetadata(): array
    {
        return PaymosClient::pluginMetadata();
    }

    /**
     * Create a PaymosClient instance from Matomo system settings.
     */
    public static function createClient(?SystemSettings $settings = null): PaymosClient
    {
        $resolved = $settings ?? new SystemSettings();

        return $resolved->createClient();
    }
}
