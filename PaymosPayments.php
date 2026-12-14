<?php

/**
 * PaymosPayments for Matomo 5
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments;

use Piwik\Plugin;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\DeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\EcommerceMapper;
use Piwik\Plugins\PaymosPayments\Lib\MatomoOptionDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;

/**
 * PaymosPayments plugin descriptor for Matomo 5.
 */
class PaymosPayments extends Plugin
{
    public const PLUGIN_NAME = Constants::PLUGIN_NAME;
    public const PLUGIN_VERSION = Constants::PLUGIN_VERSION;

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
        $translationKeys[] = 'PaymosPayments_SecondaryWebhookSecretTitle';
        $translationKeys[] = 'PaymosPayments_EnvironmentTitle';
    }

    /**
     * Static capability metadata for diagnostics and integrations.
     *
     * @return array<string, mixed>
     */
    public static function getPluginMetadata(): array
    {
        return [
            'name' => Constants::PLUGIN_NAME,
            'version' => Constants::PLUGIN_VERSION,
            'api_base_url' => Constants::API_BASE_URL,
            'stablecoin_assets' => Constants::STABLECOIN_ASSETS,
            'gold_backed_assets' => Constants::GOLD_BACKED_ASSETS,
            'deposit_networks' => Constants::DEPOSIT_NETWORKS,
            'withdrawal_networks' => Constants::WITHDRAWAL_NETWORKS,
            'fiat_currency_count' => count(Constants::FIAT_CURRENCY_MINOR_UNITS),
            'webhook_event_types' => Constants::WEBHOOK_EVENT_TYPES,
        ];
    }

    public static function createApiClient(?SystemSettings $settings = null, string $defaultProjectId = ''): ApiClient
    {
        $resolved = $settings ?? new SystemSettings();

        return $resolved->createApiClient($defaultProjectId);
    }

    public static function createWebhookVerifier(?SystemSettings $settings = null): WebhookVerifier
    {
        $resolved = $settings ?? new SystemSettings();

        return $resolved->createWebhookVerifier();
    }

    public static function createEcommerceMapper(): EcommerceMapper
    {
        return new EcommerceMapper();
    }

    public static function createDeduplicationStore(): DeduplicationStore
    {
        return new MatomoOptionDeduplicationStore();
    }
}
