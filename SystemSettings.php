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

use Exception;
use Piwik\Piwik;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Piwik\Settings\FieldConfig;
use Piwik\Settings\Plugin\SystemSettings as BaseSystemSettings;
use Piwik\Settings\Setting;

/**
 * Matomo 5 SystemSettings for PaymosPayments (Super User configurable).
 *
 * All outbound requests remain locked to https://api.paymos.io for both
 * Sandbox (pk_test_* / rk_test_*) and Live (pk_live_* / rk_live_*) credentials.
 */
class SystemSettings extends BaseSystemSettings
{
    /** @var Setting */
    public $environment;

    /** @var Setting */
    public $apiKey;

    /** @var Setting */
    public $apiSecret;

    /** @var Setting */
    public $webhookSecret;

    /** @var Setting */
    public $secondaryWebhookSecret;

    /** @var Setting */
    public $webhookToleranceSeconds;

    /** @var Setting */
    public $enabledSiteIds;

    /** @var Setting */
    public $trackOverpaidAsPaid;

    protected function init()
    {
        $this->environment = $this->createEnvironmentSetting();
        $this->apiKey = $this->createApiKeySetting();
        $this->apiSecret = $this->createApiSecretSetting();
        $this->webhookSecret = $this->createWebhookSecretSetting();
        $this->secondaryWebhookSecret = $this->createSecondaryWebhookSecretSetting();
        $this->webhookToleranceSeconds = $this->createWebhookToleranceSecondsSetting();
        $this->enabledSiteIds = $this->createEnabledSiteIdsSetting();
        $this->trackOverpaidAsPaid = $this->createTrackOverpaidAsPaidSetting();
    }

    public function getEnvironment(): string
    {
        $value = strtolower(trim((string) $this->environment->getValue()));

        return in_array($value, Constants::ENVIRONMENTS, true) ? $value : 'sandbox';
    }

    /**
     * Resolve the active Paymos environment ('sandbox' or 'live') fail-closed.
     *
     * Returns null when a non-empty API key is configured whose prefix environment
     * conflicts with the configured `environment` setting or is invalid.
     */
    public function resolveActiveEnvironment(): ?string
    {
        $environment = $this->getEnvironment();
        $apiKey = trim((string) $this->apiKey->getValue());
        if ($apiKey === '') {
            return $environment;
        }

        $classification = Constants::classifyApiKey($apiKey);
        if ($classification === null || $classification['environment'] !== $environment) {
            return null;
        }

        return $environment;
    }

    /**
     * Validate cross-field consistency (`environment` <-> `apiKey` prefix) at save time
     * rather than inside single-field validators so admins can switch between
     * sandbox (`pk_test_*`) and live (`pk_live_*`) in a single save without deadlocking.
     */
    public function save()
    {
        if ($this->resolveActiveEnvironment() === null) {
            throw new Exception(
                Piwik::translate('PaymosPayments_InvalidApiKeyError')
                . ' Configured environment is ' . $this->getEnvironment() . '.'
            );
        }

        parent::save();
    }

    public function getWebhookToleranceSeconds(): int
    {
        $value = (int) $this->webhookToleranceSeconds->getValue();
        if (
            $value < Constants::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $value > Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            return Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
        }

        return $value;
    }

    /**
     * Return optional allowlist of Matomo site IDs permitted to ingest Paymos webhooks.
     * An empty list means all Matomo sites are allowed.
     *
     * @return list<int>
     */
    public function getEnabledSiteIds(): array
    {
        $raw = trim((string) $this->enabledSiteIds->getValue());
        if ($raw === '') {
            return [];
        }

        $ids = [];
        foreach (explode(',', $raw) as $part) {
            $trimmed = trim($part);
            if ($trimmed === '') {
                continue;
            }
            $parsed = filter_var($trimmed, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            if (is_int($parsed)) {
                $ids[] = $parsed;
            }
        }

        return array_values(array_unique($ids));
    }

    public function isSiteEnabled(int $siteId): bool
    {
        if ($siteId < 1) {
            return false;
        }
        $allowed = $this->getEnabledSiteIds();

        return $allowed === [] || in_array($siteId, $allowed, true);
    }

    public function isTrackOverpaidAsPaidEnabled(): bool
    {
        return (bool) $this->trackOverpaidAsPaid->getValue();
    }

    /**
     * Return active non-empty webhook signing secrets (primary + optional previous/secondary for 24h rotation).
     *
     * @return list<string>
     */
    public function getWebhookSecrets(): array
    {
        $secrets = [];
        $primary = trim((string) $this->webhookSecret->getValue());
        if ($primary !== '') {
            $secrets[] = $primary;
        }
        $secondary = trim((string) $this->secondaryWebhookSecret->getValue());
        if ($secondary !== '' && $secondary !== $primary) {
            $secrets[] = $secondary;
        }

        return $secrets;
    }

    /**
     * Build a hardened ApiClient locked to https://api.paymos.io.
     *
     * @param callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null $transport
     * @param callable(): int|null $clock
     */
    public function createApiClient(
        string $defaultProjectId = '',
        ?callable $transport = null,
        ?callable $clock = null
    ): ApiClient {
        return new ApiClient(
            trim((string) $this->apiKey->getValue()),
            trim((string) $this->apiSecret->getValue()),
            trim($defaultProjectId),
            Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
            $transport,
            $clock
        );
    }

    /**
     * Build a fail-closed WebhookVerifier supporting primary + secondary dual-v1 rotation.
     *
     * @param callable(): int|null $clock
     */
    public function createWebhookVerifier(?callable $clock = null): WebhookVerifier
    {
        return new WebhookVerifier(
            $this->getWebhookSecrets(),
            $this->getWebhookToleranceSeconds(),
            Constants::MAX_WEBHOOK_BODY_BYTES,
            $clock
        );
    }

    private function createEnvironmentSetting(): Setting
    {
        return $this->makeSetting(
            'environment',
            'sandbox',
            FieldConfig::TYPE_STRING,
            function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_EnvironmentTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_SINGLE_SELECT;
                $field->availableValues = [
                    'sandbox' => Piwik::translate('PaymosPayments_EnvironmentSandbox'),
                    'live' => Piwik::translate('PaymosPayments_EnvironmentLive'),
                ];
                $field->description = Piwik::translate('PaymosPayments_EnvironmentDescription');
                $field->validate = static function ($value): void {
                    $clean = strtolower(trim((string) $value));
                    if (!in_array($clean, Constants::ENVIRONMENTS, true)) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidEnvironmentError'));
                    }
                };
            }
        );
    }

    private function createApiKeySetting(): Setting
    {
        return $this->makeSetting(
            'apiKey',
            '',
            FieldConfig::TYPE_STRING,
            function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_ApiKeyTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_ApiKeyDescription');
                $field->validate = static function ($value): void {
                    $raw = (string) $value;
                    if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidApiKeyError'));
                    }
                    $clean = trim($raw);
                    if ($clean === '') {
                        return;
                    }
                    if (Constants::isWidgetKey($clean)) {
                        throw new Exception(Piwik::translate('PaymosPayments_WidgetKeyNotAllowedError'));
                    }
                    if (Constants::classifyApiKey($clean) === null) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidApiKeyError'));
                    }
                };
            }
        );
    }

    private function createApiSecretSetting(): Setting
    {
        return $this->makeSetting(
            'apiSecret',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_ApiSecretTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_PASSWORD;
                $field->description = Piwik::translate('PaymosPayments_ApiSecretDescription');
                $field->validate = static function ($value): void {
                    $raw = (string) $value;
                    if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidApiSecretError'));
                    }
                    $clean = trim($raw);
                    if ($clean !== '' && preg_match('/\s/', $clean) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidApiSecretError'));
                    }
                };
            }
        );
    }

    private function createWebhookSecretSetting(): Setting
    {
        return $this->makeSetting(
            'webhookSecret',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_WebhookSecretTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_PASSWORD;
                $field->description = Piwik::translate('PaymosPayments_WebhookSecretDescription');
                $field->validate = static function ($value): void {
                    $raw = (string) $value;
                    if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidWebhookSecretError'));
                    }
                    $clean = trim($raw);
                    if ($clean !== '' && preg_match('/\s/', $clean) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidWebhookSecretError'));
                    }
                };
            }
        );
    }

    private function createSecondaryWebhookSecretSetting(): Setting
    {
        return $this->makeSetting(
            'secondaryWebhookSecret',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_SecondaryWebhookSecretTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_PASSWORD;
                $field->description = Piwik::translate('PaymosPayments_SecondaryWebhookSecretDescription');
                $field->validate = static function ($value): void {
                    $raw = (string) $value;
                    if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidWebhookSecretError'));
                    }
                    $clean = trim($raw);
                    if ($clean !== '' && preg_match('/\s/', $clean) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidWebhookSecretError'));
                    }
                };
            }
        );
    }

    private function createWebhookToleranceSecondsSetting(): Setting
    {
        return $this->makeSetting(
            'webhookToleranceSeconds',
            Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            FieldConfig::TYPE_INT,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_WebhookToleranceTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_WebhookToleranceDescription');
                $field->validate = static function ($value): void {
                    $parsed = is_bool($value)
                        ? false
                        : filter_var(
                            $value,
                            FILTER_VALIDATE_INT,
                            [
                                'options' => [
                                    'min_range' => Constants::MIN_WEBHOOK_TOLERANCE_SECONDS,
                                    'max_range' => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS,
                                ],
                            ]
                        );
                    if ($parsed === false) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidWebhookToleranceError'));
                    }
                };
            }
        );
    }

    private function createEnabledSiteIdsSetting(): Setting
    {
        return $this->makeSetting(
            'enabledSiteIds',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_EnabledSiteIdsTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_EnabledSiteIdsDescription');
                $field->validate = static function ($value): void {
                    $raw = (string) $value;
                    if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidEnabledSiteIdsError'));
                    }
                    $clean = trim($raw);
                    if ($clean === '') {
                        return;
                    }
                    foreach (explode(',', $clean) as $part) {
                        $token = trim($part);
                        if (
                            $token === ''
                            || preg_match('/^[1-9][0-9]{0,9}$/', $token) !== 1
                            || filter_var($token, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) === false
                        ) {
                            throw new Exception(Piwik::translate('PaymosPayments_InvalidEnabledSiteIdsError'));
                        }
                    }
                };
            }
        );
    }

    private function createTrackOverpaidAsPaidSetting(): Setting
    {
        return $this->makeSetting(
            'trackOverpaidAsPaid',
            true,
            FieldConfig::TYPE_BOOL,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_TrackOverpaidAsPaidTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_CHECKBOX;
                $field->description = Piwik::translate('PaymosPayments_TrackOverpaidAsPaidDescription');
            }
        );
    }
}
