<?php

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments;

use Exception;
use Piwik\Piwik;
use Piwik\Plugins\PaymosPayments\Client\PaymosClient;
use Piwik\Settings\FieldConfig;
use Piwik\Settings\Plugin\SystemSettings as BaseSystemSettings;
use Piwik\Settings\Setting;

if (!class_exists(PaymosClient::class)) {
    require_once __DIR__ . '/Client/PaymosClient.php';
}

/**
 * Matomo 5 SystemSettings for PaymosPayments.
 *
 * Stores Paymos API credentials, webhook verification secret (masked via
 * FieldConfig::UI_CONTROL_PASSWORD), canonical API base URL, and target site ID.
 */
class SystemSettings extends BaseSystemSettings
{
    /** @var Setting */
    public $apiKey;

    /** @var Setting */
    public $apiSecret;

    /** @var Setting */
    public $projectId;

    /** @var Setting */
    public $webhookSecret;

    /** @var Setting */
    public $baseUrl;

    /** @var Setting */
    public $siteId;

    protected function init()
    {
        $this->apiKey = $this->createApiKeySetting();
        $this->apiSecret = $this->createApiSecretSetting();
        $this->projectId = $this->createProjectIdSetting();
        $this->webhookSecret = $this->createWebhookSecretSetting();
        $this->baseUrl = $this->createBaseUrlSetting();
        $this->siteId = $this->createSiteIdSetting();
    }

    /**
     * Build a configured PaymosClient from the stored Matomo system settings.
     */
    public function createClient(?callable $transport = null, ?callable $clock = null): PaymosClient
    {
        $rawBaseUrl = trim((string) $this->baseUrl->getValue());
        $rawSiteId = (int) $this->siteId->getValue();

        return new PaymosClient(
            (string) $this->apiKey->getValue(),
            (string) $this->apiSecret->getValue(),
            (string) $this->projectId->getValue(),
            (string) $this->webhookSecret->getValue(),
            $rawBaseUrl !== '' ? $rawBaseUrl : PaymosClient::DEFAULT_BASE_URL,
            $rawSiteId > 0 ? $rawSiteId : 1,
            'USD',
            15,
            $transport,
            $clock
        );
    }

    public function getSiteId(): int
    {
        $value = (int) $this->siteId->getValue();

        return $value > 0 ? $value : 1;
    }

    private function createApiKeySetting(): Setting
    {
        return $this->makeSetting(
            'apiKey',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_ApiKeyTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_ApiKeyDescription');
                $field->validate = static function ($value): void {
                    $clean = trim((string) $value);
                    if ($clean !== '' && preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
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
                    $clean = trim((string) $value);
                    if ($clean !== '' && preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidApiSecretError'));
                    }
                };
            }
        );
    }

    private function createProjectIdSetting(): Setting
    {
        return $this->makeSetting(
            'projectId',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_ProjectIdTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_ProjectIdDescription');
                $field->validate = static function ($value): void {
                    $clean = trim((string) $value);
                    if ($clean !== '' && preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $clean) !== 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidProjectIdError'));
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
                    $clean = trim((string) $value);
                    if ($clean !== '' && preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidWebhookSecretError'));
                    }
                };
            }
        );
    }

    private function createBaseUrlSetting(): Setting
    {
        return $this->makeSetting(
            'baseUrl',
            PaymosClient::DEFAULT_BASE_URL,
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_BaseUrlTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_URL;
                $field->description = Piwik::translate('PaymosPayments_BaseUrlDescription');
                $field->validate = static function ($value): void {
                    $clean = trim((string) $value);
                    if ($clean !== '' && !PaymosClient::isValidBaseUrl($clean)) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidBaseUrlError'));
                    }
                };
            }
        );
    }

    private function createSiteIdSetting(): Setting
    {
        return $this->makeSetting(
            'siteId',
            1,
            FieldConfig::TYPE_INT,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_SiteIdTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_SiteIdDescription');
                $field->validate = static function ($value): void {
                    if (is_bool($value) || filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) === false) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidSiteIdError'));
                    }
                };
            }
        );
    }
}
