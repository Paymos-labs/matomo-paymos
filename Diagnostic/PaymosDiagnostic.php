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

namespace Piwik\Plugins\PaymosPayments\Diagnostic;

use Piwik\Piwik;
use Piwik\Plugins\Diagnostics\Diagnostic\Diagnostic;
use Piwik\Plugins\Diagnostics\Diagnostic\DiagnosticResult;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use Piwik\Translation\Translator;
use Throwable;

/**
 * Matomo 5 System Check diagnostic for PaymosPayments.
 *
 * Verifies required PHP extensions (curl, hash, json) and non-secret configuration hygiene.
 * Never prints API keys, API secrets, or webhook signing secrets in diagnostic output.
 */
class PaymosDiagnostic implements Diagnostic
{
    private ?Translator $translator;
    private ?SystemSettings $settings;

    /** @var callable(string): bool */
    private $extensionChecker;

    /**
     * @param callable(string): bool|null $extensionChecker
     */
    public function __construct(
        ?Translator $translator = null,
        ?SystemSettings $settings = null,
        ?callable $extensionChecker = null
    ) {
        $this->translator = $translator;
        $this->settings = $settings;
        $this->extensionChecker = $extensionChecker ?? static fn(string $ext): bool => extension_loaded($ext);
    }

    /**
     * @return list<DiagnosticResult>
     */
    public function execute(): array
    {
        return [
            $this->checkPhpExtensions(),
            $this->checkConfigurationHygiene(),
        ];
    }

    private function checkPhpExtensions(): DiagnosticResult
    {
        $label = $this->translate('PaymosPayments_DiagnosticExtensionsLabel', 'PaymosPayments PHP extensions');
        $required = ['curl', 'hash', 'json'];
        $missing = [];

        foreach ($required as $ext) {
            if (!($this->extensionChecker)($ext)) {
                $missing[] = $ext;
            }
        }

        if ($missing !== []) {
            return DiagnosticResult::singleResult(
                $label,
                DiagnosticResult::STATUS_ERROR,
                'Missing required PHP extensions: ' . implode(', ', $missing) . '.'
            );
        }

        return DiagnosticResult::singleResult(
            $label,
            DiagnosticResult::STATUS_OK,
            'Required PHP extensions loaded: curl, hash, json (locked to ' . Constants::API_BASE_URL . ').'
        );
    }

    private function checkConfigurationHygiene(): DiagnosticResult
    {
        $label = $this->translate('PaymosPayments_DiagnosticConfigLabel', 'PaymosPayments configuration hygiene');

        try {
            $settings = $this->settings ?? new SystemSettings();
            $environment = $settings->getEnvironment();
            $apiKey = trim((string) $settings->apiKey->getValue());
            $apiSecret = trim((string) $settings->apiSecret->getValue());
            $webhookSecrets = $settings->getWebhookSecrets();
            $tolerance = $settings->getWebhookToleranceSeconds();
        } catch (Throwable) {
            return DiagnosticResult::singleResult(
                $label,
                DiagnosticResult::STATUS_WARNING,
                'PaymosPayments settings could not be inspected.'
            );
        }

        $warnings = [];

        if ($webhookSecrets === []) {
            $warnings[] = 'Primary webhook signing secret is not configured.';
        }

        if (($apiKey !== '' && $apiSecret === '') || ($apiKey === '' && $apiSecret !== '')) {
            $warnings[] = 'Both Paymos API key and API secret must be configured together.';
        }

        if ($apiKey !== '') {
            $classification = Constants::classifyApiKey($apiKey);
            if (Constants::isWidgetKey($apiKey)) {
                $warnings[] = 'Widget keys (wgt_*) cannot be used with the Paymos Merchant API.';
            } elseif ($classification === null) {
                $warnings[] = 'API key does not use a canonical Paymos pk_live_, pk_test_, rk_live_, or rk_test_ prefix.';
            } elseif ($environment === 'live' && $classification['environment'] === 'sandbox') {
                $warnings[] = 'Environment is set to live, but a sandbox (test) API key prefix is configured.';
            } elseif ($environment === 'sandbox' && $classification['environment'] === 'live') {
                $warnings[] = 'Environment is set to sandbox, but a live API key prefix is configured.';
            }
        }

        if ($tolerance > 900) {
            $warnings[] = 'Webhook replay tolerance exceeds 900 seconds; 300 seconds is recommended.';
        }

        if ($warnings !== []) {
            return DiagnosticResult::singleResult(
                $label,
                DiagnosticResult::STATUS_WARNING,
                implode(' ', $warnings)
            );
        }

        $rotationNote = count($webhookSecrets) > 1 ? 'dual-secret rotation active' : 'single active webhook secret';

        return DiagnosticResult::singleResult(
            $label,
            DiagnosticResult::STATUS_OK,
            'Environment: ' . $environment . '; API origin: ' . Constants::API_BASE_URL . '; ' . $rotationNote . '; replay tolerance: ' . $tolerance . 's.'
        );
    }

    private function translate(string $key, string $fallback): string
    {
        if ($this->translator !== null) {
            $translated = $this->translator->translate($key);
            if (is_string($translated) && $translated !== '' && $translated !== $key) {
                return $translated;
            }
        }

        if (class_exists(Piwik::class)) {
            $translated = Piwik::translate($key);
            if (is_string($translated) && $translated !== '' && $translated !== $key) {
                return $translated;
            }
        }

        return $fallback;
    }
}
