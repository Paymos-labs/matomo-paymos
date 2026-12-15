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

use Piwik\Piwik;
use Piwik\Plugin\ControllerAdmin;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\WebhookProcessor;

/**
 * Matomo 5 Controller exposing strictly two HTTP-routable actions:
 * - `index()`   — Super User admin overview page (`@PaymosPayments/index.twig`, zero network calls)
 * - `webhook()` — Public fail-closed Paymos webhook receiver delegating to `Lib\WebhookProcessor`
 *
 * All helper logic lives outside Controller so Matomo's ControllerResolver cannot expose
 * internal methods as public routes.
 */
class Controller extends ControllerAdmin
{
    private ?SystemSettings $systemSettings;
    private ?WebhookProcessor $webhookProcessor;

    public function __construct(
        ?SystemSettings $systemSettings = null,
        ?WebhookProcessor $webhookProcessor = null
    ) {
        if (is_callable([parent::class, '__construct'])) {
            parent::__construct();
        }
        $this->systemSettings = $systemSettings;
        $this->webhookProcessor = $webhookProcessor;
    }

    /**
     * Super User admin overview and configuration status page.
     * Performs zero outbound network calls and never outputs stored secrets.
     */
    public function index(): string
    {
        Piwik::checkUserHasSuperUserAccess();

        $viewData = $this->buildAdminViewData();
        if (!class_exists('\Piwik\View')) {
            return json_encode($viewData, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        }

        $view = new \Piwik\View('@PaymosPayments/index');
        $this->setBasicVariablesView($view);
        foreach ($viewData as $key => $value) {
            $view->{$key} = $value;
        }

        return (string) $view->render();
    }

    /**
     * Public Matomo webhook endpoint action: index.php?module=PaymosPayments&action=webhook&idSite=<id>
     */
    public function webhook(): string
    {
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $headers = WebhookProcessor::collectRequestHeaders($_SERVER);
        $siteId = WebhookProcessor::resolveSiteIdFromQuery($_GET);

        $rawBody = WebhookProcessor::readBoundedStream('php://input', Constants::MAX_WEBHOOK_BODY_BYTES);
        if ($rawBody === null) {
            $response = WebhookProcessor::buildPayloadTooLargeResponse();
            $this->emitResponse($response);

            return $response['body'];
        }

        $response = $this->resolveWebhookProcessor()->handleWebhookRequest($method, $headers, $rawBody, $siteId);
        $this->emitResponse($response);

        return $response['body'];
    }

    /**
     * Build a strictly secret-free view model for the Super User admin overview template.
     *
     * @return array<string, mixed>
     */
    private function buildAdminViewData(): array
    {
        $settings = $this->resolveSystemSettings();
        $apiKey = trim((string) $settings->apiKey->getValue());
        $classification = $apiKey !== '' ? Constants::classifyApiKey($apiKey) : null;
        $apiSecret = trim((string) $settings->apiSecret->getValue());
        $primaryWebhook = trim((string) $settings->webhookSecret->getValue());
        $secondaryWebhook = trim((string) $settings->secondaryWebhookSecret->getValue());
        $enabledSiteIds = $settings->getEnabledSiteIds();

        return [
            'pluginVersion' => Constants::PLUGIN_VERSION,
            'apiBaseUrl' => Constants::API_BASE_URL,
            'environment' => $settings->getEnvironment(),
            'hasApiKey' => $apiKey !== '',
            'apiKeyRole' => $classification !== null ? ($classification['role'] . ' / ' . $classification['environment']) : 'invalid',
            'hasApiSecret' => $apiSecret !== '',
            'hasPrimaryWebhookSecret' => $primaryWebhook !== '',
            'hasSecondaryWebhookSecret' => $secondaryWebhook !== '',
            'webhookToleranceSeconds' => $settings->getWebhookToleranceSeconds(),
            'trackOverpaidAsPaid' => $settings->isTrackOverpaidAsPaidEnabled(),
            'enabledSiteIdsDisplay' => $enabledSiteIds !== [] ? implode(', ', $enabledSiteIds) : 'All sites',
            'webhookEndpointExample' => 'https://your-matomo.example/index.php?module=PaymosPayments&action=webhook&idSite=1',
        ];
    }

    private function resolveSystemSettings(): SystemSettings
    {
        if ($this->systemSettings === null) {
            $this->systemSettings = new SystemSettings();
        }

        return $this->systemSettings;
    }

    private function resolveWebhookProcessor(): WebhookProcessor
    {
        if ($this->webhookProcessor === null) {
            $this->webhookProcessor = new WebhookProcessor($this->resolveSystemSettings());
        }

        return $this->webhookProcessor;
    }

    /**
     * @param array{status:int, headers:array<string, string>, body:string} $response
     */
    private function emitResponse(array $response): void
    {
        if (!headers_sent()) {
            http_response_code($response['status']);
            foreach ($response['headers'] as $name => $value) {
                header($name . ': ' . $value, true);
            }
        }
    }
}
