<?php

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments;

use InvalidArgumentException;
use JsonException;
use Piwik\Piwik;
use Piwik\Plugin\API as BaseAPI;
use Piwik\Plugins\PaymosPayments\Client\PaymosClient;
use RuntimeException;

if (!class_exists(PaymosClient::class)) {
    require_once __DIR__ . '/Client/PaymosClient.php';
}

/**
 * Matomo Reporting API endpoints for PaymosPayments.
 *
 * Exposes webhook signature verification + e-commerce order mapping
 * (`PaymosPayments.verifyWebhookPayload`) and invoice status lookup
 * (`PaymosPayments.getInvoiceStatus`) behind Matomo access checks.
 */
class API extends BaseAPI
{
    /**
     * Disable Matomo's automatic HTML-entity input sanitization so raw webhook JSON
     * payloads reach HMAC-SHA256 verification byte-for-byte unchanged.
     */
    protected $autoSanitizeInputParams = false;

    private ?SystemSettings $settings;
    private ?PaymosClient $client;

    public function __construct(?SystemSettings $settings = null, ?PaymosClient $client = null)
    {
        $this->settings = $settings;
        $this->client = $client;
    }

    /**
     * Verify a raw Paymos webhook body against its X-Webhook-Signature header
     * and map settled invoice conversions (`invoice.paid`, `invoice.paid_over`)
     * to Matomo Tracking API `idgoal=0` e-commerce order parameters.
     *
     * @unsanitized
     *
     * @return array<string, mixed>
     */
    public function verifyWebhookPayload(
        string $rawBody,
        string $signatureHeader,
        ?int $idSite = null,
        int $toleranceSeconds = PaymosClient::DEFAULT_WEBHOOK_TOLERANCE
    ): array {
        $resolvedSiteId = $this->assertAuthorized($idSite);

        if ($toleranceSeconds < 0 || $toleranceSeconds > PaymosClient::MAX_WEBHOOK_TOLERANCE) {
            return [
                'verified' => false,
                'event_id' => '',
                'event_type' => '',
                'is_conversion' => false,
                'event' => null,
                'matomo_order' => null,
                'error' => 'Webhook toleranceSeconds must be between 0 and ' . PaymosClient::MAX_WEBHOOK_TOLERANCE . '.',
            ];
        }

        $client = $this->resolveClient();

        if (!$client->hasWebhookSecret()) {
            return [
                'verified' => false,
                'event_id' => '',
                'event_type' => '',
                'is_conversion' => false,
                'event' => null,
                'matomo_order' => null,
                'error' => 'Paymos webhook secret is not configured.',
            ];
        }

        try {
            $event = $client->parseWebhookEvent($rawBody, $signatureHeader, $toleranceSeconds);
        } catch (InvalidArgumentException|RuntimeException $e) {
            return [
                'verified' => false,
                'event_id' => '',
                'event_type' => '',
                'is_conversion' => false,
                'event' => null,
                'matomo_order' => null,
                'error' => $e->getMessage(),
            ];
        }

        $eventId = isset($event['event_id']) && is_scalar($event['event_id']) ? (string) $event['event_id'] : '';
        $eventType = isset($event['event_type']) && is_scalar($event['event_type']) ? (string) $event['event_type'] : '';

        try {
            $matomoOrder = $client->mapWebhookToMatomoOrder($event, $resolvedSiteId);
        } catch (InvalidArgumentException|RuntimeException|JsonException $e) {
            return [
                'verified' => true,
                'event_id' => $eventId,
                'event_type' => $eventType,
                'is_conversion' => false,
                'event' => $event,
                'matomo_order' => null,
                'error' => $e->getMessage(),
            ];
        }

        return [
            'verified' => true,
            'event_id' => $eventId,
            'event_type' => $eventType,
            'is_conversion' => $matomoOrder !== null,
            'event' => $event,
            'matomo_order' => $matomoOrder,
        ];
    }

    /**
     * Fetch the latest invoice status snapshot from Paymos (`GET /v1/invoices/{id}`).
     *
     * @return array<string, mixed>
     */
    public function getInvoiceStatus(string $invoiceId, ?int $idSite = null): array
    {
        $this->assertAuthorized($idSite);

        return $this->resolveClient()->getInvoice($invoiceId);
    }

    private function resolveSettings(): SystemSettings
    {
        if ($this->settings === null) {
            $this->settings = new SystemSettings();
        }

        return $this->settings;
    }

    private function resolveClient(): PaymosClient
    {
        if ($this->client !== null) {
            return $this->client;
        }

        return $this->resolveSettings()->createClient();
    }

    /**
     * Enforce Matomo permissions before accessing system-configured Paymos secrets.
     *
     * Site admins of the configured site may invoke API methods for that site;
     * cross-site overrides require Super User access.
     */
    private function assertAuthorized(?int $idSite): int
    {
        $configuredSiteId = $this->client !== null
            ? $this->client->getSiteId()
            : $this->resolveSettings()->getSiteId();

        if ($idSite !== null) {
            if ($idSite < 1) {
                throw new InvalidArgumentException('Matomo idSite must be a positive integer.');
            }
            Piwik::checkUserHasAdminAccess($idSite);
            if ($idSite !== $configuredSiteId) {
                Piwik::checkUserHasSuperUserAccess();
            }

            return $idSite;
        }

        Piwik::checkUserHasAdminAccess($configuredSiteId);

        return $configuredSiteId;
    }
}
