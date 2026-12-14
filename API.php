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
use Piwik\Plugin\API as BaseAPI;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\EcommerceMapper;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\ProblemDetails;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Throwable;

/**
 * Matomo 5 Reporting API endpoints for PaymosPayments.
 *
 * All methods enforce Matomo access checks and return RFC 9457 ProblemDetails
 * structures on failure without exposing secrets or raw exception details.
 */
class API extends BaseAPI
{
    /**
     * Disable Matomo's automatic HTML-entity input sanitization so raw webhook JSON
     * payloads reach HMAC-SHA256 verification byte-for-byte unchanged.
     */
    protected $autoSanitizeInputParams = false;

    private ?SystemSettings $settings;
    private ?ApiClient $apiClient;
    private ?WebhookVerifier $verifier;
    private ?EcommerceMapper $mapper;

    public function __construct(
        ?SystemSettings $settings = null,
        ?ApiClient $apiClient = null,
        ?WebhookVerifier $verifier = null,
        ?EcommerceMapper $mapper = null
    ) {
        $this->settings = $settings;
        $this->apiClient = $apiClient;
        $this->verifier = $verifier;
        $this->mapper = $mapper;
    }

    /**
     * Verify a raw Paymos webhook body against its X-Webhook-Signature header and preview
     * the mapped Matomo Tracking API Ecommerce payload.
     *
     * @unsanitized
     *
     * @return array<string, mixed>
     */
    public function verifyWebhookPayload(string $rawBody, string $signatureHeader, int $idSite = 1): array
    {
        if ($idSite < 1) {
            return ProblemDetails::fromCode(
                400,
                'invalid_site_id',
                'Bad Request',
                'Matomo idSite must be a positive integer.'
            )->toArray();
        }

        Piwik::checkUserHasAdminAccess($idSite);

        try {
            $verifier = $this->resolveVerifier();
            $event = $verifier->verifyAndParse($rawBody, $signatureHeader);

            $mapper = $this->mapper ?? new EcommerceMapper();
            $mapped = $mapper->mapEvent($event, $idSite);

            return [
                'verified' => true,
                'event_id' => (string) $event['event_id'],
                'event_type' => (string) $event['event_type'],
                'version' => (int) $event['version'],
                'is_trackable' => $mapped !== null,
                'mapped_tracking' => $mapped,
            ];
        } catch (PaymosException $e) {
            return $e->problem->toArray();
        } catch (Throwable) {
            return ProblemDetails::fromCode(
                500,
                'webhook_verification_failed',
                'Internal Server Error',
                'Unable to verify Paymos webhook payload.'
            )->toArray();
        }
    }

    /**
     * Retrieve a Paymos invoice snapshot via GET /v1/invoices/{id}.
     *
     * @return array<string, mixed>
     */
    public function getInvoiceStatus(string $invoiceId, int $idSite = 1): array
    {
        if ($idSite < 1) {
            return ProblemDetails::fromCode(
                400,
                'invalid_site_id',
                'Bad Request',
                'Matomo idSite must be a positive integer.'
            )->toArray();
        }

        Piwik::checkUserHasAdminAccess($idSite);

        try {
            return $this->resolveApiClient()->getInvoice($invoiceId);
        } catch (PaymosException $e) {
            return $e->problem->toArray();
        } catch (Throwable) {
            return ProblemDetails::fromCode(
                502,
                'upstream_invoice_lookup_failed',
                'Bad Gateway',
                'Unable to retrieve Paymos invoice snapshot.'
            )->toArray();
        }
    }

    /**
     * Retrieve canonical unauthenticated Paymos server time via GET /v1/time.
     *
     * @return array<string, mixed>
     */
    public function getServerTime(): array
    {
        Piwik::checkUserHasSomeAdminAccess();

        try {
            return $this->resolveApiClient()->getTime();
        } catch (PaymosException $e) {
            return $e->problem->toArray();
        } catch (Throwable) {
            return ProblemDetails::fromCode(
                502,
                'upstream_time_lookup_failed',
                'Bad Gateway',
                'Unable to query Paymos server time.'
            )->toArray();
        }
    }

    private function resolveSettings(): SystemSettings
    {
        if ($this->settings === null) {
            $this->settings = new SystemSettings();
        }

        return $this->settings;
    }

    private function resolveApiClient(): ApiClient
    {
        if ($this->apiClient !== null) {
            return $this->apiClient;
        }

        return $this->resolveSettings()->createApiClient();
    }

    private function resolveVerifier(): WebhookVerifier
    {
        if ($this->verifier !== null) {
            return $this->verifier;
        }

        return $this->resolveSettings()->createWebhookVerifier();
    }
}
