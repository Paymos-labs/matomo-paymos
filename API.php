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
 * Security invariants:
 * - EVERY public method enforces `Piwik::checkUserHasSuperUserAccess()` as its very first
 *   statement before inspecting any arguments, credentials, or calling external APIs.
 * - All failure paths return RFC 9457 ProblemDetails structures without exposing secrets
 *   or raw exception messages.
 * - Zero phoning home: outbound calls to https://api.paymos.io occur ONLY when a Super User
 *   explicitly invokes testConnection(), getServerTime(), or getInvoiceStatus().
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
     * On-demand Super User connectivity and HMAC-SHA256 credential diagnostic.
     *
     * Verifies BOTH unauthenticated GET /v1/time (server reachability and clock skew)
     * AND a role-matched authenticated HMAC-SHA256 probe (GET /v1/invoices?limit=1 for
     * pk_* payment keys, or GET /v1/balances for rk_* payout keys). Never returns raw
     * API keys, secrets, or signatures.
     *
     * @return array<string, mixed>
     */
    public function testConnection(): array
    {
        Piwik::checkUserHasSuperUserAccess();

        try {
            return $this->resolveApiClient()->testConnection();
        } catch (PaymosException $e) {
            return $e->problem->toArray();
        } catch (Throwable) {
            return ProblemDetails::fromCode(
                502,
                'connection_test_failed',
                'Bad Gateway',
                'Unable to complete Paymos API connectivity check.'
            )->toArray();
        }
    }

    /**
     * Offline Super User webhook signature verification and Matomo Ecommerce payload preview tool.
     *
     * Performs zero outbound network calls and does not mutate Matomo tracking tables.
     *
     * @unsanitized
     *
     * @return array<string, mixed>
     */
    public function verifyWebhookSample(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        int $idSite = 1
    ): array {
        Piwik::checkUserHasSuperUserAccess();

        if ($idSite < 1) {
            return ProblemDetails::fromCode(
                400,
                'invalid_site_id',
                'Bad Request',
                'Matomo idSite must be a positive integer.'
            )->toArray();
        }

        if ($now !== null && $now < 0) {
            return ProblemDetails::fromCode(
                400,
                'invalid_timestamp',
                'Bad Request',
                'Optional verification timestamp must be a non-negative Unix epoch.'
            )->toArray();
        }

        return $this->runOfflineWebhookPreview($rawBody, $signatureHeader, $idSite, $now);
    }

    /**
     * Verify a raw Paymos webhook body against its X-Webhook-Signature header and preview
     * the mapped Matomo Tracking API Ecommerce payload (Super User access required).
     *
     * @unsanitized
     *
     * @return array<string, mixed>
     */
    public function verifyWebhookPayload(string $rawBody, string $signatureHeader, int $idSite = 1): array
    {
        Piwik::checkUserHasSuperUserAccess();

        if ($idSite < 1) {
            return ProblemDetails::fromCode(
                400,
                'invalid_site_id',
                'Bad Request',
                'Matomo idSite must be a positive integer.'
            )->toArray();
        }

        return $this->runOfflineWebhookPreview($rawBody, $signatureHeader, $idSite, null);
    }

    /**
     * Retrieve a Paymos invoice snapshot via GET /v1/invoices/{id} (Super User access required).
     *
     * @return array<string, mixed>
     */
    public function getInvoiceStatus(string $invoiceId, int $idSite = 1): array
    {
        Piwik::checkUserHasSuperUserAccess();

        if ($idSite < 1) {
            return ProblemDetails::fromCode(
                400,
                'invalid_site_id',
                'Bad Request',
                'Matomo idSite must be a positive integer.'
            )->toArray();
        }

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
     * Retrieve canonical unauthenticated Paymos server time via GET /v1/time (Super User access required).
     *
     * @return array<string, mixed>
     */
    public function getServerTime(): array
    {
        Piwik::checkUserHasSuperUserAccess();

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

    /**
     * @return array<string, mixed>
     */
    private function runOfflineWebhookPreview(
        string $rawBody,
        string $signatureHeader,
        int $idSite,
        ?int $now
    ): array {
        try {
            $verifier = $this->resolveVerifier();
            $event = $verifier->verifyAndParse($rawBody, $signatureHeader, $now);

            $mapper = $this->mapper ?? new EcommerceMapper();
            $mapperOptions = [
                'now' => $now ?? time(),
            ];
            try {
                $mapperOptions['trackOverpaidAsPaid'] = $this->resolveSettings()->isTrackOverpaidAsPaidEnabled();
            } catch (Throwable) {
                $mapperOptions['trackOverpaidAsPaid'] = true;
            }
            $mapped = $mapper->mapEvent($event, $idSite, $mapperOptions);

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
