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

use Piwik\Plugin\Controller as BaseController;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\DeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\EcommerceMapper;
use Piwik\Plugins\PaymosPayments\Lib\MatomoOptionDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\ProblemDetails;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Throwable;

/**
 * Matomo 5 Controller exposing the verified Paymos webhook receiver endpoint.
 *
 * Security invariants:
 * - Reads raw php://input with a strict byte cap (256 KiB) before verification or JSON parsing.
 * - Verifies X-Webhook-Signature strictly BEFORE parsing JSON.
 * - Deduplicates verified deliveries by event_id via DeduplicationStore.
 * - Emits strictly RFC 9457 application/problem+json responses on all errors without
 *   ever reflecting raw exception messages or secrets.
 */
class Controller extends BaseController
{
    private ?SystemSettings $systemSettings;
    private ?WebhookVerifier $verifier;
    private ?EcommerceMapper $mapper;
    private ?DeduplicationStore $dedupStore;

    /** @var callable(array<string, string|int>, array<string, mixed>): void|null */
    private $trackerDispatcher;

    /** @var callable(int): array<string, mixed>|null */
    private $siteOptionsResolver;

    /**
     * @param callable(array<string, string|int>, array<string, mixed>): void|null $trackerDispatcher
     * @param callable(int): array<string, mixed>|null $siteOptionsResolver
     */
    public function __construct(
        ?SystemSettings $systemSettings = null,
        ?WebhookVerifier $verifier = null,
        ?EcommerceMapper $mapper = null,
        ?DeduplicationStore $dedupStore = null,
        ?callable $trackerDispatcher = null,
        ?callable $siteOptionsResolver = null
    ) {
        $this->systemSettings = $systemSettings;
        $this->verifier = $verifier;
        $this->mapper = $mapper;
        $this->dedupStore = $dedupStore;
        $this->trackerDispatcher = $trackerDispatcher;
        $this->siteOptionsResolver = $siteOptionsResolver;
    }

    /**
     * Public Matomo webhook endpoint action: index.php?module=PaymosPayments&action=webhook&idSite=<id>
     */
    public function webhook(): string
    {
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $headers = self::collectRequestHeaders($_SERVER);
        $siteId = self::resolveSiteIdFromQuery($_GET);

        $rawBody = self::readBoundedStream('php://input', Constants::MAX_WEBHOOK_BODY_BYTES);
        if ($rawBody === null) {
            $response = self::buildProblemResponse(
                ProblemDetails::fromCode(
                    413,
                    'payload_too_large',
                    'Payload Too Large',
                    'Webhook payload exceeds maximum permitted size.'
                )
            );
            $this->emitResponse($response);

            return $response['body'];
        }

        $response = $this->handleWebhookRequest($method, $headers, $rawBody, $siteId);
        $this->emitResponse($response);

        return $response['body'];
    }

    /**
     * Pure, unit-testable webhook request handler returning HTTP status, headers, and JSON body.
     *
     * @param array<string, string|list<string>> $headers
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public function handleWebhookRequest(
        string $method,
        array $headers,
        string $rawBody,
        int $siteId,
        ?int $now = null
    ): array {
        $upperMethod = strtoupper(trim($method));
        if ($upperMethod !== 'POST') {
            $problem = ProblemDetails::fromCode(
                405,
                'method_not_allowed',
                'Method Not Allowed',
                'Paymos webhook endpoint accepts HTTP POST requests only.'
            );
            $respHeaders = ProblemDetails::responseHeaders();
            $respHeaders['Allow'] = 'POST';

            return [
                'status' => $problem->status,
                'headers' => $respHeaders,
                'body' => $problem->toJson(),
            ];
        }

        if ($siteId < 1) {
            return self::buildProblemResponse(
                ProblemDetails::fromCode(
                    400,
                    'invalid_site_id',
                    'Bad Request',
                    'A positive integer idSite query parameter is required.'
                )
            );
        }

        if (strlen($rawBody) > Constants::MAX_WEBHOOK_BODY_BYTES) {
            return self::buildProblemResponse(
                ProblemDetails::fromCode(
                    413,
                    'payload_too_large',
                    'Payload Too Large',
                    'Webhook payload exceeds maximum permitted size.'
                )
            );
        }

        try {
            $verifier = $this->resolveVerifier();
            $event = $verifier->verifyAndParseFromHeaders($rawBody, $headers, $now);

            $eventId = (string) $event['event_id'];
            $eventType = (string) $event['event_type'];
            $dedupKey = EcommerceMapper::deduplicationKey($eventId);

            $siteOptions = $this->resolveSiteOptions($siteId);
            $expectedProjectId = isset($siteOptions['projectId']) && is_string($siteOptions['projectId'])
                ? trim($siteOptions['projectId'])
                : '';
            $eventProjectId = isset($event['data']['project_id']) && is_string($event['data']['project_id'])
                ? trim($event['data']['project_id'])
                : '';
            if ($expectedProjectId !== '' && $eventProjectId !== '' && !hash_equals($expectedProjectId, $eventProjectId)) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        403,
                        'project_mismatch',
                        'Forbidden',
                        'Webhook project_id does not match the configured Matomo site project.'
                    )
                );
            }

            $store = $this->resolveDedupStore();
            if (!$store->claim($dedupKey, 604800, $now)) {
                return self::buildJsonResponse(200, [
                    'status' => 'duplicate',
                    'event_id' => $eventId,
                    'event_type' => $eventType,
                    'tracked' => false,
                ]);
            }

            $mapper = $this->mapper ?? new EcommerceMapper();
            $mapped = $mapper->mapEvent($event, $siteId, $siteOptions);

            if ($mapped !== null) {
                if ($this->trackerDispatcher !== null) {
                    ($this->trackerDispatcher)($mapped['tracking_params'], $mapped);
                } else {
                    $this->dispatchToMatomoTracker($mapped);
                }
            }

            return self::buildJsonResponse(200, [
                'status' => 'accepted',
                'event_id' => $eventId,
                'event_type' => $eventType,
                'tracked' => $mapped !== null,
                'tracking_kind' => $mapped['kind'] ?? null,
                'deduplication_key' => $dedupKey,
            ]);
        } catch (PaymosException $e) {
            return self::buildProblemResponse($e->problem);
        } catch (Throwable) {
            return self::buildProblemResponse(
                ProblemDetails::fromCode(
                    500,
                    'internal_webhook_error',
                    'Internal Server Error',
                    'Unable to process Paymos webhook delivery.'
                )
            );
        }
    }

    /**
     * Read a PHP input stream up to $maxBytes without buffering unbounded attacker payloads.
     *
     * Returns null when the stream exceeds $maxBytes.
     */
    public static function readBoundedStream(string $streamUri, int $maxBytes): ?string
    {
        $stream = @fopen($streamUri, 'rb');
        if ($stream === false) {
            return '';
        }

        try {
            $buffer = '';
            $remaining = $maxBytes + 1;
            while (!feof($stream) && $remaining > 0) {
                $chunk = fread($stream, min(8192, $remaining));
                if ($chunk === false) {
                    break;
                }
                if ($chunk === '') {
                    continue;
                }
                $buffer .= $chunk;
                $remaining -= strlen($chunk);
                if (strlen($buffer) > $maxBytes) {
                    return null;
                }
            }

            return $buffer;
        } finally {
            fclose($stream);
        }
    }

    /**
     * Collect HTTP headers from $_SERVER safely.
     *
     * @param array<string, mixed> $server
     * @return array<string, string>
     */
    public static function collectRequestHeaders(array $server): array
    {
        $headers = [];
        foreach ($server as $key => $value) {
            if (!is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = str_replace('_', '-', strtolower(substr($key, 5)));
                $headers[$headerName] = $value;
            } elseif ($key === 'CONTENT_TYPE' || $key === 'CONTENT_LENGTH') {
                $headerName = str_replace('_', '-', strtolower($key));
                $headers[$headerName] = $value;
            }
        }

        return $headers;
    }

    /**
     * @param array<string, mixed> $query
     */
    public static function resolveSiteIdFromQuery(array $query): int
    {
        $raw = $query['idSite'] ?? $query['idsite'] ?? null;
        if (is_bool($raw) || $raw === null) {
            return 0;
        }
        $parsed = filter_var($raw, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return is_int($parsed) ? $parsed : 0;
    }

    private function resolveSystemSettings(): SystemSettings
    {
        if ($this->systemSettings === null) {
            $this->systemSettings = new SystemSettings();
        }

        return $this->systemSettings;
    }

    private function resolveVerifier(): WebhookVerifier
    {
        if ($this->verifier !== null) {
            return $this->verifier;
        }

        return $this->resolveSystemSettings()->createWebhookVerifier();
    }

    private function resolveDedupStore(): DeduplicationStore
    {
        if ($this->dedupStore !== null) {
            return $this->dedupStore;
        }

        return new MatomoOptionDeduplicationStore();
    }

    /**
     * @return array<string, mixed>
     */
    private function resolveSiteOptions(int $siteId): array
    {
        if ($this->siteOptionsResolver !== null) {
            return ($this->siteOptionsResolver)($siteId);
        }

        $options = [
            'enableEcommerceAttribution' => true,
            'trackRefunds' => true,
            'projectId' => '',
        ];

        if (class_exists('\Piwik\Settings\Measurable\MeasurableSettings')) {
            try {
                $measurable = new MeasurableSettings($siteId);
                $options['enableEcommerceAttribution'] = $measurable->isEcommerceAttributionEnabled();
                $options['trackRefunds'] = $measurable->isTrackRefundsEnabled();
                $options['projectId'] = $measurable->getProjectId();
            } catch (Throwable) {
                // Keep safe defaults when measurable settings cannot be instantiated.
            }
        }

        try {
            $options['ignoreTestEvents'] = $this->resolveSystemSettings()->getEnvironment() === 'live';
        } catch (Throwable) {
            // Keep safe default when system settings cannot be instantiated.
        }

        return $options;
    }

    /**
     * Dispatch mapped tracking parameters into Matomo 5's native in-process Tracker pipeline
     * when running inside a live Matomo instance without an injected test dispatcher.
     *
     * @param array<string, mixed> $mapped
     */
    private function dispatchToMatomoTracker(array $mapped): void
    {
        if (
            !class_exists('\Piwik\Tracker')
            || !class_exists('\Piwik\Tracker\RequestSet')
            || !class_exists('\Piwik\Tracker\Handler\Factory')
        ) {
            return;
        }

        $requests = [];
        if (isset($mapped['tracking_params']) && is_array($mapped['tracking_params'])) {
            $requests[] = $mapped['tracking_params'];
        }
        if (isset($mapped['order_adjustment_params']) && is_array($mapped['order_adjustment_params'])) {
            $requests[] = $mapped['order_adjustment_params'];
        }
        if ($requests === []) {
            return;
        }

        $requestSet = new \Piwik\Tracker\RequestSet();
        $requestSet->setRequests($requests);
        $handler = \Piwik\Tracker\Handler\Factory::make();
        $tracker = new \Piwik\Tracker();
        $tracker->main($handler, $requestSet);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    private static function buildJsonResponse(int $status, array $payload): array
    {
        return [
            'status' => $status,
            'headers' => [
                'Content-Type' => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control' => 'no-store',
            ],
            'body' => json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ];
    }

    /**
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    private static function buildProblemResponse(ProblemDetails $problem): array
    {
        return [
            'status' => $problem->status,
            'headers' => ProblemDetails::responseHeaders(),
            'body' => $problem->toJson(),
        ];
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
