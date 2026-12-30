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

namespace Piwik\Plugins\PaymosPayments\Lib;

use Piwik\Plugins\PaymosPayments\MeasurableSettings;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use Throwable;

/**
 * Non-controller Paymos webhook processor isolating HTTP stream reading, fail-closed
 * signature verification, Super-User-wrapped site/settings resolution, claim-before-dispatch
 * deduplication with rollback on failure, and silent in-process Matomo Tracker dispatch.
 *
 * Keeping all helpers outside Controller prevents Matomo's ControllerResolver from
 * exposing internal methods as HTTP-routable endpoints.
 */
final class WebhookProcessor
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
     * Process an incoming webhook request and return HTTP status, headers, and JSON body.
     *
     * Execution order guarantees:
     * 1. Reject non-POST (405), invalid siteId (400), and >2 MiB body (413).
     * 2. Verify X-Webhook-Signature strictly BEFORE parsing JSON, querying Matomo sites,
     *    checking enabledSiteIds, or touching the deduplication store.
     * 3. Enforce enabledSiteIds policy unconditionally.
     * 4. Verify Matomo site existence (404 site_not_found) and read MeasurableSettings inside
     *    Access::doAsSuperUser(), failing closed (500) on unexpected settings read failure.
     * 5. Enforce fail-closed project_id isolation whenever site projectId is configured.
     * 6. Claim deduplication key BEFORE dispatch (closing concurrent duplicate TOCTOU races),
     *    and release it on any dispatch failure so Paymos retries succeed cleanly.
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

            return [
                'status' => $problem->status,
                'headers' => ProblemDetails::responseHeaders(['Allow' => 'POST']),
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
            // Fail closed identically as 401 invalid_webhook_signature if stored settings are malformed.
            try {
                $verifier = $this->resolveVerifier();
            } catch (PaymosException) {
                return self::buildProblemResponse(ProblemDetails::invalidSignature());
            }

            $event = $verifier->verifyAndParseFromHeaders($rawBody, $headers, $now);

            $eventId = (string) $event['event_id'];
            $eventType = (string) $event['event_type'];
            $dedupKey = EcommerceMapper::deduplicationKey($eventId);

            // Always evaluate enabledSiteIds policy explicitly AFTER cryptographic signature verification
            // so unauthenticated callers cannot enumerate enabled Matomo site IDs.
            $systemSettings = $this->resolveSystemSettings();
            if (!$systemSettings->isSiteEnabled($siteId)) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        403,
                        'site_not_enabled',
                        'Forbidden',
                        'Paymos webhook ingestion is not enabled for the requested Matomo site.'
                    )
                );
            }

            // Resolve site existence & MeasurableSettings inside Access::doAsSuperUser()
            // BEFORE claiming deduplication so nonexistent sites return 404 cleanly.
            $siteOptions = $this->resolveSiteOptions($siteId, $systemSettings);
            if (isset($siteOptions['enabledSiteIds']) && is_array($siteOptions['enabledSiteIds']) && $siteOptions['enabledSiteIds'] !== []) {
                if (!in_array($siteId, $siteOptions['enabledSiteIds'], true)) {
                    return self::buildProblemResponse(
                        ProblemDetails::fromCode(
                            403,
                            'site_not_enabled',
                            'Forbidden',
                            'Paymos webhook ingestion is not enabled for the requested Matomo site.'
                        )
                    );
                }
            }

            // Fail-closed project_id isolation: when site projectId is configured, event MUST
            // carry an identical non-empty data.project_id.
            $expectedProjectId = isset($siteOptions['projectId']) && is_string($siteOptions['projectId'])
                ? trim($siteOptions['projectId'])
                : '';
            $eventProjectId = isset($event['data']['project_id']) && is_string($event['data']['project_id'])
                ? trim($event['data']['project_id'])
                : '';
            if ($expectedProjectId !== '' && ($eventProjectId === '' || !hash_equals($expectedProjectId, $eventProjectId))) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        403,
                        'project_mismatch',
                        'Forbidden',
                        'Webhook project_id does not match the configured Matomo site project.'
                    )
                );
            }

            // Fail-closed strict boolean is_test and active environment parity check
            // (validates both environment setting and configured API key prefix).
            $eventData = is_array($event['data'] ?? null) ? $event['data'] : [];
            $rawIsTest = array_key_exists('is_test', $eventData) ? $eventData['is_test'] : null;
            if (!is_bool($rawIsTest)) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        400,
                        'invalid_payload',
                        'Bad Request',
                        'Webhook data.is_test must be an explicit boolean.'
                    )
                );
            }

            $activeEnvironment = $systemSettings->resolveActiveEnvironment();
            if ($activeEnvironment === null) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        403,
                        'environment_mismatch',
                        'Forbidden',
                        'Configured Paymos environment conflicts with the configured API key prefix.'
                    )
                );
            }

            if ($rawIsTest !== ($activeEnvironment === 'sandbox')) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        403,
                        'environment_mismatch',
                        'Forbidden',
                        'Webhook event environment does not match the active Paymos environment.'
                    )
                );
            }

            $store = $this->resolveDedupStore();
            // Two-phase commit-aware deduplication:
            // - committed   => HTTP 200 duplicate (idempotent no-op)
            // - in_progress => HTTP 409 retryable conflict (never silently drop concurrent deliveries)
            // - acquired    => dispatch tracking, then commit (7d TTL) or owner-fenced release on failure
            $acquisition = $store->acquire($dedupKey, DeduplicationStore::DEFAULT_LEASE_SECONDS, $now);
            if ($acquisition['status'] === DeduplicationStore::STATUS_COMMITTED) {
                return self::buildJsonResponse(200, [
                    'status' => 'duplicate',
                    'event_id' => $eventId,
                    'event_type' => $eventType,
                    'tracked' => false,
                ]);
            }
            if ($acquisition['status'] === DeduplicationStore::STATUS_IN_PROGRESS) {
                return self::buildProblemResponse(
                    ProblemDetails::fromCode(
                        409,
                        'webhook_in_progress',
                        'Conflict',
                        'Webhook event is currently being processed by another worker; please retry.'
                    )
                );
            }

            $ownerToken = (string) $acquisition['token'];
            $dispatched = false;
            try {
                $mapperOptions = $siteOptions;
                $mapperOptions['expectedEnvironment'] = $activeEnvironment;
                $mapperOptions['ignoreTestEvents'] = ($activeEnvironment === 'live');
                if (!isset($mapperOptions['now'])) {
                    $mapperOptions['now'] = $now ?? time();
                }

                $mapper = $this->mapper ?? new EcommerceMapper();
                $mapped = $mapper->mapEvent($event, $siteId, $mapperOptions);

                if ($mapped !== null) {
                    if ($this->trackerDispatcher !== null) {
                        ($this->trackerDispatcher)($mapped['tracking_params'], $mapped);
                    } else {
                        $this->dispatchToMatomoTracker($mapped);
                    }
                }

                $dispatched = true;
                $store->commit($dedupKey, $ownerToken, DeduplicationStore::DEFAULT_COMMIT_TTL_SECONDS, $now);
            } catch (Throwable $e) {
                if (!$dispatched) {
                    $store->release($dedupKey, $ownerToken);
                }
                throw $e;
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

    /**
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public static function buildPayloadTooLargeResponse(): array
    {
        return self::buildProblemResponse(
            ProblemDetails::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Webhook payload exceeds maximum permitted size.'
            )
        );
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
     * Resolve Matomo site existence and per-site MeasurableSettings strictly inside
     * `\Piwik\Access::doAsSuperUser()` (after cryptographic signature verification),
     * returning 404 site_not_found for nonexistent sites and failing closed (500)
     * if MeasurableSettings cannot be read.
     *
     * @return array<string, mixed>
     */
    private function resolveSiteOptions(int $siteId, SystemSettings $systemSettings): array
    {
        if ($this->siteOptionsResolver !== null) {
            $resolved = ($this->siteOptionsResolver)($siteId);
            if (!array_key_exists('ignoreTestEvents', $resolved)) {
                $resolved['ignoreTestEvents'] = $systemSettings->getEnvironment() === 'live';
            }
            if (!array_key_exists('trackOverpaidAsPaid', $resolved)) {
                $resolved['trackOverpaidAsPaid'] = $systemSettings->isTrackOverpaidAsPaidEnabled();
            }

            return $resolved;
        }

        $loader = static function () use ($siteId): array {
            if (class_exists('\Piwik\Site') && method_exists('\Piwik\Site', 'getSite')) {
                try {
                    $site = \Piwik\Site::getSite($siteId);
                } catch (Throwable) {
                    $site = null;
                }
                if (!is_array($site) || $site === []) {
                    throw PaymosException::fromCode(
                        404,
                        'site_not_found',
                        'Not Found',
                        'The requested Matomo site does not exist.'
                    );
                }
            }

            if (class_exists('\Piwik\Settings\Measurable\MeasurableSettings')) {
                try {
                    $measurable = new MeasurableSettings($siteId);
                } catch (Throwable) {
                    throw PaymosException::fromCode(
                        500,
                        'site_settings_unavailable',
                        'Internal Server Error',
                        'Unable to load Paymos measurable settings for the requested Matomo site.'
                    );
                }

                return [
                    'enableEcommerceAttribution' => $measurable->isEcommerceAttributionEnabled(),
                    'trackRefunds' => $measurable->isTrackRefundsEnabled(),
                    'projectId' => $measurable->getProjectId(),
                ];
            }

            return [
                'enableEcommerceAttribution' => true,
                'trackRefunds' => true,
                'projectId' => '',
            ];
        };

        /** @var array<string, mixed> $options */
        if (class_exists('\Piwik\Access') && method_exists('\Piwik\Access', 'doAsSuperUser')) {
            $options = \Piwik\Access::doAsSuperUser($loader);
        } else {
            $options = $loader();
        }

        $options['ignoreTestEvents'] = $systemSettings->getEnvironment() === 'live';
        $options['trackOverpaidAsPaid'] = $systemSettings->isTrackOverpaidAsPaidEnabled();

        return $options;
    }

    /**
     * Dispatch mapped tracking parameters into Matomo 5's native in-process Tracker pipeline
     * using a silent non-HTTP-emitting Tracker\Handler subclass so no 1x1 GIF or CORS headers
     * corrupt the webhook JSON response, and tracking failures always throw (triggering dedup release).
     *
     * @param array<string, mixed> $mapped
     */
    private function dispatchToMatomoTracker(array $mapped): void
    {
        if (
            !class_exists('\Piwik\Tracker')
            || !class_exists('\Piwik\Tracker\RequestSet')
            || !class_exists('\Piwik\Tracker\Handler')
        ) {
            return;
        }

        $params = $mapped['tracking_params'] ?? null;
        if (!is_array($params) || $params === []) {
            return;
        }

        $requests = [$params];
        $hadDebug = array_key_exists('PIWIK_TRACKER_DEBUG', $GLOBALS);
        $previousDebug = $GLOBALS['PIWIK_TRACKER_DEBUG'] ?? null;
        $obLevel = ob_get_level();
        ob_start();

        try {
            if (method_exists('\Piwik\Tracker', 'loadTrackerEnvironment')) {
                \Piwik\Tracker::loadTrackerEnvironment();
            }
            $GLOBALS['PIWIK_TRACKER_DEBUG'] = false;

            $requestSet = new \Piwik\Tracker\RequestSet();
            $requestSet->setRequests($requests);

            $silentHandler = new class () extends \Piwik\Tracker\Handler {
                public ?Throwable $capturedException = null;

                public function init(\Piwik\Tracker $tracker, \Piwik\Tracker\RequestSet $requestSet)
                {
                    // Silent handler: do not emit CORS or tracking HTTP headers.
                }

                public function onAllRequestsTracked(\Piwik\Tracker $tracker, \Piwik\Tracker\RequestSet $requestSet)
                {
                    // Silent handler: never trigger synchronous ScheduledTasksRunner inside webhook POSTs.
                }

                public function onException(\Piwik\Tracker $tracker, \Piwik\Tracker\RequestSet $requestSet, \Exception $e)
                {
                    $this->capturedException = $e;
                    throw $e;
                }

                public function finish(\Piwik\Tracker $tracker, \Piwik\Tracker\RequestSet $requestSet)
                {
                    // Silent handler: do not emit 1x1 GIF output.
                    return '';
                }
            };

            $tracker = new \Piwik\Tracker();
            $tracker->track($silentHandler, $requestSet);

            if ($silentHandler->capturedException !== null) {
                throw PaymosException::fromCode(
                    500,
                    'tracker_dispatch_failed',
                    'Internal Server Error',
                    'Matomo tracker failed to record Paymos webhook conversion.'
                );
            }

            if (method_exists($tracker, 'getCountOfLoggedRequests') && $tracker->getCountOfLoggedRequests() < count($requests)) {
                throw PaymosException::fromCode(
                    500,
                    'tracker_dispatch_failed',
                    'Internal Server Error',
                    'Matomo tracker did not record the Paymos webhook conversion.'
                );
            }
            if (method_exists($tracker, 'hasLoggedRequests') && !$tracker->hasLoggedRequests()) {
                throw PaymosException::fromCode(
                    500,
                    'tracker_dispatch_failed',
                    'Internal Server Error',
                    'Matomo tracker did not record the Paymos webhook conversion.'
                );
            }
        } finally {
            while (ob_get_level() > $obLevel) {
                ob_end_clean();
            }
            if ($hadDebug) {
                $GLOBALS['PIWIK_TRACKER_DEBUG'] = $previousDebug;
            } else {
                unset($GLOBALS['PIWIK_TRACKER_DEBUG']);
            }
            if (class_exists('\Piwik\SettingsServer') && method_exists('\Piwik\SettingsServer', 'setIsNotTrackerApiRequest')) {
                \Piwik\SettingsServer::setIsNotTrackerApiRequest();
            }
        }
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
}
