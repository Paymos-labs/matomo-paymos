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

/**
 * Hardened pure PHP 8.1+ Paymos Merchant API client.
 *
 * Security invariants:
 * - Strictly locked to the single canonical API origin https://api.paymos.io (no host override).
 * - HTTPS-only cURL transport with TLS >= 1.2 peer/host verification, redirects disabled, and a 2 MiB response cap.
 * - Canonical HMAC-SHA256 signing via Signer (empty body hashes to "").
 * - Rejects widget keys (wgt_*) and non-canonical API key prefixes before making outbound requests.
 * - RFC 9457 ProblemDetails error formatting with automatic secret redaction.
 */
final class ApiClient
{
    private string $apiKey;
    private string $apiSecret;
    private string $defaultProjectId;
    private string $baseUrl;
    private int $timeoutSeconds;

    /** @var callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null */
    private $transport;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null $transport
     * @param callable(): int|null $clock
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $defaultProjectId = '',
        int $timeoutSeconds = Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
        ?callable $transport = null,
        ?callable $clock = null,
        string $baseUrl = Constants::API_BASE_URL
    ) {
        if (preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must not contain whitespace, colons, or control characters.',
                null,
                'api_key'
            );
        }
        $cleanKey = trim($apiKey);
        if ($cleanKey !== '') {
            if (Constants::isWidgetKey($cleanKey)) {
                throw PaymosException::fromCode(
                    400,
                    'widget_key_not_allowed',
                    'Invalid API Key',
                    'Widget keys (wgt_*) cannot be used with the Paymos Merchant API.',
                    null,
                    'api_key'
                );
            }
            if (!Constants::isValidApiKeyFormat($cleanKey)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_api_key',
                    'Invalid API Key',
                    'Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.',
                    null,
                    'api_key'
                );
            }
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $apiSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_secret',
                'Invalid API Secret',
                'Paymos API secret must not contain control characters.',
                null,
                'api_secret'
            );
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $defaultProjectId) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'Paymos project_id must not contain control characters.',
                null,
                'project_id'
            );
        }

        $this->baseUrl = self::validateBaseUrl($baseUrl);
        $this->apiKey = $cleanKey;
        $this->apiSecret = trim($apiSecret);
        $this->defaultProjectId = trim($defaultProjectId);
        $this->timeoutSeconds = max(
            Constants::MIN_HTTP_TIMEOUT_SECONDS,
            min(Constants::MAX_HTTP_TIMEOUT_SECONDS, $timeoutSeconds)
        );
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * Strictly enforce the single canonical HTTPS API host https://api.paymos.io.
     */
    public static function validateBaseUrl(string $url): string
    {
        if (preg_match('/[\x00-\x1F\x7F\s\\\\]/', $url) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_base_url',
                'Invalid API Base URL',
                'Paymos API base URL must not contain whitespace or control characters.'
            );
        }

        $trimmed = rtrim(trim($url), '/');
        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            throw PaymosException::fromCode(
                400,
                'invalid_base_url',
                'Invalid API Base URL',
                'Paymos API base URL is malformed.'
            );
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        $path = (string) ($parsed['path'] ?? '');

        if (
            $scheme !== 'https'
            || $host !== 'api.paymos.io'
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
            || $path !== ''
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_base_url',
                'Invalid API Base URL',
                'Paymos API requests are strictly restricted to https://api.paymos.io.'
            );
        }

        return Constants::API_BASE_URL;
    }

    /**
     * Always returns the single canonical Paymos API origin.
     */
    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function hasCredentials(): bool
    {
        return $this->apiKey !== '' && $this->apiSecret !== '';
    }

    /**
     * Query canonical unauthenticated Paymos server time via GET /v1/time.
     *
     * @return array<string, mixed>
     */
    public function getTime(): array
    {
        return $this->send('GET', '/v1/time', null, [], false);
    }

    /**
     * Fetch a single invoice snapshot via GET /v1/invoices/{id} (requires payment key pk_*).
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $response = $this->send('GET', '/v1/invoices/' . rawurlencode($cleanId), null, [], true);
        if (isset($response['payment_url']) && is_string($response['payment_url']) && $response['payment_url'] !== '') {
            if (!Constants::isAllowedCheckoutUrl($response['payment_url'])) {
                throw PaymosException::fromCode(
                    502,
                    'untrusted_checkout_url',
                    'Bad Gateway',
                    'Paymos API returned an untrusted payment_url host.'
                );
            }
        }

        return $response;
    }

    /**
     * List invoices via GET /v1/invoices with canonical RFC 3986 sorted query parameters (requires payment key pk_*).
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listInvoices(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->send('GET', '/v1/invoices', null, $filters, true);
    }

    /**
     * Fetch unified merchant ledger balances via GET /v1/balances (requires payout key rk_live_* or rk_test_*).
     *
     * Note: GET /v1/balances returns a top-level JSON array of asset balance objects.
     *
     * @return list<array<string, mixed>>
     */
    public function getBalances(): array
    {
        $this->requirePayoutKey();
        $response = $this->send('GET', '/v1/balances', null, [], true, true);
        if (!array_is_list($response)) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos GET /v1/balances returned a non-array payload.',
                '/v1/balances'
            );
        }

        /** @var list<array<string, mixed>> $validated */
        $validated = [];
        foreach ($response as $entry) {
            if (!is_array($entry) || array_is_list($entry)) {
                throw PaymosException::fromCode(
                    502,
                    'invalid_upstream_payload',
                    'Bad Gateway',
                    'Paymos GET /v1/balances contained a malformed balance entry.',
                    '/v1/balances'
                );
            }
            $validated[] = $entry;
        }

        return $validated;
    }

    /**
     * On-demand connectivity and HMAC-SHA256 credential diagnostic.
     *
     * Verifies BOTH unauthenticated GET /v1/time (server reachability & clock skew) AND
     * a role-matched authenticated HMAC-SHA256 probe:
     * - Payment key (pk_live_* / pk_test_*): GET /v1/invoices?limit=1
     * - Payout key (rk_live_* / rk_test_*): GET /v1/balances
     *
     * Never reflects raw API keys, API secrets, or HMAC signatures in the returned array.
     *
     * @return array<string, mixed>
     */
    public function testConnection(): array
    {
        $localTime = ($this->clock)();
        $timeResponse = $this->getTime();
        $serverTime = self::extractUnixTime($timeResponse);
        if ($serverTime === null) {
            throw PaymosException::fromCode(
                502,
                'invalid_time_response',
                'Bad Gateway',
                'Paymos GET /v1/time response did not contain a valid Unix timestamp.',
                '/v1/time'
            );
        }

        if (!$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos API key and API secret must be configured to verify authenticated connectivity.'
            );
        }

        $classification = Constants::classifyApiKey($this->apiKey);
        if ($classification === null) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.'
            );
        }

        $result = [
            'ok' => true,
            'api_base_url' => $this->baseUrl,
            'key_role' => $classification['role'],
            'environment' => $classification['environment'],
            'server_unix_time' => $serverTime,
            'local_unix_time' => $localTime,
            'clock_skew_seconds' => abs($localTime - $serverTime),
        ];

        if ($classification['role'] === 'payment') {
            $this->listInvoices(['limit' => 1]);
            $result['authenticated_probe'] = 'GET /v1/invoices?limit=1';
            $result['probe_ok'] = true;
        } else {
            $balances = $this->getBalances();
            $result['authenticated_probe'] = 'GET /v1/balances';
            $result['probe_ok'] = true;
            $result['balance_asset_count'] = count($balances);
        }

        return $result;
    }

    /**
     * Create a Paymos invoice via POST /v1/invoices.
     *
     * @param array{
     *     amount: string|int|float,
     *     currency: string,
     *     external_order_id: string,
     *     project_id?: string,
     *     network?: string|null,
     *     client_id?: string|null,
     *     customer_fee_percent?: int|string|null,
     *     products?: list<array<string, mixed>>|null
     * } $params
     * @return array<string, mixed>
     */
    public function createInvoice(array $params): array
    {
        $this->requirePaymentKey();
        $projectId = trim((string) ($params['project_id'] ?? $this->defaultProjectId));
        if ($projectId === '' || preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $projectId) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'A valid Paymos project_id is required to create an invoice.',
                null,
                'project_id'
            );
        }

        $amount = EcommerceMapper::parsePositiveDecimal($params['amount'] ?? null);
        $currency = strtoupper(trim((string) ($params['currency'] ?? '')));
        if (!Constants::isSupportedPricingCurrency($currency)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Currency',
                'Invoice currency must be one of the 45 supported ISO 4217 fiat currencies or 5 supported Paymos crypto assets.',
                null,
                'currency'
            );
        }

        $maxDecimals = Constants::FIAT_CURRENCY_MINOR_UNITS[$currency]
            ?? Constants::ASSET_INVOICE_DECIMALS[$currency]
            ?? 2;
        if (str_contains($amount, '.')) {
            $frac = substr($amount, strpos($amount, '.') + 1);
            if ($maxDecimals === 0 || strlen($frac) > $maxDecimals) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount_precision',
                    'Invalid Amount Precision',
                    'Invoice amount exceeds the maximum decimal places permitted for ' . $currency . '.',
                    null,
                    'amount'
                );
            }
        }

        $externalOrderId = trim((string) ($params['external_order_id'] ?? ''));
        if (
            $externalOrderId === ''
            || preg_match('/[\x00-\x1F\x7F]/', $externalOrderId) === 1
            || Constants::utf16Length($externalOrderId) > 128
            || str_starts_with($externalOrderId, 'wgt_')
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_external_order_id',
                'Invalid External Order ID',
                'external_order_id is required (1-128 UTF-16 code units, no control characters, and cannot start with "wgt_").',
                null,
                'external_order_id'
            );
        }

        $payload = [
            'project_id' => $projectId,
            'amount' => $amount,
            'currency' => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (isset($params['network']) && is_string($params['network']) && trim($params['network']) !== '') {
            if (!Constants::isSupportedAsset($currency)) {
                throw PaymosException::fromCode(
                    400,
                    'network_not_allowed_for_fiat',
                    'Invalid Network Parameter',
                    'network may only be specified for crypto-priced invoices.',
                    null,
                    'network'
                );
            }
            $network = strtoupper(trim($params['network']));
            if (!Constants::isSupportedDepositNetwork($network)) {
                throw PaymosException::fromCode(
                    400,
                    'unsupported_network',
                    'Unsupported Deposit Network',
                    'network must be one of the 13 supported Paymos deposit networks.',
                    null,
                    'network'
                );
            }
            $payload['network'] = $network;
        }

        if (isset($params['client_id']) && is_string($params['client_id']) && trim($params['client_id']) !== '') {
            $payload['client_id'] = Constants::safeSubstr(trim($params['client_id']), 200);
        }

        if (isset($params['customer_fee_percent']) && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent'])) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (isset($params['products']) && is_array($params['products']) && $params['products'] !== []) {
            if (count($params['products']) > 50) {
                throw PaymosException::fromCode(
                    400,
                    'too_many_products',
                    'Too Many Products',
                    'Invoice products list cannot exceed 50 items.',
                    null,
                    'products'
                );
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_item',
                        'Invalid Product Item',
                        'Each product item must be an object.',
                        null,
                        'products'
                    );
                }
                $title = trim((string) ($item['title'] ?? ''));
                if ($title === '') {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_title',
                        'Invalid Product Title',
                        'Each product item requires a non-empty title.',
                        null,
                        'products'
                    );
                }
                $quantity = filter_var(
                    $item['quantity'] ?? null,
                    FILTER_VALIDATE_INT,
                    ['options' => ['min_range' => 1]]
                );
                if (!is_int($quantity) || is_bool($item['quantity'] ?? null)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_quantity',
                        'Invalid Product Quantity',
                        'Each product item requires a positive integer quantity.',
                        null,
                        'products'
                    );
                }
                $unitAmountRaw = trim((string) ($item['unit_amount'] ?? ''));
                if (preg_match('/^\d{1,20}(?:\.\d{1,18})?$/', $unitAmountRaw) !== 1 || !is_finite((float) $unitAmountRaw)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_amount',
                        'Invalid Product Unit Amount',
                        'Each product item requires a non-negative decimal string unit_amount.',
                        null,
                        'products'
                    );
                }

                $cleanItem = [
                    'title' => Constants::safeSubstr($title, 200),
                    'quantity' => $quantity,
                    'unit_amount' => $unitAmountRaw,
                ];
                if (isset($item['description']) && is_string($item['description']) && trim($item['description']) !== '') {
                    $cleanItem['description'] = Constants::safeSubstr(trim($item['description']), 2000);
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        $response = $this->send('POST', '/v1/invoices', $payload, [], true);
        if (isset($response['payment_url']) && is_string($response['payment_url'])) {
            if (!Constants::isAllowedCheckoutUrl($response['payment_url'])) {
                throw PaymosException::fromCode(
                    502,
                    'untrusted_checkout_url',
                    'Bad Gateway',
                    'Paymos API returned an untrusted payment_url host.'
                );
            }
        }

        return $response;
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel (requires payment key pk_*).
     *
     * When $reason is omitted or null, sends a body-less POST whose canonical body hash is "".
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, ?string $reason = null): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');

        $payload = null;
        if ($reason !== null) {
            if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $reason) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_cancel_reason',
                    'Invalid Cancellation Reason',
                    'Invoice cancellation reason must not contain control characters.',
                    null,
                    'reason'
                );
            }
            $cleanReason = Constants::safeSubstr(trim($reason), 500);
            if ($cleanReason === '') {
                throw PaymosException::fromCode(
                    400,
                    'invalid_cancel_reason',
                    'Invalid Cancellation Reason',
                    'Invoice cancellation reason cannot be blank when provided.',
                    null,
                    'reason'
                );
            }
            $payload = ['reason' => $cleanReason];
        }

        return $this->send(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/cancel',
            $payload,
            [],
            true
        );
    }

    /**
     * Construct the hardened cURL option map used for all outbound requests to https://api.paymos.io.
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
            $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_REDIR_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, scalar|list<scalar>|null> $queryParams
     * @return array<int|string, mixed>
     */
    private function send(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated,
        bool $allowListResponse = false
    ): array {
        $upperMethod = strtoupper($method);
        $query = Signer::buildCanonicalQuery($queryParams);
        $body = $payload !== null
            ? json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)
            : '';

        $headers = [
            'Accept' => 'application/json',
            'User-Agent' => Constants::userAgent(),
        ];

        if ($body !== '') {
            $headers['Content-Type'] = 'application/json; charset=utf-8';
        } elseif (in_array($upperMethod, ['POST', 'PUT', 'PATCH'], true)) {
            $headers['Content-Length'] = '0';
        }

        if ($authenticated) {
            if (!$this->hasCredentials()) {
                throw PaymosException::fromCode(
                    401,
                    'missing_api_credentials',
                    'Unauthorized',
                    'Paymos API key and API secret must be configured.'
                );
            }
            $timestamp = (string) ($this->clock)();
            $signedHeaders = Signer::buildSignedHeaders(
                $this->apiKey,
                $this->apiSecret,
                $timestamp,
                $upperMethod,
                $path,
                $query,
                $body
            );
            $headers['Authorization'] = $signedHeaders['Authorization'];
            $headers['X-Request-Timestamp'] = $signedHeaders['X-Request-Timestamp'];
        }

        $url = $this->baseUrl . $path . $query;
        $curlOptions = $this->buildCurlOptions($upperMethod, $url, $headers, $body);

        if ($this->transport !== null) {
            /** @var array{status:int, body:string} $result */
            $result = ($this->transport)($upperMethod, $url, $headers, $body, $curlOptions);
            $status = (int) ($result['status'] ?? 0);
            $rawBody = (string) ($result['body'] ?? '');
            if (strlen($rawBody) > Constants::MAX_API_RESPONSE_BYTES) {
                throw PaymosException::fromCode(
                    502,
                    'response_too_large',
                    'Bad Gateway',
                    'Paymos API response exceeded the 2 MiB safety limit.',
                    $path
                );
            }
        } else {
            [$status, $rawBody] = $this->executeCurl($curlOptions, $path);
        }

        if ($status < 200 || $status >= 300) {
            throw new PaymosException(ProblemDetails::fromApiResponse($status, $rawBody, $path));
        }

        if (trim($rawBody) === '') {
            throw PaymosException::fromCode(
                502,
                'empty_upstream_response',
                'Bad Gateway',
                'Paymos API returned an empty response body.',
                $path
            );
        }

        try {
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_json',
                'Bad Gateway',
                'Paymos API returned malformed JSON or exceeded nesting limits.',
                $path
            );
        }

        if (!is_array($decoded)) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos API returned an unexpected non-JSON-container payload.',
                $path
            );
        }

        if (!$allowListResponse && $decoded !== [] && array_is_list($decoded)) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos API returned an unexpected non-object JSON payload.',
                $path
            );
        }

        return $decoded;
    }

    /**
     * Execute an HTTPS cURL request enforcing the 2 MiB response size cap via CURLOPT_WRITEFUNCTION.
     *
     * @param array<int, mixed> $options
     * @return array{0:int, 1:string}
     */
    private function executeCurl(array $options, string $instancePath): array
    {
        if (!function_exists('curl_init')) {
            throw PaymosException::fromCode(
                503,
                'curl_extension_missing',
                'Service Unavailable',
                'PHP ext-curl is required to communicate with https://api.paymos.io.',
                $instancePath
            );
        }

        $ch = curl_init();
        if ($ch === false) {
            throw PaymosException::fromCode(
                502,
                'curl_init_failed',
                'Bad Gateway',
                'Failed to initialize HTTPS cURL handle.',
                $instancePath
            );
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $chunkLen = strlen($chunk);
            if ($bytesReceived + $chunkLen > Constants::MAX_API_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $chunkLen;

            return $chunkLen;
        };

        if (!curl_setopt_array($ch, $options)) {
            curl_close($ch);
            throw PaymosException::fromCode(
                502,
                'curl_setopt_failed',
                'Bad Gateway',
                'Failed to configure hardened HTTPS cURL options.',
                $instancePath
            );
        }
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlErrno = curl_errno($ch);
        curl_close($ch);

        if ($overflowed) {
            throw PaymosException::fromCode(
                502,
                'response_too_large',
                'Bad Gateway',
                'Paymos API response exceeded the 2 MiB safety limit.',
                $instancePath
            );
        }

        if ($ok === false || $curlErrno !== 0) {
            throw PaymosException::fromCode(
                502,
                'upstream_transport_error',
                'Bad Gateway',
                'HTTPS transport failure while contacting https://api.paymos.io.',
                $instancePath
            );
        }

        return [$status, $buffer];
    }

    private function requirePaymentKey(): void
    {
        if (!$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos payment API key and API secret must be configured.'
            );
        }
        if (!Constants::isPaymentApiKey($this->apiKey)) {
            throw PaymosException::fromCode(
                403,
                'invalid_api_key_scope',
                'Forbidden',
                'Invoice endpoints require a Paymos payment API key (pk_live_* or pk_test_*).'
            );
        }
    }

    private function requirePayoutKey(): void
    {
        if (!$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos payout API key and API secret must be configured.'
            );
        }
        if (!Constants::isPayoutApiKey($this->apiKey)) {
            throw PaymosException::fromCode(
                403,
                'invalid_api_key_scope',
                'Forbidden',
                'Balance endpoints require a Paymos payout API key (rk_live_* or rk_test_*).'
            );
        }
    }

    /**
     * @param array<int|string, mixed> $response
     */
    private static function extractUnixTime(array $response): ?int
    {
        foreach (['unix_time', 'server_time', 'timestamp', 'time'] as $field) {
            $val = $response[$field] ?? null;
            if (is_int($val) && $val > 0) {
                return $val;
            }
            if (is_string($val) && ctype_digit(trim($val))) {
                $parsed = filter_var(trim($val), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (is_int($parsed)) {
                    return $parsed;
                }
            }
        }

        return null;
    }

    private static function validateResourceId(string $id, string $field): string
    {
        $clean = trim($id);
        if (preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $clean) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_resource_id',
                'Invalid Identifier',
                'Resource identifier must be 4-128 alphanumeric, underscore, or hyphen characters.',
                null,
                $field
            );
        }

        return $clean;
    }
}
