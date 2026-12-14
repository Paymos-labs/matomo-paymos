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
 * - HTTPS-only cURL transport with TLS peer/host verification, redirects disabled, and a 4 MiB response cap.
 * - Canonical HMAC-SHA256 signing via Signer (empty body hashes to "").
 * - RFC 9457 ProblemDetails error formatting with automatic secret redaction.
 */
final class ApiClient
{
    private string $apiKey;
    private string $apiSecret;
    private string $defaultProjectId;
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
        ?callable $clock = null
    ) {
        if (preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must not contain whitespace, colons, or control characters.'
            );
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $apiSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_secret',
                'Invalid API Secret',
                'Paymos API secret must not contain control characters.'
            );
        }

        $this->apiKey = trim($apiKey);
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
     * Always returns the single canonical Paymos API origin.
     */
    public function getBaseUrl(): string
    {
        return Constants::API_BASE_URL;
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
     * Fetch a single invoice snapshot via GET /v1/invoices/{id}.
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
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
     * List invoices via GET /v1/invoices with canonical RFC 3986 sorted query parameters.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listInvoices(array $filters = []): array
    {
        return $this->send('GET', '/v1/invoices', null, $filters, true);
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
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel.
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $cleanReason = Constants::safeSubstr(trim($reason), 500);
        if ($cleanReason === '') {
            throw PaymosException::fromCode(
                400,
                'invalid_cancel_reason',
                'Invalid Cancellation Reason',
                'Invoice cancellation requires a non-empty reason.',
                null,
                'reason'
            );
        }

        return $this->send(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/cancel',
            ['reason' => $cleanReason],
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

        if (defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
            if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
            }
        }

        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, scalar|list<scalar>|null> $queryParams
     * @return array<string, mixed>
     */
    private function send(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated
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

        $url = Constants::API_BASE_URL . $path . $query;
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
                    'Paymos API response exceeded the 4 MiB safety limit.',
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

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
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
     * Execute an HTTPS cURL request enforcing the 4 MiB response size cap via CURLOPT_WRITEFUNCTION.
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

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlErrno = curl_errno($ch);
        curl_close($ch);

        if ($overflowed) {
            throw PaymosException::fromCode(
                502,
                'response_too_large',
                'Bad Gateway',
                'Paymos API response exceeded the 4 MiB safety limit.',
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
