<?php

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Client;

use InvalidArgumentException;
use RuntimeException;

/**
 * Zero-external-dependency PHP 8.1+ Paymos Merchant API client, webhook verifier,
 * and Matomo e-commerce conversion mapper for the PaymosPayments Matomo 5 plugin.
 *
 * Uses the single canonical endpoint https://api.paymos.io for both Sandbox
 * (pk_test_*) and Production (pk_live_*), canonical HMAC-SHA256 request signing
 * (X-Request-Timestamp + Authorization: HMAC-SHA256 {api_key}:{base64}), and
 * dual-v1 X-Webhook-Signature verification (t={unix},v1={hex}).
 */
final class PaymosClient
{
    public const VERSION = '1.0.0';

    public const DEFAULT_BASE_URL = 'https://api.paymos.io';

    public const DEFAULT_WEBHOOK_TOLERANCE = 300;

    public const MAX_WEBHOOK_TOLERANCE = 86400;

    /**
     * 4 accepted stablecoins (USDT, USDC, USD1, DAI) + 1 gold-backed asset (XAUT).
     *
     * @var list<string>
     */
    public const SUPPORTED_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /**
     * 13 mainnet networks supported for incoming deposits.
     *
     * @var list<string>
     */
    public const SUPPORTED_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'PLASMA',
        'SUI',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const SUPPORTED_WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /**
     * Server-calculated refund modes accepted by POST /v1/refunds.
     *
     * @var list<string>
     */
    public const SUPPORTED_REFUND_MODES = [
        'full',
        'overpayment',
    ];

    /**
     * Terminal invoice webhook events that represent settled payment conversions.
     *
     * @var list<string>
     */
    public const CONVERSION_EVENT_TYPES = [
        'invoice.paid',
        'invoice.paid_over',
    ];

    private string $apiKey;
    private string $apiSecret;
    private string $projectId;
    private string $webhookSecret;
    private string $baseUrl;
    private int $siteId;
    private string $defaultCurrency;
    private int $timeoutSeconds;

    /** @var callable|null */
    private $transport;

    /** @var callable|null */
    private $clock;

    /**
     * @param callable|null $transport Optional HTTP transport for testing:
     *                                 fn(string $method, string $url, array<string, string> $headers, string $body): array{status:int, body:string}
     * @param callable|null $clock     Optional Unix-seconds clock returning int.
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $projectId = '',
        string $webhookSecret = '',
        string $baseUrl = self::DEFAULT_BASE_URL,
        int $siteId = 1,
        string $defaultCurrency = 'USD',
        int $timeoutSeconds = 15,
        ?callable $transport = null,
        ?callable $clock = null
    ) {
        if ($siteId < 1) {
            throw new InvalidArgumentException('Matomo siteId must be a positive integer.');
        }
        if (preg_match('/[\r\n\0]/', $apiKey) === 1) {
            throw new InvalidArgumentException('Paymos apiKey must not contain CR, LF, or NUL bytes.');
        }

        $this->apiKey = trim($apiKey);
        $this->apiSecret = trim($apiSecret);
        $this->projectId = trim($projectId);
        $this->webhookSecret = trim($webhookSecret);
        $this->baseUrl = self::normalizeBaseUrl($baseUrl);
        $this->siteId = $siteId;
        $this->defaultCurrency = self::normalizeCurrency($defaultCurrency !== '' ? $defaultCurrency : 'USD');
        $this->timeoutSeconds = max(5, min(60, $timeoutSeconds));
        $this->transport = $transport;
        $this->clock = $clock;
    }

    /**
     * Build a PaymosClient from a configuration array.
     *
     * @param array<string, mixed> $config
     */
    public static function fromConfig(
        array $config,
        ?callable $transport = null,
        ?callable $clock = null
    ): self {
        return new self(
            (string) ($config['apiKey'] ?? ''),
            (string) ($config['apiSecret'] ?? ''),
            (string) ($config['projectId'] ?? ''),
            (string) ($config['webhookSecret'] ?? ''),
            (string) ($config['baseUrl'] ?? self::DEFAULT_BASE_URL),
            isset($config['siteId']) && is_numeric($config['siteId']) ? (int) $config['siteId'] : 1,
            (string) ($config['defaultCurrency'] ?? 'USD'),
            isset($config['timeout']) && is_numeric($config['timeout']) ? (int) $config['timeout'] : 15,
            $transport,
            $clock
        );
    }

    /**
     * Static metadata summarizing plugin capabilities.
     *
     * @return array<string, mixed>
     */
    public static function pluginMetadata(): array
    {
        return [
            'name' => 'PaymosPayments',
            'version' => self::VERSION,
            'base_url' => self::DEFAULT_BASE_URL,
            'supported_assets' => self::SUPPORTED_ASSETS,
            'supported_networks' => self::SUPPORTED_NETWORKS,
            'supported_withdrawal_networks' => self::SUPPORTED_WITHDRAWAL_NETWORKS,
            'conversion_event_types' => self::CONVERSION_EVENT_TYPES,
        ];
    }

    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function getSiteId(): int
    {
        return $this->siteId;
    }

    public function getDefaultCurrency(): string
    {
        return $this->defaultCurrency;
    }

    public function hasWebhookSecret(): bool
    {
        return $this->webhookSecret !== '';
    }

    /**
     * Normalize a decimal amount string without relying on floating-point rounding.
     *
     * By default requires a strictly positive value; pass $allowZero = true for
     * non-negative line-item unit amounts (e.g. "0.00" free items).
     */
    public static function formatAmount(string|int|float $amount, bool $allowZero = false): string
    {
        $raw = trim((string) $amount);
        if (preg_match('/^\d{1,20}(\.\d{1,18})?$/', $raw) !== 1) {
            throw new InvalidArgumentException("Invalid Paymos decimal amount: {$raw}");
        }

        $normalized = ltrim($raw, '0');
        if ($normalized === '' || str_starts_with($normalized, '.')) {
            $normalized = '0' . $normalized;
        }
        if (str_contains($normalized, '.')) {
            $normalized = rtrim(rtrim($normalized, '0'), '.');
        }
        if (!is_finite((float) $normalized)) {
            throw new InvalidArgumentException("Paymos decimal amount is out of finite range: {$raw}");
        }
        if (!$allowZero && preg_match('/[1-9]/', $normalized) !== 1) {
            throw new InvalidArgumentException('Paymos amount must be strictly positive.');
        }

        return $normalized;
    }

    /**
     * Safe substring helper that works whether ext-mbstring is loaded or not.
     */
    public static function safeSubstr(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxLength, 'UTF-8');
        }
        if ($maxLength <= 65535 && preg_match('/^.{0,' . $maxLength . '}/us', $value, $matches) === 1) {
            return $matches[0];
        }

        return substr($value, 0, $maxLength);
    }

    /**
     * Validate that a URL uses an explicit http or https scheme with a non-empty host.
     */
    public static function isValidHttpUrl(string $url): bool
    {
        $trimmed = trim($url);
        if ($trimmed === '' || preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            return false;
        }
        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            return false;
        }
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));

        return ($scheme === 'https' || $scheme === 'http') && !empty($parsed['host']);
    }

    /**
     * Strictly validate a Paymos API base URL origin to prevent SSRF, cleartext
     * credential exposure, and HMAC signing path/query corruption.
     *
     * Requires https://, a clean root path (empty or "/"), no credentials/query/fragment,
     * and a public non-loopback, non-private, non-reserved host.
     */
    public static function isValidBaseUrl(string $url): bool
    {
        $trimmed = trim($url);
        if (
            $trimmed === ''
            || preg_match('/[\x00-\x1F\x7F\s]/', $trimmed) === 1
            || str_contains($trimmed, '?')
            || str_contains($trimmed, '#')
            || str_contains($trimmed, '@')
        ) {
            return false;
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            return false;
        }

        if (strtolower((string) ($parsed['scheme'] ?? '')) !== 'https') {
            return false;
        }

        if (
            isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            return false;
        }

        $path = (string) ($parsed['path'] ?? '');
        if ($path !== '' && $path !== '/') {
            return false;
        }

        if (isset($parsed['port']) && ($parsed['port'] < 1 || $parsed['port'] > 65535)) {
            return false;
        }

        $rawHost = (string) ($parsed['host'] ?? '');
        if ($rawHost === '') {
            return false;
        }

        // Only permit square brackets when wrapping a valid IPv6 literal.
        if (str_contains($rawHost, '[') || str_contains($rawHost, ']')) {
            if (!str_starts_with($rawHost, '[') || !str_ends_with($rawHost, ']')) {
                return false;
            }
            $inner = substr($rawHost, 1, -1);
            if (
                $inner === ''
                || str_contains($inner, '[')
                || str_contains($inner, ']')
                || filter_var($inner, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false
            ) {
                return false;
            }

            return self::isPublicIpAddress($inner);
        }

        $host = strtolower($rawHost);
        if (
            $host === ''
            || str_starts_with($host, '.')
            || str_ends_with($host, '.')
            || str_contains($host, '..')
            || str_contains($host, ':')
        ) {
            return false;
        }

        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal')
            || str_ends_with($host, '.localdomain')
            || str_ends_with($host, '.home.arpa')
        ) {
            return false;
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return self::isPublicIpAddress($host);
        }

        if (!str_contains($host, '.') || strlen($host) > 253) {
            return false;
        }

        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label) !== 1) {
                return false;
            }
        }

        $tld = $labels[count($labels) - 1];
        if (preg_match('/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/', $tld) !== 1) {
            return false;
        }

        return true;
    }

    /**
     * Build a canonical RFC 3986 query string with sorted keys and sorted repeated values.
     *
     * @param array<string, scalar|list<scalar>|null> $params
     */
    public static function buildCanonicalQuery(array $params): string
    {
        if ($params === []) {
            return '';
        }

        $filtered = [];
        foreach ($params as $key => $value) {
            if ($value === null) {
                continue;
            }
            $strKey = (string) $key;
            if (is_array($value)) {
                $items = [];
                foreach ($value as $item) {
                    if ($item !== null) {
                        $items[] = is_bool($item) ? ($item ? 'true' : 'false') : (string) $item;
                    }
                }
                if ($items !== []) {
                    sort($items, SORT_STRING);
                    $filtered[$strKey] = $items;
                }
            } else {
                $filtered[$strKey] = [is_bool($value) ? ($value ? 'true' : 'false') : (string) $value];
            }
        }

        if ($filtered === []) {
            return '';
        }

        ksort($filtered, SORT_STRING);
        $pairs = [];
        foreach ($filtered as $key => $values) {
            $encodedKey = rawurlencode($key);
            foreach ($values as $val) {
                $pairs[] = $encodedKey . '=' . rawurlencode($val);
            }
        }

        return '?' . implode('&', $pairs);
    }

    /**
     * Construct the canonical Paymos string-to-sign.
     *
     * Format: "{timestamp}\n{METHOD}\n{path}\n{query}\n{body_hash}"
     * Body hash is "" (empty string) when the request body is empty.
     */
    public static function stringToSign(
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        $bodyHash = $body === '' ? '' : hash('sha256', $body);

        return $timestamp . "\n" . strtoupper($method) . "\n" . $path . "\n" . $query . "\n" . $bodyHash;
    }

    /**
     * Compute the base64 HMAC-SHA256 signature for a Paymos Merchant API request.
     */
    public static function signRequest(
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        $stringToSign = self::stringToSign($timestamp, $method, $path, $query, $body);

        return base64_encode(hash_hmac('sha256', $stringToSign, $apiSecret, true));
    }

    /**
     * Build the canonical Paymos Authorization header value:
     *   "HMAC-SHA256 {api_key}:{base64_signature}"
     */
    public static function authorizationHeader(
        string $apiKey,
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        $signature = self::signRequest($apiSecret, $timestamp, $method, $path, $query, $body);

        return "HMAC-SHA256 {$apiKey}:{$signature}";
    }

    /**
     * Create a hosted Paymos checkout invoice via POST /v1/invoices.
     *
     * Note: `network` is only included for crypto-priced invoices whose `currency` is one
     * of the 5 supported Paymos assets; fiat-priced invoices omit `network`.
     *
     * @param array{
     *     amount: string|int|float,
     *     currency?: string,
     *     external_order_id?: string,
     *     externalOrderId?: string,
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
        $projectId = trim((string) ($params['project_id'] ?? $this->projectId));
        if ($this->apiKey === '' || $this->apiSecret === '' || $projectId === '') {
            throw new InvalidArgumentException('PaymosClient requires non-empty apiKey, apiSecret, and projectId.');
        }

        $amount = self::formatAmount($params['amount'] ?? '');
        $currency = self::normalizeCurrency((string) ($params['currency'] ?? $this->defaultCurrency));
        $externalOrderId = trim((string) ($params['external_order_id'] ?? $params['externalOrderId'] ?? ''));
        if ($externalOrderId === '' || self::utf16Length($externalOrderId) > 128) {
            throw new InvalidArgumentException('external_order_id is required (1-128 UTF-16 code units).');
        }

        $payload = [
            'project_id' => $projectId,
            'amount' => $amount,
            'currency' => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (
            in_array($currency, self::SUPPORTED_ASSETS, true)
            && isset($params['network'])
            && is_string($params['network'])
            && trim($params['network']) !== ''
        ) {
            $network = strtoupper(trim($params['network']));
            if (!in_array($network, self::SUPPORTED_NETWORKS, true)) {
                throw new InvalidArgumentException("Unsupported Paymos deposit network: {$network}");
            }
            $payload['network'] = $network;
        }

        if (isset($params['client_id']) && is_string($params['client_id']) && trim($params['client_id']) !== '') {
            $payload['client_id'] = self::safeSubstr(trim($params['client_id']), 200);
        }

        if (isset($params['customer_fee_percent']) && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent'])) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (isset($params['products']) && is_array($params['products']) && $params['products'] !== []) {
            if (count($params['products']) > 50) {
                throw new InvalidArgumentException('Invoice products list cannot exceed 50 items.');
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw new InvalidArgumentException('Each invoice product item must be an array.');
                }
                $title = trim((string) ($item['title'] ?? ''));
                if ($title === '') {
                    throw new InvalidArgumentException('Each invoice product item requires a non-empty title.');
                }
                $quantity = self::parsePositiveInt($item['quantity'] ?? null);
                if ($quantity === null) {
                    throw new InvalidArgumentException('Each invoice product item requires a positive integer quantity >= 1.');
                }
                $unitAmount = self::formatAmount($item['unit_amount'] ?? '', true);
                $cleanItem = [
                    'title' => self::safeSubstr($title, 200),
                    'quantity' => $quantity,
                    'unit_amount' => $unitAmount,
                ];
                if (isset($item['description']) && is_string($item['description']) && trim($item['description']) !== '') {
                    $cleanItem['description'] = self::safeSubstr(trim($item['description']), 2000);
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        $response = $this->request('POST', '/v1/invoices', $payload);
        $invoiceId = (string) ($response['invoice_id'] ?? '');
        $paymentUrl = (string) ($response['payment_url'] ?? '');
        if ($invoiceId === '' || $paymentUrl === '') {
            throw new RuntimeException('Paymos createInvoice returned incomplete response (missing invoice_id or payment_url).');
        }

        $response['invoice_id'] = $invoiceId;
        $response['payment_url'] = $paymentUrl;
        $response['status'] = (string) ($response['status'] ?? 'awaiting_client');
        $response['amount'] = (string) ($response['order']['amount'] ?? $amount);
        $response['currency'] = (string) ($response['order']['currency'] ?? $currency);

        return $response;
    }

    /**
     * Retrieve an invoice snapshot via GET /v1/invoices/{id}.
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $this->assertAuthConfigured();
        $cleanId = self::validateResourceId($invoiceId, 'invoiceId');

        return $this->request('GET', '/v1/invoices/' . rawurlencode($cleanId), null);
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel.
     *
     * Requires a non-empty cancellation reason (1-500 characters).
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $this->assertAuthConfigured();
        $cleanId = self::validateResourceId($invoiceId, 'invoiceId');
        $cleanReason = self::safeSubstr(trim($reason), 500);
        if ($cleanReason === '') {
            throw new InvalidArgumentException('Invoice cancel requires a non-empty reason.');
        }

        return $this->request('POST', '/v1/invoices/' . rawurlencode($cleanId) . '/cancel', [
            'reason' => $cleanReason,
        ]);
    }

    /**
     * Create a server-calculated full or overpayment refund via POST /v1/refunds.
     *
     * Refund amount, currency, network, and destination address are calculated server-side
     * from the first saved invoice deposit and are never sent in the request body.
     *
     * @return array<string, mixed>
     */
    public function createRefund(string $invoiceId, string $mode, string $externalOrderId): array
    {
        $this->assertAuthConfigured();
        $cleanInvoiceId = self::validateResourceId($invoiceId, 'invoiceId');
        $cleanMode = strtolower(trim($mode));
        if (!in_array($cleanMode, self::SUPPORTED_REFUND_MODES, true)) {
            throw new InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }

        $cleanOrderId = trim($externalOrderId);
        if ($cleanOrderId === '' || self::utf16Length($cleanOrderId) > 200) {
            throw new InvalidArgumentException('Refund external_order_id is required (max 200 UTF-16 code units).');
        }

        return $this->request('POST', '/v1/refunds', [
            'invoice_id' => $cleanInvoiceId,
            'mode' => $cleanMode,
            'external_order_id' => $cleanOrderId,
        ]);
    }

    /**
     * Generate a canonical X-Webhook-Signature header value ("t={unix},v1={hex}").
     */
    public function signWebhook(string $rawBody, ?int $timestamp = null, ?string $secret = null): string
    {
        $effectiveSecret = trim($secret ?? $this->webhookSecret);
        if ($effectiveSecret === '') {
            throw new InvalidArgumentException('A non-empty webhookSecret is required to sign a webhook.');
        }

        $ts = $timestamp ?? $this->now();
        $digest = hash_hmac('sha256', "{$ts}.{$rawBody}", $effectiveSecret);

        return "t={$ts},v1={$digest}";
    }

    /**
     * Verify a Paymos X-Webhook-Signature header ("t={unix},v1={hex}") with dual-v1
     * secret rotation support, constant-time comparison, and replay window protection.
     *
     * Fails closed when the secret or header is empty, malformed, or outside the replay window.
     */
    public function verifyWebhook(
        string $rawBody,
        string $signatureHeader,
        int $toleranceSeconds = self::DEFAULT_WEBHOOK_TOLERANCE,
        ?int $now = null,
        ?string $secret = null
    ): bool {
        if ($toleranceSeconds < 0 || $toleranceSeconds > self::MAX_WEBHOOK_TOLERANCE) {
            throw new InvalidArgumentException(
                'Webhook toleranceSeconds must be between 0 and ' . self::MAX_WEBHOOK_TOLERANCE . '.'
            );
        }

        $effectiveSecret = trim($secret ?? $this->webhookSecret);
        $header = trim($signatureHeader);
        if ($effectiveSecret === '' || $header === '') {
            return false;
        }

        $timestamp = null;
        $signatures = [];
        foreach (explode(',', $header) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            $key = trim($kv[0]);
            $value = trim($kv[1]);
            if ($key === 't') {
                $parsedTs = ctype_digit($value)
                    ? filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]])
                    : false;
                if (!is_int($parsedTs) || $timestamp !== null) {
                    return false;
                }
                $timestamp = $parsedTs;
            } elseif ($key === 'v1' && preg_match('/^[a-fA-F0-9]{64}$/', $value) === 1) {
                $signatures[] = strtolower($value);
            }
        }

        if ($timestamp === null || $signatures === []) {
            return false;
        }

        $current = $now ?? $this->now();
        if (abs($current - $timestamp) > $toleranceSeconds) {
            return false;
        }

        $expected = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $effectiveSecret);
        foreach ($signatures as $candidate) {
            if (hash_equals($expected, $candidate)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Verify a webhook signature and return the decoded JSON event object array.
     *
     * @return array<string, mixed>
     */
    public function parseWebhookEvent(
        string $rawBody,
        string $signatureHeader,
        int $toleranceSeconds = self::DEFAULT_WEBHOOK_TOLERANCE,
        ?int $now = null,
        ?string $secret = null
    ): array {
        if (!$this->verifyWebhook($rawBody, $signatureHeader, $toleranceSeconds, $now, $secret)) {
            throw new RuntimeException('Invalid Paymos webhook signature.');
        }

        $decoded = json_decode($rawBody, true);
        if (!is_array($decoded) || $decoded === [] || array_is_list($decoded)) {
            throw new RuntimeException('Invalid Paymos webhook JSON object payload.');
        }

        return $decoded;
    }

    /**
     * Map a verified Paymos webhook event (`invoice.paid` or `invoice.paid_over`)
     * into Matomo Tracking HTTP API e-commerce order parameters (`idgoal=0`).
     *
     * Returns null for non-conversion events (such as `invoice.confirming`,
     * `invoice.expired`, `invoice.cancelled`, note-only `invoice.paid_late`,
     * `withdrawal.*`, or `payment_channel.*`) and for Sandbox test events when
     * `$options['ignoreTestEvents'] === true`.
     *
     * @param array<string, mixed> $event
     * @param array{
     *     ignoreTestEvents?: bool,
     *     url?: string,
     *     products?: list<array<string, mixed>>
     * } $options
     * @return array<string, string|int>|null
     */
    public function mapWebhookToMatomoOrder(array $event, ?int $siteId = null, array $options = []): ?array
    {
        $eventType = isset($event['event_type']) && is_scalar($event['event_type'])
            ? trim((string) $event['event_type'])
            : '';
        if (!in_array($eventType, self::CONVERSION_EVENT_TYPES, true)) {
            return null;
        }

        $data = $event['data'] ?? null;
        if (!is_array($data)) {
            throw new InvalidArgumentException('Paymos conversion webhook requires a data object.');
        }

        if (isset($data['status']) && is_string($data['status'])) {
            $status = strtolower(trim($data['status']));
            if ($status !== 'paid' && $status !== 'paid_over') {
                return null;
            }
        }

        if (($options['ignoreTestEvents'] ?? false) === true && ($data['is_test'] ?? false) === true) {
            return null;
        }

        $resolvedSiteId = $siteId ?? $this->siteId;
        if ($resolvedSiteId < 1) {
            throw new InvalidArgumentException('Matomo siteId must be a positive integer.');
        }

        $order = isset($data['order']) && is_array($data['order']) ? $data['order'] : [];
        $payment = isset($data['payment']) && is_array($data['payment']) ? $data['payment'] : [];

        $invoiceId = is_string($data['invoice_id'] ?? null) ? trim($data['invoice_id']) : '';
        $externalOrderId = is_string($order['external_id'] ?? null)
            ? trim($order['external_id'])
            : (is_string($data['external_order_id'] ?? null) ? trim($data['external_order_id']) : '');

        $ecId = $externalOrderId !== '' ? $externalOrderId : $invoiceId;
        if ($ecId === '') {
            throw new InvalidArgumentException('Paymos conversion webhook requires order.external_id or invoice_id.');
        }

        $revenue = self::resolveConversionRevenue($eventType, $order, $payment);
        if ($revenue === null) {
            throw new InvalidArgumentException('Paymos conversion webhook requires a positive decimal order or payment amount.');
        }

        $paymentCurrency = is_string($payment['currency'] ?? null) ? strtoupper(trim($payment['currency'])) : '';
        $paymentNetwork = is_string($payment['network'] ?? null) ? strtoupper(trim($payment['network'])) : '';

        $productsSource = isset($options['products']) && is_array($options['products'])
            ? $options['products']
            : (isset($order['products']) && is_array($order['products']) ? $order['products'] : []);

        $ecItems = self::buildMatomoEcommerceItems(
            $productsSource,
            $invoiceId !== '' ? $invoiceId : $ecId,
            $revenue,
            $paymentCurrency,
            $paymentNetwork
        );

        $params = [
            'idsite' => $resolvedSiteId,
            'rec' => 1,
            'apiv' => 1,
            'idgoal' => 0,
            'ec_id' => self::safeSubstr($ecId, 255),
            'revenue' => $revenue,
            'ec_st' => $revenue,
            'ec_items' => json_encode($ecItems, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'action_name' => $eventType === 'invoice.paid_over'
                ? 'Paymos Payment Confirmed (Overpaid)'
                : 'Paymos Payment Confirmed',
        ];

        if (isset($order['client_id']) && is_string($order['client_id']) && trim($order['client_id']) !== '') {
            $params['uid'] = self::safeSubstr(trim($order['client_id']), 200);
        }

        $timestamp = null;
        if (isset($data['completed_at']) && is_int($data['completed_at']) && $data['completed_at'] > 0) {
            $timestamp = $data['completed_at'];
        } elseif (isset($event['occurred_at']) && is_int($event['occurred_at']) && $event['occurred_at'] > 0) {
            $timestamp = $event['occurred_at'];
        }
        if ($timestamp !== null) {
            $params['cdt'] = gmdate('Y-m-d H:i:s', $timestamp);
        }

        $candidateUrl = isset($options['url']) && is_string($options['url'])
            ? trim($options['url'])
            : (isset($data['payment_url']) && is_string($data['payment_url']) ? trim($data['payment_url']) : '');
        if ($candidateUrl !== '' && self::isValidHttpUrl($candidateUrl)) {
            $params['url'] = $candidateUrl;
        }

        return $params;
    }

    /**
     * Encode Matomo Tracking API parameters as an RFC 3986 query string (without leading "?").
     *
     * @param array<string, string|int> $orderParams
     */
    public static function buildMatomoTrackingQuery(array $orderParams): string
    {
        return http_build_query($orderParams, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Resolve the decimal revenue string for a settled Paymos invoice event.
     *
     * @param array<string, mixed> $order
     * @param array<string, mixed> $payment
     */
    private static function resolveConversionRevenue(string $eventType, array $order, array $payment): ?string
    {
        $orderAmount = self::tryPositiveDecimal($order['amount'] ?? null);
        $paymentPaid = self::tryPositiveDecimal($payment['paid'] ?? null);
        $paymentExpected = self::tryPositiveDecimal($payment['expected'] ?? null);

        $orderCurrency = is_string($order['currency'] ?? null) ? strtoupper(trim($order['currency'])) : '';
        $paymentCurrency = is_string($payment['currency'] ?? null) ? strtoupper(trim($payment['currency'])) : '';

        if ($eventType === 'invoice.paid_over' && $paymentPaid !== null) {
            if ($orderAmount === null || ($orderCurrency !== '' && $orderCurrency === $paymentCurrency)) {
                return $paymentPaid;
            }
        }

        return $orderAmount ?? $paymentPaid ?? $paymentExpected;
    }

    private static function tryPositiveDecimal(mixed $value): ?string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return null;
        }

        $raw = trim((string) $value);
        if (preg_match('/^\d{1,20}(\.\d{1,18})?$/', $raw) !== 1 || preg_match('/[1-9]/', $raw) !== 1) {
            return null;
        }

        $trimmedLeading = ltrim($raw, '0');
        if ($trimmedLeading === '' || str_starts_with($trimmedLeading, '.')) {
            $trimmedLeading = '0' . $trimmedLeading;
        }

        if (!is_finite((float) $trimmedLeading)) {
            return null;
        }

        return $trimmedLeading;
    }

    /**
     * Build Matomo `ec_items` tuples: `[sku, name, category, price, quantity]`.
     *
     * @param list<array<string, mixed>> $products
     * @return list<array{0:string, 1:string, 2:string|list<string>, 3:float, 4:int}>
     */
    private static function buildMatomoEcommerceItems(
        array $products,
        string $fallbackSku,
        string $revenue,
        string $paymentCurrency,
        string $paymentNetwork
    ): array {
        $category = [];
        if ($paymentCurrency !== '') {
            $category[] = $paymentCurrency;
        }
        if ($paymentNetwork !== '') {
            $category[] = $paymentNetwork;
        }
        $resolvedCategory = $category !== [] ? $category : 'Paymos Crypto Payment';

        $items = [];
        foreach ($products as $index => $product) {
            if (!is_array($product)) {
                continue;
            }
            $title = trim((string) ($product['title'] ?? ''));
            if ($title === '') {
                continue;
            }
            if (array_key_exists('quantity', $product)) {
                $quantity = self::parsePositiveInt($product['quantity']);
                if ($quantity === null) {
                    throw new InvalidArgumentException('Each product item quantity must be a positive integer >= 1.');
                }
            } else {
                $quantity = 1;
            }
            $unitAmountRaw = self::tryNonNegativeDecimal($product['unit_amount'] ?? null) ?? '0';
            $price = (float) $unitAmountRaw;
            if (!is_finite($price)) {
                throw new InvalidArgumentException('Product unit_amount must be a finite decimal number.');
            }
            $sku = self::safeSubstr($fallbackSku . '-' . ($index + 1), 128);
            $items[] = [
                $sku,
                self::safeSubstr($title, 200),
                $resolvedCategory,
                $price,
                $quantity,
            ];
        }

        if ($items !== []) {
            return $items;
        }

        $revenueFloat = (float) $revenue;
        if (!is_finite($revenueFloat)) {
            throw new InvalidArgumentException('Conversion revenue must be a finite decimal number.');
        }

        $label = $paymentCurrency !== '' && $paymentNetwork !== ''
            ? "Paymos {$paymentCurrency} ({$paymentNetwork})"
            : 'Paymos Invoice ' . $fallbackSku;

        return [[
            self::safeSubstr($fallbackSku, 128),
            self::safeSubstr($label, 200),
            $resolvedCategory,
            $revenueFloat,
            1,
        ]];
    }

    private static function tryNonNegativeDecimal(mixed $value): ?string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return null;
        }
        $raw = trim((string) $value);
        if (preg_match('/^\d{1,20}(\.\d{1,18})?$/', $raw) !== 1) {
            return null;
        }
        if (!is_finite((float) $raw)) {
            return null;
        }

        return $raw;
    }

    private static function parsePositiveInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value >= 1 ? $value : null;
        }
        if (is_string($value)) {
            $trimmed = trim($value);
            if ($trimmed !== '' && ctype_digit($trimmed)) {
                $parsed = filter_var($trimmed, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

                return is_int($parsed) ? $parsed : null;
            }
        }

        return null;
    }

    private static function isPublicIpAddress(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 4) {
            return self::isPublicIpv4Bytes($packed);
        }

        if (strlen($packed) === 16) {
            return self::isPublicIpv6Bytes($packed);
        }

        return false;
    }

    private static function isPublicIpv4Bytes(string $packed): bool
    {
        $a = ord($packed[0]);
        $b = ord($packed[1]);
        $c = ord($packed[2]);

        // Reject 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, and 224.0.0.0/3 (multicast/reserved).
        if ($a === 0 || $a === 10 || $a === 127 || $a >= 224) {
            return false;
        }
        // Reject 100.64.0.0/10 (CGNAT).
        if ($a === 100 && $b >= 64 && $b <= 127) {
            return false;
        }
        // Reject 169.254.0.0/16 (link-local).
        if ($a === 169 && $b === 254) {
            return false;
        }
        // Reject 172.16.0.0/12 (RFC 1918 private).
        if ($a === 172 && $b >= 16 && $b <= 31) {
            return false;
        }
        // Reject 192.0.0.0/24 (IETF protocol assignments), 192.0.2.0/24 (TEST-NET-1), 192.168.0.0/16.
        if ($a === 192 && (($b === 0 && ($c === 0 || $c === 2)) || $b === 168)) {
            return false;
        }
        // Reject 198.18.0.0/15 (benchmarking) and 198.51.100.0/24 (TEST-NET-2).
        if ($a === 198 && ($b === 18 || $b === 19 || ($b === 51 && $c === 100))) {
            return false;
        }
        // Reject 203.0.113.0/24 (TEST-NET-3).
        if ($a === 203 && $b === 0 && $c === 113) {
            return false;
        }

        return true;
    }

    private static function isPublicIpv6Bytes(string $packed): bool
    {
        $b0 = ord($packed[0]);
        $b1 = ord($packed[1]);
        $b2 = ord($packed[2]);
        $b3 = ord($packed[3]);
        $b4 = ord($packed[4]);
        $b5 = ord($packed[5]);

        // Allow ONLY global unicast 2000::/3 (rejects ::/96, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, fc00::/7, fe80::/10, ff00::/8).
        if (($b0 & 0xe0) !== 0x20) {
            return false;
        }
        // Reject 2001::/32 (Teredo).
        if ($b0 === 0x20 && $b1 === 0x01 && $b2 === 0x00 && $b3 === 0x00) {
            return false;
        }
        // Reject 2001:2::/48 (benchmarking).
        if ($b0 === 0x20 && $b1 === 0x01 && $b2 === 0x00 && $b3 === 0x02 && $b4 === 0x00 && $b5 === 0x00) {
            return false;
        }
        // Reject 2001:db8::/32 (documentation).
        if ($b0 === 0x20 && $b1 === 0x01 && $b2 === 0x0d && $b3 === 0xb8) {
            return false;
        }
        // Reject 2002::/16 (6to4).
        if ($b0 === 0x20 && $b1 === 0x02) {
            return false;
        }

        return true;
    }

    private function assertAuthConfigured(): void
    {
        if ($this->apiKey === '' || $this->apiSecret === '') {
            throw new InvalidArgumentException('PaymosClient requires non-empty apiKey and apiSecret.');
        }
    }

    private function now(): int
    {
        if ($this->clock !== null) {
            return (int) ($this->clock)();
        }

        return time();
    }

    private static function normalizeBaseUrl(string $baseUrl): string
    {
        $trimmed = trim($baseUrl);
        if ($trimmed === '') {
            return self::DEFAULT_BASE_URL;
        }
        if (!self::isValidBaseUrl($trimmed)) {
            throw new InvalidArgumentException("Invalid Paymos baseUrl: {$baseUrl}");
        }

        return rtrim($trimmed, '/');
    }

    private static function normalizeCurrency(string $currency): string
    {
        $clean = strtoupper(trim($currency));
        if (preg_match('/^[A-Z0-9]{2,10}$/', $clean) !== 1) {
            throw new InvalidArgumentException("Invalid Paymos currency code: {$currency}");
        }

        return $clean;
    }

    private static function validateResourceId(string $id, string $name): string
    {
        $clean = trim($id);
        if (preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $clean) !== 1) {
            throw new InvalidArgumentException("Invalid Paymos {$name} format.");
        }

        return $clean;
    }

    private static function utf16Length(string $value): int
    {
        $characters = preg_match_all('/./us', $value);
        $surrogatePairs = preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $value);
        if ($characters === false || $surrogatePairs === false) {
            return strlen($value);
        }

        return $characters + $surrogatePairs;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null, string $query = ''): array
    {
        $body = $payload !== null ? json_encode($payload, JSON_THROW_ON_ERROR) : '';
        $timestamp = (string) $this->now();
        $headers = [
            'Accept' => 'application/json',
            'Authorization' => self::authorizationHeader(
                $this->apiKey,
                $this->apiSecret,
                $timestamp,
                $method,
                $path,
                $query,
                $body
            ),
            'User-Agent' => 'paymos-matomo/' . self::VERSION,
            'X-Request-Timestamp' => $timestamp,
        ];
        if ($body !== '') {
            $headers['Content-Type'] = 'application/json';
        }

        $url = $this->baseUrl . $path . $query;
        if ($this->transport !== null) {
            /** @var array{status:int, body:string} $res */
            $res = ($this->transport)($method, $url, $headers, $body);
            $status = (int) ($res['status'] ?? 0);
            $rawBody = (string) ($res['body'] ?? '');
        } elseif (function_exists('curl_init')) {
            [$status, $rawBody] = $this->curlRequest($method, $url, $headers, $body);
        } else {
            [$status, $rawBody] = $this->streamRequest($method, $url, $headers, $body);
        }

        $decoded = $rawBody !== '' ? json_decode($rawBody, true) : null;
        if ($status < 200 || $status >= 300) {
            $detail = is_array($decoded)
                ? (string) ($decoded['detail'] ?? $decoded['message'] ?? $decoded['title'] ?? 'API request failed')
                : 'API request failed';
            throw new RuntimeException("Paymos API HTTP {$status}: {$detail}", $status);
        }

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            throw new RuntimeException('Paymos API returned unexpected non-object JSON.');
        }

        return $decoded;
    }

    /**
     * Primary HTTPS transport backed by ext-curl when available.
     *
     * @param array<string, string> $headers
     * @return array{0:int, 1:string}
     */
    private function curlRequest(string $method, string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException("Failed to initialize cURL for {$method} {$url}.");
        }

        $headerLines = [];
        foreach ($headers as $key => $value) {
            $headerLines[] = "{$key}: {$value}";
        }

        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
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

        curl_setopt_array($ch, $options);
        $raw = curl_exec($ch);
        if (!is_string($raw)) {
            $error = curl_error($ch) ?: 'connection failed';
            curl_close($ch);
            throw new RuntimeException("Paymos HTTP request failed for {$method} {$url}: {$error}");
        }

        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        return [$status, $raw];
    }

    /**
     * Zero-extension fallback HTTPS transport backed by PHP's native stream wrapper.
     *
     * @param array<string, string> $headers
     * @return array{0:int, 1:string}
     */
    private function streamRequest(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = [];
        foreach ($headers as $key => $value) {
            $headerLines[] = "{$key}: {$value}";
        }

        $httpOptions = [
            'method' => $method,
            'header' => implode("\r\n", $headerLines),
            'ignore_errors' => true,
            'follow_location' => 0,
            'timeout' => $this->timeoutSeconds,
        ];
        if ($body !== '') {
            $httpOptions['content'] = $body;
        }

        $context = stream_context_create([
            'http' => $httpOptions,
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $http_response_header = [];
        $raw = @file_get_contents($url, false, $context);
        if ($raw === false) {
            $lastError = error_get_last();
            $message = is_array($lastError) ? (string) ($lastError['message'] ?? 'connection failed') : 'connection failed';
            throw new RuntimeException("Paymos HTTP request failed for {$method} {$url}: {$message}");
        }

        $responseHeaders = function_exists('http_get_last_response_headers')
            ? (http_get_last_response_headers() ?? [])
            : $http_response_header;

        $status = 0;
        foreach ($responseHeaders as $line) {
            if (preg_match('/^HTTP\/\S+\s+(\d{3})\b/', (string) $line, $matches) === 1) {
                $status = (int) $matches[1];
            }
        }

        return [$status, $raw];
    }
}
