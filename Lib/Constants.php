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
 * Canonical Paymos protocol constants, assets, networks, fiat currencies,
 * and webhook event types.
 */
final class Constants
{
    public const PLUGIN_NAME = 'PaymosPayments';
    public const PLUGIN_VERSION = '5.0.0';

    /**
     * Single canonical API origin shared by Live (pk_live_*, rk_live_*)
     * and Sandbox (pk_test_*, rk_test_*) credentials.
     */
    public const API_BASE_URL = 'https://api.paymos.io';

    public const USER_AGENT_PREFIX = 'paymos-matomo/';

    public const PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';

    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
    public const MIN_WEBHOOK_TOLERANCE_SECONDS = 1;
    public const MAX_WEBHOOK_TOLERANCE_SECONDS = 3600;

    /**
     * Maximum age (seconds) for emitting Matomo Tracking API `cdt` on unauthenticated
     * tracking requests without tripping Matomo's
     * `tracking_requests_require_authentication_when_custom_timestamp_newer_than` gate.
     */
    public const MAX_UNAUTHENTICATED_CDT_AGE_SECONDS = 3600;

    /** Maximum accepted incoming webhook body size (2 MiB). */
    public const MAX_WEBHOOK_BODY_BYTES = 2097152;

    /** Maximum accepted API response size (2 MiB). */
    public const MAX_API_RESPONSE_BYTES = 2097152;

    /** Maximum JSON nesting depth to prevent stack/CPU exhaustion. */
    public const MAX_JSON_DEPTH = 32;

    /** Maximum v1 signatures parsed per X-Webhook-Signature header. */
    public const MAX_WEBHOOK_SIGNATURES_PER_HEADER = 10;

    public const DEFAULT_HTTP_TIMEOUT_SECONDS = 15;
    public const MIN_HTTP_TIMEOUT_SECONDS = 5;
    public const MAX_HTTP_TIMEOUT_SECONDS = 60;

    /**
     * Canonical hosted checkout hosts permitted for payment_url values.
     *
     * @var list<string>
     */
    public const ALLOWED_CHECKOUT_HOSTS = [
        'checkout.paymos.io',
        'pay.paymos.io',
    ];

    /**
     * Supported operating environments (both use https://api.paymos.io).
     *
     * @var list<string>
     */
    public const ENVIRONMENTS = [
        'sandbox',
        'live',
    ];

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOIN_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; tracked separately from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported crypto settlement assets: 4 stablecoins + 1 gold-backed asset (XAUT).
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
     * Invoice decimal precision per supported crypto asset.
     *
     * @var array<string, int>
     */
    public const ASSET_INVOICE_DECIMALS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI' => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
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
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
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
     * Deposit-only mainnet networks (cannot be used for withdrawals).
     *
     * @var list<string>
     */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * Exact 45 ISO 4217 fiat currencies supported by Paymos, mapped to their minor-unit precision.
     *
     * @var array<string, int>
     */
    public const FIAT_CURRENCY_MINOR_UNITS = [
        // Zero-decimal currencies (4)
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        'CLP' => 0,
        // Three-decimal currencies (2)
        'BHD' => 3,
        'KWD' => 3,
        // Two-decimal currencies (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * All 18 canonical Paymos webhook event types:
     * 9 invoice events, 6 withdrawal events, and 3 payment-channel events.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENT_TYPES = [
        // Invoice events (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Withdrawal events (6; invoice refunds emit withdrawal.* with data.type = "refund")
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
        // Payment channel events (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.reorged',
        'payment_channel.deposit.confirmed',
    ];

    /**
     * Terminal invoice webhook events representing settled conversions.
     *
     * @var list<string>
     */
    public const SETTLED_INVOICE_EVENT_TYPES = [
        'invoice.paid',
        'invoice.paid_over',
    ];

    /**
     * Server-calculated refund modes accepted by POST /v1/refunds.
     *
     * @var list<string>
     */
    public const REFUND_MODES = [
        'full',
        'overpayment',
    ];

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::PLUGIN_VERSION;
    }

    public static function isStablecoin(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::STABLECOIN_ASSETS, true);
    }

    public static function isGoldBackedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::GOLD_BACKED_ASSETS, true);
    }

    public static function isSupportedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::SUPPORTED_ASSETS, true);
    }

    public static function isSupportedDepositNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::DEPOSIT_NETWORKS, true);
    }

    public static function isSupportedWithdrawalNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isSupportedFiatCurrency(string $currency): bool
    {
        return array_key_exists(strtoupper(trim($currency)), self::FIAT_CURRENCY_MINOR_UNITS);
    }

    public static function isSupportedPricingCurrency(string $currency): bool
    {
        return self::isSupportedFiatCurrency($currency) || self::isSupportedAsset($currency);
    }

    public static function isCanonicalWebhookEventType(string $eventType): bool
    {
        return in_array(trim($eventType), self::WEBHOOK_EVENT_TYPES, true);
    }

    public static function isWidgetKey(string $apiKey): bool
    {
        return str_starts_with(trim($apiKey), 'wgt_');
    }

    public static function isValidApiKeyFormat(string $apiKey): bool
    {
        return self::classifyApiKey($apiKey) !== null;
    }

    public static function isPaymentApiKey(string $apiKey): bool
    {
        $info = self::classifyApiKey($apiKey);

        return $info !== null && $info['role'] === 'payment';
    }

    public static function isPayoutApiKey(string $apiKey): bool
    {
        $info = self::classifyApiKey($apiKey);

        return $info !== null && $info['role'] === 'payout';
    }

    /**
     * Classify a Paymos Merchant API key by prefix.
     *
     * Accepts only canonical payment keys (`pk_live_*`, `pk_test_*`) and payout keys
     * (`rk_live_*`, `rk_test_*`). Rejects widget keys (`wgt_*`), control characters,
     * whitespace, colons, and unknown prefixes.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox'}|null
     */
    public static function classifyApiKey(string $apiKey): ?array
    {
        if (preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            return null;
        }
        if (preg_match('/^(pk|rk)_(live|test)_[A-Za-z0-9._-]{1,128}$/', $apiKey, $matches) !== 1) {
            return null;
        }

        return [
            'role' => $matches[1] === 'pk' ? 'payment' : 'payout',
            'environment' => $matches[2] === 'live' ? 'live' : 'sandbox',
        ];
    }

    public static function isAllowedCheckoutUrl(string $url): bool
    {
        $trimmed = trim($url);
        if ($trimmed === '' || strlen($trimmed) > 2048 || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $trimmed) === 1) {
            return false;
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            return false;
        }

        if (strtolower((string) ($parsed['scheme'] ?? '')) !== 'https') {
            return false;
        }

        if (isset($parsed['user']) || isset($parsed['pass']) || isset($parsed['port'])) {
            return false;
        }

        $host = strtolower((string) ($parsed['host'] ?? ''));
        if (!in_array($host, self::ALLOWED_CHECKOUT_HOSTS, true)) {
            return false;
        }

        $path = (string) ($parsed['path'] ?? '');
        if (
            preg_match('#(?:^|/)\.\.?(?:/|$)#', $path) === 1
            || preg_match('/%(?:2e|2f|5c|00|0a|0d)/i', $path) === 1
        ) {
            return false;
        }

        $decoded = $trimmed;
        for ($i = 0; $i < 3; $i++) {
            $lower = strtolower($decoded);
            foreach (['sk_live_', 'sk_test_', 'whsec_', 'rk_live_', 'rk_test_'] as $pat) {
                if (str_contains($lower, $pat)) {
                    return false;
                }
            }
            $next = rawurldecode($decoded);
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }

        return true;
    }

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

    public static function utf16Length(string $value): int
    {
        $characters = preg_match_all('/./us', $value);
        $surrogatePairs = preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $value);
        if ($characters === false || $surrogatePairs === false) {
            return strlen($value);
        }

        return $characters + $surrogatePairs;
    }
}
