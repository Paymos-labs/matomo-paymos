<?php

/**
 * PaymosPayments for Matomo 5 — ApiClient & ProblemDetails Security Tests
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Tests;

use PHPUnit\Framework\TestCase;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\ProblemDetails;
use Piwik\Plugins\PaymosPayments\Lib\SecretRedactor;
use Piwik\Plugins\PaymosPayments\Lib\Signer;

final class ApiClientAndProblemDetailsTest extends TestCase
{
    public function testApiClientHostLockAndHardenedCurlOptions(): void
    {
        foreach ([
            'http://api.paymos.io',
            'https://evil.example.com',
            'https://api.paymos.io:8443',
            'https://user:pass@api.paymos.io',
            'https://api.paymos.io/v1',
            'https://api.paymos.io?foo=bar',
            "https://api.paymos.io\r\n",
        ] as $badUrl) {
            try {
                new ApiClient('', '', '', 15, null, null, $badUrl);
                self::fail("Expected PaymosException for disallowed API host: {$badUrl}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_base_url', $e->problem->code);
            }
        }

        // Widget keys (wgt_*) must be rejected at construction
        try {
            new ApiClient('wgt_public_abc', 'sk_test_secret');
            self::fail('Expected PaymosException when constructing ApiClient with wgt_* key.');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('widget_key_not_allowed', $e->problem->code);
        }

        $capturedUrl = '';
        $capturedOptions = [];
        $capturedHeaders = [];

        $client = new ApiClient(
            '',
            '',
            '',
            20,
            static function (string $method, string $url, array $headers, string $body, array $curlOptions) use (&$capturedUrl, &$capturedOptions, &$capturedHeaders): array {
                $capturedUrl = $url;
                $capturedOptions = $curlOptions;
                $capturedHeaders = $headers;

                return [
                    'status' => 200,
                    'body' => '{"unix_time":1700000000}',
                ];
            }
        );

        self::assertSame('https://api.paymos.io', $client->getBaseUrl());

        // Canonical unauthenticated GET /v1/time works without credentials
        $time = $client->getTime();
        self::assertSame(1700000000, $time['unix_time']);
        self::assertSame('https://api.paymos.io/v1/time', $capturedUrl);
        self::assertArrayNotHasKey('Authorization', $capturedHeaders);

        // Hardened cURL security invariants
        self::assertFalse($capturedOptions[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(0, $capturedOptions[CURLOPT_MAXREDIRS]);
        self::assertTrue($capturedOptions[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $capturedOptions[CURLOPT_SSL_VERIFYHOST]);
        self::assertFalse($capturedOptions[CURLOPT_RETURNTRANSFER]);
        self::assertSame(20, $capturedOptions[CURLOPT_TIMEOUT]);
        self::assertSame(10, $capturedOptions[CURLOPT_CONNECTTIMEOUT]);
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            self::assertSame('https', $capturedOptions[CURLOPT_PROTOCOLS_STR]);
            self::assertArrayNotHasKey(CURLOPT_PROTOCOLS, $capturedOptions);
        } elseif (defined('CURLPROTO_HTTPS')) {
            self::assertSame(CURLPROTO_HTTPS, $capturedOptions[CURLOPT_PROTOCOLS]);
        }
    }

    public function testTestConnectionVerifiesBothTimeAndAuthenticatedRoleMatchedProbe(): void
    {
        // 1. Payment key (pk_test_*) probes GET /v1/time AND authenticated GET /v1/invoices?limit=1
        $paymentCalls = [];
        $paymentClient = new ApiClient(
            'pk_test_conn_key',
            'sk_test_conn_secret',
            '',
            15,
            static function (string $method, string $url, array $headers) use (&$paymentCalls): array {
                $paymentCalls[] = ['method' => $method, 'url' => $url, 'headers' => $headers];
                if ($url === 'https://api.paymos.io/v1/time') {
                    return ['status' => 200, 'body' => '{"unix_time":1700000002}'];
                }

                return ['status' => 200, 'body' => '{"items":[],"next_cursor":null}'];
            },
            static fn(): int => 1700000000
        );

        $paymentReport = $paymentClient->testConnection();
        self::assertTrue($paymentReport['ok']);
        self::assertTrue($paymentReport['probe_ok']);
        self::assertSame('payment', $paymentReport['key_role']);
        self::assertSame('sandbox', $paymentReport['environment']);
        self::assertSame(2, $paymentReport['clock_skew_seconds']);
        self::assertSame('GET /v1/invoices?limit=1', $paymentReport['authenticated_probe']);
        self::assertCount(2, $paymentCalls);
        self::assertArrayNotHasKey('Authorization', $paymentCalls[0]['headers']);
        self::assertArrayHasKey('Authorization', $paymentCalls[1]['headers']);
        self::assertArrayHasKey('X-Request-Timestamp', $paymentCalls[1]['headers']);
        $paymentReportJson = json_encode($paymentReport, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('pk_test_conn_key', $paymentReportJson);
        self::assertStringNotContainsString('sk_test_conn_secret', $paymentReportJson);

        // 2. Payout key (rk_live_*) probes GET /v1/time AND authenticated GET /v1/balances (JSON array)
        $payoutCalls = [];
        $payoutClient = new ApiClient(
            'rk_live_conn_key',
            'sk_live_conn_secret',
            '',
            15,
            static function (string $method, string $url, array $headers) use (&$payoutCalls): array {
                $payoutCalls[] = ['method' => $method, 'url' => $url, 'headers' => $headers];
                if ($url === 'https://api.paymos.io/v1/time') {
                    return ['status' => 200, 'body' => '{"unix_time":1700000000}'];
                }

                return [
                    'status' => 200,
                    'body' => '[{"currency":"USDT","available":"125.50"},{"currency":"USDC","available":"40.00"}]',
                ];
            },
            static fn(): int => 1700000000
        );

        $payoutReport = $payoutClient->testConnection();
        self::assertTrue($payoutReport['ok']);
        self::assertSame('payout', $payoutReport['key_role']);
        self::assertSame('live', $payoutReport['environment']);
        self::assertSame('GET /v1/balances', $payoutReport['authenticated_probe']);
        self::assertSame(2, $payoutReport['balance_asset_count']);
        self::assertCount(2, $payoutCalls);
        self::assertSame('https://api.paymos.io/v1/balances', $payoutCalls[1]['url']);

        // Direct getBalances() returns raw JSON array entries with zero fabricated fields
        $balances = $payoutClient->getBalances();
        self::assertCount(2, $balances);
        self::assertSame('USDT', $balances[0]['currency']);
        self::assertSame('125.50', $balances[0]['available']);
        self::assertArrayNotHasKey('on_hold', $balances[0]);
        self::assertArrayNotHasKey('pending', $balances[0]);

        // Cross-role enforcement: pk_* cannot call getBalances(), rk_* cannot call listInvoices()
        try {
            $paymentClient->getBalances();
            self::fail('Expected 403 when calling getBalances() with pk_* payment key.');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('invalid_api_key_scope', $e->problem->code);
        }

        try {
            $payoutClient->listInvoices();
            self::fail('Expected 403 when calling listInvoices() with rk_* payout key.');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('invalid_api_key_scope', $e->problem->code);
        }
    }

    public function testGetListCreateAndJsonReasonCancelInvoiceEndpoints(): void
    {
        $calls = [];
        $client = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_default',
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$calls): array {
                $calls[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];

                if ($method === 'GET' && str_starts_with($url, 'https://api.paymos.io/v1/invoices?')) {
                    return ['status' => 200, 'body' => '{"items":[],"next_cursor":null}'];
                }
                if ($method === 'GET') {
                    return ['status' => 200, 'body' => '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"paid"}'];
                }
                if (str_ends_with($url, '/cancel')) {
                    return ['status' => 200, 'body' => '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"cancelled"}'];
                }

                return [
                    'status' => 201,
                    'body' => '{"invoice_id":"inv_new_1","payment_url":"https://checkout.paymos.io/invoice/inv_new_1","status":"awaiting_client"}',
                ];
            },
            static fn(): int => 1700000000
        );

        $inv = $client->getInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX');
        self::assertSame('paid', $inv['status']);

        $list = $client->listInvoices(['status' => ['paid_over', 'paid'], 'limit' => 50, 'project_id' => 'prj/a']);
        self::assertSame([], $list['items']);
        self::assertSame(
            'https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
            $calls[1]['url']
        );
        self::assertSame(
            'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
            $calls[1]['headers']['Authorization']
        );
        self::assertSame('1700000000', $calls[1]['headers']['X-Request-Timestamp']);

        $created = $client->createInvoice([
            'amount' => '25.50',
            'currency' => 'USDT',
            'network' => 'TRC20',
            'external_order_id' => 'order-abc',
        ]);
        self::assertSame('inv_new_1', $created['invoice_id']);

        // D8-05: cancelInvoice() always sends JSON {"reason": ...} with Content-Type: application/json and SHA-256 HMAC
        $cancelled = $client->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX');
        self::assertSame('cancelled', $cancelled['status']);
        $expectedDefaultBody = '{"reason":"Cancelled by merchant"}';
        self::assertSame($expectedDefaultBody, $calls[3]['body']);
        self::assertSame('application/json; charset=utf-8', $calls[3]['headers']['Content-Type']);
        self::assertArrayNotHasKey('Content-Length', $calls[3]['headers']);
        $expectedCancelHeaders = Signer::buildSignedHeaders(
            'pk_test_key',
            'sk_test_secret',
            '1700000000',
            'POST',
            '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
            '',
            $expectedDefaultBody
        );
        self::assertSame($expectedCancelHeaders['Authorization'], $calls[3]['headers']['Authorization']);

        // Explicit custom reason is sent verbatim in JSON
        $client->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX', 'Duplicate checkout');
        self::assertSame('{"reason":"Duplicate checkout"}', $calls[4]['body']);
        self::assertSame('application/json; charset=utf-8', $calls[4]['headers']['Content-Type']);

        // Explicit blank or control-char reason is rejected
        foreach (['', '   ', "bad\x00reason", "bad\x1Breason"] as $badReason) {
            $rejected = false;
            try {
                $client->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX', $badReason);
            } catch (PaymosException $e) {
                $rejected = ($e->problem->status === 400 && $e->problem->code === 'invalid_cancel_reason');
            }
            self::assertTrue($rejected, 'Expected 400 invalid_cancel_reason for bad cancel reason');
        }
    }

    public function testRejectsResponseExceeding2MiBCapAndUntrustedPaymentUrl(): void
    {
        $oversizedClient = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 200,
                'body' => str_repeat('a', Constants::MAX_API_RESPONSE_BYTES + 1),
            ]
        );

        try {
            $oversizedClient->getTime();
            self::fail('Expected PaymosException for >2 MiB API response.');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('response_too_large', $e->problem->code);
        }

        $evilUrlClient = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 201,
                'body' => '{"invoice_id":"inv_1","payment_url":"https://evil.example.com/phish"}',
            ]
        );

        try {
            $evilUrlClient->createInvoice([
                'amount' => '10.00',
                'currency' => 'USD',
                'external_order_id' => 'ord-1',
            ]);
            self::fail('Expected PaymosException on untrusted payment_url host.');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('untrusted_checkout_url', $e->problem->code);
        }

        // Reject custom ports, traversal, and embedded secrets in payment_url
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io:8443/invoice/inv_1'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/inv_1/../../admin'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/%2e%2e/admin'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/inv_1?k=sk_live_secret123'));

        // Reject minor-unit precision violations and reserved wgt_ external_order_id locally
        try {
            $evilUrlClient->createInvoice([
                'amount' => '100.5',
                'currency' => 'JPY',
                'external_order_id' => 'ord-jpy-bad',
            ]);
            self::fail('Expected PaymosException for fractional JPY amount.');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_amount_precision', $e->problem->code);
        }

        try {
            $evilUrlClient->createInvoice([
                'amount' => '10.00',
                'currency' => 'USD',
                'external_order_id' => 'wgt_reserved_prefix',
            ]);
            self::fail('Expected PaymosException for wgt_ external_order_id.');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_external_order_id', $e->problem->code);
        }
    }

    public function testSecretRedactorAndProblemDetailsRedactAllSecretsAndUseRfc9457Headers(): void
    {
        $rawDetail = 'Auth failed for pk_live_abc123 sk_live_secret456 rk_test_payout789 wgt_widget000 whsec_hooksecret000 '
            . '{"api_secret": "myRawSecret123", "webhook_secret": "rawHookVal456"} '
            . 'password=superpass Authorization: HMAC-SHA256 pk_live_abc123:XYZ== t=1700000000,v1=' . str_repeat('a', 64);

        $redacted = SecretRedactor::redact($rawDetail);
        self::assertStringNotContainsString('pk_live_abc123', $redacted);
        self::assertStringNotContainsString('sk_live_secret456', $redacted);
        self::assertStringNotContainsString('rk_test_payout789', $redacted);
        self::assertStringNotContainsString('wgt_widget000', $redacted);
        self::assertStringNotContainsString('whsec_hooksecret000', $redacted);
        self::assertStringNotContainsString('myRawSecret123', $redacted);
        self::assertStringNotContainsString('rawHookVal456', $redacted);
        self::assertStringNotContainsString('superpass', $redacted);
        self::assertStringNotContainsString(str_repeat('a', 64), $redacted);

        $problem = ProblemDetails::fromCode(401, 'auth_failed', 'Unauthorized', $rawDetail);
        $json = $problem->toJson();

        self::assertStringNotContainsString('pk_live_abc123', $json);
        self::assertStringNotContainsString('sk_live_secret456', $json);
        self::assertStringNotContainsString('rk_test_payout789', $json);
        self::assertStringNotContainsString('wgt_widget000', $json);
        self::assertStringNotContainsString('whsec_hooksecret000', $json);
        self::assertStringNotContainsString(str_repeat('a', 64), $json);
        self::assertStringContainsString('https://paymos.io/docs/errors/codes#auth_failed', $json);

        $array = $problem->toArray();
        self::assertArrayNotHasKey('error', $array);
        self::assertSame(401, $array['status']);

        $headers = ProblemDetails::responseHeaders();
        self::assertSame('application/problem+json; charset=utf-8', $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('no-store', $headers['Cache-Control']);
    }
}
