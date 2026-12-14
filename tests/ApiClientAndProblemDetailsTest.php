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

final class ApiClientAndProblemDetailsTest extends TestCase
{
    public function testApiClientIsLockedToCanonicalOriginAndHardenedCurlOptions(): void
    {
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
        if (defined('CURLPROTO_HTTPS')) {
            self::assertSame(CURLPROTO_HTTPS, $capturedOptions[CURLOPT_PROTOCOLS]);
        }
    }

    public function testGetListCreateAndCancelInvoiceEndpoints(): void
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
                    return ['status' => 200, 'body' => '{"invoice_id":"inv_12345","status":"paid"}'];
                }
                if (str_ends_with($url, '/cancel')) {
                    return ['status' => 200, 'body' => '{"invoice_id":"inv_12345","status":"cancelled"}'];
                }

                return [
                    'status' => 201,
                    'body' => '{"invoice_id":"inv_new_1","payment_url":"https://checkout.paymos.io/invoice/inv_new_1","status":"awaiting_client"}',
                ];
            },
            static fn(): int => 1700000000
        );

        $inv = $client->getInvoice('inv_12345');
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

        $cancelled = $client->cancelInvoice('inv_12345', 'Customer requested cancellation');
        self::assertSame('cancelled', $cancelled['status']);
    }

    public function testRejectsResponseExceeding4MiBCapAndUntrustedPaymentUrl(): void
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
            self::fail('Expected PaymosException for >4 MiB API response.');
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

    public function testProblemDetailsRedactsAllSecretsAndUsesRfc9457Headers(): void
    {
        $rawDetail = 'Auth failed for pk_live_abc123 sk_live_secret456 rk_test_payout789 whsec_hooksecret000 '
            . 'Authorization: HMAC-SHA256 pk_live_abc123:XYZ== t=1700000000,v1=' . str_repeat('a', 64);

        $problem = ProblemDetails::fromCode(401, 'auth_failed', 'Unauthorized', $rawDetail);
        $json = $problem->toJson();

        self::assertStringNotContainsString('pk_live_abc123', $json);
        self::assertStringNotContainsString('sk_live_secret456', $json);
        self::assertStringNotContainsString('rk_test_payout789', $json);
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
