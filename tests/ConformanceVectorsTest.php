<?php

/**
 * PaymosPayments for Matomo 5 — Conformance Vectors Test (20/20 contract.json)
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
use Piwik\Plugins\PaymosPayments\Lib\ProblemDetails;
use Piwik\Plugins\PaymosPayments\Lib\Signer;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;

final class ConformanceVectorsTest extends TestCase
{
    /** @var array<string, mixed> */
    private static array $contract;

    public static function setUpBeforeClass(): void
    {
        $raw = file_get_contents(__DIR__ . '/Fixtures/contract_vectors.json');
        self::assertIsString($raw);
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::$contract = $decoded;
    }

    public function testBaseUrlMatchesCanonicalContract(): void
    {
        self::assertSame('https://api.paymos.io', self::$contract['base_url']);
        self::assertSame(self::$contract['base_url'], Constants::API_BASE_URL);
    }

    public function testVector01PostSigning(): void
    {
        /** @var array<string, string> $vec */
        $vec = self::$contract['vectors']['post_signing'];

        self::assertSame(
            'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53',
            Signer::hashBody($vec['body'])
        );

        $signature = Signer::sign(
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $signature);
        self::assertSame($vec['signature'], $signature);

        $auth = Signer::buildAuthorizationHeader(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );
        self::assertSame($vec['authorization'], $auth);
    }

    public function testVector02PostEmptyBodySigning(): void
    {
        /** @var array<string, string> $vec */
        $vec = self::$contract['vectors']['post_empty_body_signing'];

        // Empty body MUST hash to empty string "", never sha256("").
        self::assertSame('', Signer::hashBody($vec['body']));

        $signature = Signer::sign(
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $signature);
        self::assertSame($vec['signature'], $signature);

        $auth = Signer::buildAuthorizationHeader(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );
        self::assertSame($vec['authorization'], $auth);
    }

    public function testVector03GetQuerySigning(): void
    {
        /** @var array<string, string> $vec */
        $vec = self::$contract['vectors']['get_query_signing'];

        $canonicalQuery = Signer::buildCanonicalQuery([
            'status' => ['paid_over', 'paid'],
            'project_id' => 'prj/a',
            'limit' => 50,
        ]);
        self::assertSame($vec['query'], $canonicalQuery);

        $signature = Signer::sign(
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $canonicalQuery,
            $vec['body']
        );
        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $signature);
        self::assertSame($vec['signature'], $signature);
    }

    public function testVector04DualV1WebhookSigning(): void
    {
        /** @var array<string, mixed> $vec */
        $vec = self::$contract['vectors']['webhook'];

        self::assertSame(
            '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
            $vec['signature']
        );

        $verifier = new WebhookVerifier(
            (string) $vec['secret'],
            (int) $vec['tolerance_seconds'],
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => (int) $vec['now']
        );

        $event = $verifier->verifyAndParse((string) $vec['raw_body'], (string) $vec['header']);
        self::assertSame('evt_123', $event['event_id']);
        self::assertSame('invoice.paid', $event['event_type']);
        self::assertSame(1, $event['version']);
        self::assertSame('inv_123', $event['data']['invoice_id']);
    }

    public function testVectors05Through20AllSixteenTonWebhooks(): void
    {
        /** @var array<string, mixed> $tonGroup */
        $tonGroup = self::$contract['vectors']['ton_webhooks'];
        /** @var list<array<string, mixed>> $vectors */
        $vectors = $tonGroup['vectors'];

        self::assertCount(16, $vectors, 'Expected exactly 16 TON webhook conformance vectors (total 20/20).');

        $verifier = new WebhookVerifier(
            (string) $tonGroup['secret'],
            Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => (int) $tonGroup['now']
        );

        foreach ($vectors as $vec) {
            $name = (string) $vec['name'];
            $event = $verifier->verifyAndParse(
                (string) $vec['raw_body'],
                (string) $vec['header'],
                (int) $tonGroup['now'],
                [1, 2]
            );

            self::assertSame($vec['event_id'], $event['event_id'], "Failed event_id for vector {$name}");
            self::assertSame($vec['event_type'], $event['event_type'], "Failed event_type for vector {$name}");
            self::assertSame($vec['version'], $event['version'], "Failed version for vector {$name}");

            /** @var list<array{path:list<string>, value:mixed}> $expectations */
            $expectations = $vec['expect'];
            foreach ($expectations as $expect) {
                $cursor = $event['data'];
                foreach ($expect['path'] as $segment) {
                    self::assertIsArray($cursor, "Missing nested object at {$segment} in vector {$name}");
                    self::assertArrayHasKey($segment, $cursor, "Missing key {$segment} in vector {$name}");
                    $cursor = $cursor[$segment];
                }
                self::assertSame($expect['value'], $cursor, "Mismatch at path " . implode('.', $expect['path']) . " in vector {$name}");
            }
        }
    }

    public function testContractProblemDetailsFlatAndMulti(): void
    {
        /** @var array<string, array<string, mixed>> $pdVectors */
        $pdVectors = self::$contract['vectors']['problem_details'];

        $flatJson = json_encode($pdVectors['flat'], JSON_THROW_ON_ERROR);
        $flat = ProblemDetails::fromApiResponse(409, $flatJson);
        self::assertSame(409, $flat->status);
        self::assertSame('conflict', $flat->code);
        self::assertSame('client_request_id', $flat->field);
        self::assertSame('about:blank', $flat->type);

        $multiJson = json_encode($pdVectors['multi'], JSON_THROW_ON_ERROR);
        $multi = ProblemDetails::fromApiResponse(400, $multiJson);
        self::assertSame(400, $multi->status);
        self::assertSame('validation_failed', $multi->code);
        self::assertCount(1, $multi->errors);
        self::assertSame('field_required', $multi->errors[0]['code']);
        self::assertSame('address', $multi->errors[0]['field']);
    }

    public function testContractInvoiceProductWirePayloads(): void
    {
        /** @var array<string, mixed> $invVectors */
        $invVectors = self::$contract['vectors']['invoices'];

        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products', 'null_products'] as $caseName) {
            /** @var array<string, mixed> $case */
            $case = $invVectors[$caseName];
            $capturedBody = null;

            $client = new ApiClient(
                'pk_test_key',
                'sk_test_secret',
                'prj_1',
                15,
                static function (string $method, string $url, array $headers, string $body) use ($case, &$capturedBody): array {
                    $capturedBody = $body;

                    return [
                        'status' => 201,
                        'body' => json_encode($case['response'], JSON_THROW_ON_ERROR),
                    ];
                },
                static fn(): int => 1700000000
            );

            $response = $client->createInvoice($case['body']);
            self::assertSame($case['response']['invoice_id'], $response['invoice_id']);
            self::assertIsString($capturedBody);

            /** @var array<string, mixed> $sent */
            $sent = json_decode($capturedBody, true, 32, JSON_THROW_ON_ERROR);
            if ($caseName === 'null_products' || $caseName === 'legacy_without_products') {
                self::assertArrayNotHasKey('products', $sent);
            } else {
                self::assertArrayHasKey('products', $sent);
                foreach ($sent['products'] as $item) {
                    if (array_key_exists('description', $item)) {
                        self::assertNotNull($item['description']);
                    }
                }
            }
        }
    }
}
