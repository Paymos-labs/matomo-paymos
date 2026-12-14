<?php

/**
 * PaymosPayments for Matomo 5 — Signer & WebhookVerifier Security Tests
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Tests;

use PHPUnit\Framework\TestCase;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\Signer;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;

final class SignerAndWebhookVerifierTest extends TestCase
{
    public function testCanonicalQuerySortsKeysValuesAndEncodesRfc3986(): void
    {
        $query = Signer::buildCanonicalQuery([
            'z' => 'a b',
            'status' => ['paid_over', 'paid', 'confirming'],
            'empty_null' => null,
            'flag' => true,
            'a' => 'x/y',
        ]);

        self::assertSame('?a=x%2Fy&flag=true&status=confirming&status=paid&status=paid_over&z=a%20b', $query);
        self::assertSame('', Signer::buildCanonicalQuery([]));
        self::assertSame('', Signer::buildCanonicalQuery(['ignored' => null]));
    }

    public function testSignerRejectsControlCharsAndInvalidInputs(): void
    {
        try {
            Signer::buildAuthorizationHeader("pk_test_bad\r\n", 'sk_test_secret', '1700000000', 'GET', '/v1/invoices');
            self::fail('Expected PaymosException for CR/LF in apiKey.');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_api_key', $e->problem->code);
        }

        try {
            Signer::canonicalString('not-a-timestamp', 'GET', '/v1/invoices');
            self::fail('Expected PaymosException for non-digit timestamp.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_timestamp', $e->problem->code);
        }
    }

    public function testDualSecretRotationAcceptsPrimaryOrSecondarySecret(): void
    {
        $body = '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $primary = 'whsec_primary_secret_123';
        $secondary = 'whsec_secondary_secret_456';

        $verifier = new WebhookVerifier(
            [$primary, $secondary],
            300,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => 1700000010
        );

        $primarySig = WebhookVerifier::sign($body, $primary, 1700000000);
        $secondarySig = WebhookVerifier::sign($body, $secondary, 1700000000);
        $wrongSig = WebhookVerifier::sign($body, 'whsec_attacker_wrong_999', 1700000000);

        self::assertTrue($verifier->verify($body, $primarySig));
        self::assertTrue($verifier->verify($body, $secondarySig));
        self::assertFalse($verifier->verify($body, $wrongSig));
    }

    public function testReplaySkewWindowBoundariesEnforced(): void
    {
        $body = '{"event_id":"evt_skew","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $secret = 'whsec_skew_secret';
        $sig = WebhookVerifier::sign($body, $secret, 1700000000);

        $verifier = new WebhookVerifier($secret, 300);

        self::assertTrue($verifier->verify($body, $sig, 1700000300));
        self::assertTrue($verifier->verify($body, $sig, 1699999700));
        self::assertFalse($verifier->verify($body, $sig, 1700000301));
        self::assertFalse($verifier->verify($body, $sig, 1699999699));
    }

    public function testRejectsMissingDuplicateAndMalformedHeaders(): void
    {
        // Missing header
        try {
            WebhookVerifier::extractSignatureHeader(['Content-Type' => 'application/json']);
            self::fail('Expected PaymosException on missing header.');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('missing_signature_header', $e->problem->code);
        }

        // Duplicate headers (array)
        try {
            WebhookVerifier::extractSignatureHeader([
                'X-Webhook-Signature' => ['t=1700000000,v1=' . str_repeat('a', 64), 't=1700000000,v1=' . str_repeat('b', 64)],
            ]);
            self::fail('Expected PaymosException on duplicate array header.');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('duplicate_signature_header', $e->problem->code);
        }

        // Duplicate headers across different cases
        try {
            WebhookVerifier::extractSignatureHeader([
                'X-Webhook-Signature' => 't=1700000000,v1=' . str_repeat('a', 64),
                'x-webhook-signature' => 't=1700000000,v1=' . str_repeat('b', 64),
            ]);
            self::fail('Expected PaymosException on case-duplicate header.');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('duplicate_signature_header', $e->problem->code);
        }

        // Duplicate t= inside single header
        try {
            WebhookVerifier::parseSignatureHeader('t=1700000000,t=1700000001,v1=' . str_repeat('a', 64));
            self::fail('Expected PaymosException on duplicate timestamp.');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('duplicate_signature_timestamp', $e->problem->code);
        }

        // Uppercase/malformed v1 digest rejected
        try {
            WebhookVerifier::parseSignatureHeader('t=1700000000,v1=' . str_repeat('A', 64));
            self::fail('Expected PaymosException on uppercase v1 digest.');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('invalid_signature_digest', $e->problem->code);
        }

        // DoS guard: > 8 v1 entries rejected
        $many = 't=1700000000,' . implode(',', array_fill(0, 9, 'v1=' . str_repeat('a', 64)));
        try {
            WebhookVerifier::parseSignatureHeader($many);
            self::fail('Expected PaymosException on excessive v1 signatures.');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('too_many_signatures', $e->problem->code);
        }
    }

    public function testRejectsOversizedBodyAndDeeplyNestedJsonAndRedactsSecrets(): void
    {
        $secret = 'whsec_ultra_sensitive_999';
        $verifier = new WebhookVerifier($secret, 300, 1024, static fn(): int => 1700000000);

        $oversized = str_repeat('x', 1025);
        $sig = WebhookVerifier::sign($oversized, $secret, 1700000000);
        try {
            $verifier->verifyAndParse($oversized, $sig);
            self::fail('Expected PaymosException on oversized body.');
        } catch (PaymosException $e) {
            self::assertSame(413, $e->problem->status);
            self::assertSame('payload_too_large', $e->problem->code);
            self::assertStringNotContainsString($secret, $e->problem->toJson());
        }

        // Deeply nested JSON (> MAX_JSON_DEPTH = 32)
        $deepJson = '{"event_id":"evt_d","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":'
            . str_repeat('{"a":', 40) . '1' . str_repeat('}', 40) . '}';
        $deepSig = WebhookVerifier::sign($deepJson, $secret, 1700000000);
        $deepVerifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        try {
            $deepVerifier->verifyAndParse($deepJson, $deepSig);
            self::fail('Expected PaymosException on deeply nested JSON.');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_webhook_json', $e->problem->code);
            self::assertStringNotContainsString($secret, $e->problem->toJson());
        }
    }
}
