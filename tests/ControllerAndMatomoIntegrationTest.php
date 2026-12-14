<?php

/**
 * PaymosPayments for Matomo 5 — Controller, Settings, API, Commands & Diagnostic Tests
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Tests;

use PHPUnit\Framework\TestCase;
use Piwik\Piwik;
use Piwik\Plugins\Diagnostics\Diagnostic\DiagnosticResult;
use Piwik\Plugins\PaymosPayments\API;
use Piwik\Plugins\PaymosPayments\Commands\CheckTime;
use Piwik\Plugins\PaymosPayments\Commands\VerifyWebhook;
use Piwik\Plugins\PaymosPayments\Controller;
use Piwik\Plugins\PaymosPayments\Diagnostic\PaymosDiagnostic;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\InMemoryDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Piwik\Plugins\PaymosPayments\MeasurableSettings;
use Piwik\Plugins\PaymosPayments\PaymosPayments;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use Piwik\Settings\FieldConfig;
use RuntimeException;

final class ControllerAndMatomoIntegrationTest extends TestCase
{
    protected function setUp(): void
    {
        Piwik::resetTestState();
    }

    public function testControllerWebhookVerificationDeduplicationAndRfc9457Errors(): void
    {
        $secret = 'whsec_controller_secret_abc';
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $store = new InMemoryDeduplicationStore(100);
        $dispatched = [];

        $controller = new Controller(
            null,
            $verifier,
            null,
            $store,
            static function (array $params, array $mapped) use (&$dispatched): void {
                $dispatched[] = ['params' => $params, 'mapped' => $mapped];
            },
            static fn(int $siteId): array => [
                'projectId' => 'prj_site_1',
                'enableEcommerceAttribution' => true,
                'trackRefunds' => true,
            ]
        );

        // 1. Non-POST rejected with 405 RFC 9457
        $getResp = $controller->handleWebhookRequest('GET', [], '', 1, 1700000000);
        self::assertSame(405, $getResp['status']);
        self::assertSame('application/problem+json; charset=utf-8', $getResp['headers']['Content-Type']);
        self::assertSame('POST', $getResp['headers']['Allow']);
        self::assertSame('nosniff', $getResp['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $getResp['headers']['Cache-Control']);

        // 2. Invalid signature rejected with 401 RFC 9457 without leaking secret
        $body = '{"event_id":"evt_ctrl_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_ctrl_1","project_id":"prj_site_1","status":"paid","is_test":false,"order":{"external_id":"ord-ctrl-1","amount":"75.00","currency":"USD"},"payment":{"currency":"USDT","network":"TRC20","paid":"75.00"}}}';
        $badResp = $controller->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => 't=1700000000,v1=' . str_repeat('0', 64)],
            $body,
            1,
            1700000000
        );
        self::assertSame(401, $badResp['status']);
        self::assertSame('application/problem+json; charset=utf-8', $badResp['headers']['Content-Type']);
        self::assertStringNotContainsString($secret, $badResp['body']);
        $badJson = json_decode($badResp['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertArrayNotHasKey('error', $badJson);
        self::assertSame('invalid_webhook_signature', $badJson['code']);

        // 3. Valid signed webhook tracked once
        $validSig = WebhookVerifier::sign($body, $secret, 1700000000);
        $okResp = $controller->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000000
        );
        self::assertSame(200, $okResp['status']);
        $okJson = json_decode($okResp['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('accepted', $okJson['status']);
        self::assertTrue($okJson['tracked']);
        self::assertCount(1, $dispatched);
        self::assertSame('ord-ctrl-1', $dispatched[0]['params']['ec_id']);

        // 4. Replay of same event_id deduplicated idempotently
        $dupResp = $controller->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000005
        );
        self::assertSame(200, $dupResp['status']);
        $dupJson = json_decode($dupResp['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('duplicate', $dupJson['status']);
        self::assertFalse($dupJson['tracked']);
        self::assertCount(1, $dispatched, 'Duplicate webhook must not dispatch a second Matomo Ecommerce order.');

        // 5. Internal unexpected exception never leaks raw exception message or secrets
        $throwingController = new Controller(
            null,
            $verifier,
            null,
            new InMemoryDeduplicationStore(10),
            static function (): void {
                throw new RuntimeException('INTERNAL_DB_PASSWORD_sk_live_leak123');
            },
            static fn(): array => ['projectId' => '', 'enableEcommerceAttribution' => true, 'trackRefunds' => true]
        );
        $errResp = $throwingController->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000000
        );
        self::assertSame(500, $errResp['status']);
        self::assertSame('application/problem+json; charset=utf-8', $errResp['headers']['Content-Type']);
        self::assertStringNotContainsString('INTERNAL_DB_PASSWORD', $errResp['body']);
        self::assertStringNotContainsString('sk_live_leak123', $errResp['body']);

        // 6. Live SystemSettings ignores sandbox test events cleanly
        $liveSettings = new SystemSettings();
        $liveSettings->environment->setValue('live');
        $liveSettings->webhookSecret->setValue($secret);
        $liveDispatched = [];
        $liveController = new Controller(
            $liveSettings,
            null,
            null,
            new InMemoryDeduplicationStore(10),
            static function (array $params) use (&$liveDispatched): void {
                $liveDispatched[] = $params;
            }
        );
        $sandboxBody = '{"event_id":"evt_sb_live_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_sb_1","status":"paid","is_test":true,"order":{"external_id":"ord-sb-1","amount":"10.00","currency":"USD"}}}';
        $sandboxSig = WebhookVerifier::sign($sandboxBody, $secret, 1700000000);
        $liveResp = $liveController->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $sandboxSig],
            $sandboxBody,
            1,
            1700000000
        );
        self::assertSame(200, $liveResp['status']);
        $liveJson = json_decode($liveResp['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertFalse($liveJson['tracked']);
        self::assertCount(0, $liveDispatched);
    }

    public function testSystemSettingsAndMeasurableSettingsMaskSecretsAndValidate(): void
    {
        $sys = new SystemSettings();
        self::assertSame(FieldConfig::UI_CONTROL_PASSWORD, $sys->apiSecret->field->uiControl);
        self::assertSame(FieldConfig::UI_CONTROL_PASSWORD, $sys->webhookSecret->field->uiControl);
        self::assertSame(FieldConfig::UI_CONTROL_PASSWORD, $sys->secondaryWebhookSecret->field->uiControl);
        self::assertSame(300, $sys->getWebhookToleranceSeconds());
        self::assertSame('sandbox', $sys->getEnvironment());

        $sys->environment->setValue('live');
        $sys->apiKey->setValue('pk_live_sample_key');
        $sys->apiSecret->setValue('sk_live_sample_secret');
        $sys->webhookSecret->setValue('whsec_primary_1');
        $sys->secondaryWebhookSecret->setValue('whsec_secondary_2');
        $sys->webhookToleranceSeconds->setValue(180);

        self::assertSame(['whsec_primary_1', 'whsec_secondary_2'], $sys->getWebhookSecrets());
        self::assertSame('https://api.paymos.io', $sys->createApiClient()->getBaseUrl());
        self::assertSame(180, $sys->createWebhookVerifier()->getToleranceSeconds());

        $crLfRejected = false;
        try {
            $sys->apiKey->setValue("pk_live_key\r\n");
        } catch (\Exception) {
            $crLfRejected = true;
        }
        self::assertTrue($crLfRejected, 'SystemSettings must reject CR/LF injection in apiKey.');

        $badToleranceRejected = false;
        try {
            $sys->webhookToleranceSeconds->setValue(999999);
        } catch (\Exception) {
            $badToleranceRejected = true;
        }
        self::assertTrue($badToleranceRejected, 'SystemSettings must reject tolerance > 86400.');

        // Bounded stream helper enforces exact byte cap
        $tmpFile = tempnam(sys_get_temp_dir(), 'paymos_stream_');
        self::assertIsString($tmpFile);
        try {
            file_put_contents($tmpFile, str_repeat('A', 200));
            self::assertSame(200, strlen((string) Controller::readBoundedStream($tmpFile, 200)));
            self::assertNull(Controller::readBoundedStream($tmpFile, 199));
        } finally {
            @unlink($tmpFile);
        }

        $measurable = new MeasurableSettings(7);
        $measurable->projectId->setValue('prj_site_7');
        $measurable->enableEcommerceAttribution->setValue(true);
        $measurable->trackRefunds->setValue(false);
        self::assertSame('prj_site_7', $measurable->getProjectId());
        self::assertTrue($measurable->isEcommerceAttributionEnabled());
        self::assertFalse($measurable->isTrackRefundsEnabled());
    }

    public function testReportingApiAndPluginDescriptorAndDiConfig(): void
    {
        $plugin = new PaymosPayments();
        self::assertFalse($plugin->isTrackerPlugin());
        self::assertArrayHasKey('Translate.getClientSideTranslationKeys', $plugin->registerEvents());
        $keys = [];
        $plugin->getClientSideTranslationKeys($keys);
        self::assertContains('PaymosPayments_PluginDescription', $keys);
        self::assertSame('https://api.paymos.io', PaymosPayments::getPluginMetadata()['api_base_url']);

        $diConfig = require dirname(__DIR__) . '/config/config.php';
        self::assertIsArray($diConfig);
        self::assertArrayHasKey('diagnostics.optional', $diConfig);

        $secret = 'whsec_api_secret';
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $client = new ApiClient(
            'pk_test_k',
            'sk_test_s',
            'prj_1',
            15,
            static fn(string $m, string $url): array => str_ends_with($url, '/v1/time')
                ? ['status' => 200, 'body' => '{"unix_time":1700000000}']
                : ['status' => 200, 'body' => '{"invoice_id":"inv_api_1","status":"paid"}'],
            static fn(): int => 1700000000
        );

        $api = new API(null, $client, $verifier);
        $body = '{"event_id":"evt_api_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_api_1","status":"paid","order":{"external_id":"ord-api-1","amount":"15.00","currency":"USD"}}}';
        $sig = WebhookVerifier::sign($body, $secret, 1700000000);

        $res = $api->verifyWebhookPayload($body, $sig, 1);
        self::assertTrue($res['verified']);
        self::assertTrue($res['is_trackable']);
        self::assertSame('inv_api_1', $api->getInvoiceStatus('inv_api_1', 1)['invoice_id']);
        self::assertSame(1700000000, $api->getServerTime()['unix_time']);

        // Failed API verification returns RFC 9457 ProblemDetails without legacy 'error' key
        $fail = $api->verifyWebhookPayload($body, 't=1700000000,v1=' . str_repeat('0', 64), 1);
        self::assertSame(401, $fail['status']);
        self::assertSame('invalid_webhook_signature', $fail['code']);
        self::assertArrayNotHasKey('error', $fail);
    }

    public function testDiagnosticChecksExtensionsAndNeverLeaksSecrets(): void
    {
        $sys = new SystemSettings();
        $sys->environment->setValue('live');
        $sys->apiKey->setValue('pk_live_super_key_123');
        $sys->apiSecret->setValue('sk_live_super_secret_456');
        $sys->webhookSecret->setValue('whsec_super_hook_789');

        $diag = new PaymosDiagnostic(null, $sys, static fn(string $ext): bool => true);
        $results = $diag->execute();
        self::assertCount(2, $results);
        self::assertSame(DiagnosticResult::STATUS_OK, $results[0]->status);
        self::assertSame(DiagnosticResult::STATUS_OK, $results[1]->status);

        $allComments = $results[0]->comment . ' ' . $results[1]->comment;
        self::assertStringNotContainsString('pk_live_super_key_123', $allComments);
        self::assertStringNotContainsString('sk_live_super_secret_456', $allComments);
        self::assertStringNotContainsString('whsec_super_hook_789', $allComments);

        // Missing curl extension reports ERROR
        $missingCurl = new PaymosDiagnostic(null, $sys, static fn(string $ext): bool => $ext !== 'curl');
        $badResults = $missingCurl->execute();
        self::assertSame(DiagnosticResult::STATUS_ERROR, $badResults[0]->status);

        // Mismatched test key in live environment reports WARNING
        $sys->apiKey->setValue('pk_test_wrong_env_key');
        $mismatchResults = $diag->execute();
        self::assertSame(DiagnosticResult::STATUS_WARNING, $mismatchResults[1]->status);
        self::assertStringNotContainsString('pk_test_wrong_env_key', $mismatchResults[1]->comment);
    }

    public function testConsoleCommandsVerifyWebhookAndCheckTime(): void
    {
        $secret = 'whsec_cli_secret';
        $body = '{"event_id":"evt_cli_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_cli_1","status":"paid","order":{"external_id":"ord-cli-1","amount":"20.00","currency":"USD"}}}';
        $sig = WebhookVerifier::sign($body, $secret, 1700000000);

        $verifyCmd = new VerifyWebhook();
        self::assertSame('paymospayments:verify-webhook', $verifyCmd->getName());
        $ok = $verifyCmd->runWithTestOptions([
            'signature' => $sig,
            'payload' => $body,
            'secret' => $secret,
            'now' => '1700000000',
            'idsite' => '1',
        ]);
        self::assertSame(0, $ok['exitCode']);
        self::assertStringContainsString('"verified": true', $ok['output']);
        self::assertStringNotContainsString($secret, $ok['output']);

        $client = new ApiClient(
            '',
            '',
            '',
            15,
            static fn(): array => ['status' => 200, 'body' => '{"unix_time":1700000010}']
        );
        $timeCmd = new CheckTime($client, null, static fn(): int => 1700000000);
        self::assertSame('paymospayments:check-time', $timeCmd->getName());
        $timeOut = $timeCmd->runWithTestOptions();
        self::assertSame(0, $timeOut['exitCode']);
        self::assertStringContainsString('"within_tolerance": true', $timeOut['output']);
        self::assertStringContainsString('https://api.paymos.io/v1/time', $timeOut['output']);
    }
}
