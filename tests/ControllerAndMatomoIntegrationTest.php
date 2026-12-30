<?php

/**
 * PaymosPayments for Matomo 5 — Controller, WebhookProcessor, Settings, API, Commands & Diagnostic Tests
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Tests;

use PHPUnit\Framework\TestCase;
use Piwik\Access;
use Piwik\Piwik;
use Piwik\Plugin\ControllerAdmin;
use Piwik\Plugins\Diagnostics\Diagnostic\DiagnosticResult;
use Piwik\Plugins\PaymosPayments\API;
use Piwik\Plugins\PaymosPayments\Commands\CheckTime;
use Piwik\Plugins\PaymosPayments\Commands\VerifyWebhook;
use Piwik\Plugins\PaymosPayments\Controller;
use Piwik\Plugins\PaymosPayments\Diagnostic\PaymosDiagnostic;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\InMemoryDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\WebhookProcessor;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Piwik\Plugins\PaymosPayments\MeasurableSettings;
use Piwik\Plugins\PaymosPayments\PaymosPayments;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use Piwik\Settings\FieldConfig;
use Piwik\SettingsServer;
use Piwik\Site;
use Piwik\Tracker;
use Piwik\Tracker\Handler as TrackerHandler;
use ReflectionClass;
use ReflectionMethod;
use ReflectionProperty;
use RuntimeException;

final class ControllerAndMatomoIntegrationTest extends TestCase
{
    protected function setUp(): void
    {
        Piwik::resetTestState();
        Access::resetTestState();
        Site::resetTestState();
        Tracker::resetTestState();
        SettingsServer::resetTestState();
    }

    public function testControllerExtendsControllerAdminAndExposesOnlyIndexAndWebhookPublicActions(): void
    {
        $ref = new ReflectionClass(Controller::class);
        self::assertTrue(
            $ref->isSubclassOf(ControllerAdmin::class),
            'Controller must extend Piwik\\Plugin\\ControllerAdmin for admin.twig layout variables.'
        );

        $declaredPublicActions = [];
        foreach ($ref->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
            if ($method->getDeclaringClass()->getName() !== Controller::class) {
                continue;
            }
            if ($method->isConstructor() || $method->isDestructor()) {
                continue;
            }
            $declaredPublicActions[] = $method->getName();
        }
        sort($declaredPublicActions);
        self::assertSame(
            ['index', 'webhook'],
            $declaredPublicActions,
            'Controller must expose ONLY index() and webhook() as public routable actions.'
        );
    }

    public function testWebhookProcessorVerificationClaimBeforeDispatchRollbackAndFailClosedProjectIsolation(): void
    {
        $secret = 'whsec_controller_secret_abc';
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $store = new InMemoryDeduplicationStore(100);
        $dispatched = [];
        $claimedDuringDispatch = false;

        $liveSettings = new SystemSettings();
        $liveSettings->environment->setValue('live');
        $liveSettings->apiKey->setValue('pk_live_ctrl_test');

        $processor = new WebhookProcessor(
            $liveSettings,
            $verifier,
            null,
            $store,
            static function (array $params, array $mapped) use (&$dispatched, &$claimedDuringDispatch, $store): void {
                $claimedDuringDispatch = $store->has($mapped['deduplication_key'], 1700000000);
                $dispatched[] = ['params' => $params, 'mapped' => $mapped];
            },
            static fn(int $siteId): array => [
                'projectId' => 'prj_site_1',
                'enableEcommerceAttribution' => true,
                'trackRefunds' => true,
            ]
        );

        // 1. Non-POST rejected with 405 RFC 9457
        $getResp = $processor->handleWebhookRequest('GET', [], '', 1, 1700000000);
        self::assertSame(405, $getResp['status']);
        self::assertSame('application/problem+json; charset=utf-8', $getResp['headers']['Content-Type']);
        self::assertSame('POST', $getResp['headers']['Allow']);
        self::assertSame('nosniff', $getResp['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $getResp['headers']['Cache-Control']);

        // 2. Invalid signature rejected with 401 RFC 9457 BEFORE any Super User site lookup
        $body = '{"event_id":"evt_ctrl_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_ctrl_1","project_id":"prj_site_1","status":"paid","is_test":false,"order":{"external_id":"ord-ctrl-1","amount":"75.00","currency":"USD"},"payment":{"currency":"USDT","network":"TRC20","paid":"75.00"}}}';
        $badResp = $processor->handleWebhookRequest(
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
        self::assertSame(0, Access::$doAsSuperUserCalls);

        // 3. Fail-closed project_id isolation: event omitting data.project_id MUST be rejected with 403
        $missingProjectBody = '{"event_id":"evt_no_prj","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_no_prj","status":"paid","is_test":false,"order":{"external_id":"ord-no-prj","amount":"75.00","currency":"USD"}}}';
        $missingProjectSig = WebhookVerifier::sign($missingProjectBody, $secret, 1700000000);
        $missingPrjResp = $processor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $missingProjectSig],
            $missingProjectBody,
            1,
            1700000000
        );
        self::assertSame(403, $missingPrjResp['status']);
        $missingPrjJson = json_decode($missingPrjResp['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('project_mismatch', $missingPrjJson['code']);

        // 4. Valid signed webhook claims dedup BEFORE dispatch and tracks once
        $validSig = WebhookVerifier::sign($body, $secret, 1700000000);
        $okResp = $processor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000000
        );
        self::assertSame(200, $okResp['status']);
        self::assertTrue($claimedDuringDispatch, 'Dedup key must be claimed BEFORE dispatch to close concurrent TOCTOU races.');
        $okJson = json_decode($okResp['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('accepted', $okJson['status']);
        self::assertTrue($okJson['tracked']);
        self::assertCount(1, $dispatched);
        self::assertSame('ord-ctrl-1', $dispatched[0]['params']['ec_id']);
        self::assertSame(1, $dispatched[0]['params']['bots']);

        // 5. Replay of same event_id deduplicated idempotently
        $dupResp = $processor->handleWebhookRequest(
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

        // 6. Claim-before-dispatch rollback: transient tracker failure calls release(), so retry succeeds
        $retryStore = new InMemoryDeduplicationStore(10);
        $attempt = 0;
        $retryDispatched = [];
        $retryProcessor = new WebhookProcessor(
            $liveSettings,
            $verifier,
            null,
            $retryStore,
            static function (array $params) use (&$attempt, &$retryDispatched): void {
                $attempt++;
                if ($attempt === 1) {
                    throw new RuntimeException('INTERNAL_DB_PASSWORD_sk_live_leak123');
                }
                $retryDispatched[] = $params;
            },
            static fn(): array => ['projectId' => '', 'enableEcommerceAttribution' => true, 'trackRefunds' => true]
        );
        $errResp = $retryProcessor->handleWebhookRequest(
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
        self::assertSame(0, $retryStore->count(), 'Failed dispatch must release the claimed event_id.');

        $retryOk = $retryProcessor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000001
        );
        self::assertSame(200, $retryOk['status']);
        $retryJson = json_decode($retryOk['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('accepted', $retryJson['status']);
        self::assertCount(1, $retryDispatched);

        // 7. D8-05: Concurrent in-flight delivery receives HTTP 409 webhook_in_progress (NOT 200 duplicate);
        //    after Worker A commits, subsequent replay receives HTTP 200 duplicate!
        $concurrentStore = new InMemoryDeduplicationStore(10);
        $concurrentResp = null;
        $concurrentDispatched = [];
        $concurrentProcessor = null;
        $concurrentProcessor = new WebhookProcessor(
            $liveSettings,
            $verifier,
            null,
            $concurrentStore,
            static function (array $params) use (&$concurrentDispatched, &$concurrentResp, &$concurrentProcessor, $validSig, $body): void {
                // Simulate concurrent delivery arriving while Worker A is still dispatching
                $concurrentResp = $concurrentProcessor->handleWebhookRequest(
                    'POST',
                    ['X-Webhook-Signature' => $validSig],
                    $body,
                    1,
                    1700000001
                );
                $concurrentDispatched[] = $params;
            },
            static fn(): array => ['projectId' => '', 'enableEcommerceAttribution' => true, 'trackRefunds' => true]
        );

        $firstInFlight = $concurrentProcessor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000000
        );
        self::assertSame(200, $firstInFlight['status']);
        self::assertIsArray($concurrentResp);
        self::assertSame(409, $concurrentResp['status'], 'Concurrent in-flight webhook must receive HTTP 409, not 200 duplicate');
        self::assertSame('webhook_in_progress', json_decode($concurrentResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertCount(1, $concurrentDispatched);

        // After Worker A commits, replay returns 200 duplicate
        $postCommitReplay = $concurrentProcessor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000002
        );
        self::assertSame(200, $postCommitReplay['status']);
        self::assertSame('duplicate', json_decode($postCommitReplay['body'], true, 16, JSON_THROW_ON_ERROR)['status']);
        self::assertCount(1, $concurrentDispatched);
    }

    public function testWebhookProcessorSuperUserSiteCheckNotFoundEnabledSiteIdsAndSilentTrackerDispatch(): void
    {
        $secret = 'whsec_matomo_site_secret';
        $body = '{"event_id":"evt_site_check_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_site_1","status":"paid","is_test":false,"order":{"external_id":"ord-site-1","amount":"40.00","currency":"USD"}}}';
        $validSig = WebhookVerifier::sign($body, $secret, 1700000000);

        $liveSettings = new SystemSettings();
        $liveSettings->environment->setValue('live');
        $liveSettings->webhookSecret->setValue($secret);
        $liveSettings->enabledSiteIds->setValue('1, 999');

        $store = new InMemoryDeduplicationStore(10);
        // No custom trackerDispatcher or siteOptionsResolver -> exercises real Access::doAsSuperUser, Site::getSite, and silent Tracker::track
        $processor = new WebhookProcessor($liveSettings, null, null, $store);

        // 1. Invalid signature on disallowed site STILL returns 401 (no site-ID enumeration oracle)
        $unauthSiteResp = $processor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => 't=1700000000,v1=' . str_repeat('0', 64)],
            $body,
            2,
            1700000000
        );
        self::assertSame(401, $unauthSiteResp['status']);
        self::assertSame(0, Access::$doAsSuperUserCalls);

        // 2. Valid signature on disallowed site returns 403 site_not_enabled
        $disallowedSiteResp = $processor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            2,
            1700000000
        );
        self::assertSame(403, $disallowedSiteResp['status']);
        self::assertSame('site_not_enabled', json_decode($disallowedSiteResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);

        // 3. Nonexistent site (idSite=999 allowed by list but missing in Matomo Site table) returns 404 BEFORE claiming dedup
        $notFoundResp = $processor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            999,
            1700000000
        );
        self::assertSame(404, $notFoundResp['status']);
        self::assertSame('site_not_found', json_decode($notFoundResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertGreaterThan(0, Access::$doAsSuperUserCalls);
        self::assertSame(0, $store->count(), '404 site_not_found must not claim dedup key.');

        // 4. Silent Matomo Tracker dispatch uses Tracker::track() (NEVER main()), suppresses
        //    onAllRequestsTracked scheduled tasks, swallows tracker stdout, suppresses PIWIK_TRACKER_DEBUG,
        //    and restores debug state + SettingsServer::setIsNotTrackerApiRequest().
        $GLOBALS['PIWIK_TRACKER_DEBUG'] = true;
        Tracker::$emitStdout = true;
        $obBefore = ob_get_level();
        ob_start();
        try {
            $okResp = $processor->handleWebhookRequest(
                'POST',
                ['X-Webhook-Signature' => $validSig],
                $body,
                1,
                1700000000
            );
            $leakedStdout = (string) ob_get_clean();
        } finally {
            while (ob_get_level() > $obBefore) {
                ob_end_clean();
            }
        }
        self::assertSame(200, $okResp['status']);
        self::assertSame('', $leakedStdout, 'Silent tracker dispatch must swallow any stdout emitted during tracking.');
        self::assertTrue(Tracker::$environmentLoaded);
        self::assertTrue(Tracker::$trackWasCalled);
        self::assertFalse(Tracker::$mainWasCalled, 'Webhook dispatch must NEVER call Tracker::main() which emits GIF/CORS output.');
        self::assertFalse(TrackerHandler::$baseOnAllRequestsTrackedCalled, 'Silent handler must override onAllRequestsTracked to prevent synchronous scheduled tasks.');
        self::assertFalse(Tracker::$debugValueDuringTrack, 'PIWIK_TRACKER_DEBUG must be forced false during webhook tracker dispatch.');
        self::assertTrue($GLOBALS['PIWIK_TRACKER_DEBUG'], 'Prior PIWIK_TRACKER_DEBUG global must be restored after dispatch.');
        self::assertSame(1, SettingsServer::$setIsNotTrackerApiRequestCalls);
        self::assertCount(1, Tracker::$trackedRequests);
        self::assertSame(1, Tracker::$trackedRequests[0]['bots']);
        self::assertSame('ord-site-1', Tracker::$trackedRequests[0]['ec_id']);
        unset($GLOBALS['PIWIK_TRACKER_DEBUG']);

        // 5. Silent Matomo Tracker exception releases dedup key, swallows stdout, and STILL restores
        //    PIWIK_TRACKER_DEBUG (unset when absent) + calls SettingsServer::setIsNotTrackerApiRequest().
        $failStore = new InMemoryDeduplicationStore(10);
        $failProcessor = new WebhookProcessor($liveSettings, null, null, $failStore);
        Tracker::$simulateException = true;
        Tracker::$emitStdout = true;
        $trackerErrResp = $failProcessor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000000
        );
        self::assertSame(500, $trackerErrResp['status']);
        self::assertSame(0, $failStore->count(), 'Tracker exception must release dedup key.');
        self::assertFalse(array_key_exists('PIWIK_TRACKER_DEBUG', $GLOBALS), 'PIWIK_TRACKER_DEBUG must be unset when it was absent before dispatch.');
        self::assertSame(2, SettingsServer::$setIsNotTrackerApiRequestCalls, 'SettingsServer::setIsNotTrackerApiRequest() must execute in finally even when track() throws.');

        // 6. Tracker recording 0 requests fails closed with 500 and releases dedup key
        Tracker::resetTestState();
        Tracker::$simulateZeroLogged = true;
        $zeroLoggedResp = $failProcessor->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            1,
            1700000000
        );
        self::assertSame(500, $zeroLoggedResp['status']);
        self::assertSame('tracker_dispatch_failed', json_decode($zeroLoggedResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertSame(0, $failStore->count(), 'Unlogged tracker dispatch must release dedup key.');

        // 7. Even when verifier is injected with systemSettings=null, enabledSiteIds in siteOptions is enforced
        $verifierOnly = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $injectedVerifierProc = new WebhookProcessor(
            null,
            $verifierOnly,
            null,
            new InMemoryDeduplicationStore(10),
            null,
            static fn(int $siteId): array => [
                'enabledSiteIds' => [1],
                'projectId' => '',
                'enableEcommerceAttribution' => true,
                'trackRefunds' => true,
            ]
        );
        $blockedResp = $injectedVerifierProc->handleWebhookRequest(
            'POST',
            ['X-Webhook-Signature' => $validSig],
            $body,
            2,
            1700000000
        );
        self::assertSame(403, $blockedResp['status']);
        self::assertSame('site_not_enabled', json_decode($blockedResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
    }

    public function testControllerAdminIndexInitializesAdminViewVariablesAndNeverExposesSecrets(): void
    {
        $settings = new SystemSettings();
        $settings->environment->setValue('live');
        $settings->apiKey->setValue('pk_live_admin_key_123');
        $settings->apiSecret->setValue('sk_live_admin_secret_456');
        $settings->webhookSecret->setValue('whsec_admin_primary_789');
        $settings->secondaryWebhookSecret->setValue('whsec_admin_prev_000');
        $settings->enabledSiteIds->setValue('1, 4');

        $controller = new Controller($settings);
        self::assertTrue($controller->parentConstructed);

        // Super User access denied MUST throw BEFORE rendering
        Piwik::$denyAccess = true;
        try {
            $controller->index();
            self::fail('Expected RuntimeException when Super User access is denied.');
        } catch (RuntimeException $e) {
            self::assertSame('Access denied', $e->getMessage());
        }
        self::assertSame('checkUserHasSuperUserAccess', Piwik::$accessChecks[0]['method']);

        // Authorized Super User gets rendered admin.twig view with setBasicVariablesView called and zero raw secrets
        Piwik::resetTestState();
        $rendered = $controller->index();
        self::assertTrue($controller->adminVariablesInitialized);
        self::assertStringContainsString('@PaymosPayments/index', $rendered);
        self::assertStringContainsString('adminMenu', $rendered);
        self::assertStringContainsString('topMenu', $rendered);
        self::assertStringContainsString(Constants::PLUGIN_VERSION, $rendered);
        self::assertStringContainsString('https://api.paymos.io', $rendered);
        self::assertStringContainsString('payment / live', $rendered);
        self::assertStringNotContainsString('pk_live_admin_key_123', $rendered);
        self::assertStringNotContainsString('sk_live_admin_secret_456', $rendered);
        self::assertStringNotContainsString('whsec_admin_primary_789', $rendered);
        self::assertStringNotContainsString('whsec_admin_prev_000', $rendered);
    }

    public function testSystemSettingsAndMeasurableSettingsMaskSecretsAndValidateStrictly(): void
    {
        $sys = new SystemSettings();
        self::assertSame(FieldConfig::UI_CONTROL_PASSWORD, $sys->apiSecret->field->uiControl);
        self::assertSame(FieldConfig::UI_CONTROL_PASSWORD, $sys->webhookSecret->field->uiControl);
        self::assertSame(FieldConfig::UI_CONTROL_PASSWORD, $sys->secondaryWebhookSecret->field->uiControl);
        self::assertSame(300, $sys->getWebhookToleranceSeconds());
        self::assertSame('sandbox', $sys->getEnvironment());
        self::assertTrue($sys->isTrackOverpaidAsPaidEnabled());
        self::assertTrue($sys->isSiteEnabled(1));

        $sys->environment->setValue('live');
        $sys->apiKey->setValue('pk_live_sample_key');
        $sys->apiSecret->setValue('sk_live_sample_secret');
        $sys->webhookSecret->setValue('whsec_primary_1');
        $sys->secondaryWebhookSecret->setValue('whsec_secondary_2');
        $sys->webhookToleranceSeconds->setValue(180);
        $sys->enabledSiteIds->setValue('1, 5, 1');
        $sys->trackOverpaidAsPaid->setValue(false);

        self::assertSame(['whsec_primary_1', 'whsec_secondary_2'], $sys->getWebhookSecrets());
        self::assertSame([1, 5], $sys->getEnabledSiteIds());
        self::assertTrue($sys->isSiteEnabled(5));
        self::assertFalse($sys->isSiteEnabled(2));
        self::assertFalse($sys->isTrackOverpaidAsPaidEnabled());
        self::assertSame('https://api.paymos.io', $sys->createApiClient()->getBaseUrl());
        self::assertSame(180, $sys->createWebhookVerifier()->getToleranceSeconds());

        foreach (["pk_live_key\r\n", 'wgt_widget_not_allowed', 'bogus_prefix_123'] as $badKey) {
            $rejected = false;
            try {
                $sys->apiKey->setValue($badKey);
            } catch (\Exception) {
                $rejected = true;
            }
            self::assertTrue($rejected, "SystemSettings must reject invalid apiKey: {$badKey}");
        }

        foreach ([0, -5, 3601, 999999] as $badTol) {
            $rejected = false;
            try {
                $sys->webhookToleranceSeconds->setValue($badTol);
            } catch (\Exception) {
                $rejected = true;
            }
            self::assertTrue($rejected, "SystemSettings must reject out-of-range tolerance: {$badTol}");
        }

        foreach (['abc', '0', '-1', '1, ,2', "1\n2"] as $badSiteList) {
            $rejected = false;
            try {
                $sys->enabledSiteIds->setValue($badSiteList);
            } catch (\Exception) {
                $rejected = true;
            }
            self::assertTrue($rejected, "SystemSettings must reject invalid enabledSiteIds: {$badSiteList}");
        }

        // Bounded stream helper enforces exact byte cap
        $tmpFile = tempnam(sys_get_temp_dir(), 'paymos_stream_');
        self::assertIsString($tmpFile);
        try {
            file_put_contents($tmpFile, str_repeat('A', 200));
            self::assertSame(200, strlen((string) WebhookProcessor::readBoundedStream($tmpFile, 200)));
            self::assertNull(WebhookProcessor::readBoundedStream($tmpFile, 199));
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

    public function testReportingApiEnforcesSuperUserFirstOnAllFivePublicMethods(): void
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
        $networkCalls = 0;
        $client = new ApiClient(
            'pk_test_k',
            'sk_test_s',
            'prj_1',
            15,
            static function (string $m, string $url) use (&$networkCalls): array {
                $networkCalls++;
                if (str_ends_with($url, '/v1/time')) {
                    return ['status' => 200, 'body' => '{"unix_time":1700000000}'];
                }
                if (str_contains($url, '/v1/invoices?')) {
                    return ['status' => 200, 'body' => '{"items":[],"next_cursor":null}'];
                }

                return ['status' => 200, 'body' => '{"invoice_id":"inv_api_1","status":"paid"}'];
            },
            static fn(): int => 1700000000
        );

        $api = new API(null, $client, $verifier);
        $body = '{"event_id":"evt_api_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_api_1","status":"paid","is_test":false,"order":{"external_id":"ord-api-1","amount":"15.00","currency":"USD"}}}';
        $sig = WebhookVerifier::sign($body, $secret, 1700000000);

        // ALL FIVE public API methods MUST enforce checkUserHasSuperUserAccess() FIRST, even on invalid idSite=0
        Piwik::$denyAccess = true;
        $invocations = [
            'testConnection' => static fn() => $api->testConnection(),
            'verifyWebhookSample' => static fn() => $api->verifyWebhookSample($body, $sig, 1700000000, 0),
            'verifyWebhookPayload' => static fn() => $api->verifyWebhookPayload($body, $sig, 0),
            'getInvoiceStatus' => static fn() => $api->getInvoiceStatus('inv_api_1', 0),
            'getServerTime' => static fn() => $api->getServerTime(),
        ];
        foreach ($invocations as $methodName => $call) {
            Piwik::$accessChecks = [];
            $denied = false;
            try {
                $call();
            } catch (RuntimeException) {
                $denied = true;
            }
            self::assertTrue($denied, "API::{$methodName}() must throw when Super User access is denied.");
            self::assertSame(
                'checkUserHasSuperUserAccess',
                Piwik::$accessChecks[0]['method'] ?? null,
                "API::{$methodName}() must enforce checkUserHasSuperUserAccess() as its very first check."
            );
        }
        self::assertSame(0, $networkCalls, 'Denied API methods must make zero outbound requests.');

        // Authorized Super User verifyWebhookSample runs strictly offline (0 network calls)
        Piwik::resetTestState();
        $sample = $api->verifyWebhookSample($body, $sig, 1700000000, 1);
        self::assertTrue($sample['verified']);
        self::assertTrue($sample['is_trackable']);
        self::assertSame('ord-api-1', $sample['mapped_tracking']['tracking_params']['ec_id']);
        self::assertSame(0, $networkCalls, 'verifyWebhookSample() must remain 100% offline.');
        self::assertSame('checkUserHasSuperUserAccess', Piwik::$accessChecks[0]['method']);

        // Authorized Super User testConnection() verifies /v1/time + authenticated HMAC probe without returning secrets
        Piwik::resetTestState();
        $conn = $api->testConnection();
        self::assertTrue($conn['ok']);
        self::assertSame('GET /v1/invoices?limit=1', $conn['authenticated_probe']);
        self::assertSame(2, $networkCalls);
        self::assertSame('checkUserHasSuperUserAccess', Piwik::$accessChecks[0]['method']);
        $connJson = json_encode($conn, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('pk_test_k', $connJson);
        self::assertStringNotContainsString('sk_test_s', $connJson);

        // Authorized Super User remaining API methods work cleanly
        $res = $api->verifyWebhookPayload($body, $sig, 1);
        self::assertTrue($res['verified']);
        self::assertSame('inv_api_1', $api->getInvoiceStatus('inv_api_1', 1)['invoice_id']);
        self::assertSame(1700000000, $api->getServerTime()['unix_time']);

        // Failed API verification returns RFC 9457 ProblemDetails without legacy 'error' key
        $fail = $api->verifyWebhookPayload($body, 't=1700000000,v1=' . str_repeat('0', 64), 1);
        self::assertSame(401, $fail['status']);
        self::assertSame('invalid_webhook_signature', $fail['code']);
        self::assertArrayNotHasKey('error', $fail);
    }

    public function testDiagnosticChecksExtensionsOfflineFallsBackToPiwikTranslateAndNeverLeaksSecrets(): void
    {
        Piwik::$translations['PaymosPayments_DiagnosticExtensionsLabel'] = 'Translated Extensions Check';
        Piwik::$translations['PaymosPayments_DiagnosticConfigLabel'] = 'Translated Hygiene Check';

        $sys = new SystemSettings();
        $sys->environment->setValue('live');
        $sys->apiKey->setValue('pk_live_super_key_123');
        $sys->apiSecret->setValue('sk_live_super_secret_456');
        $sys->webhookSecret->setValue('whsec_super_hook_789');

        $diag = new PaymosDiagnostic(null, $sys, static fn(string $ext): bool => true);
        $results = $diag->execute();
        self::assertCount(2, $results);
        self::assertSame('Translated Extensions Check', $results[0]->label);
        self::assertSame('Translated Hygiene Check', $results[1]->label);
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

        // Switching environment + apiKey together in a single save MUST succeed in either field order
        // (no cross-field single-setter deadlock in Matomo 5 SystemSettings).
        $switchA = new SystemSettings();
        $switchA->environment->setValue('sandbox');
        $switchA->apiKey->setValue('pk_test_initial_key');
        $switchA->save();
        self::assertSame(1, $switchA->saveCalls);
        // Order 1: environment first, then apiKey
        $switchA->environment->setValue('live');
        $switchA->apiKey->setValue('pk_live_switched_key');
        $switchA->save();
        self::assertSame(2, $switchA->saveCalls);
        self::assertSame('live', $switchA->resolveActiveEnvironment());
        // Order 2: apiKey first, then environment
        $switchA->apiKey->setValue('pk_test_switched_back');
        $switchA->environment->setValue('sandbox');
        $switchA->save();
        self::assertSame(3, $switchA->saveCalls);
        self::assertSame('sandbox', $switchA->resolveActiveEnvironment());

        // Saving mismatched test key in live environment MUST be rejected before parent::save()
        $sys->apiKey->setValue('pk_test_wrong_env_key');
        $savesBefore = $sys->saveCalls;
        $rejectedMismatch = false;
        try {
            $sys->save();
        } catch (\Exception) {
            $rejectedMismatch = true;
        }
        self::assertTrue($rejectedMismatch, 'SystemSettings::save() must reject pk_test_* when environment=live');
        self::assertSame($savesBefore, $sys->saveCalls, 'parent::save() must not be called on environment/key mismatch');

        // Legacy persisted mismatched key in live environment still reports WARNING in PaymosDiagnostic
        self::assertNull($sys->resolveActiveEnvironment());
        $mismatchResults = $diag->execute();
        self::assertSame(DiagnosticResult::STATUS_WARNING, $mismatchResults[1]->status);
        self::assertStringNotContainsString('pk_test_wrong_env_key', $mismatchResults[1]->comment);
    }

    public function testWebhookProcessorEnforcesStrictBooleanIsTestAndActiveEnvironment(): void
    {
        $secret = 'whsec_matomo_env_secret';
        $liveSettings = new SystemSettings();
        $liveSettings->environment->setValue('live');
        $liveSettings->apiKey->setValue('pk_live_env_key');
        $liveSettings->webhookSecret->setValue($secret);

        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $store = new InMemoryDeduplicationStore(20);
        $dispatched = [];
        $processor = new WebhookProcessor(
            $liveSettings,
            $verifier,
            null,
            $store,
            static function (array $params) use (&$dispatched): void {
                $dispatched[] = $params;
            },
            static fn(): array => ['projectId' => 'prj_live_1', 'enableEcommerceAttribution' => true, 'trackRefunds' => true]
        );

        // 1. Sandbox invoice.paid (is_test: true) in live config -> 403 environment_mismatch, zero dispatches, zero dedup claim
        $sbBody = json_encode([
            'event_id' => 'evt_sb_in_live',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => 1700000000,
            'data' => [
                'invoice_id' => 'inv_sb_1',
                'project_id' => 'prj_live_1',
                'status' => 'paid',
                'is_test' => true,
                'order' => ['external_id' => 'ord-sb-1', 'amount' => '50.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sbSig = WebhookVerifier::sign($sbBody, $secret, 1700000000);
        $sbResp = $processor->handleWebhookRequest('POST', ['X-Webhook-Signature' => $sbSig], $sbBody, 1, 1700000000);
        self::assertSame(403, $sbResp['status']);
        self::assertSame('environment_mismatch', json_decode($sbResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertCount(0, $dispatched);
        self::assertSame(0, $store->count());

        // 2. Missing, null, int, and string is_test -> 400 invalid_payload, zero dispatches
        foreach ([
            ['invoice_id' => 'inv_m1', 'project_id' => 'prj_live_1', 'status' => 'paid', 'order' => ['external_id' => 'o1', 'amount' => '10.00', 'currency' => 'USD']],
            ['invoice_id' => 'inv_m2', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => null, 'order' => ['external_id' => 'o2', 'amount' => '10.00', 'currency' => 'USD']],
            ['invoice_id' => 'inv_m3', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 0, 'order' => ['external_id' => 'o3', 'amount' => '10.00', 'currency' => 'USD']],
            ['invoice_id' => 'inv_m4', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 'false', 'order' => ['external_id' => 'o4', 'amount' => '10.00', 'currency' => 'USD']],
        ] as $idx => $badData) {
            $badBody = json_encode([
                'event_id' => 'evt_bad_istest_' . $idx,
                'event_type' => 'invoice.paid',
                'version' => 1,
                'occurred_at' => 1700000000,
                'data' => $badData,
            ], JSON_THROW_ON_ERROR);
            $badSig = WebhookVerifier::sign($badBody, $secret, 1700000000);
            $badResp = $processor->handleWebhookRequest('POST', ['X-Webhook-Signature' => $badSig], $badBody, 1, 1700000000);
            self::assertSame(400, $badResp['status'], "Expected 400 for bad is_test case #{$idx}");
            self::assertSame('invalid_payload', json_decode($badResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        }
        self::assertCount(0, $dispatched);
        self::assertSame(0, $store->count());

        // 3. Sandbox config rejects live invoice.paid (is_test: false) -> 403 environment_mismatch
        $sbSettings = new SystemSettings();
        $sbSettings->environment->setValue('sandbox');
        $sbSettings->apiKey->setValue('pk_test_env_key');
        $sbSettings->webhookSecret->setValue($secret);
        $sbProc = new WebhookProcessor(
            $sbSettings,
            $verifier,
            null,
            new InMemoryDeduplicationStore(10),
            static function (array $params) use (&$dispatched): void {
                $dispatched[] = $params;
            },
            static fn(): array => ['projectId' => 'prj_live_1', 'enableEcommerceAttribution' => true, 'trackRefunds' => true]
        );
        $liveBody = json_encode([
            'event_id' => 'evt_live_in_sb',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => 1700000000,
            'data' => [
                'invoice_id' => 'inv_live_2',
                'project_id' => 'prj_live_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'ord-live-2', 'amount' => '50.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $liveSig = WebhookVerifier::sign($liveBody, $secret, 1700000000);
        $liveInSbResp = $sbProc->handleWebhookRequest('POST', ['X-Webhook-Signature' => $liveSig], $liveBody, 1, 1700000000);
        self::assertSame(403, $liveInSbResp['status']);
        self::assertSame('environment_mismatch', json_decode($liveInSbResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertCount(0, $dispatched);
    }

    public function testConsoleCommandsVerifyWebhookAndCheckTimeWithSettingsAndAuthProbe(): void
    {
        $secret = 'whsec_cli_secret';
        $body = '{"event_id":"evt_cli_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_cli_1","status":"paid","is_test":false,"order":{"external_id":"ord-cli-1","amount":"20.00","currency":"USD"}}}';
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

        $cliSettings = new SystemSettings();
        $cliSettings->webhookToleranceSeconds->setValue(120);

        $client = new ApiClient(
            'rk_test_cli_key',
            'sk_test_cli_secret',
            '',
            15,
            static fn(string $m, string $url): array => str_ends_with($url, '/v1/time')
                ? ['status' => 200, 'body' => '{"unix_time":1700000010}']
                : ['status' => 200, 'body' => '[{"currency":"USDT","available":"50.00"}]'],
            static fn(): int => 1700000000
        );
        $timeCmd = new CheckTime($client, $cliSettings, static fn(): int => 1700000000);
        self::assertSame('paymospayments:check-time', $timeCmd->getName());

        $timeOut = $timeCmd->runWithTestOptions();
        self::assertSame(0, $timeOut['exitCode']);
        self::assertStringContainsString('"within_tolerance": true', $timeOut['output']);
        self::assertStringContainsString('"webhook_tolerance_seconds": 120', $timeOut['output']);
        self::assertStringContainsString('https://api.paymos.io/v1/time', $timeOut['output']);

        $authOut = $timeCmd->runWithTestOptions(['test-auth' => '1']);
        self::assertSame(0, $authOut['exitCode']);
        self::assertStringContainsString('"authenticated_probe": "GET /v1/balances"', $authOut['output']);
        self::assertStringContainsString('"balance_asset_count": 1', $authOut['output']);
        self::assertStringNotContainsString('rk_test_cli_key', $authOut['output']);
        self::assertStringNotContainsString('sk_test_cli_secret', $authOut['output']);
    }
}
