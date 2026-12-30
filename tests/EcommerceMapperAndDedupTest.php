<?php

/**
 * PaymosPayments for Matomo 5 — EcommerceMapper & DeduplicationStore Tests
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Tests;

use PHPUnit\Framework\TestCase;
use Piwik\Option;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\DeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\EcommerceMapper;
use Piwik\Plugins\PaymosPayments\Lib\InMemoryDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\MatomoOptionDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\WebhookProcessor;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use ReflectionProperty;
use RuntimeException;

final class EcommerceMapperAndDedupTest extends TestCase
{
    public function testMapsSettledInvoicePaidWithBotsCidCdtGuardAndCustomDimensions(): void
    {
        $mapper = new EcommerceMapper();
        $event = [
            'event_id' => 'evt_paid_1',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => 1739281200,
            'data' => [
                'invoice_id' => 'inv_5CcyDYmMUGtzYL10q0Iimr',
                'project_id' => 'prj_1',
                'status' => 'paid',
                'is_final' => true,
                'is_test' => false,
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_5CcyDYmMUGtzYL10q0Iimr',
                'order' => [
                    'external_id' => 'order-12345',
                    'client_id' => 'customer-67890',
                    'amount' => '100.00',
                    'currency' => 'USD',
                ],
                'payment' => [
                    'currency' => 'USDT',
                    'network' => 'TRC20',
                    'paid' => '100.00',
                    'expected' => '100.00',
                ],
                'completed_at' => 1739281200,
            ],
        ];

        $mapped = $mapper->mapEvent($event, 3, [
            'now' => 1739281230,
            'customDimensions' => [
                'currency' => 1,
                'network' => 2,
                'payment_status' => 3,
                'environment' => 4,
            ],
        ]);

        self::assertIsArray($mapped);
        self::assertSame('ecommerce_order', $mapped['kind']);
        self::assertSame('evt:evt_paid_1', $mapped['deduplication_key']);
        self::assertSame('inv:inv_5CcyDYmMUGtzYL10q0Iimr', $mapped['business_key']);

        $params = $mapped['tracking_params'];
        self::assertSame(3, $params['idsite']);
        self::assertSame(1, $params['rec']);
        self::assertSame(1, $params['bots']);
        self::assertSame(0, $params['idgoal']);
        self::assertSame('order-12345', $params['ec_id']);
        self::assertSame('100.00', $params['revenue']);
        self::assertSame('100.00', $params['ec_st']);
        self::assertSame('customer-67890', $params['uid']);
        self::assertArrayNotHasKey('cid', $params);
        self::assertSame('2025-02-11 13:40:00', $params['cdt']);
        self::assertSame('https://checkout.paymos.io/invoice/inv_5CcyDYmMUGtzYL10q0Iimr', $params['url']);
        self::assertSame('USDT', $params['dimension1']);
        self::assertSame('TRC20', $params['dimension2']);
        self::assertSame('paid', $params['dimension3']);
        self::assertSame('live', $params['dimension4']);

        // Without client_id, deterministic 16-hex cid is derived from siteId + ecId
        $noUidEvent = $event;
        unset($noUidEvent['data']['order']['client_id']);
        $mappedNoUid = $mapper->mapEvent($noUidEvent, 3, ['now' => 1739281230]);
        self::assertIsArray($mappedNoUid);
        self::assertArrayNotHasKey('uid', $mappedNoUid['tracking_params']);
        self::assertSame(
            substr(hash('sha256', 'paymos:3:order-12345'), 0, 16),
            $mappedNoUid['tracking_params']['cid']
        );
        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/', (string) $mappedNoUid['tracking_params']['cid']);

        // Historical timestamp older than 3600s omits cdt on unauthenticated tracking requests,
        // unless allowHistoricalCdt is explicitly enabled.
        $oldMapped = $mapper->mapEvent($event, 3, ['now' => 1739281200 + 7200]);
        self::assertIsArray($oldMapped);
        self::assertArrayNotHasKey('cdt', $oldMapped['tracking_params']);

        $historicalAllowed = $mapper->mapEvent($event, 3, [
            'now' => 1739281200 + 7200,
            'allowHistoricalCdt' => true,
        ]);
        self::assertIsArray($historicalAllowed);
        self::assertSame('2025-02-11 13:40:00', $historicalAllowed['tracking_params']['cdt']);

        $items = json_decode((string) $params['ec_items'], true, 16, JSON_THROW_ON_ERROR);
        self::assertCount(1, $items);
        self::assertSame('inv_5CcyDYmMUGtzYL10q0Iimr', $items[0][0]);
        self::assertSame(['USDT', 'TRC20'], $items[0][2]);
        self::assertSame(100.0, (float) $items[0][3]);
        self::assertSame(1, $items[0][4]);

        $query = EcommerceMapper::buildTrackingQuery($params);
        self::assertStringContainsString('idgoal=0', $query);
        self::assertStringContainsString('bots=1', $query);
        self::assertStringContainsString('ec_id=order-12345', $query);
    }

    public function testMapsOverpaidCryptoInvoiceUsingFullPaidAmount(): void
    {
        $mapper = new EcommerceMapper();
        $event = [
            'event_id' => 'evt_over_1',
            'event_type' => 'invoice.paid_over',
            'version' => 1,
            'occurred_at' => 1700000000,
            'data' => [
                'invoice_id' => 'inv_over_1',
                'status' => 'paid_over',
                'is_test' => false,
                'order' => [
                    'external_id' => 'ord-over-1',
                    'amount' => '50.00',
                    'currency' => 'USDC',
                ],
                'payment' => [
                    'currency' => 'USDC',
                    'network' => 'BASE',
                    'expected' => '50.00',
                    'paid' => '55.25',
                ],
            ],
        ];

        $mapped = $mapper->mapEvent($event, 1, ['now' => 1700000010]);
        self::assertIsArray($mapped);
        self::assertSame('55.25', $mapped['tracking_params']['revenue']);
        self::assertSame(1, $mapped['tracking_params']['bots']);
        self::assertSame('Paymos Payment Confirmed (Overpaid)', $mapped['tracking_params']['action_name']);

        // When trackOverpaidAsPaid is false, overpaid invoice does not emit an Ecommerce order
        self::assertNull($mapper->mapEvent($event, 1, ['trackOverpaidAsPaid' => false]));
    }

    public function testIgnoresNonSettledAndCancelledInvoiceEvents(): void
    {
        $mapper = new EcommerceMapper();
        foreach ([
            'invoice.awaiting_payment',
            'invoice.confirming',
            'invoice.underpaid_waiting',
            'invoice.underpaid',
            'invoice.expired',
            'invoice.cancelled',
            'payment_channel.deposit.confirmed',
        ] as $eventType) {
            $event = [
                'event_id' => 'evt_skip_' . md5($eventType),
                'event_type' => $eventType,
                'version' => 1,
                'occurred_at' => 1700000000,
                'data' => [
                    'invoice_id' => 'inv_skip_1',
                    'status' => 'expired',
                    'is_test' => false,
                    'order' => ['external_id' => 'ord-skip', 'amount' => '50.00', 'currency' => 'USD'],
                ],
            ];
            self::assertNull($mapper->mapEvent($event, 1), "Event {$eventType} must not emit Ecommerce revenue.");
        }
    }

    public function testMapsLatePaymentAndFailsClosedOnMalformedLateAmount(): void
    {
        $mapper = new EcommerceMapper();
        $event = [
            'event_id' => 'evt_late_1',
            'event_type' => 'invoice.paid_late',
            'version' => 1,
            'occurred_at' => 1700000000,
            'data' => [
                'invoice_id' => 'inv_late_1',
                'status' => 'expired',
                'paid_late_at' => 1700003600,
                'is_test' => false,
                'order' => ['external_id' => 'ord-late-1', 'amount' => '42.00', 'currency' => 'USD'],
                'payment' => ['currency' => 'USDT', 'network' => 'ERC20', 'paid' => '42.00'],
            ],
        ];

        // Default: note-only event without idgoal=0, with bots=1 and deterministic cid
        $note = $mapper->mapEvent($event, 1, ['now' => 1700003610]);
        self::assertIsArray($note);
        self::assertSame('late_payment_note', $note['kind']);
        self::assertArrayNotHasKey('idgoal', $note['tracking_params']);
        self::assertSame(1, $note['tracking_params']['bots']);
        self::assertSame('invoice.paid_late', $note['tracking_params']['e_a']);
        self::assertSame('42.00', $note['tracking_params']['e_v']);
        self::assertSame(gmdate('Y-m-d H:i:s', 1700003600), $note['tracking_params']['cdt']);
        self::assertSame(EcommerceMapper::deriveVisitorId(1, 'ord-late-1'), $note['tracking_params']['cid']);

        // Explicit opt-in: dedicated Ecommerce order
        $order = $mapper->mapEvent($event, 1, ['trackLatePaymentsAsOrder' => true, 'now' => 1700003610]);
        self::assertIsArray($order);
        self::assertSame('ecommerce_order', $order['kind']);
        self::assertSame(0, $order['tracking_params']['idgoal']);
        self::assertSame(1, $order['tracking_params']['bots']);
        self::assertSame('ord-late-1-late', $order['tracking_params']['ec_id']);
        self::assertSame('42.00', $order['tracking_params']['revenue']);

        // Fail closed on negative, zero, NaN, or malformed payment.paid in late payment note
        foreach (['-5.00', '0', 'NaN', 'bad_amt'] as $badPaid) {
            $badLate = $event;
            $badLate['data']['payment']['paid'] = $badPaid;
            try {
                $mapper->mapEvent($badLate, 1, ['now' => 1700003610]);
                self::fail("Expected PaymosException for malformed late payment amount: {$badPaid}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_amount', $e->problem->code);
            }
        }
    }

    public function testMapsCompletedInvoiceRefundWithoutDuplicateZeroDollarOrder(): void
    {
        $mapper = new EcommerceMapper();
        $refundEvent = [
            'event_id' => 'evt_refund_1',
            'event_type' => 'withdrawal.completed',
            'version' => 1,
            'occurred_at' => 1767225932,
            'data' => [
                'withdrawal_id' => 'wdr_6Qm2fK8xR4vN7cT1bY9dL5',
                'invoice_id' => 'inv_7K2M9P4Q8R1X5Z3A0bC2dE',
                'mode' => 'full',
                'external_order_id' => 'refund-1042-full',
                'status' => 'completed',
                'is_final' => true,
                'is_test' => false,
                'amount' => '100.00',
                'currency' => 'USDT',
                'network' => 'TRC20',
                'type' => 'refund',
                'completed_at' => 1767225932,
            ],
        ];

        $mapped = $mapper->mapEvent($refundEvent, 2, [
            'trackRefunds' => true,
            'now' => 1767225950,
            'customDimensions' => ['refund_mode' => 5],
        ]);
        self::assertIsArray($mapped);
        self::assertSame('refund_event', $mapped['kind']);
        self::assertSame('evt:evt_refund_1', $mapped['deduplication_key']);
        self::assertSame(1, $mapped['tracking_params']['bots']);
        self::assertSame('Paymos Ecommerce', $mapped['tracking_params']['e_c']);
        self::assertSame('Refund Completed', $mapped['tracking_params']['e_a']);
        self::assertSame('100.00', $mapped['tracking_params']['e_v']);
        self::assertSame('full', $mapped['tracking_params']['dimension5']);
        self::assertArrayNotHasKey('order_adjustment_params', $mapped);
        self::assertArrayNotHasKey('idgoal', $mapped['tracking_params']);

        // Disabled via measurable setting
        self::assertNull($mapper->mapEvent($refundEvent, 2, ['trackRefunds' => false]));

        // Non-refund ordinary merchant payout MUST be ignored
        $ordinaryPayout = [
            'event_id' => 'evt_wdr_plain',
            'event_type' => 'withdrawal.completed',
            'version' => 1,
            'occurred_at' => 1767225932,
            'data' => [
                'withdrawal_id' => 'wdr_plain_1',
                'status' => 'completed',
                'is_test' => false,
                'amount' => '250.00',
                'currency' => 'USDT',
                'network' => 'TRC20',
            ],
        ];
        self::assertNull($mapper->mapEvent($ordinaryPayout, 2));
    }

    public function testFailsClosedOnNegativeZeroOrMalformedAmounts(): void
    {
        $mapper = new EcommerceMapper();

        foreach (['-10.00', '0', '0.00', 'NaN', 'INF', '1e5', '1,000.00', 'abc', '-0.01'] as $badAmount) {
            $event = [
                'event_id' => 'evt_bad_amt',
                'event_type' => 'invoice.paid',
                'version' => 1,
                'occurred_at' => 1700000000,
                'data' => [
                    'invoice_id' => 'inv_bad',
                    'status' => 'paid',
                    'is_test' => false,
                    'order' => ['external_id' => 'ord-1', 'amount' => $badAmount, 'currency' => 'USD'],
                ],
            ];

            try {
                $mapper->mapEvent($event, 1, ['now' => 1700000010]);
                self::fail("Expected PaymosException for invalid amount: {$badAmount}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_amount', $e->problem->code);
            }
        }
    }

    public function testBoundedInMemoryAndLockGuardedMatomoOptionDeduplicationStores(): void
    {
        $mem = new InMemoryDeduplicationStore(2);
        self::assertTrue($mem->claim('evt:1', 60, 1000));
        self::assertFalse($mem->claim('evt:1', 60, 1030));
        self::assertTrue($mem->has('evt:1', 1030));
        $mem->release('evt:1');
        self::assertFalse($mem->has('evt:1', 1030));
        self::assertTrue($mem->claim('evt:1', 60, 1030));
        self::assertFalse($mem->has('evt:1', 1091)); // expired
        self::assertTrue($mem->claim('evt:1', 60, 1091)); // reclaimable after TTL

        // Capacity bound evicts oldest when full
        self::assertTrue($mem->claim('evt:2', 60, 1091));
        self::assertTrue($mem->claim('evt:3', 60, 1091));
        self::assertSame(2, $mem->count());

        // Matomo option-backed store adapter with concurrency lock acquisition & guaranteed unlock
        $backing = [];
        $lockEvents = [];
        $fakeLock = new class ($lockEvents) {
            /** @var list<string> */
            private array $events;

            /** @param list<string> $events */
            public function __construct(array &$events)
            {
                $this->events = &$events;
            }

            public function acquireLock(string $id, int $ttl): bool
            {
                $this->events[] = 'acquire:' . $id . ':' . $ttl;

                return true;
            }

            public function unlock(): bool
            {
                $this->events[] = 'unlock';

                return true;
            }
        };

        $optStore = new MatomoOptionDeduplicationStore(
            'PaymosPayments.TestEvents',
            10,
            static function (string $name) use (&$backing): string|false {
                return $backing[$name] ?? false;
            },
            static function (string $name, string $val) use (&$backing): void {
                $backing[$name] = $val;
            },
            static fn(): object => $fakeLock
        );

        self::assertTrue($optStore->claim('evt:opt-1', 300, 2000));
        self::assertFalse($optStore->claim('evt:opt-1', 300, 2100));
        self::assertTrue($optStore->has('evt:opt-1', 2100));
        $optStore->release('evt:opt-1');
        self::assertFalse($optStore->has('evt:opt-1', 2100));
        self::assertTrue($optStore->claim('evt:opt-1', 300, 2100));
        self::assertArrayHasKey('PaymosPayments.TestEvents', $backing);

        // Lock acquired and unlocked around every claim() and release()
        self::assertSame([
            'acquire:PaymosPayments.TestEvents:15',
            'unlock',
            'acquire:PaymosPayments.TestEvents:15',
            'unlock',
            'acquire:PaymosPayments.TestEvents:15',
            'unlock',
            'acquire:PaymosPayments.TestEvents:15',
            'unlock',
        ], $lockEvents);

        // Default Option reader clears cached option before reading to prevent stale singleton cache
        Option::resetTestState();
        $defaultStore = new MatomoOptionDeduplicationStore('PaymosPayments.LiveCacheTest', 10);
        self::assertTrue($defaultStore->claim('evt:live-1', 300, 3000));
        self::assertFalse($defaultStore->claim('evt:live-1', 300, 3050));
        self::assertContains('PaymosPayments.LiveCacheTest', Option::$clearedOptions);
        self::assertGreaterThan(1, count(Option::$clearedOptions));

        // Lock::execute() retry path: succeeds cleanly AND propagates callback exceptions untouched (NOT wrapped as 503)
        $executeCalls = [];
        $retryingLock = new class ($executeCalls) {
            /** @var list<string> */
            private array $calls;

            /** @param list<string> $calls */
            public function __construct(array &$calls)
            {
                $this->calls = &$calls;
            }

            public function execute(string $id, callable $callback): mixed
            {
                $this->calls[] = 'execute:' . $id;

                return $callback();
            }
        };

        $throwingWriterStore = new MatomoOptionDeduplicationStore(
            'PaymosPayments.ExecTest',
            10,
            static fn(): string|false => false,
            static function (): void {
                throw new RuntimeException('DB write error inside callback');
            },
            static fn(): object => $retryingLock
        );
        try {
            $throwingWriterStore->claim('evt:boom', 300, 3000);
            self::fail('Expected RuntimeException from callback to propagate untouched.');
        } catch (RuntimeException $e) {
            self::assertSame('DB write error inside callback', $e->getMessage());
            self::assertFalse($e instanceof PaymosException, 'Callback error must NOT be misclassified as 503 dedup_lock_unavailable.');
        }
        self::assertSame(['execute:PaymosPayments.ExecTest'], $executeCalls);

        // Lock::execute() acquisition timeout throws 503 dedup_lock_unavailable
        $timeoutLock = new class () {
            public function execute(string $id, callable $callback): mixed
            {
                throw new RuntimeException('MaxNumberOfAttemptsReached');
            }
        };
        $timeoutStore = new MatomoOptionDeduplicationStore(
            'PaymosPayments.TimeoutTest',
            10,
            static fn(): string|false => false,
            static function (): void {
            },
            static fn(): object => $timeoutLock
        );
        try {
            $timeoutStore->claim('evt:timeout', 300, 3000);
            self::fail('Expected 503 dedup_lock_unavailable when Lock::execute() times out.');
        } catch (PaymosException $e) {
            self::assertSame(503, $e->problem->status);
            self::assertSame('dedup_lock_unavailable', $e->problem->code);
        }

        // D8-05: Two-phase commit-aware acquire / commit / owner-fenced release across BOTH stores
        $optBacking = [];
        $stores = [
            'memory' => new InMemoryDeduplicationStore(10),
            'option' => new MatomoOptionDeduplicationStore(
                'PaymosPayments.TwoPhaseTest',
                10,
                static function (string $name) use (&$optBacking): string|false {
                    return $optBacking[$name] ?? false;
                },
                static function (string $name, string $val) use (&$optBacking): void {
                    $optBacking[$name] = $val;
                }
            ),
        ];

        foreach ($stores as $label => $twoPhaseStore) {
            // 1. Worker A acquires in_progress lease (60s)
            $acqA = $twoPhaseStore->acquire('evt:two-phase', 60, 5000);
            self::assertSame(DeduplicationStore::STATUS_ACQUIRED, $acqA['status'], "{$label}: first acquire must succeed");
            self::assertIsString($acqA['token']);
            self::assertTrue($twoPhaseStore->has('evt:two-phase', 5010), "{$label}: in_progress lease must be visible in has()");

            // 2. Concurrent Worker B sees in_progress (NOT committed!)
            $acqB = $twoPhaseStore->acquire('evt:two-phase', 60, 5010);
            self::assertSame(DeduplicationStore::STATUS_IN_PROGRESS, $acqB['status'], "{$label}: concurrent retry must see in_progress");
            self::assertNull($acqB['token']);

            // 3. Stalled Worker A lease expires at t=5061; Worker C reclaims with new owner token
            $acqC = $twoPhaseStore->acquire('evt:two-phase', 60, 5061);
            self::assertSame(DeduplicationStore::STATUS_ACQUIRED, $acqC['status'], "{$label}: expired lease must be reclaimable");
            self::assertIsString($acqC['token']);
            self::assertTrue($acqC['token'] !== $acqA['token']);

            // 4. Stalled Worker A calling owner-fenced release() or commit() MUST NOT delete/overwrite Worker C's lease
            $twoPhaseStore->release('evt:two-phase', $acqA['token']);
            self::assertSame(
                DeduplicationStore::STATUS_IN_PROGRESS,
                $twoPhaseStore->acquire('evt:two-phase', 60, 5070)['status'],
                "{$label}: wrong-owner release must not delete active lease"
            );
            self::assertFalse(
                $twoPhaseStore->commit('evt:two-phase', $acqA['token'], 604800, 5070),
                "{$label}: wrong-owner commit must fail"
            );

            // 5. Worker C commits -> 7d TTL; subsequent acquire sees committed; owner-fenced release NEVER deletes committed
            self::assertTrue($twoPhaseStore->commit('evt:two-phase', $acqC['token'], 604800, 5075));
            self::assertSame(
                DeduplicationStore::STATUS_COMMITTED,
                $twoPhaseStore->acquire('evt:two-phase', 60, 5080)['status'],
                "{$label}: committed key must return STATUS_COMMITTED"
            );
            $twoPhaseStore->release('evt:two-phase', $acqC['token']);
            self::assertSame(
                DeduplicationStore::STATUS_COMMITTED,
                $twoPhaseStore->acquire('evt:two-phase', 60, 5090)['status'],
                "{$label}: owner-fenced release must never delete committed key"
            );

            // 6. Owner-fenced release of active in_progress lease works cleanly on failure
            $acqFail = $twoPhaseStore->acquire('evt:fail-release', 60, 5100);
            self::assertSame(DeduplicationStore::STATUS_ACQUIRED, $acqFail['status']);
            $twoPhaseStore->release('evt:fail-release', $acqFail['token']);
            self::assertFalse($twoPhaseStore->has('evt:fail-release', 5101));
            self::assertSame(
                DeduplicationStore::STATUS_ACQUIRED,
                $twoPhaseStore->acquire('evt:fail-release', 60, 5101)['status'],
                "{$label}: released lease must be immediately re-acquirable"
            );
        }

        // Legacy bare-int JSON option entry upgrades seamlessly as committed
        $legacyHash = hash('sha256', 'evt:legacy-int');
        $legacyBacking = ['PaymosPayments.LegacyUpgrade' => json_encode([$legacyHash => 600000], JSON_THROW_ON_ERROR)];
        $legacyStore = new MatomoOptionDeduplicationStore(
            'PaymosPayments.LegacyUpgrade',
            10,
            static fn(string $name): string|false => $legacyBacking[$name] ?? false,
            static function (string $name, string $val) use (&$legacyBacking): void {
                $legacyBacking[$name] = $val;
            }
        );
        self::assertSame(
            DeduplicationStore::STATUS_COMMITTED,
            $legacyStore->acquire('evt:legacy-int', 60, 5000)['status']
        );
    }

    public function testFailsClosedOnMissingNonBoolIsTestSandboxInLiveAndEnvironmentApiKeyMismatch(): void
    {
        $mapper = new EcommerceMapper();
        $basePaid = [
            'event_id' => 'evt_env_mapper_1',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => 1700000000,
            'data' => [
                'invoice_id' => 'inv_env_1',
                'status' => 'paid',
                'order' => ['external_id' => 'ord-env-1', 'amount' => '99.00', 'currency' => 'USD'],
            ],
        ];

        // 1. Missing, null, integer, or string is_test MUST drop fail-closed even when ignoreTestEvents is false or true
        foreach ([
            'missing' => null,
            'null' => ['is_test' => null],
            'int_0' => ['is_test' => 0],
            'int_1' => ['is_test' => 1],
            'str_false' => ['is_test' => 'false'],
            'str_true' => ['is_test' => 'true'],
        ] as $label => $extra) {
            $ev = $basePaid;
            if (is_array($extra)) {
                $ev['data'] = array_merge($ev['data'], $extra);
            }
            self::assertNull($mapper->mapEvent($ev, 1, ['now' => 1700000010]), "Missing/non-bool is_test ({$label}) must fail closed");
            self::assertNull(
                $mapper->mapEvent($ev, 1, ['now' => 1700000010, 'ignoreTestEvents' => true, 'expectedEnvironment' => 'live']),
                "Missing/non-bool is_test ({$label}) must fail closed in live mode"
            );
        }

        // 2. Sandbox event (is_test: true) dropped when ignoreTestEvents=true or expectedEnvironment='live'
        $sandboxPaid = $basePaid;
        $sandboxPaid['data']['is_test'] = true;
        self::assertNull($mapper->mapEvent($sandboxPaid, 1, ['now' => 1700000010, 'ignoreTestEvents' => true]));
        self::assertNull($mapper->mapEvent($sandboxPaid, 1, ['now' => 1700000010, 'expectedEnvironment' => 'live']));
        $mappedSandbox = $mapper->mapEvent($sandboxPaid, 1, ['now' => 1700000010, 'expectedEnvironment' => 'sandbox']);
        self::assertIsArray($mappedSandbox);

        // 3. Live event (is_test: false) dropped when expectedEnvironment='sandbox'
        $livePaid = $basePaid;
        $livePaid['data']['is_test'] = false;
        self::assertNull($mapper->mapEvent($livePaid, 1, ['now' => 1700000010, 'expectedEnvironment' => 'sandbox']));
        $mappedLive = $mapper->mapEvent($livePaid, 1, ['now' => 1700000010, 'ignoreTestEvents' => true, 'expectedEnvironment' => 'live']);
        self::assertIsArray($mappedLive);

        // 4. SystemSettings::save() enforces environment vs apiKey prefix consistency without single-setter deadlock
        $liveSettings = new SystemSettings();
        $liveSettings->environment->setValue('live');
        $liveSettings->apiKey->setValue('pk_test_mismatch_1');
        $rejectedTestInLive = false;
        try {
            $liveSettings->save();
        } catch (\Exception) {
            $rejectedTestInLive = true;
        }
        self::assertTrue($rejectedTestInLive, 'SystemSettings::save() must reject pk_test_* when environment=live');
        self::assertSame(0, $liveSettings->saveCalls);

        $sandboxSettings = new SystemSettings();
        $sandboxSettings->environment->setValue('sandbox');
        $sandboxSettings->apiKey->setValue('pk_live_mismatch_1');
        $rejectedLiveInSandbox = false;
        try {
            $sandboxSettings->save();
        } catch (\Exception) {
            $rejectedLiveInSandbox = true;
        }
        self::assertTrue($rejectedLiveInSandbox, 'SystemSettings::save() must reject pk_live_* when environment=sandbox');
        self::assertSame(0, $sandboxSettings->saveCalls);

        // Switching both fields together before save() succeeds without deadlock
        $sandboxSettings->apiKey->setValue('pk_test_consistent_1');
        $sandboxSettings->save();
        self::assertSame(1, $sandboxSettings->saveCalls);
        $sandboxSettings->environment->setValue('live');
        $rejectedEnvFlip = false;
        try {
            $sandboxSettings->save();
        } catch (\Exception) {
            $rejectedEnvFlip = true;
        }
        self::assertTrue($rejectedEnvFlip, 'SystemSettings::save() must reject switching environment to live while pk_test_* is configured');
        self::assertSame(1, $sandboxSettings->saveCalls);

        $sandboxSettings->apiKey->setValue('pk_live_consistent_1');
        $sandboxSettings->save();
        self::assertSame(2, $sandboxSettings->saveCalls);
        self::assertSame('live', $sandboxSettings->resolveActiveEnvironment());

        // 5. WebhookProcessor fails closed when stored settings have conflicting environment & apiKey
        $secret = 'whsec_matomo_mismatch_secret';
        $liveSettings->apiKey->setValue('pk_live_valid_1');
        $liveSettings->webhookSecret->setValue($secret);

        // Simulate legacy DB row where environment='live' and apiKey='pk_test_legacy' coexist
        $valProp = new ReflectionProperty($liveSettings->apiKey, 'value');
        $valProp->setAccessible(true);
        $valProp->setValue($liveSettings->apiKey, 'pk_test_legacy_mismatch');
        self::assertNull($liveSettings->resolveActiveEnvironment());

        $dispatched = [];
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $processor = new WebhookProcessor(
            $liveSettings,
            $verifier,
            null,
            new InMemoryDeduplicationStore(10),
            static function (array $params) use (&$dispatched): void {
                $dispatched[] = $params;
            },
            static fn(): array => ['projectId' => '', 'enableEcommerceAttribution' => true, 'trackRefunds' => true]
        );
        $body = json_encode($livePaid, JSON_THROW_ON_ERROR);
        $sig = WebhookVerifier::sign($body, $secret, 1700000000);
        $resp = $processor->handleWebhookRequest('POST', ['X-Webhook-Signature' => $sig], $body, 1, 1700000000);
        self::assertSame(403, $resp['status']);
        self::assertSame('environment_mismatch', json_decode($resp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertCount(0, $dispatched);
    }
}
