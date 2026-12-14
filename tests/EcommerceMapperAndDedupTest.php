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
use Piwik\Plugins\PaymosPayments\Lib\EcommerceMapper;
use Piwik\Plugins\PaymosPayments\Lib\InMemoryDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\MatomoOptionDeduplicationStore;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;

final class EcommerceMapperAndDedupTest extends TestCase
{
    public function testMapsSettledInvoicePaidWithCustomDimensions(): void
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
            'customDimensions' => [
                'asset' => 1,
                'network' => 2,
                'invoice_id' => 3,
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
        self::assertSame(0, $params['idgoal']);
        self::assertSame('order-12345', $params['ec_id']);
        self::assertSame('100.00', $params['revenue']);
        self::assertSame('100.00', $params['ec_st']);
        self::assertSame('customer-67890', $params['uid']);
        self::assertSame('2025-02-11 13:40:00', $params['cdt']);
        self::assertSame('https://checkout.paymos.io/invoice/inv_5CcyDYmMUGtzYL10q0Iimr', $params['url']);
        self::assertSame('USDT', $params['dimension1']);
        self::assertSame('TRC20', $params['dimension2']);
        self::assertSame('inv_5CcyDYmMUGtzYL10q0Iimr', $params['dimension3']);
        self::assertSame('live', $params['dimension4']);

        $items = json_decode((string) $params['ec_items'], true, 16, JSON_THROW_ON_ERROR);
        self::assertCount(1, $items);
        self::assertSame('inv_5CcyDYmMUGtzYL10q0Iimr', $items[0][0]);
        self::assertSame(['USDT', 'TRC20'], $items[0][2]);
        self::assertSame(100.0, (float) $items[0][3]);
        self::assertSame(1, $items[0][4]);

        $query = EcommerceMapper::buildTrackingQuery($params);
        self::assertStringContainsString('idgoal=0', $query);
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

        $mapped = $mapper->mapEvent($event, 1);
        self::assertIsArray($mapped);
        self::assertSame('55.25', $mapped['tracking_params']['revenue']);
        self::assertSame('Paymos Payment Confirmed (Overpaid)', $mapped['tracking_params']['action_name']);
    }

    public function testMapsLatePaymentAsNoteByDefaultAndOrderWhenOptedIn(): void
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

        // Default: note-only event without idgoal=0
        $note = $mapper->mapEvent($event, 1);
        self::assertIsArray($note);
        self::assertSame('late_payment_note', $note['kind']);
        self::assertArrayNotHasKey('idgoal', $note['tracking_params']);
        self::assertSame('invoice.paid_late', $note['tracking_params']['e_a']);
        self::assertSame(gmdate('Y-m-d H:i:s', 1700003600), $note['tracking_params']['cdt']);

        // Explicit opt-in: dedicated Ecommerce order
        $order = $mapper->mapEvent($event, 1, ['trackLatePaymentsAsOrder' => true]);
        self::assertIsArray($order);
        self::assertSame('ecommerce_order', $order['kind']);
        self::assertSame(0, $order['tracking_params']['idgoal']);
        self::assertSame('ord-late-1-late', $order['tracking_params']['ec_id']);
        self::assertSame('42.00', $order['tracking_params']['revenue']);
    }

    public function testMapsCompletedInvoiceRefundAndIgnoresOrdinaryWithdrawals(): void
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
            'updateOrderOnFullRefund' => true,
            'customDimensions' => ['refund_mode' => 5],
        ]);
        self::assertIsArray($mapped);
        self::assertSame('refund_event', $mapped['kind']);
        self::assertSame('evt:evt_refund_1', $mapped['deduplication_key']);
        self::assertSame('Refund Completed', $mapped['tracking_params']['e_a']);
        self::assertSame('100.00', $mapped['tracking_params']['e_v']);
        self::assertSame('full', $mapped['tracking_params']['dimension5']);
        self::assertArrayHasKey('order_adjustment_params', $mapped);
        self::assertSame(0, $mapped['order_adjustment_params']['idgoal']);
        self::assertSame('0.00', $mapped['order_adjustment_params']['revenue']);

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
                    'order' => ['external_id' => 'ord-1', 'amount' => $badAmount, 'currency' => 'USD'],
                ],
            ];

            try {
                $mapper->mapEvent($event, 1);
                self::fail("Expected PaymosException for invalid amount: {$badAmount}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_amount', $e->problem->code);
            }
        }
    }

    public function testBoundedInMemoryAndMatomoOptionDeduplicationStores(): void
    {
        $mem = new InMemoryDeduplicationStore(2);
        self::assertTrue($mem->claim('evt:1', 60, 1000));
        self::assertFalse($mem->claim('evt:1', 60, 1030));
        self::assertTrue($mem->has('evt:1', 1030));
        self::assertFalse($mem->has('evt:1', 1061)); // expired
        self::assertTrue($mem->claim('evt:1', 60, 1061)); // reclaimable after TTL

        // Capacity bound evicts oldest when full
        self::assertTrue($mem->claim('evt:2', 60, 1061));
        self::assertTrue($mem->claim('evt:3', 60, 1061));
        self::assertSame(2, $mem->count());

        // Matomo option-backed store adapter
        $backing = [];
        $optStore = new MatomoOptionDeduplicationStore(
            'PaymosPayments.TestEvents',
            10,
            static function (string $name) use (&$backing): string|false {
                return $backing[$name] ?? false;
            },
            static function (string $name, string $val) use (&$backing): void {
                $backing[$name] = $val;
            }
        );

        self::assertTrue($optStore->claim('evt:opt-1', 300, 2000));
        self::assertFalse($optStore->claim('evt:opt-1', 300, 2100));
        self::assertTrue($optStore->has('evt:opt-1', 2100));
        self::assertArrayHasKey('PaymosPayments.TestEvents', $backing);
    }
}
