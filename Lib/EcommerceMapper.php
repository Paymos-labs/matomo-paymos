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
 * Maps verified Paymos webhook payloads to Matomo Tracking HTTP API parameters.
 *
 * Supported mappings:
 * - Settled invoice conversions (`invoice.paid`, `invoice.paid_over`) -> Matomo Ecommerce order (`idgoal=0`)
 * - Late payments (`invoice.paid_late`) -> note-only Matomo Custom Event by default (preserving Paymos canon
 *   that late payments do not mutate terminal expired/underpaid status), or opt-in Ecommerce order
 * - Completed invoice refunds (`withdrawal.completed` with `data.type === "refund"`) -> canonical Matomo
 *   `Paymos Ecommerce / Refund Completed` event (`e_v = refundAmount`) without creating duplicate `$0.00` orders
 *
 * Tracking attribution invariants:
 * - Sets `bots=1` so Matomo's DeviceDetector does not drop Paymos server-to-server webhook dispatches.
 * - Sets a deterministic 16-hex `cid` (`substr(hash('sha256', "paymos:{$siteId}:{$ecId}"), 0, 16)`) when
 *   `uid` is absent so distinct buyers do not collapse into a single visit under Paymos's egress IP.
 * - Guards `cdt` against Matomo's `tracking_requests_require_authentication_when_custom_timestamp_newer_than`
 *   limit: omits `cdt` when older than `Constants::MAX_UNAUTHENTICATED_CDT_AGE_SECONDS` (3600s) unless
 *   `allowHistoricalCdt` is explicitly enabled for authenticated / super-user contexts.
 * - Fails closed on negative, zero, NaN, infinite, or malformed amounts and derives deterministic
 *   idempotent deduplication keys from verified `event_id`.
 */
final class EcommerceMapper
{
    /**
     * Map a verified Paymos webhook envelope to Matomo Tracking API parameters.
     *
     * Returns null when the event does not produce a Matomo tracking action (for example:
     * `invoice.confirming`, `invoice.expired`, `invoice.cancelled`, `invoice.underpaid`,
     * non-refund `withdrawal.*`, `payment_channel.*`, refunds when `trackRefunds` is false,
     * overpaid invoices when `trackOverpaidAsPaid` is false, or sandbox events when
     * `ignoreTestEvents` is true).
     *
     * @param array<string, mixed> $event Verified webhook envelope from WebhookVerifier::verifyAndParse()
     * @param array{
     *     enableEcommerceAttribution?: bool,
     *     trackOverpaidAsPaid?: bool,
     *     trackRefunds?: bool,
     *     trackLatePaymentsAsOrder?: bool,
     *     ignoreTestEvents?: bool,
     *     allowHistoricalCdt?: bool,
     *     now?: int,
     *     url?: string,
     *     products?: list<array<string, mixed>>,
     *     customDimensions?: array<string, int>
     * } $options
     * @return array{
     *     kind: 'ecommerce_order'|'late_payment_note'|'refund_event',
     *     event_id: string,
     *     event_type: string,
     *     deduplication_key: string,
     *     business_key: string,
     *     tracking_params: array<string, string|int>
     * }|null
     */
    public function mapEvent(array $event, int $siteId, array $options = []): ?array
    {
        if ($siteId < 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_site_id',
                'Invalid Site ID',
                'Matomo siteId must be a positive integer.'
            );
        }

        if (($options['enableEcommerceAttribution'] ?? true) === false) {
            return null;
        }

        $eventId = isset($event['event_id']) && is_string($event['event_id'])
            ? trim($event['event_id'])
            : '';
        if ($eventId === '' || preg_match('/[\x00-\x1F\x7F\s]/', $eventId) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_event_id',
                'Invalid Webhook Event ID',
                'Verified Paymos webhook event requires a non-empty event_id.'
            );
        }

        $eventType = isset($event['event_type']) && is_string($event['event_type'])
            ? trim($event['event_type'])
            : '';
        $data = $event['data'] ?? null;
        if (!is_array($data) || array_is_list($data)) {
            throw PaymosException::fromCode(
                400,
                'invalid_event_data',
                'Invalid Webhook Data',
                'Verified Paymos webhook event requires a data object.'
            );
        }

        if (($options['ignoreTestEvents'] ?? false) === true && ($data['is_test'] ?? false) === true) {
            return null;
        }

        if (in_array($eventType, Constants::SETTLED_INVOICE_EVENT_TYPES, true)) {
            if ($eventType === 'invoice.paid_over' && ($options['trackOverpaidAsPaid'] ?? true) === false) {
                return null;
            }

            return $this->mapSettledInvoice($event, $data, $eventId, $eventType, $siteId, $options);
        }

        if ($eventType === 'invoice.paid_late') {
            return $this->mapLatePayment($event, $data, $eventId, $siteId, $options);
        }

        if ($eventType === 'withdrawal.completed' && self::isRefundPayload($data)) {
            if (($options['trackRefunds'] ?? true) !== true) {
                return null;
            }

            return $this->mapCompletedRefund($event, $data, $eventId, $siteId, $options);
        }

        return null;
    }

    /**
     * Build a deterministic deduplication key from a verified webhook event_id.
     */
    public static function deduplicationKey(string $eventId): string
    {
        $clean = trim($eventId);
        if ($clean === '' || preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_event_id',
                'Invalid Event ID',
                'Event ID is required to construct a deduplication key.'
            );
        }

        return 'evt:' . $clean;
    }

    /**
     * Derive a deterministic 16-hex Matomo visitor ID (`cid`) from siteId and order/event ID
     * so server-to-server webhooks for distinct buyers do not collapse into one visit.
     */
    public static function deriveVisitorId(int $siteId, string $identifier): string
    {
        return substr(hash('sha256', 'paymos:' . $siteId . ':' . $identifier), 0, 16);
    }

    /**
     * Encode Matomo Tracking HTTP API parameters as an RFC 3986 query string (without leading "?").
     *
     * @param array<string, string|int> $params
     */
    public static function buildTrackingQuery(array $params): string
    {
        return http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Validate and normalize a strictly positive decimal string (> 0).
     *
     * Rejects negative signs, plus signs, zero values, scientific notation,
     * NaN/INF, commas, whitespace padding with non-digits, and overly large strings.
     */
    public static function parsePositiveDecimal(mixed $value): string
    {
        $normalized = self::tryPositiveDecimal($value);
        if ($normalized === null) {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a strictly positive finite decimal string.'
            );
        }

        return $normalized;
    }

    /**
     * @param array<string, mixed> $event
     * @param array<string, mixed> $data
     * @param array<string, mixed> $options
     * @return array{
     *     kind: 'ecommerce_order',
     *     event_id: string,
     *     event_type: string,
     *     deduplication_key: string,
     *     business_key: string,
     *     tracking_params: array<string, string|int>
     * }|null
     */
    private function mapSettledInvoice(
        array $event,
        array $data,
        string $eventId,
        string $eventType,
        int $siteId,
        array $options
    ): ?array {
        if (isset($data['status']) && is_string($data['status'])) {
            $status = strtolower(trim($data['status']));
            if ($status !== 'paid' && $status !== 'paid_over') {
                return null;
            }
        }

        $order = isset($data['order']) && is_array($data['order']) ? $data['order'] : [];
        $payment = isset($data['payment']) && is_array($data['payment']) ? $data['payment'] : [];

        $invoiceId = is_string($data['invoice_id'] ?? null) ? trim($data['invoice_id']) : '';
        $externalOrderId = is_string($order['external_id'] ?? null)
            ? trim($order['external_id'])
            : (is_string($data['external_order_id'] ?? null) ? trim($data['external_order_id']) : '');

        $ecId = $externalOrderId !== '' ? $externalOrderId : $invoiceId;
        if ($ecId === '' || preg_match('/[\x00-\x1F\x7F]/', $ecId) === 1) {
            throw PaymosException::fromCode(
                400,
                'missing_order_identifier',
                'Missing Order Identifier',
                'Settled Paymos invoice event requires a valid order.external_id or invoice_id.'
            );
        }

        $revenue = self::resolveInvoiceRevenue($eventType, $order, $payment);

        $paymentAsset = is_string($payment['currency'] ?? null) ? strtoupper(trim($payment['currency'])) : '';
        $paymentNetwork = is_string($payment['network'] ?? null) ? strtoupper(trim($payment['network'])) : '';

        $productsSource = isset($options['products']) && is_array($options['products'])
            ? $options['products']
            : (isset($order['products']) && is_array($order['products']) ? $order['products'] : []);

        $ecItems = self::buildEcommerceItems(
            $productsSource,
            $invoiceId !== '' ? $invoiceId : $ecId,
            $revenue,
            $paymentAsset,
            $paymentNetwork
        );

        $params = [
            'idsite' => $siteId,
            'rec' => 1,
            'apiv' => 1,
            'bots' => 1,
            'idgoal' => 0,
            'ec_id' => Constants::safeSubstr($ecId, 255),
            'revenue' => $revenue,
            'ec_st' => $revenue,
            'ec_items' => json_encode($ecItems, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'action_name' => $eventType === 'invoice.paid_over'
                ? 'Paymos Payment Confirmed (Overpaid)'
                : 'Paymos Payment Confirmed',
        ];

        $hasUid = false;
        if (isset($order['client_id']) && is_string($order['client_id'])) {
            $clientId = trim($order['client_id']);
            if ($clientId !== '' && preg_match('/[\x00-\x1F\x7F]/', $clientId) !== 1) {
                $params['uid'] = Constants::safeSubstr($clientId, 200);
                $hasUid = true;
            }
        }
        if (!$hasUid) {
            $params['cid'] = self::deriveVisitorId($siteId, $ecId);
        }

        $timestamp = self::resolveTimestamp($data['completed_at'] ?? null, $event['occurred_at'] ?? null);
        $cdt = self::resolveSafeCdt($timestamp, $options);
        if ($cdt !== null) {
            $params['cdt'] = $cdt;
        }

        $resolvedUrl = self::resolveTrackingUrl($options['url'] ?? null, $data['payment_url'] ?? null);
        if ($resolvedUrl !== null) {
            $params['url'] = $resolvedUrl;
        }

        $paymentStatus = $eventType === 'invoice.paid_over' ? 'paid_over' : 'paid';
        $dimensionValues = [
            'asset' => $paymentAsset,
            'currency' => $paymentAsset,
            'network' => $paymentNetwork,
            'payment_status' => $paymentStatus,
            'invoice_id' => $invoiceId,
            'event_type' => $eventType,
            'environment' => ($data['is_test'] ?? false) === true ? 'sandbox' : 'live',
        ];
        self::applyCustomDimensions($params, $options['customDimensions'] ?? [], $dimensionValues);

        return [
            'kind' => 'ecommerce_order',
            'event_id' => $eventId,
            'event_type' => $eventType,
            'deduplication_key' => self::deduplicationKey($eventId),
            'business_key' => 'inv:' . ($invoiceId !== '' ? $invoiceId : $ecId),
            'tracking_params' => $params,
        ];
    }

    /**
     * Map `invoice.paid_late`: note-only Matomo Custom Event by default (canonical Paymos rule),
     * or opt-in dedicated Ecommerce order when `trackLatePaymentsAsOrder` is explicitly true.
     *
     * Fails closed on negative, zero, NaN, or malformed `payment.paid` / `order.amount` fields.
     *
     * @param array<string, mixed> $event
     * @param array<string, mixed> $data
     * @param array<string, mixed> $options
     * @return array{
     *     kind: 'ecommerce_order'|'late_payment_note',
     *     event_id: string,
     *     event_type: string,
     *     deduplication_key: string,
     *     business_key: string,
     *     tracking_params: array<string, string|int>
     * }
     */
    private function mapLatePayment(
        array $event,
        array $data,
        string $eventId,
        int $siteId,
        array $options
    ): array {
        $order = isset($data['order']) && is_array($data['order']) ? $data['order'] : [];
        $payment = isset($data['payment']) && is_array($data['payment']) ? $data['payment'] : [];

        $invoiceId = is_string($data['invoice_id'] ?? null) ? trim($data['invoice_id']) : '';
        $externalOrderId = is_string($order['external_id'] ?? null) ? trim($order['external_id']) : '';
        $baseId = $externalOrderId !== '' ? $externalOrderId : $invoiceId;
        if ($baseId === '' || preg_match('/[\x00-\x1F\x7F]/', $baseId) === 1) {
            throw PaymosException::fromCode(
                400,
                'missing_order_identifier',
                'Missing Order Identifier',
                'Late payment event requires a valid invoice_id or order.external_id.'
            );
        }

        // Fail closed immediately on any present negative, zero, NaN, or malformed amount field.
        foreach ([$payment['paid'] ?? null, $order['amount'] ?? null] as $candidate) {
            if ($candidate !== null && $candidate !== '' && self::tryPositiveDecimal($candidate) === null) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount',
                    'Invalid Amount',
                    'Late payment webhook contains an invalid or non-positive amount.'
                );
            }
        }

        $paymentAsset = is_string($payment['currency'] ?? null) ? strtoupper(trim($payment['currency'])) : '';
        $paymentNetwork = is_string($payment['network'] ?? null) ? strtoupper(trim($payment['network'])) : '';
        $timestamp = self::resolveTimestamp($data['paid_late_at'] ?? null, $event['occurred_at'] ?? null);
        $cdt = self::resolveSafeCdt($timestamp, $options);

        $dimensionValues = [
            'asset' => $paymentAsset,
            'currency' => $paymentAsset,
            'network' => $paymentNetwork,
            'payment_status' => 'paid_late',
            'invoice_id' => $invoiceId,
            'event_type' => 'invoice.paid_late',
            'environment' => ($data['is_test'] ?? false) === true ? 'sandbox' : 'live',
        ];

        $clientUid = null;
        if (isset($order['client_id']) && is_string($order['client_id'])) {
            $cleanUid = trim($order['client_id']);
            if ($cleanUid !== '' && preg_match('/[\x00-\x1F\x7F]/', $cleanUid) !== 1) {
                $clientUid = Constants::safeSubstr($cleanUid, 200);
            }
        }

        if (($options['trackLatePaymentsAsOrder'] ?? false) === true) {
            $revenue = self::resolveInvoiceRevenue('invoice.paid_late', $order, $payment);
            $ecId = Constants::safeSubstr($baseId . '-late', 255);
            $ecItems = self::buildEcommerceItems(
                isset($options['products']) && is_array($options['products']) ? $options['products'] : [],
                $invoiceId !== '' ? $invoiceId : $baseId,
                $revenue,
                $paymentAsset,
                $paymentNetwork
            );

            $params = [
                'idsite' => $siteId,
                'rec' => 1,
                'apiv' => 1,
                'bots' => 1,
                'idgoal' => 0,
                'ec_id' => $ecId,
                'revenue' => $revenue,
                'ec_st' => $revenue,
                'ec_items' => json_encode($ecItems, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                'action_name' => 'Paymos Payment Confirmed (Late)',
            ];
            if ($clientUid !== null) {
                $params['uid'] = $clientUid;
            } else {
                $params['cid'] = self::deriveVisitorId($siteId, $ecId);
            }
            if ($cdt !== null) {
                $params['cdt'] = $cdt;
            }
            self::applyCustomDimensions($params, $options['customDimensions'] ?? [], $dimensionValues);

            return [
                'kind' => 'ecommerce_order',
                'event_id' => $eventId,
                'event_type' => 'invoice.paid_late',
                'deduplication_key' => self::deduplicationKey($eventId),
                'business_key' => 'inv-late:' . ($invoiceId !== '' ? $invoiceId : $baseId),
                'tracking_params' => $params,
            ];
        }

        $params = [
            'idsite' => $siteId,
            'rec' => 1,
            'apiv' => 1,
            'bots' => 1,
            'e_c' => 'Paymos',
            'e_a' => 'invoice.paid_late',
            'e_n' => Constants::safeSubstr($invoiceId !== '' ? $invoiceId : $baseId, 255),
        ];
        if ($clientUid !== null) {
            $params['uid'] = $clientUid;
        } else {
            $params['cid'] = self::deriveVisitorId($siteId, $baseId);
        }

        $maybeAmount = self::tryPositiveDecimal($payment['paid'] ?? ($order['amount'] ?? null));
        if ($maybeAmount !== null) {
            $params['e_v'] = $maybeAmount;
        }
        if ($cdt !== null) {
            $params['cdt'] = $cdt;
        }
        self::applyCustomDimensions($params, $options['customDimensions'] ?? [], $dimensionValues);

        return [
            'kind' => 'late_payment_note',
            'event_id' => $eventId,
            'event_type' => 'invoice.paid_late',
            'deduplication_key' => self::deduplicationKey($eventId),
            'business_key' => 'inv-late:' . ($invoiceId !== '' ? $invoiceId : $baseId),
            'tracking_params' => $params,
        ];
    }

    /**
     * Map completed invoice refunds (`withdrawal.completed` with `data.type === "refund"`)
     * to a canonical Matomo `Paymos Ecommerce / Refund Completed` event.
     *
     * @param array<string, mixed> $event
     * @param array<string, mixed> $data
     * @param array<string, mixed> $options
     * @return array{
     *     kind: 'refund_event',
     *     event_id: string,
     *     event_type: string,
     *     deduplication_key: string,
     *     business_key: string,
     *     tracking_params: array<string, string|int>
     * }|null
     */
    private function mapCompletedRefund(
        array $event,
        array $data,
        string $eventId,
        int $siteId,
        array $options
    ): ?array {
        if (isset($data['status']) && is_string($data['status'])) {
            if (strtolower(trim($data['status'])) !== 'completed') {
                return null;
            }
        }

        $withdrawalId = is_string($data['withdrawal_id'] ?? null) ? trim($data['withdrawal_id']) : '';
        $invoiceId = is_string($data['invoice_id'] ?? null) ? trim($data['invoice_id']) : '';

        if ($withdrawalId === '' && $invoiceId === '') {
            throw PaymosException::fromCode(
                400,
                'missing_refund_identifier',
                'Missing Refund Identifier',
                'Completed Paymos refund event requires withdrawal_id or invoice_id.'
            );
        }

        $refundAmount = self::parsePositiveDecimal($data['amount'] ?? null);
        $asset = is_string($data['currency'] ?? null) ? strtoupper(trim($data['currency'])) : '';
        $network = is_string($data['network'] ?? null) ? strtoupper(trim($data['network'])) : '';
        $mode = is_string($data['mode'] ?? null) ? strtolower(trim($data['mode'])) : '';
        $timestamp = self::resolveTimestamp($data['completed_at'] ?? null, $event['occurred_at'] ?? null);
        $cdt = self::resolveSafeCdt($timestamp, $options);

        $eventName = $invoiceId !== '' ? $invoiceId : $withdrawalId;
        $params = [
            'idsite' => $siteId,
            'rec' => 1,
            'apiv' => 1,
            'bots' => 1,
            'cid' => self::deriveVisitorId($siteId, $eventName),
            'e_c' => 'Paymos Ecommerce',
            'e_a' => 'Refund Completed',
            'e_n' => Constants::safeSubstr($eventName, 255),
            'e_v' => $refundAmount,
        ];

        if ($cdt !== null) {
            $params['cdt'] = $cdt;
        }

        $dimensionValues = [
            'asset' => $asset,
            'currency' => $asset,
            'network' => $network,
            'payment_status' => 'refunded',
            'invoice_id' => $invoiceId,
            'withdrawal_id' => $withdrawalId,
            'refund_mode' => $mode,
            'event_type' => 'withdrawal.completed',
            'environment' => ($data['is_test'] ?? false) === true ? 'sandbox' : 'live',
        ];
        self::applyCustomDimensions($params, $options['customDimensions'] ?? [], $dimensionValues);

        return [
            'kind' => 'refund_event',
            'event_id' => $eventId,
            'event_type' => 'withdrawal.completed',
            'deduplication_key' => self::deduplicationKey($eventId),
            'business_key' => 'wdr:' . ($withdrawalId !== '' ? $withdrawalId : $invoiceId),
            'tracking_params' => $params,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function isRefundPayload(array $data): bool
    {
        if (isset($data['type']) && is_string($data['type']) && strtolower(trim($data['type'])) === 'refund') {
            return true;
        }

        // Canonical contract.json refund_raw payload carries invoice_id + mode + first_sender even when type is omitted.
        return isset($data['invoice_id'])
            && is_string($data['invoice_id'])
            && trim($data['invoice_id']) !== ''
            && isset($data['mode'])
            && is_string($data['mode'])
            && in_array(strtolower(trim($data['mode'])), Constants::REFUND_MODES, true);
    }

    /**
     * @param array<string, mixed> $order
     * @param array<string, mixed> $payment
     */
    private static function resolveInvoiceRevenue(string $eventType, array $order, array $payment): string
    {
        // Fail closed immediately if any present amount field is explicitly negative/malformed.
        foreach ([$order['amount'] ?? null, $payment['paid'] ?? null, $payment['expected'] ?? null] as $candidate) {
            if ($candidate !== null && $candidate !== '') {
                if (self::tryPositiveDecimal($candidate) === null) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_amount',
                        'Invalid Amount',
                        'Invoice webhook contains an invalid or non-positive amount.'
                    );
                }
            }
        }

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

        $resolved = $orderAmount ?? $paymentPaid ?? $paymentExpected;
        if ($resolved === null) {
            throw PaymosException::fromCode(
                400,
                'missing_amount',
                'Missing Amount',
                'Invoice webhook requires a positive decimal order or payment amount.'
            );
        }

        return $resolved;
    }

    private static function tryPositiveDecimal(mixed $value): ?string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return null;
        }
        if (is_float($value) && (!is_finite($value) || $value <= 0.0)) {
            return null;
        }

        $raw = trim((string) $value);
        if (preg_match('/^\d{1,20}(?:\.\d{1,18})?$/', $raw) !== 1) {
            return null;
        }
        if (preg_match('/[1-9]/', $raw) !== 1) {
            return null;
        }

        $normalized = ltrim($raw, '0');
        if ($normalized === '' || str_starts_with($normalized, '.')) {
            $normalized = '0' . $normalized;
        }

        $asFloat = (float) $normalized;
        if (!is_finite($asFloat) || $asFloat <= 0.0) {
            return null;
        }

        return $normalized;
    }

    private static function tryNonNegativeDecimal(mixed $value): ?string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return null;
        }
        if (is_float($value) && (!is_finite($value) || $value < 0.0)) {
            return null;
        }

        $raw = trim((string) $value);
        if (preg_match('/^\d{1,20}(?:\.\d{1,18})?$/', $raw) !== 1) {
            return null;
        }

        $asFloat = (float) $raw;
        if (!is_finite($asFloat) || $asFloat < 0.0) {
            return null;
        }

        return $raw;
    }

    /**
     * Build Matomo `ec_items` tuples: [sku, name, category, price, quantity].
     *
     * @param list<array<string, mixed>> $products
     * @return list<array{0:string, 1:string, 2:string|list<string>, 3:float, 4:int}>
     */
    private static function buildEcommerceItems(
        array $products,
        string $fallbackSku,
        string $revenue,
        string $paymentAsset,
        string $paymentNetwork
    ): array {
        $category = [];
        if ($paymentAsset !== '') {
            $category[] = $paymentAsset;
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
                    throw PaymosException::fromCode(
                        400,
                        'invalid_item_quantity',
                        'Invalid Item Quantity',
                        'Product item quantity must be a positive integer.'
                    );
                }
            } else {
                $quantity = 1;
            }

            $rawPrice = array_key_exists('unit_amount', $product) ? $product['unit_amount'] : '0';
            $unitAmount = self::tryNonNegativeDecimal($rawPrice);
            if ($unitAmount === null) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_item_amount',
                    'Invalid Item Amount',
                    'Product item unit_amount must be a non-negative finite decimal.'
                );
            }

            $items[] = [
                Constants::safeSubstr($fallbackSku . '-' . ($index + 1), 128),
                Constants::safeSubstr($title, 200),
                $resolvedCategory,
                (float) $unitAmount,
                $quantity,
            ];
            if (count($items) >= 50) {
                break;
            }
        }

        if ($items !== []) {
            return $items;
        }

        $label = ($paymentAsset !== '' && $paymentNetwork !== '')
            ? 'Paymos ' . $paymentAsset . ' (' . $paymentNetwork . ')'
            : 'Paymos Invoice ' . $fallbackSku;

        return [[
            Constants::safeSubstr($fallbackSku, 128),
            Constants::safeSubstr($label, 200),
            $resolvedCategory,
            (float) $revenue,
            1,
        ]];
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

    private static function resolveTimestamp(mixed $primary, mixed $fallback): ?int
    {
        if (is_int($primary) && $primary > 0) {
            return $primary;
        }
        if (is_int($fallback) && $fallback > 0) {
            return $fallback;
        }

        return null;
    }

    /**
     * Format `cdt` only when safe for unauthenticated Matomo tracking requests
     * (within `Constants::MAX_UNAUTHENTICATED_CDT_AGE_SECONDS` of current time)
     * or when `allowHistoricalCdt` is explicitly enabled for authenticated dispatch.
     *
     * @param array<string, mixed> $options
     */
    private static function resolveSafeCdt(?int $timestamp, array $options): ?string
    {
        if ($timestamp === null || $timestamp <= 0) {
            return null;
        }

        if (($options['allowHistoricalCdt'] ?? false) === true) {
            return gmdate('Y-m-d H:i:s', $timestamp);
        }

        $currentTime = (isset($options['now']) && is_int($options['now']) && $options['now'] > 0)
            ? $options['now']
            : time();

        if ($timestamp > $currentTime + 300) {
            return null;
        }

        if (($currentTime - $timestamp) > Constants::MAX_UNAUTHENTICATED_CDT_AGE_SECONDS) {
            return null;
        }

        return gmdate('Y-m-d H:i:s', $timestamp);
    }

    private static function resolveTrackingUrl(mixed $overrideUrl, mixed $paymentUrl): ?string
    {
        if (is_string($overrideUrl) && trim($overrideUrl) !== '') {
            $clean = trim($overrideUrl);
            if (preg_match('/[\x00-\x1F\x7F\s]/', $clean) !== 1) {
                $parsed = parse_url($clean);
                $scheme = is_array($parsed) ? strtolower((string) ($parsed['scheme'] ?? '')) : '';
                if (($scheme === 'https' || $scheme === 'http') && !empty($parsed['host'])) {
                    return $clean;
                }
            }
        }

        if (is_string($paymentUrl) && Constants::isAllowedCheckoutUrl($paymentUrl)) {
            return trim($paymentUrl);
        }

        return null;
    }

    /**
     * @param array<string, string|int> $params
     * @param array<string, mixed>      $dimensionMap
     * @param array<string, string>     $values
     */
    private static function applyCustomDimensions(array &$params, array $dimensionMap, array $values): void
    {
        foreach ($dimensionMap as $field => $slot) {
            if (!isset($values[$field]) || $values[$field] === '') {
                continue;
            }
            $slotId = self::parsePositiveInt($slot);
            if ($slotId === null || $slotId > 999) {
                continue;
            }
            $cleanValue = preg_replace('/[\x00-\x1F\x7F]/', '', $values[$field]) ?? $values[$field];
            if ($cleanValue !== '') {
                $params['dimension' . $slotId] = Constants::safeSubstr($cleanValue, 255);
            }
        }
    }
}
