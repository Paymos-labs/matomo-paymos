<?php

declare(strict_types=1);

namespace Piwik {
    if (!class_exists(Plugin::class, false)) {
        class Plugin
        {
        }
    }

    if (!class_exists(Piwik::class, false)) {
        class Piwik
        {
            public static bool $allowAdmin = true;
            public static bool $allowSuperUser = true;
            /** @var list<string> */
            public static array $checkedPermissions = [];

            public static function translate(string $key): string
            {
                return $key;
            }

            public static function checkUserHasAdminAccess(int|array|string $idSites): void
            {
                self::$checkedPermissions[] = 'admin:' . (is_array($idSites) ? implode(',', $idSites) : (string) $idSites);
                if (!self::$allowAdmin) {
                    throw new \RuntimeException('Admin access required.');
                }
            }

            public static function checkUserHasSuperUserAccess(): void
            {
                self::$checkedPermissions[] = 'superuser';
                if (!self::$allowSuperUser) {
                    throw new \RuntimeException('Super User access required.');
                }
            }
        }
    }
}

namespace Piwik\Plugin {
    if (!class_exists(API::class, false)) {
        class API
        {
            protected $autoSanitizeInputParams = true;
        }
    }
}

namespace Piwik\Settings {
    if (!class_exists(FieldConfig::class, false)) {
        class FieldConfig
        {
            public const TYPE_STRING = 'string';
            public const TYPE_INT = 'integer';
            public const TYPE_BOOL = 'boolean';
            public const UI_CONTROL_TEXT = 'text';
            public const UI_CONTROL_PASSWORD = 'password';
            public const UI_CONTROL_URL = 'url';

            public string $title = '';
            public string $description = '';
            public string $uiControl = self::UI_CONTROL_TEXT;
            /** @var callable|null */
            public $validate = null;
        }
    }

    if (!class_exists(Setting::class, false)) {
        class Setting
        {
            public string $name;
            public mixed $value;
            public string $type;
            public FieldConfig $fieldConfig;

            public function __construct(string $name, mixed $defaultValue, string $type, FieldConfig $fieldConfig)
            {
                $this->name = $name;
                $this->value = $defaultValue;
                $this->type = $type;
                $this->fieldConfig = $fieldConfig;
            }

            public function getValue(): mixed
            {
                return $this->value;
            }

            public function setValue(mixed $value): void
            {
                if ($this->fieldConfig->validate !== null) {
                    ($this->fieldConfig->validate)($value, $this);
                }
                $this->value = $value;
            }
        }
    }
}

namespace Piwik\Settings\Plugin {
    use Piwik\Settings\FieldConfig;
    use Piwik\Settings\Setting;

    if (!class_exists(SystemSettings::class, false)) {
        abstract class SystemSettings
        {
            /** @var array<string, Setting> */
            public array $registeredSettings = [];

            public function __construct()
            {
                $this->init();
            }

            abstract protected function init();

            protected function makeSetting(
                string $name,
                mixed $defaultValue,
                string $type,
                callable $configureField
            ): Setting {
                $field = new FieldConfig();
                $configureField($field);
                $setting = new Setting($name, $defaultValue, $type, $field);
                $this->registeredSettings[$name] = $setting;

                return $setting;
            }
        }
    }
}

namespace {
    require_once __DIR__ . '/../../Client/PaymosClient.php';
    require_once __DIR__ . '/../../SystemSettings.php';
    require_once __DIR__ . '/../../PaymosPayments.php';
    require_once __DIR__ . '/../../API.php';

    use Piwik\Piwik;
    use Piwik\Plugin;
    use Piwik\Plugins\PaymosPayments\API;
    use Piwik\Plugins\PaymosPayments\Client\PaymosClient;
    use Piwik\Plugins\PaymosPayments\PaymosPayments;
    use Piwik\Plugins\PaymosPayments\SystemSettings;
    use Piwik\Settings\FieldConfig;

    $passed = 0;
    $failed = 0;

    function assertTrue(bool $condition, string $name): void
    {
        global $passed, $failed;
        if ($condition) {
            $passed++;
            echo "  PASS: {$name}\n";
        } else {
            $failed++;
            echo "  FAIL: {$name}\n";
        }
    }

    function assertThrows(callable $fn, string $expectedClass, string $name): void
    {
        try {
            $fn();
            assertTrue(false, "{$name} (expected {$expectedClass}, none thrown)");
        } catch (\Throwable $e) {
            assertTrue($e instanceof $expectedClass, "{$name} (got " . get_class($e) . ': ' . $e->getMessage() . ')');
        }
    }

    echo "Running PaymosPayments (Matomo 5) conformance & unit tests...\n";

    // 1. Product facts constants & strict base URL SSRF/HTTPS validation
    assertTrue(count(PaymosClient::SUPPORTED_ASSETS) === 5, 'supports 5 assets (4 stablecoins + gold-backed XAUT)');
    assertTrue(
        PaymosClient::SUPPORTED_ASSETS === ['USDT', 'USDC', 'USD1', 'DAI', 'XAUT'],
        'matches canonical 5 accepted assets list'
    );
    assertTrue(count(PaymosClient::SUPPORTED_NETWORKS) === 13, 'supports 13 deposit networks');
    assertTrue(count(PaymosClient::SUPPORTED_WITHDRAWAL_NETWORKS) === 11, 'supports 11 withdrawal networks');
    assertTrue(!in_array('NEAR', PaymosClient::SUPPORTED_WITHDRAWAL_NETWORKS, true), 'NEAR is deposit-only');
    assertTrue(!in_array('SUI', PaymosClient::SUPPORTED_WITHDRAWAL_NETWORKS, true), 'SUI is deposit-only');
    assertTrue(PaymosClient::DEFAULT_BASE_URL === 'https://api.paymos.io', 'single canonical base URL https://api.paymos.io');

    assertTrue(PaymosClient::isValidBaseUrl('https://api.paymos.io'), 'isValidBaseUrl accepts https://api.paymos.io');
    assertTrue(PaymosClient::isValidBaseUrl('https://api.paymos.io/'), 'isValidBaseUrl accepts trailing root slash');
    assertTrue(PaymosClient::isValidBaseUrl('https://[2606:4700:4700::1111]'), 'isValidBaseUrl accepts global unicast IPv6');
    foreach ([
        'http://api.paymos.io',
        'https://127.0.0.1',
        'https://169.254.169.254',
        'https://169.254.169.0xfe',
        'https://0x7f.0x0.0x0.0x1',
        'https://127.0.0.0x1',
        'https://10.0.0.0x1',
        'https://10.0.0.1',
        'https://192.168.1.1',
        'https://192.0.0.1',
        'https://192.0.2.1',
        'https://198.18.0.1',
        'https://198.51.100.1',
        'https://203.0.113.1',
        'https://224.0.0.1',
        'https://100.64.0.1',
        'https://[::1]',
        'https://[::127.0.0.1]',
        'https://[::ffff:127.0.0.1]',
        'https://[64:ff9b::169.254.169.254]',
        'https://[2001:0:4136:e378::1]',
        'https://[2001:2::1]',
        'https://[2001:db8::1]',
        'https://[2002:7f00:1::]',
        'https://[ff02::1]',
        'https://localhost',
        'https://paymos.local',
        'https://metadata.internal',
        'https://user:pass@api.paymos.io',
        'https://api.paymos.io/prefix',
        'https://api.paymos.io?a=1',
        'https://api.paymos.io#frag',
        'https://2130706433',
        'https://0177.0.0.1',
        'https://[api.paymos.io]',
        'https://api.paymos.io]',
        'https://[api.paymos.io',
        'https://api.paymos.io.',
        'https://api.paymos.io..',
    ] as $badBaseUrl) {
        assertTrue(!PaymosClient::isValidBaseUrl($badBaseUrl), "isValidBaseUrl rejects {$badBaseUrl}");
    }
    assertThrows(
        fn () => new PaymosClient('pk_test_1', 'sk_test_1', 'prj_1', '', 'http://api.paymos.io'),
        InvalidArgumentException::class,
        'constructor rejects cleartext http:// baseUrl'
    );
    assertThrows(
        fn () => new PaymosClient("pk_test_1\r\nX-Injected: 1", 'sk_test_1', 'prj_1'),
        InvalidArgumentException::class,
        'constructor rejects CR/LF in apiKey'
    );
    assertThrows(
        fn () => new PaymosClient("pk_test_1\0", 'sk_test_1', 'prj_1'),
        InvalidArgumentException::class,
        'constructor rejects NUL byte in apiKey'
    );

    // 2. Canonical query string building (RFC 3986, sorted keys, sorted repeated values)
    assertTrue(
        PaymosClient::buildCanonicalQuery([
            'status' => ['paid_over', 'paid'],
            'project_id' => 'prj/a',
            'limit' => 50,
            'unused' => null,
        ]) === '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
        'builds canonical RFC 3986 sorted query string'
    );
    assertTrue(PaymosClient::buildCanonicalQuery([]) === '', 'empty query array produces empty string');

    // 3. ALL 4 official Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)
    // Vector 1: post_signing
    assertTrue(
        PaymosClient::authorizationHeader(
            'pk_test_key',
            'sk_test_secret',
            '1700000000',
            'POST',
            '/v1/invoices',
            '',
            '{"amount":"10.00"}'
        ) === 'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
        'pins canonical contract.json post_signing vector'
    );

    // Vector 2: post_empty_body_signing (empty bodyHash = "", never sha256(""))
    assertTrue(
        PaymosClient::authorizationHeader(
            'pk_test_key',
            'sk_test_secret',
            '1700000000',
            'POST',
            '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
            '',
            ''
        ) === 'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
        'pins canonical contract.json post_empty_body_signing vector'
    );

    // Vector 3: get_query_signing
    assertTrue(
        PaymosClient::authorizationHeader(
            'pk_test_key',
            'sk_test_secret',
            '1700000000',
            'GET',
            '/v1/invoices',
            '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
            ''
        ) === 'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
        'pins canonical contract.json get_query_signing vector'
    );

    // Vector 4: webhook (dual-v1 secret rotation vector)
    $vecBody = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    $vecSig = '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
    $vecHdr = 't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=' . $vecSig;

    $captured = [];
    $mockResponse = ['status' => 200, 'body' => '{}'];
    $client = new PaymosClient(
        'pk_test_matomo',
        'sk_test_matomo',
        'prj_matomo_1',
        'whsec_test_secret',
        PaymosClient::DEFAULT_BASE_URL,
        7,
        'USD',
        15,
        function (string $method, string $url, array $headers, string $body) use (&$captured, &$mockResponse): array {
            $captured = [
                'method' => $method,
                'url' => $url,
                'headers' => $headers,
                'body' => $body,
                'json' => $body !== '' ? json_decode($body, true) : null,
            ];

            return $mockResponse;
        },
        static fn (): int => 1700000000
    );

    assertTrue(
        $client->signWebhook($vecBody, 1700000000) === 't=1700000000,v1=' . $vecSig,
        'signWebhook reproduces exact contract.json webhook digest'
    );
    assertTrue(
        $client->verifyWebhook($vecBody, $vecHdr, 300, 1700000000),
        'pins canonical contract.json dual-v1 webhook vector (second v1 slot)'
    );
    assertTrue(
        $client->verifyWebhook(
            $vecBody,
            't=1700000000,v1=' . $vecSig . ',v1=0000000000000000000000000000000000000000000000000000000000000000',
            300,
            1700000000
        ),
        'accepts valid v1 in first slot during secret rotation'
    );

    // 4. Webhook security: replay window, overflow timestamp, JSON list rejection, tampering, fail-closed
    assertTrue(!$client->verifyWebhook($vecBody . ' ', $vecHdr, 300, 1700000000), 'rejects tampered webhook body');
    assertTrue(!$client->verifyWebhook($vecBody, $vecHdr, 300, 1700000301), 'rejects expired webhook (>300s past)');
    assertTrue(!$client->verifyWebhook($vecBody, $vecHdr, 300, 1699999699), 'rejects future webhook (>300s ahead)');
    assertTrue($client->verifyWebhook($vecBody, $vecHdr, 300, 1700000300), 'accepts webhook at exact 300s boundary');
    assertTrue(!$client->verifyWebhook($vecBody, 't=1700000000,v1=not-hex', 300, 1700000000), 'rejects non-hex v1');
    assertTrue(
        !$client->verifyWebhook($vecBody, 't=1700000000,t=1700000001,v1=' . $vecSig, 300, 1700000000),
        'rejects duplicate timestamp header tampering'
    );
    assertTrue(
        !$client->verifyWebhook($vecBody, 't=999999999999999999999999999999,v1=' . $vecSig, 300, 1700000000),
        'rejects overflowing timestamp without int saturation'
    );
    assertTrue(!$client->verifyWebhook($vecBody, '', 300, 1700000000), 'fails closed on empty signature header');
    assertTrue(!$client->verifyWebhook($vecBody, $vecHdr, 300, 1700000000, ''), 'fails closed on empty explicit secret');
    assertTrue(!$client->verifyWebhook($vecBody, $vecHdr, 300, 1700000000, 'whsec_wrong'), 'rejects wrong secret');
    assertThrows(
        fn () => $client->verifyWebhook($vecBody, $vecHdr, -1, 1700000000),
        InvalidArgumentException::class,
        'rejects negative toleranceSeconds'
    );
    assertThrows(
        fn () => $client->verifyWebhook($vecBody, $vecHdr, 86401, 1700000000),
        InvalidArgumentException::class,
        'rejects toleranceSeconds > 86400'
    );

    $listBody = '[1,2,3]';
    $listSig = $client->signWebhook($listBody, 1700000000);
    assertThrows(
        fn () => $client->parseWebhookEvent($listBody, $listSig, 300, 1700000000),
        RuntimeException::class,
        'parseWebhookEvent rejects JSON list array payload'
    );

    $emptySecretClient = new PaymosClient('pk_test_matomo', 'sk_test_matomo', 'prj_matomo_1', '');
    assertTrue(!$emptySecretClient->hasWebhookSecret(), 'hasWebhookSecret returns false when empty');
    assertTrue(
        !$emptySecretClient->verifyWebhook($vecBody, $vecHdr, 300, 1700000000),
        'fails closed when client webhookSecret is empty'
    );

    // Additional TON webhook vector from contract.json
    $tonFriendlyBody = '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}';
    $tonFriendlyHdr = 't=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3';
    $tonEvent = $client->parseWebhookEvent($tonFriendlyBody, $tonFriendlyHdr, 300, 1700000000, 'whsec_sdk_fixture');
    assertTrue(($tonEvent['event_id'] ?? '') === 'evt_invoice_friendly', 'verifies contract.json TON invoice_friendly webhook');

    // 5. Matomo e-commerce order conversion mapper (mapWebhookToMatomoOrder)
    $tonOrder = $client->mapWebhookToMatomoOrder($tonEvent);
    assertTrue($tonOrder !== null, 'maps verified TON invoice.paid event to Matomo order');
    assertTrue(($tonOrder['idsite'] ?? 0) === 7, 'uses client configured siteId');
    assertTrue(($tonOrder['rec'] ?? 0) === 1, 'sets Matomo Tracking API rec=1');
    assertTrue(($tonOrder['apiv'] ?? 0) === 1, 'sets Matomo Tracking API apiv=1');
    assertTrue(($tonOrder['idgoal'] ?? -1) === 0, 'sets Matomo Ecommerce idgoal=0');
    assertTrue(($tonOrder['ec_id'] ?? '') === 'inv_1', 'falls back to invoice_id for ec_id when order.external_id absent');
    assertTrue(($tonOrder['revenue'] ?? '') === '10.50', 'uses payment.expected when order.amount absent');
    assertTrue(($tonOrder['cdt'] ?? '') === '2023-11-14 22:13:20', 'formats occurred_at as UTC cdt');
    $tonItems = json_decode((string) ($tonOrder['ec_items'] ?? '[]'), true);
    assertTrue(
        is_array($tonItems)
        && count($tonItems) === 1
        && $tonItems[0][0] === 'inv_1'
        && $tonItems[0][2] === ['USDT', 'TON']
        && (float) $tonItems[0][3] === 10.5
        && $tonItems[0][4] === 1,
        'builds Matomo ec_items tuple with asset and network categories'
    );

    // Full invoice.paid event with canonical https://pay.paymos.io/i/... URL
    $paidEvent = [
        'event_id' => 'evt_full_paid',
        'event_type' => 'invoice.paid',
        'version' => 1,
        'occurred_at' => 1739281200,
        'data' => [
            'invoice_id' => 'inv_5CcyDYmMUGtzYL10q0Iimr',
            'project_id' => 'prj_matomo_1',
            'status' => 'paid',
            'is_final' => true,
            'is_test' => false,
            'payment_url' => 'https://pay.paymos.io/i/inv_5CcyDYmMUGtzYL10q0Iimr',
            'order' => [
                'external_id' => 'order-12345',
                'client_id' => 'customer-67890',
                'amount' => '100.00',
                'currency' => 'USD',
            ],
            'payment' => [
                'currency' => 'USDT',
                'network' => 'TRC20',
                'expected' => '100.00',
                'paid' => '100.00',
            ],
            'completed_at' => 1739281200,
        ],
    ];
    $paidOrder = $client->mapWebhookToMatomoOrder($paidEvent, 12);
    assertTrue(($paidOrder['idsite'] ?? 0) === 12, 'allows per-call siteId override');
    assertTrue(($paidOrder['ec_id'] ?? '') === 'order-12345', 'prefers order.external_id for ec_id');
    assertTrue(($paidOrder['revenue'] ?? '') === '100.00', 'maps order.amount to revenue');
    assertTrue(($paidOrder['ec_st'] ?? '') === '100.00', 'maps subtotal ec_st');
    assertTrue(($paidOrder['uid'] ?? '') === 'customer-67890', 'maps order.client_id to Matomo uid');
    assertTrue(($paidOrder['url'] ?? '') === 'https://pay.paymos.io/i/inv_5CcyDYmMUGtzYL10q0Iimr', 'includes canonical payment_url');
    assertTrue(($paidOrder['action_name'] ?? '') === 'Paymos Payment Confirmed', 'sets paid action_name');

    $trackingQuery = PaymosClient::buildMatomoTrackingQuery($paidOrder ?? []);
    assertTrue(
        str_contains($trackingQuery, 'idsite=12')
        && str_contains($trackingQuery, 'idgoal=0')
        && str_contains($trackingQuery, 'ec_id=order-12345')
        && str_contains($trackingQuery, 'revenue=100.00'),
        'buildMatomoTrackingQuery encodes Matomo Tracking API parameters'
    );

    // 320-digit integer amount cannot become INF or crash json_encode
    assertThrows(
        fn () => PaymosClient::formatAmount(str_repeat('9', 320)),
        InvalidArgumentException::class,
        'formatAmount rejects >20 integer digit amount'
    );
    $hugeAmountEvent = $paidEvent;
    $hugeAmountEvent['data']['order']['amount'] = str_repeat('9', 320);
    $hugeAmountEvent['data']['payment'] = [];
    assertThrows(
        fn () => $client->mapWebhookToMatomoOrder($hugeAmountEvent),
        InvalidArgumentException::class,
        'mapWebhookToMatomoOrder rejects 320-digit INF-overflow amount'
    );

    // invoice.paid_over with matching currency reflects full overpaid amount
    $paidOverSameCurrency = [
        'event_id' => 'evt_over_usdt',
        'event_type' => 'invoice.paid_over',
        'version' => 1,
        'occurred_at' => 1739281300,
        'data' => [
            'invoice_id' => 'inv_over_1',
            'status' => 'paid_over',
            'is_final' => true,
            'is_test' => false,
            'order' => [
                'external_id' => 'order-over-1',
                'amount' => '50.00',
                'currency' => 'USDT',
            ],
            'payment' => [
                'currency' => 'USDT',
                'network' => 'POLYGON',
                'expected' => '50.00',
                'paid' => '55.25',
            ],
        ],
    ];
    $overOrder = $client->mapWebhookToMatomoOrder($paidOverSameCurrency);
    assertTrue(($overOrder['revenue'] ?? '') === '55.25', 'invoice.paid_over uses payment.paid when currencies match');
    assertTrue(($overOrder['action_name'] ?? '') === 'Paymos Payment Confirmed (Overpaid)', 'sets overpaid action_name');

    // invoice.paid_over with cross-currency (USD order paid in gold-backed XAUT) preserves order.amount
    $paidOverXaut = [
        'event_id' => 'evt_over_xaut',
        'event_type' => 'invoice.paid_over',
        'version' => 1,
        'occurred_at' => 1739281400,
        'data' => [
            'invoice_id' => 'inv_xaut_1',
            'status' => 'paid_over',
            'is_final' => true,
            'is_test' => false,
            'order' => [
                'external_id' => 'order-xaut-1',
                'amount' => '100.00',
                'currency' => 'USD',
            ],
            'payment' => [
                'currency' => 'XAUT',
                'network' => 'ERC20',
                'expected' => '0.035',
                'paid' => '0.038',
            ],
        ],
    ];
    $xautOrder = $client->mapWebhookToMatomoOrder($paidOverXaut);
    assertTrue(($xautOrder['revenue'] ?? '') === '100.00', 'preserves fiat order.amount when settled in gold-backed XAUT');

    // Enriched line items from GET /v1/invoices/{id}
    $enrichedOrder = $client->mapWebhookToMatomoOrder($paidEvent, 7, [
        'products' => [
            ['title' => 'Analytics Pro Plan', 'quantity' => 2, 'unit_amount' => '40.00'],
            ['title' => 'Onboarding Pack', 'quantity' => '1', 'unit_amount' => '20.00'],
        ],
    ]);
    $enrichedItems = json_decode((string) ($enrichedOrder['ec_items'] ?? '[]'), true);
    assertTrue(
        is_array($enrichedItems)
        && count($enrichedItems) === 2
        && $enrichedItems[0][1] === 'Analytics Pro Plan'
        && is_numeric($enrichedItems[0][3])
        && (float) $enrichedItems[0][3] === 40.0
        && $enrichedItems[0][4] === 2
        && $enrichedItems[1][1] === 'Onboarding Pack'
        && (float) $enrichedItems[1][3] === 20.0,
        'maps enriched Paymos products array into Matomo ec_items'
    );
    assertThrows(
        fn () => $client->mapWebhookToMatomoOrder($paidEvent, 7, [
            'products' => [['title' => 'Bad Qty', 'quantity' => '2abc', 'unit_amount' => '10.00']],
        ]),
        InvalidArgumentException::class,
        'mapWebhookToMatomoOrder rejects non-integer product quantity'
    );

    // Sandbox ignoreTestEvents option and non-conversion event filtering
    $sandboxEvent = $paidEvent;
    $sandboxEvent['data']['is_test'] = true;
    assertTrue($client->mapWebhookToMatomoOrder($sandboxEvent) !== null, 'includes sandbox event by default');
    assertTrue(
        $client->mapWebhookToMatomoOrder($sandboxEvent, null, ['ignoreTestEvents' => true]) === null,
        'skips sandbox event when ignoreTestEvents is true'
    );

    foreach ([
        'invoice.confirming',
        'invoice.awaiting_payment',
        'invoice.underpaid_waiting',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        'withdrawal.completed',
        'payment_channel.deposit.confirmed',
    ] as $nonConversionType) {
        $ev = $paidEvent;
        $ev['event_type'] = $nonConversionType;
        assertTrue(
            $client->mapWebhookToMatomoOrder($ev) === null,
            "ignores non-conversion event {$nonConversionType}"
        );
    }

    $mismatchedStatus = $paidEvent;
    $mismatchedStatus['data']['status'] = 'confirming';
    assertTrue(
        $client->mapWebhookToMatomoOrder($mismatchedStatus) === null,
        'ignores invoice.paid if data.status is not paid/paid_over'
    );

    // 6. Merchant API operations: createInvoice (crypto vs fiat network omission), getInvoice, cancelInvoice, createRefund
    $mockResponse = [
        'status' => 201,
        'body' => json_encode([
            'invoice_id' => 'inv_matomo_001',
            'project_id' => 'prj_matomo_1',
            'status' => 'awaiting_client',
            'is_final' => false,
            'is_test' => true,
            'payment_url' => 'https://pay.paymos.io/i/inv_matomo_001',
            'order' => [
                'external_id' => 'matomo-order-1',
                'amount' => '49.5',
                'currency' => 'USDT',
            ],
        ], JSON_THROW_ON_ERROR),
    ];
    $created = $client->createInvoice([
        'amount' => '49.50',
        'currency' => 'usdt',
        'external_order_id' => 'matomo-order-1',
        'network' => 'base',
    ]);
    assertTrue($captured['method'] === 'POST', 'createInvoice sends POST');
    assertTrue($captured['url'] === 'https://api.paymos.io/v1/invoices', 'createInvoice targets canonical /v1/invoices');
    assertTrue(($captured['headers']['X-Request-Timestamp'] ?? '') === '1700000000', 'createInvoice sends X-Request-Timestamp');
    assertTrue(
        str_starts_with($captured['headers']['Authorization'] ?? '', 'HMAC-SHA256 pk_test_matomo:'),
        'createInvoice sends canonical HMAC-SHA256 Authorization'
    );
    assertTrue(($captured['headers']['User-Agent'] ?? '') === 'paymos-matomo/1.0.0', 'createInvoice sends paymos-matomo User-Agent');
    assertTrue(($captured['json']['network'] ?? '') === 'BASE', 'createInvoice sends normalized network for crypto USDT');
    assertTrue($created['invoice_id'] === 'inv_matomo_001', 'createInvoice returns invoice_id');

    // Fiat USD invoice MUST omit network even when caller passes one
    $mockResponse = [
        'status' => 201,
        'body' => json_encode([
            'invoice_id' => 'inv_matomo_usd',
            'project_id' => 'prj_matomo_1',
            'status' => 'awaiting_client',
            'is_final' => false,
            'is_test' => true,
            'payment_url' => 'https://pay.paymos.io/i/inv_matomo_usd',
            'order' => [
                'external_id' => 'matomo-order-usd',
                'amount' => '25',
                'currency' => 'USD',
            ],
        ], JSON_THROW_ON_ERROR),
    ];
    $client->createInvoice([
        'amount' => '25.00',
        'currency' => 'USD',
        'external_order_id' => 'matomo-order-usd',
        'network' => 'TRC20',
    ]);
    assertTrue(!array_key_exists('network', $captured['json']), 'createInvoice omits network for fiat USD invoice');

    // Product quantity strict integer validation & UTF-16 external_order_id length check
    assertThrows(
        fn () => $client->createInvoice([
            'amount' => '10.00',
            'currency' => 'USD',
            'external_order_id' => 'ord-float-qty',
            'products' => [['title' => 'Item', 'quantity' => 1.5, 'unit_amount' => '10.00']],
        ]),
        InvalidArgumentException::class,
        'createInvoice rejects float product quantity 1.5'
    );
    assertThrows(
        fn () => $client->createInvoice([
            'amount' => '10.00',
            'currency' => 'USD',
            'external_order_id' => 'ord-str-qty',
            'products' => [['title' => 'Item', 'quantity' => '2abc', 'unit_amount' => '10.00']],
        ]),
        InvalidArgumentException::class,
        'createInvoice rejects malformed string product quantity 2abc'
    );
    // 65 emoji = 130 UTF-16 code units (> 128)
    assertThrows(
        fn () => $client->createInvoice([
            'amount' => '10.00',
            'currency' => 'USD',
            'external_order_id' => str_repeat("\u{1F600}", 65),
        ]),
        InvalidArgumentException::class,
        'createInvoice enforces external_order_id max 128 UTF-16 code units'
    );

    // getInvoice
    $mockResponse = [
        'status' => 200,
        'body' => json_encode(['invoice_id' => 'inv_matomo_001', 'status' => 'paid', 'is_final' => true], JSON_THROW_ON_ERROR),
    ];
    $fetched = $client->getInvoice('inv_matomo_001');
    assertTrue($captured['method'] === 'GET', 'getInvoice sends GET');
    assertTrue($captured['url'] === 'https://api.paymos.io/v1/invoices/inv_matomo_001', 'getInvoice targets /v1/invoices/{id}');
    assertTrue($captured['body'] === '', 'getInvoice sends empty body');
    assertTrue(!isset($captured['headers']['Content-Type']), 'getInvoice omits Content-Type on empty body');
    assertTrue($fetched['status'] === 'paid', 'getInvoice returns invoice snapshot');
    assertThrows(fn () => $client->getInvoice('../escape'), InvalidArgumentException::class, 'getInvoice rejects path traversal ID');

    // cancelInvoice required reason validation
    $mockResponse = [
        'status' => 200,
        'body' => json_encode(['invoice_id' => 'inv_matomo_001', 'status' => 'cancelled'], JSON_THROW_ON_ERROR),
    ];
    assertThrows(
        fn () => $client->cancelInvoice('inv_matomo_001', ''),
        InvalidArgumentException::class,
        'cancelInvoice rejects empty reason'
    );
    assertThrows(
        fn () => $client->cancelInvoice('inv_matomo_001', "   \t\n  "),
        InvalidArgumentException::class,
        'cancelInvoice rejects whitespace-only reason'
    );
    $cancelled = $client->cancelInvoice('inv_matomo_001', str_repeat('r', 600));
    assertTrue($captured['method'] === 'POST', 'cancelInvoice sends POST');
    assertTrue($captured['url'] === 'https://api.paymos.io/v1/invoices/inv_matomo_001/cancel', 'cancelInvoice targets /v1/invoices/{id}/cancel');
    assertTrue(strlen((string) ($captured['json']['reason'] ?? '')) === 500, 'cancelInvoice truncates reason to 500 chars');
    assertTrue($cancelled['status'] === 'cancelled', 'cancelInvoice returns cancelled invoice');

    // createRefund
    $mockResponse = [
        'status' => 201,
        'body' => json_encode([
            'withdrawal_id' => 'wdr_ref_100',
            'invoice_id' => 'inv_matomo_001',
            'mode' => 'full',
            'amount' => '49.50',
            'currency' => 'USDT',
            'network' => 'BASE',
            'status' => 'pending',
        ], JSON_THROW_ON_ERROR),
    ];
    $refund = $client->createRefund('inv_matomo_001', 'full', 'refund-matomo-1');
    assertTrue($captured['method'] === 'POST', 'createRefund sends POST');
    assertTrue($captured['url'] === 'https://api.paymos.io/v1/refunds', 'createRefund targets /v1/refunds');
    assertTrue(
        array_keys($captured['json']) === ['invoice_id', 'mode', 'external_order_id'],
        'createRefund sends only server-calculated canonical fields'
    );
    assertTrue($refund['withdrawal_id'] === 'wdr_ref_100', 'createRefund returns withdrawal_id');
    assertThrows(
        fn () => $client->createRefund('inv_matomo_001', 'partial', 'refund-matomo-2'),
        InvalidArgumentException::class,
        'createRefund rejects invalid mode'
    );

    // 7. plugin.json Matomo 5 Marketplace schema & lang/en.json validation
    $pluginJsonPath = __DIR__ . '/../../plugin.json';
    $pluginManifest = json_decode((string) file_get_contents($pluginJsonPath), true, 512, JSON_THROW_ON_ERROR);
    assertTrue(($pluginManifest['name'] ?? '') === 'PaymosPayments', 'plugin.json name is PaymosPayments');
    assertTrue(
        preg_match('/^[A-Z][A-Za-z0-9]{0,59}$/', (string) ($pluginManifest['name'] ?? '')) === 1,
        'plugin.json name matches Matomo Marketplace naming rule'
    );
    assertTrue(($pluginManifest['version'] ?? '') === '1.0.0', 'plugin.json version is 1.0.0');
    assertTrue(($pluginManifest['theme'] ?? null) === false, 'plugin.json theme is false');
    assertTrue(($pluginManifest['category'] ?? '') === 'integration', 'plugin.json category is integration');
    assertTrue(
        is_string($pluginManifest['description'] ?? null) && strlen($pluginManifest['description']) <= 150,
        'plugin.json description is <= 150 chars (' . strlen((string) ($pluginManifest['description'] ?? '')) . ')'
    );
    assertTrue(
        is_array($pluginManifest['archive']['exclude'] ?? null)
        && in_array('/.github', $pluginManifest['archive']['exclude'], true)
        && in_array('/tests', $pluginManifest['archive']['exclude'], true),
        'plugin.json archive.exclude omits /.github and /tests'
    );
    assertTrue(($pluginManifest['require']['matomo'] ?? '') === '>=5.0.0-b1,<6.0.0-b1', 'plugin.json targets Matomo 5 range');
    assertTrue(($pluginManifest['require']['php'] ?? '') === '>=8.1.0', 'plugin.json requires PHP >=8.1.0');
    assertTrue(($pluginManifest['homepage'] ?? '') === 'https://paymos.io', 'plugin.json homepage is https://paymos.io');
    assertTrue(($pluginManifest['license'] ?? '') === 'MIT', 'plugin.json license is MIT');
    assertTrue(
        ($pluginManifest['authors'][0]['name'] ?? '') === 'Paymos Labs'
        && ($pluginManifest['authors'][0]['email'] ?? '') === 'support@paymos.io'
        && ($pluginManifest['authors'][0]['homepage'] ?? '') === 'https://paymos.io',
        'plugin.json author metadata matches Paymos Labs'
    );
    assertTrue(
        ($pluginManifest['support']['email'] ?? '') === 'support@paymos.io'
        && ($pluginManifest['support']['issues'] ?? '') === 'https://github.com/Paymos-labs/matomo-paymos/issues'
        && ($pluginManifest['support']['source'] ?? '') === 'https://github.com/Paymos-labs/matomo-paymos'
        && ($pluginManifest['support']['docs'] ?? '') === 'https://paymos.io/docs/webhooks',
        'plugin.json support URLs match Paymos-labs/matomo-paymos and docs'
    );
    $keywords = $pluginManifest['keywords'] ?? [];
    assertTrue(is_array($keywords) && count($keywords) >= 5, 'plugin.json defines marketplace keywords');
    $allKeywordsValid = true;
    foreach ($keywords as $kw) {
        if (!is_string($kw) || preg_match('/^[A-Za-z0-9.-]+$/', $kw) !== 1) {
            $allKeywordsValid = false;
        }
    }
    assertTrue($allKeywordsValid, 'all plugin.json keywords follow Matomo Marketplace format');

    $langPath = __DIR__ . '/../../lang/en.json';
    $langData = json_decode((string) file_get_contents($langPath), true, 512, JSON_THROW_ON_ERROR);
    assertTrue(
        ($langData['PaymosPayments']['PluginDescription'] ?? '') === ($pluginManifest['description'] ?? ''),
        'lang/en.json PluginDescription stays synced with plugin.json description'
    );
    assertTrue(
        isset($langData['PaymosPayments']['ApiKeyTitle'])
        && isset($langData['PaymosPayments']['ApiSecretTitle'])
        && isset($langData['PaymosPayments']['WebhookSecretTitle'])
        && isset($langData['PaymosPayments']['BaseUrlTitle'])
        && isset($langData['PaymosPayments']['SiteIdTitle'])
        && str_contains((string) ($langData['PaymosPayments']['InvalidBaseUrlError'] ?? ''), 'https://'),
        'lang/en.json provides required PaymosPayments translations and https:// baseUrl guidance'
    );

    // 8. Matomo plugin descriptor, SystemSettings, and API sanitization & permission checks
    $plugin = new PaymosPayments();
    assertTrue($plugin instanceof Plugin, 'PaymosPayments unconditionally extends Piwik\\Plugin');
    assertTrue($plugin->isTrackerPlugin() === false, 'PaymosPayments does not boot during matomo.php tracking hits');
    $translationKeys = [];
    $plugin->getClientSideTranslationKeys($translationKeys);
    assertTrue(in_array('PaymosPayments_PluginDescription', $translationKeys, true), 'registers client-side translation keys');

    $settings = new SystemSettings();
    assertTrue(
        $settings->apiSecret->fieldConfig->uiControl === FieldConfig::UI_CONTROL_PASSWORD,
        'SystemSettings masks apiSecret with UI_CONTROL_PASSWORD'
    );
    assertTrue(
        $settings->webhookSecret->fieldConfig->uiControl === FieldConfig::UI_CONTROL_PASSWORD,
        'SystemSettings masks webhookSecret with UI_CONTROL_PASSWORD'
    );
    assertTrue($settings->baseUrl->getValue() === 'https://api.paymos.io', 'SystemSettings defaults baseUrl to https://api.paymos.io');
    assertTrue($settings->siteId->getValue() === 1, 'SystemSettings defaults siteId to 1');
    assertThrows(
        fn () => $settings->baseUrl->setValue('http://api.paymos.io'),
        Exception::class,
        'SystemSettings rejects cleartext http:// baseUrl'
    );
    assertThrows(
        fn () => $settings->baseUrl->setValue('https://127.0.0.1'),
        Exception::class,
        'SystemSettings rejects loopback baseUrl'
    );
    assertThrows(
        fn () => $settings->siteId->setValue(0),
        Exception::class,
        'SystemSettings rejects siteId < 1'
    );
    assertThrows(
        fn () => $settings->siteId->setValue('1.5'),
        Exception::class,
        'SystemSettings rejects fractional siteId "1.5"'
    );
    $settings->apiKey->setValue('pk_test_settings');
    $settings->apiSecret->setValue('sk_test_settings');
    $settings->projectId->setValue('prj_settings_1');
    $settings->webhookSecret->setValue('whsec_test_secret');
    $settings->siteId->setValue(4);
    $fromSettings = $settings->createClient();
    assertTrue($fromSettings->getSiteId() === 4 && $fromSettings->hasWebhookSecret(), 'SystemSettings::createClient wires settings');

    // API sanitization checks ($autoSanitizeInputParams === false + @unsanitized PHPDoc)
    $apiRef = new ReflectionClass(API::class);
    $autoSanitizeProp = $apiRef->getProperty('autoSanitizeInputParams');
    assertTrue(
        $autoSanitizeProp->getDeclaringClass()->getName() === API::class
        && $autoSanitizeProp->getDefaultValue() === false,
        'API declares protected $autoSanitizeInputParams = false'
    );
    $verifyDoc = (string) $apiRef->getMethod('verifyWebhookPayload')->getDocComment();
    assertTrue(
        str_contains($verifyDoc, '@unsanitized'),
        'API::verifyWebhookPayload PHPDoc includes @unsanitized'
    );

    // API class checks: authorized verification, invalid signature, mapping error safety, tolerance bounds, invoice status, permission denial
    Piwik::$allowAdmin = true;
    Piwik::$allowSuperUser = true;
    Piwik::$checkedPermissions = [];

    $api = new API($settings, $client);
    $paidJson = json_encode($paidEvent, JSON_THROW_ON_ERROR);
    $paidSig = $client->signWebhook($paidJson, 1700000000);
    $verifyResult = $api->verifyWebhookPayload($paidJson, $paidSig);
    assertTrue(($verifyResult['verified'] ?? false) === true, 'API::verifyWebhookPayload verifies valid payload');
    assertTrue(($verifyResult['is_conversion'] ?? false) === true, 'API::verifyWebhookPayload flags invoice.paid as conversion');
    assertTrue(($verifyResult['matomo_order']['ec_id'] ?? '') === 'order-12345', 'API::verifyWebhookPayload returns mapped Matomo order');
    assertTrue(in_array('admin:7', Piwik::$checkedPermissions, true), 'API::verifyWebhookPayload checks admin access on configured site');

    // Valid HMAC with non-scalar event_id/event_type does not emit PHP warnings
    $nonScalarBody = '{"event_id":["arr"],"event_type":{"nested":1},"data":{}}';
    $nonScalarSig = $client->signWebhook($nonScalarBody, 1700000000);
    $apiWarnings = [];
    set_error_handler(static function (int $errno, string $errstr) use (&$apiWarnings): bool {
        $apiWarnings[] = $errstr;

        return true;
    });
    $nonScalarResult = $api->verifyWebhookPayload($nonScalarBody, $nonScalarSig);
    restore_error_handler();
    assertTrue(
        $apiWarnings === []
        && ($nonScalarResult['verified'] ?? false) === true
        && ($nonScalarResult['event_id'] ?? 'x') === ''
        && ($nonScalarResult['event_type'] ?? 'x') === ''
        && ($nonScalarResult['is_conversion'] ?? true) === false,
        'API::verifyWebhookPayload safely handles non-scalar event_id/event_type without warnings'
    );

    // Valid HMAC with incomplete invoice.paid payload (no amount, like minimal contract.json webhook fixture) catches mapper exception cleanly
    $minimalResult = $api->verifyWebhookPayload($vecBody, $vecHdr);
    assertTrue(($minimalResult['verified'] ?? false) === true, 'API::verifyWebhookPayload verifies minimal valid webhook without uncaught exception');
    assertTrue(
        ($minimalResult['is_conversion'] ?? true) === false
        && array_key_exists('matomo_order', $minimalResult)
        && $minimalResult['matomo_order'] === null
        && !empty($minimalResult['error']),
        'API::verifyWebhookPayload returns structured error when valid webhook cannot map to order'
    );

    // Tolerance bounds enforced cleanly in API
    $negTolResult = $api->verifyWebhookPayload($paidJson, $paidSig, null, -5);
    assertTrue(($negTolResult['verified'] ?? true) === false, 'API::verifyWebhookPayload rejects negative toleranceSeconds');
    $highTolResult = $api->verifyWebhookPayload($paidJson, $paidSig, null, 86401);
    assertTrue(($highTolResult['verified'] ?? true) === false, 'API::verifyWebhookPayload rejects toleranceSeconds > 86400');

    $badResult = $api->verifyWebhookPayload($paidJson, 't=1700000000,v1=' . str_repeat('0', 64));
    assertTrue(($badResult['verified'] ?? true) === false, 'API::verifyWebhookPayload rejects bad signature');
    assertTrue(
        array_key_exists('matomo_order', $badResult) && $badResult['matomo_order'] === null,
        'API::verifyWebhookPayload returns null order on failure'
    );

    // Valid signature with malformed JSON fails cleanly
    $badJsonBody = '{not-valid-json';
    $badJsonSig = $client->signWebhook($badJsonBody, 1700000000);
    $badJsonResult = $api->verifyWebhookPayload($badJsonBody, $badJsonSig);
    assertTrue(
        ($badJsonResult['verified'] ?? true) === false
        && array_key_exists('matomo_order', $badJsonResult)
        && $badJsonResult['matomo_order'] === null,
        'API::verifyWebhookPayload handles malformed JSON cleanly'
    );

    // RFC 7807 Problem Details HTTP 409 error handling
    $mockResponse = [
        'status' => 409,
        'body' => json_encode([
            'type' => 'about:blank',
            'title' => 'Conflict',
            'status' => 409,
            'detail' => 'Duplicate external_order_id.',
        ], JSON_THROW_ON_ERROR),
    ];
    assertThrows(
        fn () => $client->createRefund('inv_matomo_001', 'full', 'refund-matomo-1'),
        RuntimeException::class,
        'HTTP 409 Problem Details throws RuntimeException'
    );

    $mockResponse = [
        'status' => 200,
        'body' => json_encode(['invoice_id' => 'inv_api_99', 'status' => 'paid', 'is_final' => true], JSON_THROW_ON_ERROR),
    ];
    $statusResult = $api->getInvoiceStatus('inv_api_99');
    assertTrue(($statusResult['invoice_id'] ?? '') === 'inv_api_99', 'API::getInvoiceStatus returns Paymos invoice snapshot');

    // Cross-site override requires Super User access
    Piwik::$allowAdmin = true;
    Piwik::$allowSuperUser = false;
    assertThrows(
        fn () => $api->getInvoiceStatus('inv_api_99', 99),
        RuntimeException::class,
        'API::getInvoiceStatus requires Super User access for cross-site override'
    );

    // Unauthorized user rejected before touching client
    Piwik::$allowAdmin = false;
    Piwik::$allowSuperUser = false;
    assertThrows(
        fn () => $api->verifyWebhookPayload($paidJson, $paidSig),
        RuntimeException::class,
        'API::verifyWebhookPayload enforces Matomo admin permission check'
    );

    // API with empty webhook secret fails closed
    Piwik::$allowAdmin = true;
    Piwik::$allowSuperUser = true;
    $unconfiguredApi = new API($settings, $emptySecretClient);
    $unconfiguredResult = $unconfiguredApi->verifyWebhookPayload($paidJson, $paidSig);
    assertTrue(
        ($unconfiguredResult['verified'] ?? true) === false
        && str_contains((string) ($unconfiguredResult['error'] ?? ''), 'not configured'),
        'API::verifyWebhookPayload fails closed when webhook secret is empty'
    );

    echo "\nResults: {$passed} passed, {$failed} failed\n";
    exit($failed === 0 ? 0 : 1);
}
