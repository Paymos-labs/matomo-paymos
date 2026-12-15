<?php

/**
 * PaymosPayments for Matomo 5 — Canonical Constants & Marketplace Schema Tests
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

final class ConstantsAndSchemaTest extends TestCase
{
    public function testCanonicalAssetsAndStrictXautSeparation(): void
    {
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Constants::STABLECOIN_ASSETS);
        self::assertSame(['XAUT'], Constants::GOLD_BACKED_ASSETS);
        self::assertCount(4, Constants::STABLECOIN_ASSETS);
        self::assertCount(1, Constants::GOLD_BACKED_ASSETS);
        self::assertCount(5, Constants::SUPPORTED_ASSETS);

        self::assertTrue(Constants::isStablecoin('USDT'));
        self::assertTrue(Constants::isStablecoin('USDC'));
        self::assertTrue(Constants::isStablecoin('USD1'));
        self::assertTrue(Constants::isStablecoin('DAI'));
        self::assertFalse(Constants::isStablecoin('XAUT'));
        self::assertTrue(Constants::isGoldBackedAsset('XAUT'));
        self::assertSame(6, Constants::ASSET_INVOICE_DECIMALS['XAUT']);
        self::assertSame(2, Constants::ASSET_INVOICE_DECIMALS['USDT']);
    }

    public function testCanonicalNetworksDepositVsWithdrawal(): void
    {
        self::assertCount(13, Constants::DEPOSIT_NETWORKS);
        self::assertCount(11, Constants::WITHDRAWAL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Constants::DEPOSIT_ONLY_NETWORKS);

        foreach (['TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM', 'BASE', 'TON', 'AVAX', 'SOL', 'NEAR', 'SUI', 'PLASMA'] as $net) {
            self::assertTrue(Constants::isSupportedDepositNetwork($net));
        }

        self::assertFalse(Constants::isSupportedWithdrawalNetwork('NEAR'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('SUI'));
        self::assertTrue(Constants::isSupportedWithdrawalNetwork('TRC20'));
        self::assertTrue(Constants::isSupportedWithdrawalNetwork('PLASMA'));
    }

    public function testCanonical45FiatCurrenciesAndMinorUnits(): void
    {
        self::assertCount(45, Constants::FIAT_CURRENCY_MINOR_UNITS);

        $zeroDecimal = array_keys(array_filter(Constants::FIAT_CURRENCY_MINOR_UNITS, static fn(int $d): bool => $d === 0));
        $threeDecimal = array_keys(array_filter(Constants::FIAT_CURRENCY_MINOR_UNITS, static fn(int $d): bool => $d === 3));
        $twoDecimal = array_keys(array_filter(Constants::FIAT_CURRENCY_MINOR_UNITS, static fn(int $d): bool => $d === 2));

        self::assertSame(['JPY', 'KRW', 'VND', 'CLP'], $zeroDecimal);
        self::assertSame(['BHD', 'KWD'], $threeDecimal);
        self::assertCount(39, $twoDecimal);
    }

    public function testCanonical18WebhookEventTypes(): void
    {
        self::assertCount(18, Constants::WEBHOOK_EVENT_TYPES);
        self::assertCount(18, array_unique(Constants::WEBHOOK_EVENT_TYPES));

        foreach ([
            'invoice.awaiting_payment',
            'invoice.confirming',
            'invoice.underpaid_waiting',
            'invoice.paid',
            'invoice.paid_over',
            'invoice.underpaid',
            'invoice.expired',
            'invoice.cancelled',
            'invoice.paid_late',
            'withdrawal.created',
            'withdrawal.processing',
            'withdrawal.completed',
            'withdrawal.failed',
            'withdrawal.cancelled',
            'withdrawal.completion_rewound',
            'payment_channel.deposit.confirming',
            'payment_channel.deposit.reorged',
            'payment_channel.deposit.confirmed',
        ] as $eventType) {
            self::assertTrue(Constants::isCanonicalWebhookEventType($eventType));
        }
    }

    public function testApiKeyClassifierAcceptsCanonicalAndRejectsWidgetOrMalformedKeys(): void
    {
        self::assertSame(['role' => 'payment', 'environment' => 'live'], Constants::classifyApiKey('pk_live_abc123'));
        self::assertSame(['role' => 'payment', 'environment' => 'sandbox'], Constants::classifyApiKey('pk_test_abc123'));
        self::assertSame(['role' => 'payout', 'environment' => 'live'], Constants::classifyApiKey('rk_live_abc123'));
        self::assertSame(['role' => 'payout', 'environment' => 'sandbox'], Constants::classifyApiKey('rk_test_abc123'));

        self::assertTrue(Constants::isPaymentApiKey('pk_live_abc123'));
        self::assertFalse(Constants::isPaymentApiKey('rk_live_abc123'));
        self::assertTrue(Constants::isPayoutApiKey('rk_test_abc123'));
        self::assertFalse(Constants::isPayoutApiKey('pk_test_abc123'));

        self::assertTrue(Constants::isWidgetKey('wgt_public_123'));
        self::assertNull(Constants::classifyApiKey('wgt_public_123'));
        self::assertNull(Constants::classifyApiKey('sk_live_secret123'));
        self::assertNull(Constants::classifyApiKey('unknown_key_123'));
        self::assertNull(Constants::classifyApiKey("pk_live_bad\r\n"));
        self::assertNull(Constants::classifyApiKey('pk_live_bad:colon'));
        self::assertNull(Constants::classifyApiKey('pk_live_bad space'));
        self::assertNull(Constants::classifyApiKey(''));
    }

    public function testPluginJsonAndComposerJsonPassStrictMatomoMarketplaceValidation(): void
    {
        $pluginRoot = dirname(__DIR__);
        $raw = file_get_contents($pluginRoot . '/plugin.json');
        self::assertIsString($raw);
        /** @var array<string, mixed> $manifest */
        $manifest = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);

        self::assertSame('PaymosPayments', $manifest['name']);
        self::assertMatchesRegularExpression('/^[A-Z][A-Za-z0-9]{1,59}$/', (string) $manifest['name']);
        self::assertDoesNotMatchRegularExpression('/matomo|piwik|core|analytics/i', (string) $manifest['name']);

        self::assertSame('5.0.0', $manifest['version']);
        self::assertSame(Constants::PLUGIN_VERSION, $manifest['version']);
        self::assertIsString($manifest['description']);
        self::assertLessThanOrEqual(150, strlen($manifest['description']));
        self::assertSame('GPL-3.0+', $manifest['license']);
        self::assertSame('https://paymos.io/docs/overview', $manifest['homepage']);
        self::assertFalse($manifest['theme']);
        self::assertSame('', $manifest['stylesheet']);
        self::assertFalse($manifest['wordpress-compatible']);

        self::assertIsArray($manifest['require']);
        self::assertSame('>=5.0.0-b1,<6.0.0-b1', $manifest['require']['matomo']);
        self::assertSame('>=8.1.0', $manifest['require']['php']);

        self::assertIsArray($manifest['keywords']);
        self::assertNotEmpty($manifest['keywords']);
        foreach ($manifest['keywords'] as $kw) {
            self::assertIsString($kw);
            self::assertMatchesRegularExpression('/^[a-zA-Z0-9.-]+$/', $kw);
        }

        self::assertIsArray($manifest['authors']);
        self::assertSame('Paymos Labs', $manifest['authors'][0]['name']);
        self::assertSame('support@paymos.io', $manifest['authors'][0]['email']);
        self::assertSame('https://paymos.io', $manifest['authors'][0]['homepage']);

        self::assertIsArray($manifest['support']);
        self::assertSame('support@paymos.io', $manifest['support']['email']);
        self::assertSame('https://github.com/Paymos-labs/matomo-paymos/issues', $manifest['support']['issues']);
        self::assertSame('https://github.com/Paymos-labs/matomo-paymos', $manifest['support']['source']);
        self::assertSame('https://paymos.io/docs/webhooks/verify', $manifest['support']['docs']);

        // Validate composer.json has zero third-party runtime dependencies
        $composerRaw = file_get_contents($pluginRoot . '/composer.json');
        self::assertIsString($composerRaw);
        /** @var array<string, mixed> $composer */
        $composer = json_decode($composerRaw, true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('GPL-3.0-or-later', $composer['license']);
        self::assertIsArray($composer['require']);
        foreach (array_keys($composer['require']) as $dep) {
            self::assertTrue(
                $dep === 'php' || str_starts_with((string) $dep, 'ext-'),
                "Zero third-party runtime dependencies allowed; found {$dep}"
            );
        }
    }

    public function testLicenseReadmeTwigLangCompletenessAndExactCoverDimensions(): void
    {
        $pluginRoot = dirname(__DIR__);

        $license = file_get_contents($pluginRoot . '/LICENSE');
        self::assertIsString($license);
        self::assertStringContainsString('GNU GENERAL PUBLIC LICENSE', $license);
        self::assertStringContainsString('Version 3, 29 June 2007', $license);
        self::assertStringContainsString('PaymosPayments  Copyright (C) 2026  Paymos Labs', $license);
        self::assertStringNotContainsString('Matomo.org', $license);
        self::assertGreaterThan(30000, strlen($license));

        $readme = file_get_contents($pluginRoot . '/README.md');
        self::assertIsString($readme);
        foreach ([
            '## Description',
            '## Features',
            '## Ecommerce Event Mapping',
            '## Webhook Verification Flow',
            '## Installation',
            '## Configuration',
            '## Privacy & Zero Phoning Home',
            '## Documentation & Links',
            'https://paymos.io/docs/overview',
            'https://paymos.io/docs/webhooks',
            'https://paymos.io/docs/webhooks/verify',
            'https://paymos.io/docs/server-sdks',
            'https://paymos.io/docs/supported-currencies',
            'https://paymos.io/docs/testing',
            'https://paymos.io/docs/errors/codes',
            'https://paymos.io/pricing',
        ] as $needle) {
            self::assertStringContainsString($needle, $readme);
        }

        // Validate Twig template security (zero |raw or inline scripts)
        $twigPath = $pluginRoot . '/templates/index.twig';
        self::assertFileExists($twigPath);
        $twig = file_get_contents($twigPath);
        self::assertIsString($twig);
        self::assertStringNotContainsString('|raw', $twig);
        self::assertDoesNotMatchRegularExpression('/<script\b|javascript:/i', $twig);

        // Validate lang/en.json completeness against EVERY PaymosPayments_* key referenced in PHP & Twig
        $langRaw = file_get_contents($pluginRoot . '/lang/en.json');
        self::assertIsString($langRaw);
        /** @var array<string, mixed> $lang */
        $lang = json_decode($langRaw, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($lang['PaymosPayments'] ?? null);
        /** @var array<string, string> $translations */
        $translations = $lang['PaymosPayments'];

        $sourceFiles = [
            $pluginRoot . '/PaymosPayments.php',
            $pluginRoot . '/SystemSettings.php',
            $pluginRoot . '/MeasurableSettings.php',
            $pluginRoot . '/Diagnostic/PaymosDiagnostic.php',
            $twigPath,
        ];
        foreach ($sourceFiles as $file) {
            $contents = file_get_contents($file);
            self::assertIsString($contents);
            preg_match_all('/PaymosPayments_([A-Za-z0-9_]+)/', $contents, $matches);
            foreach (array_unique($matches[1]) as $key) {
                self::assertArrayHasKey(
                    $key,
                    $translations,
                    "Missing translation key PaymosPayments_{$key} referenced in " . basename($file)
                );
                self::assertNotEmpty(trim((string) $translations[$key]));
            }
        }

        // Validate screenshots/_cover.png signature and exact 880x480 IHDR dimensions.
        $coverPath = $pluginRoot . '/screenshots/_cover.png';
        self::assertFileExists($coverPath);
        $header = file_get_contents($coverPath, false, null, 0, 24);
        self::assertIsString($header);
        self::assertSame("\x89PNG\r\n\x1a\n", substr($header, 0, 8));
        self::assertSame('IHDR', substr($header, 12, 4));
        $dims = unpack('Nwidth/Nheight', substr($header, 16, 8));
        self::assertIsArray($dims);
        self::assertSame(880, $dims['width']);
        self::assertSame(480, $dims['height']);
    }
}
