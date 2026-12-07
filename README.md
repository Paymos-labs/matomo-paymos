# PaymosPayments for Matomo 5

Official [Paymos](https://paymos.io) plugin for **Matomo 5** that tracks settled Paymos custodial crypto payment conversions in Matomo Ecommerce and verifies incoming Paymos webhooks.

## Description

Paymos is a **custodial** crypto payment gateway accepting **4 stablecoins** (**USDT, USDC, USD1, DAI**) and **1 gold-backed asset** (**XAUT**) across **13 mainnet networks** for deposits (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 networks** for withdrawals (`NEAR` and `Sui` are deposit-only).

All settled transfers credit a unified merchant balance per asset in a double-entry ledger with no rolling reserves, no forced conversion, a standard **1.0%** incoming processing fee, and **0% Paymos withdrawal commission** (only the disclosed network route fee applies).

### Resources

- Website: [paymos.io](https://paymos.io)
- Overview & Quickstart: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDK & Signing Spec: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Reference: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)

### Key Features

- **Matomo 5 native plugin** — ships with `plugin.json`, `SystemSettings` (with password-masked secret fields), Reporting `API`, and English translations.
- **Zero external PHP dependencies** — pure PHP 8.1+ client using native `ext-curl` (HTTPS-only with TLS verification) and PHP stream fallback.
- **Single API base URL** — `https://api.paymos.io` serves both Sandbox (`pk_test_*`) and Production (`pk_live_*`) environments based on your API key.
- **Canonical HMAC-SHA256 signing** — sends `X-Request-Timestamp` and `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` matching the Paymos SDK conformance specification, with an empty body hash (`""`) for body-less requests.
- **Fail-closed webhook verification** — verifies `X-Webhook-Signature` (`t={unix},v1={hex}`) with dual-`v1` secret rotation, constant-time `hash_equals`, and a 300-second replay window.
- **Matomo Ecommerce order mapping** — converts settled `invoice.paid` and `invoice.paid_over` webhook events into Matomo Tracking HTTP API `idgoal=0` e-commerce order parameters (`idsite`, `rec`, `idgoal`, `ec_id`, `revenue`, `ec_st`, `ec_items`, `uid`, `cdt`, `url`), while ignoring non-conversion events such as `invoice.confirming`, `invoice.expired`, and note-only `invoice.paid_late`.

## Installation

### Via Matomo Marketplace (recommended)

1. In Matomo, open **Administration → Marketplace → Manage Plugins**.
2. Search for **PaymosPayments** and click **Install**, then **Activate**.

### Manual Installation

1. Download the release archive from the repository and extract it into `plugins/PaymosPayments/` inside your Matomo 5 installation so that `plugins/PaymosPayments/plugin.json` exists.
2. Enable the plugin via **Administration → Plugins** or run:

```bash
./console plugin:activate PaymosPayments
```

## Configuration

Open **Administration → General Settings → PaymosPayments** as a Matomo Super User and configure:

| Setting | Description |
|---------|-------------|
| **Paymos API Key** | Payment API key (`pk_test_*` for Sandbox or `pk_live_*` for Production). |
| **Paymos API Secret** | HMAC-SHA256 signing secret paired with your API key (stored masked). |
| **Paymos Project ID** | Default Paymos project ID (`prj_*`) for invoice creation. |
| **Paymos Webhook Secret** | Endpoint secret (`whsec_*`) from **Paymos Dashboard → Developer → Webhooks** (stored masked). |
| **Paymos API Base URL** | Keep `https://api.paymos.io` for both Sandbox and Production. |
| **Default Matomo Site ID** | Target Matomo measurable `idsite` for mapped e-commerce conversions. |

## Usage

### Verify a Paymos Webhook & Map to a Matomo Ecommerce Order

```php
<?php

use Piwik\Plugins\PaymosPayments\PaymosPayments;

$client = PaymosPayments::createClient();

$rawBody = (string) file_get_contents('php://input');
$signature = $_SERVER['HTTP_X_WEBHOOK_SIGNATURE'] ?? '';

// Verifies dual-v1 HMAC-SHA256 signature and 300-second replay window
$event = $client->parseWebhookEvent($rawBody, $signature);

// Maps invoice.paid and invoice.paid_over to Matomo Tracking API idgoal=0 params
$matomoOrder = $client->mapWebhookToMatomoOrder($event);

if ($matomoOrder !== null) {
    $trackingQuery = $client::buildMatomoTrackingQuery($matomoOrder);
    // Dispatch $trackingQuery to your Matomo matomo.php Tracking API endpoint
}
```

### Matomo Reporting API

Authenticated Matomo site admins (or Super Users for cross-site calls) can invoke:

- `PaymosPayments.verifyWebhookPayload` — verifies a raw Paymos webhook body and `X-Webhook-Signature` header and returns the decoded event plus mapped `matomo_order` parameters.
- `PaymosPayments.getInvoiceStatus` — retrieves the current invoice snapshot via `GET /v1/invoices/{id}`.

### Invoice & Refund Helpers

`Piwik\Plugins\PaymosPayments\Client\PaymosClient` also exposes canonical methods against `https://api.paymos.io`:

- `$client->createInvoice([...])` (`POST /v1/invoices`)
- `$client->getInvoice($invoiceId)` (`GET /v1/invoices/{id}`)
- `$client->cancelInvoice($invoiceId, $reason)` (`POST /v1/invoices/{id}/cancel`, non-empty `reason` required)
- `$client->createRefund($invoiceId, 'full' | 'overpayment', $externalOrderId)` (`POST /v1/refunds`, server-calculated amount and destination)

## Support

- Email: `support@paymos.io`
- Documentation: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Issues & Source: [github.com/Paymos-labs/matomo-paymos](https://github.com/Paymos-labs/matomo-paymos)

## Testing

Run the standalone PHP 8.1+ conformance and unit test suite:

```bash
php tests/Unit/PaymosClientTest.php
```

## License

MIT — © 2026 Paymos Labs
