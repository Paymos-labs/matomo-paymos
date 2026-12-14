# PaymosPayments for Matomo 5

Official [Paymos](https://paymos.io) plugin for **Matomo 5** that verifies signed Paymos webhooks and tracks settled payments and completed invoice refunds as Matomo Ecommerce conversions and events.

## Description

**PaymosPayments** connects your Matomo 5 analytics instance to [Paymos](https://paymos.io), a **custodial** crypto payment processor with a unified double-entry merchant balance per asset. Paymos accepts **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** and **1 gold-backed asset (`XAUT`, tracked separately from stablecoins)** across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with invoice pricing in **45 ISO 4217 fiat currencies** or crypto.

Settled incoming transfers carry a **1.0%** standard incoming processing fee (**0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (only the disclosed subsidised network fee applies). Both Sandbox (`pk_test_*`) and Live (`pk_live_*`) environments share the single canonical API origin `https://api.paymos.io`.

PaymosPayments ships with **zero external Composer runtime dependencies** — pure PHP 8.1+ using native `hash_hmac`, `hash_equals`, and hardened `ext-curl` — so you can verify `X-Webhook-Signature` deliveries fail-closed, deduplicate retries by `event_id`, and map settled payments and completed refunds cleanly into Matomo Ecommerce attribution.

## Features

- **Native Matomo 5 integration** — includes `SystemSettings` (with password-masked secrets and 24-hour dual-secret rotation), per-site `MeasurableSettings`, webhook `Controller`, permission-checked Reporting `API`, `paymospayments:verify-webhook` and `paymospayments:check-time` console commands, System Check `PaymosDiagnostic`, and English translations.
- **Zero external runtime dependencies** — pure PHP 8.1+ core under `Lib/` (`Constants`, `Signer`, `WebhookVerifier`, `EcommerceMapper`, `ApiClient`, `DeduplicationStore`, `ProblemDetails`).
- **Single locked API origin** — all outbound HTTP calls are locked to `https://api.paymos.io` over HTTPS with TLS verification enabled, redirects disabled, and a 4 MiB response cap via `CURLOPT_WRITEFUNCTION`.
- **Canonical HMAC-SHA256 request signing** — sends `X-Request-Timestamp` and `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` (with empty string `""` as body hash for body-less requests) and queries unauthenticated server time via `GET /v1/time`.
- **Fail-closed webhook verification** — verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) before parsing JSON, enforces constant-time `hash_equals` across primary and secondary rotation secrets, rejects duplicate or malformed headers, enforces configurable replay tolerance (default `300` seconds), and caps payload size and JSON depth.
- **Matomo Ecommerce & refund attribution** — maps verified `invoice.paid` and `invoice.paid_over` events into Matomo Tracking API Ecommerce order parameters (`idgoal=0`, `ec_id`, `revenue`, `ec_st`, `ec_items`, `cdt`, custom dimensions), logs note-only `invoice.paid_late` arrivals without mutating closed orders, tracks completed invoice refunds (`withdrawal.completed` with `type: "refund"`), and deduplicates deliveries idempotently by verified `event_id`.
- **RFC 9457 Problem Details** — all HTTP error responses use `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and automatic secret redaction.

## Installation

### Via Matomo Marketplace (recommended)

1. Open **Administration → Marketplace → Manage Plugins** in Matomo 5.
2. Search for **PaymosPayments** and click **Install**.
3. Click **Activate** to enable the plugin.

### Manual Installation

1. Download the release archive from [GitHub](https://github.com/Paymos-labs/matomo-paymos) and extract it to `plugins/PaymosPayments/` in your Matomo 5 installation so `plugins/PaymosPayments/plugin.json` exists.
2. Activate the plugin in **Administration → Plugins** or run:

```bash
./console plugin:activate PaymosPayments
```

## Configuration

### System Settings (Super User)

Navigate to **Administration → General Settings → PaymosPayments**:

| Setting | Description |
|---------|-------------|
| **Paymos Environment** | `sandbox` (`pk_test_*`) or `live` (`pk_live_*`). Both use `https://api.paymos.io`. |
| **Paymos API Key** | Your Paymos Payment API key (`pk_test_*` or `pk_live_*`). |
| **Paymos API Secret** | HMAC-SHA256 signing secret paired with your API key (masked password field). |
| **Primary Webhook Secret** | Active `whsec_*` signing secret from Paymos Dashboard → Developer → Webhooks (masked). |
| **Secondary Webhook Secret** | Optional rotation secret accepted alongside the primary secret during 24-hour dual-`v1` secret rotation (masked). |
| **Webhook Replay Tolerance** | Maximum allowed timestamp skew in seconds (default `300`, range `0–86400`). |

### Per-Site Settings (Measurable Settings)

Navigate to **Administration → Websites → Manage** and configure per Matomo site:

| Setting | Description |
|---------|-------------|
| **Paymos Project ID** | Optional Paymos project identifier (`prj_*`) bound to this site. |
| **Enable Ecommerce Attribution** | Enable or disable Matomo Ecommerce tracking for verified invoice conversions. |
| **Track Completed Refunds** | Track verified completed Paymos invoice refunds (`withdrawal.completed` with `type: "refund"`). |

### Webhook Endpoint & Console Commands

Point your Paymos webhook endpoint in **Paymos Dashboard → Developer → Webhooks** to:

```text
https://your-matomo.example/index.php?module=PaymosPayments&action=webhook&idSite=1
```

Verify clock synchronization and webhook signatures from the Matomo CLI:

```bash
./console paymospayments:check-time
./console paymospayments:verify-webhook --signature="t=1700000000,v1=..." --payload-file=event.json --idsite=1
```

## Security & Privacy

- **Signature before parsing** — incoming webhook bytes are bounded to 256 KiB and verified with constant-time `hash_equals` before JSON decoding (`depth <= 32`).
- **No secret exposure** — API secrets and webhook secrets are stored in Matomo password fields, never printed by `PaymosDiagnostic`, and automatically scrubbed from RFC 9457 `ProblemDetails` error payloads and CLI outputs.
- **No host override / SSRF hardening** — outbound HTTP calls are permanently locked to `https://api.paymos.io` over HTTPS (`CURLPROTO_HTTPS`, TLS verification enabled, `CURLOPT_FOLLOWLOCATION => false`, 4 MiB response cap).
- **Minimal personal data** — Paymos does not collect payer identity or country at checkout; Matomo tracking payloads include only order/payment amounts, currency/network metadata, and optional merchant-supplied `client_id` when present. See the [Paymos Privacy Policy](https://paymos.io/privacy).
- **Vulnerability reporting** — report security issues privately to `security@paymos.io` (see `SECURITY.md`).

## Documentation

- Paymos Homepage: [paymos.io](https://paymos.io)
- Documentation Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhook Signature Verification: [paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- Supported Currencies & Networks: [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Sandbox Testing Guide: [paymos.io/docs/testing](https://paymos.io/docs/testing)
- Pricing & Fees: [paymos.io/pricing](https://paymos.io/pricing)
- Privacy Policy: [paymos.io/privacy](https://paymos.io/privacy)
- Source & Issues: [github.com/Paymos-labs/matomo-paymos](https://github.com/Paymos-labs/matomo-paymos)

## License

GNU General Public License v3.0 or later (`GPL-3.0+`) — see [LICENSE](LICENSE).
