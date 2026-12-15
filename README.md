# PaymosPayments for Matomo 5

Official [Paymos](https://paymos.io) analytics and e-commerce webhook attribution plugin for **Matomo 5** (`>=5.0.0-b1,<6.0.0-b1`, PHP `8.1`–`8.4`, zero third-party runtime dependencies).

Verify signed Paymos payment webhooks (`X-Webhook-Signature`), deduplicate retries by `event_id`, and map settled crypto invoices and completed invoice refunds into **Matomo Ecommerce** conversions and attribution events.

## Description

**PaymosPayments** connects your Matomo 5 instance to [Paymos](https://paymos.io), a **custodial** crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger). Paymos accepts **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** and **1 gold-backed asset (`XAUT`, tracked separately from stablecoins)** across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with invoice pricing in **45 ISO 4217 fiat currencies** or crypto. See [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies).

Settled incoming transfers carry a **1.0%** standard incoming processing fee (configurable `0–100%` payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (only the disclosed subsidised network fee applies). See [Paymos Pricing](https://paymos.io/pricing). Both Sandbox (`pk_test_*` / `rk_test_*`) and Live (`pk_live_*` / `rk_live_*`) environments share the single canonical API origin `https://api.paymos.io`.

PaymosPayments ships with **zero external Composer runtime dependencies** — pure PHP 8.1+ using native `ext-hash`, `ext-json`, and hardened `ext-curl` — with complete [Paymos Webhooks](https://paymos.io/docs/webhooks) verification and [Server SDK](https://paymos.io/docs/server-sdks) wire conformance.

## Features

- **Native Matomo 5 integration** — includes Super User `SystemSettings` (with password-masked secrets, 24-hour dual-secret rotation, `enabledSiteIds` allowlist, and `trackOverpaidAsPaid` toggle), per-site `MeasurableSettings`, webhook & admin overview `Controller` (`templates/index.twig`), RBAC-checked Reporting `API` (`testConnection`, `verifyWebhookSample`, `verifyWebhookPayload`, `getInvoiceStatus`, `getServerTime`), `paymospayments:verify-webhook` and `paymospayments:check-time` console commands, offline System Check `PaymosDiagnostic`, and English translations (`lang/en.json`).
- **Zero external runtime dependencies** — pure PHP 8.1+ core under `Lib/` (`Constants`, `Signer`, `WebhookVerifier`, `WebhookProcessor`, `EcommerceMapper`, `ApiClient`, `SecretRedactor`, `DeduplicationStore`, `ProblemDetails`).
- **Single locked API origin** — all outbound HTTPS calls are strictly pinned to `https://api.paymos.io` (`CURLOPT_PROTOCOLS => CURLPROTO_HTTPS`, TLS `>= 1.2`, peer and host verification enabled, redirects disabled, 15s default timeout, and a 2 MiB response cap via `CURLOPT_WRITEFUNCTION`).
- **Canonical HMAC-SHA256 request signing** — signs requests with `X-Request-Timestamp` and `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` (empty body hashes to `""`, never `sha256("")`), classifies `pk_*` vs `rk_*` keys, and rejects widget keys (`wgt_*`).
- **On-demand connectivity check (`API::testConnection`)** — verifies **both** unauthenticated `GET /v1/time` (server reachability and clock skew) and a role-matched authenticated HMAC probe (`GET /v1/invoices?limit=1` for `pk_*` keys or `GET /v1/balances` for `rk_*` keys).
- **Fail-closed webhook verification** — enforces a 2 MiB raw-body cap, verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) with constant-time `hash_equals` across primary and previous rotation secrets before JSON decoding (`depth <= 32`), caps `v1` signatures per header (`<= 10`), enforces configurable replay tolerance (`1–3600` seconds, default `300`), and avoids secret-presence oracles.
- **Concurrency-safe claim-before-dispatch deduplication** — guards Matomo option deduplication writes with `\Piwik\Concurrency\Lock`, claims verified `event_id` keys before silent in-process Matomo tracker dispatch (preventing concurrent duplicate races), and releases the key immediately on any tracking failure so Paymos retries succeed cleanly.
- **RFC 9457 Problem Details** — all error responses conform to `application/problem+json; charset=utf-8` (`type: https://paymos.io/docs/errors/codes#<code>`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with automatic `SecretRedactor` scrubbing and zero exception message leakage.

## Ecommerce Event Mapping

| Paymos Webhook Event | Condition | Matomo Tracking Output |
|---|---|---|
| `invoice.paid` | Settled (`status = "paid"`) | Matomo Ecommerce order (`idgoal=0`, `bots=1`, `ec_id`, `revenue`, `ec_st`, `ec_items`, deterministic `cid` when `uid` is absent, guarded `cdt`, custom dimensions) |
| `invoice.paid_over` | Settled & `trackOverpaidAsPaid = true` | Matomo Ecommerce order (`idgoal=0`, `bots=1`); uses `payment.paid` when priced in the same crypto asset or order amount is omitted |
| `invoice.paid_late` | Default (`trackLatePaymentsAsOrder = false`) | Note-only Matomo Custom Event (`e_c=Paymos`, `e_a=invoice.paid_late`, `bots=1`) without mutating closed orders |
| `invoice.awaiting_payment`, `invoice.confirming`, `invoice.underpaid_waiting`, `invoice.underpaid`, `invoice.expired`, `invoice.cancelled` | Non-settled / terminal unpaid | Ignored (`null`) — never emits premature or duplicate Ecommerce revenue |
| `withdrawal.completed` | `data.type = "refund"` (or `invoice_id` + `mode` in `full`/`overpayment`) & `trackRefunds = true` | Canonical Matomo Refund event (`e_c=Paymos Ecommerce`, `e_a=Refund Completed`, `e_v=<amount>`, `bots=1`) without emitting duplicate `$0.00` orders |
| Ordinary `withdrawal.*` & `payment_channel.*` | Non-invoice payout / channel events | Ignored (`null`) |

Supported optional custom dimension mappings: `asset`, `currency`, `network`, `payment_status`, `invoice_id`, `withdrawal_id`, `refund_mode`, `event_type`, and `environment`.

## Webhook Verification Flow

1. Incoming HTTP request must be `POST` to `index.php?module=PaymosPayments&action=webhook&idSite=<id>`.
2. Raw body bytes are read with a strict **2 MiB** bound (`readBoundedStream`) before signature verification or JSON decoding.
3. `WebhookVerifier` parses the single canonical `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`), enforces the replay window (`1–3600s`, default `300s`), and compares `hash_hmac('sha256', "{$t}.{$rawBody}", $secret)` using `hash_equals()` across all configured secrets (primary + optional previous rotation secret) and all `v1` signatures without early exit, returning a uniform `401 invalid_webhook_signature` on unconfigured, expired, or mismatched signatures.
4. Only after signature verification succeeds does `WebhookProcessor` decode JSON (`depth <= 32`), verify `enabledSiteIds`, check Matomo site existence (`404 site_not_found`) and per-site `MeasurableSettings` inside `\Piwik\Access::doAsSuperUser()`, enforce fail-closed `project_id` matching, atomically claim `event_id` deduplication under `\Piwik\Concurrency\Lock`, map the payload with `EcommerceMapper` (`bots=1`, deterministic `cid`, safe `cdt` age guard), and dispatch via a silent non-HTTP-emitting Matomo `Tracker\Handler` (releasing the dedup key immediately if tracking fails).

See the [Paymos Webhook Signature Verification Guide](https://paymos.io/docs/webhooks/verify) and [Error Codes Reference](https://paymos.io/docs/errors/codes).

## Installation

### Via Matomo Marketplace (Recommended)

1. Open **Administration → Marketplace → Manage Plugins** in Matomo 5.
2. Search for **PaymosPayments** and click **Install**.
3. Click **Activate** to enable the plugin.

### Manual Installation

1. Download the release archive from [GitHub](https://github.com/Paymos-labs/matomo-paymos) and extract it into `plugins/PaymosPayments/` inside your Matomo 5 installation so `plugins/PaymosPayments/plugin.json` exists.
2. Activate the plugin in **Administration → Plugins** or run:

```bash
./console plugin:activate PaymosPayments
```

## Configuration

### System Settings (Super User)

Navigate to **Administration → General Settings → PaymosPayments**:

| Setting | Description |
|---|---|
| **Paymos Environment** | `sandbox` (`pk_test_*` / `rk_test_*`) or `live` (`pk_live_*` / `rk_live_*`). Both use `https://api.paymos.io`. |
| **Paymos API Key** | Your Paymos Payment (`pk_*`) or Payout (`rk_*`) API key. Widget keys (`wgt_*`) are rejected. |
| **Paymos API Secret** | HMAC-SHA256 signing secret paired with your API key (masked password field). |
| **Primary Webhook Secret** | Active `whsec_*` signing secret from Paymos Dashboard → Developer → Webhooks (masked). |
| **Previous / Secondary Webhook Secret** | Optional rotation secret accepted alongside the primary secret during 24-hour dual-`v1` secret rotation (masked). |
| **Webhook Replay Tolerance** | Maximum allowed timestamp skew in seconds (default `300`, range `1–3600`). |
| **Enabled Matomo Site IDs** | Optional comma-separated list of positive Matomo site IDs permitted to ingest webhooks (blank = all sites). |
| **Track Overpaid Invoices as Conversions** | Record verified `invoice.paid_over` webhooks as settled Matomo Ecommerce orders (enabled by default). |

### Per-Site Settings (Measurable Settings)

Navigate to **Administration → Websites → Manage** and configure per Matomo site:

| Setting | Description |
|---|---|
| **Paymos Project ID** | Optional Paymos project identifier (`prj_*`) bound to this site. |
| **Enable Ecommerce Attribution** | Enable or disable Matomo Ecommerce tracking for verified invoice conversions. |
| **Track Completed Refunds** | Track verified completed Paymos invoice refunds (`withdrawal.completed` with `type: "refund"`). |

### Webhook Endpoint, Diagnostics & CLI Commands

Point your Paymos webhook endpoint in **Paymos Dashboard → Developer → Webhooks** to:

```text
https://your-matomo.example/index.php?module=PaymosPayments&action=webhook&idSite=1
```

On-demand Super User Reporting API diagnostics:

- `PaymosPayments.testConnection` — probes `GET /v1/time` and an authenticated HMAC request (`GET /v1/invoices?limit=1` or `GET /v1/balances`).
- `PaymosPayments.verifyWebhookSample` — offline signature verification and Matomo Ecommerce payload preview (zero network calls, zero DB writes).

CLI commands:

```bash
# Check clock skew against GET https://api.paymos.io/v1/time
./console paymospayments:check-time

# Check clock skew AND verify HMAC-SHA256 credentials on demand
./console paymospayments:check-time --test-auth=1

# Verify a webhook payload offline and preview Matomo Ecommerce mapping
./console paymospayments:verify-webhook --signature="t=1700000000,v1=..." --payload-file=event.json --idsite=1
```

See the [Paymos Sandbox Testing Guide](https://paymos.io/docs/testing) for end-to-end sandbox webhook testing.

## Privacy & Zero Phoning Home

- **Zero phoning home** — PaymosPayments **never** initiates automatic outbound network requests on plugin installation, activation, page load, System Check (`PaymosDiagnostic`), or scheduled cron tasks. Outbound HTTPS calls to `https://api.paymos.io` happen **only** when an authorized Super User or CLI operator explicitly runs an on-demand diagnostic (`PaymosPayments.testConnection`, `PaymosPayments.getServerTime`, `PaymosPayments.getInvoiceStatus`, or `./console paymospayments:check-time`) using their own configured credentials.
- **No secret exposure** — API secrets and webhook signing secrets are stored in Matomo password fields, never passed to Twig templates (`templates/index.twig`), never printed by `PaymosDiagnostic`, and scrubbed by `SecretRedactor` before any error output.
- **Minimal personal data** — Paymos does not collect payer identity or country at checkout; Matomo tracking payloads contain only order/payment amounts, currency/network metadata, and optional merchant-supplied `client_id` when present. Review the [Paymos Privacy Policy](https://paymos.io/privacy) and [Terms of Service](https://paymos.io/terms).
- **Vulnerability reporting** — report security issues privately to `security@paymos.io` (see [SECURITY.md](SECURITY.md)).

## Running Tests

```bash
# With Composer + PHPUnit 10 (dev dependency only)
composer install
composer test

# Standalone zero-dependency PHP 8.1+ test runner (no Composer required)
php tests/run.php
```

## Documentation & Links

- Paymos Homepage: [paymos.io](https://paymos.io)
- Documentation Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhooks Guide: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Webhook Signature Verification: [paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- Server SDKs & Signing Spec: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Supported Currencies & Networks: [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Sandbox Testing Guide: [paymos.io/docs/testing](https://paymos.io/docs/testing)
- Error Codes (RFC 9457): [paymos.io/docs/errors/codes](https://paymos.io/docs/errors/codes)
- Pricing & Fees: [paymos.io/pricing](https://paymos.io/pricing)
- Privacy Policy: [paymos.io/privacy](https://paymos.io/privacy)
- Terms of Service: [paymos.io/terms](https://paymos.io/terms)
- Source & Issues: [github.com/Paymos-labs/matomo-paymos](https://github.com/Paymos-labs/matomo-paymos)

## License

GNU General Public License v3.0 or later (`GPL-3.0+`) — see [LICENSE](LICENSE).
