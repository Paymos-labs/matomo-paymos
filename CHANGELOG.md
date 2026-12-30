# Changelog

All notable changes to **PaymosPayments** for Matomo 5 are documented in this file.

## [Unreleased]

## [5.0.3] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [5.0.2] - 2026-12-28

- fix(plugins): make CI and tests version-agnostic across 6 Tier-2 mirrors

## [5.0.1] - 2026-12-28

- fix(plugins): document cross-environment isolation releases for 9 newly onboarded mirrors

### Security
- Enforce strict active-environment (`live` vs `sandbox`) isolation and strict boolean `is_test` verification across `SystemSettings::save()`, `WebhookProcessor`, and ecommerce conversion tracking.

## 5.0.0

- Released **PaymosPayments `5.0.0`** under **`GPL-3.0+`** for **Matomo 5** (`>=5.0.0-b1,<6.0.0-b1`, PHP `>=8.1.0`, `wordpress-compatible: false`) with zero third-party Composer runtime dependencies.
- Added pure PHP 8.1+ `Lib/` core:
  - `Constants`: single canonical API origin `https://api.paymos.io`, key prefix classifier (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`, rejecting `wgt_*`), 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) + 1 gold-backed asset (`XAUT`), 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiat currencies, 18 canonical webhook event types, 2 MiB body/response cap, `1–3600s` replay tolerance (`300s` default), and `<= 10` signatures per header cap.
  - `Signer`: canonical Merchant API v1 HMAC-SHA256 signer with RFC 3986 sorted query canonicalization, empty-body `""` hashing, path traversal guard, and widget key rejection.
  - `WebhookVerifier`: fail-closed `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) verifier with constant-time `hash_equals`, 24-hour dual-secret rotation, zero unconfigured-secret oracle, 2 MiB body limit, and depth-bounded JSON parsing.
  - `EcommerceMapper`: maps settled `invoice.paid` / `invoice.paid_over` events into Matomo Ecommerce Tracking API parameters (`idgoal=0`, `bots=1`, `ec_id`, `revenue`, `ec_st`, `ec_items`, deterministic 16-hex `cid` when `uid` is absent, guarded `cdt`, custom dimensions for `asset`/`currency`, `network`, `payment_status`), keeps `invoice.paid_late` note-only by default, tracks completed invoice refunds via canonical `Paymos Ecommerce / Refund Completed` events without creating duplicate `$0.00` orders, and skips non-settled/cancelled invoice states.
  - `WebhookProcessor`: dedicated non-Controller webhook service isolating stream reading, `Access::doAsSuperUser()` site existence (`404`) and `MeasurableSettings` loading, fail-closed `project_id` isolation, claim-before-dispatch deduplication with rollback on failure, and silent non-HTTP-emitting Matomo `Tracker\Handler` dispatch.
  - `ApiClient`: host-locked `https://api.paymos.io` HTTPS-only cURL client with TLS >= 1.2, 2 MiB `CURLOPT_WRITEFUNCTION` cap, RFC 9457 `ProblemDetails` parsing, JSON-array `GET /v1/balances` support, body-less `POST /v1/invoices/{id}/cancel`, and on-demand `testConnection()` probing both `GET /v1/time` and role-matched authenticated HMAC endpoints.
  - `SecretRedactor`: centralized redaction of API keys, secrets, webhook signing secrets, widget keys, HMAC headers, JSON-quoted secret pairs, and `v1` digests.
  - `DeduplicationStore`, `InMemoryDeduplicationStore`, and `\Piwik\Concurrency\Lock`-guarded `MatomoOptionDeduplicationStore` with `claim()` and `release()`.
- Added Matomo 5 integration layer: Super User `SystemSettings` (masked secrets, `enabledSiteIds`, `trackOverpaidAsPaid`, strict key/tolerance validation), per-site `MeasurableSettings`, `Controller` extending `ControllerAdmin` with strictly two public actions (`index()` rendering auto-escaped `templates/index.twig` + `webhook()`), Super User Reporting `API` (`testConnection`, `verifyWebhookSample`, `verifyWebhookPayload`, `getInvoiceStatus`, `getServerTime`), CLI commands (`paymospayments:check-time`, `paymospayments:verify-webhook`), offline `PaymosDiagnostic`, and complete `lang/en.json` translations.
- Added PHPUnit 10 and zero-dependency standalone (`php tests/run.php`) test suites covering all 20/20 Paymos SDK conformance vectors, security invariants, manifest/translation schema checks, and Matomo integration stubs.
