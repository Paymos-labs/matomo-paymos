# Changelog

All notable changes to **PaymosPayments** for Matomo 5 are documented in this file.

## 1.0.0

- Initial release for **Matomo 5** (`>=5.0.0-b1,<6.0.0-b1`, PHP `>=8.1.0`).
- Added `Client\PaymosClient` with zero external PHP dependencies, canonical HMAC-SHA256 request signing (`X-Request-Timestamp` + `Authorization: HMAC-SHA256 {api_key}:{base64}`), and single canonical base URL `https://api.paymos.io` for Sandbox (`pk_test_*`) and Production (`pk_live_*`).
- Added canonical Paymos API methods for `/v1/invoices`, `/v1/invoices/{id}`, `/v1/invoices/{id}/cancel` (with required `reason` validation), and `/v1/refunds` (server-calculated `full` / `overpayment`).
- Added fail-closed `X-Webhook-Signature` verification (`t={unix},v1={hex}`) with dual-`v1` secret rotation, constant-time `hash_equals`, and 300-second replay protection.
- Added `mapWebhookToMatomoOrder(array $event)` converting settled `invoice.paid` and `invoice.paid_over` events into Matomo Tracking HTTP API `idgoal=0` e-commerce order parameters.
- Added Matomo 5 `SystemSettings` (password-masked secrets via `FieldConfig::UI_CONTROL_PASSWORD`), permission-checked Reporting `API` (`verifyWebhookPayload`, `getInvoiceStatus`), English translations (`lang/en.json`), and standalone conformance/unit tests.
