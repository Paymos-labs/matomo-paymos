# Changelog

All notable changes to **PaymosPayments** for Matomo 5 are documented in this file.

## 1.0.0

- Initial GPL-3.0+ release for **Matomo 5** (`>=5.0.0-b1,<6.0.0-b1`, PHP `>=8.1.0`) with zero external Composer runtime dependencies.
- Added pure PHP 8.1+ `Lib/` core: `Constants` (single canonical `https://api.paymos.io` origin, 4 stablecoins + gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiat currencies, 18 canonical webhook event types), `Signer`, `WebhookVerifier`, `EcommerceMapper`, `ApiClient`, `DeduplicationStore`, `InMemoryDeduplicationStore`, `MatomoOptionDeduplicationStore`, `ProblemDetails`, and `PaymosException`.
- Added Matomo 5 `SystemSettings` (masked API secret, primary and secondary webhook rotation secrets, configurable replay tolerance, environment selector), per-site `MeasurableSettings`, webhook `Controller`, RBAC-checked Reporting `API`, `paymospayments:verify-webhook` and `paymospayments:check-time` console commands, and `PaymosDiagnostic` System Check.
- Added standalone PHPUnit 10 conformance and security test suite covering all 20/20 Paymos SDK conformance vectors.
