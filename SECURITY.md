# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 5.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in **PaymosPayments for Matomo 5**, please report it responsibly by emailing **`security@paymos.io`**.

Please include:

- A clear description of the vulnerability and affected component
- Minimal reproduction steps or proof of concept
- Affected plugin, Matomo, and PHP versions
- Any sanitized logs (never include live `pk_live_*`, `sk_live_*`, `rk_live_*`, or `whsec_*` credentials)

Please do not disclose security issues publicly before a fix is released.

## Security Design Highlights

- **Zero phoning home:** No outbound network calls are executed automatically on plugin installation, activation, page load, System Check, or cron. Outbound calls to `https://api.paymos.io` occur only on explicit Super User or CLI diagnostic requests.
- **Host-locked HTTPS transport:** All outbound HTTP calls are locked to `https://api.paymos.io` over HTTPS (`CURLPROTO_HTTPS` / `CURLOPT_PROTOCOLS_STR => 'https'`, TLS `>= 1.2`) with strict peer/host verification, redirects disabled, bounded timeouts, and a 2 MiB response cap.
- **Fail-closed webhook verification:** Incoming webhooks enforce a 2 MiB raw-body cap, bounded `<= 10` `v1` signatures per header, constant-time `hash_equals()` verification across primary and rotation secrets before JSON parsing, replay-window validation (`1–3600s`, default `300s`), zero unconfigured-secret oracle, and depth-bounded JSON decoding (`depth <= 32`).
- **RFC 9457 error handling & secret redaction:** All error responses use `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, automatic `SecretRedactor` scrubbing, and zero raw exception message reflection.
- **Super User RBAC & auto-escaped templates:** `Controller::index` and all 5 Reporting API methods (`API::testConnection`, `API::verifyWebhookSample`, `API::verifyWebhookPayload`, `API::getInvoiceStatus`, `API::getServerTime`) strictly enforce `Piwik::checkUserHasSuperUserAccess()` as their very first statement before inspecting inputs or making outbound requests, and `templates/index.twig` relies solely on Twig auto-escaping without `|raw` or inline scripts.
