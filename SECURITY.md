# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **PaymosPayments for Matomo 5**, please report it responsibly by emailing **`security@paymos.io`**.

Please include:

- A clear description of the vulnerability and affected component
- Minimal reproduction steps or proof of concept
- Affected plugin, Matomo, and PHP versions

Please do not disclose security issues publicly before a fix is released.

## Security Design Highlights

- All outbound HTTP calls are locked to `https://api.paymos.io` over HTTPS (`CURLPROTO_HTTPS`) with strict TLS certificate verification, redirects disabled, and a 4 MiB response cap.
- Incoming webhooks enforce a 256 KiB body cap, fail-closed `X-Webhook-Signature` verification via constant-time `hash_equals()` before JSON parsing, replay-skew protection (default 300s), and depth-bounded JSON decoding.
- All error responses use RFC 9457 `application/problem+json` with automatic secret redaction and no stack trace or exception message reflection.
