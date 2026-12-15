<?php

/**
 * PaymosPayments for Matomo 5
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Lib;

/**
 * Scrubs Paymos API keys, secrets, webhook signing secrets, widget keys,
 * HMAC-SHA256 authorization headers, JSON-quoted secret fields, and v1
 * signature digests before any text is written to logs, CLI output, or
 * RFC 9457 error responses.
 */
final class SecretRedactor
{
    /**
     * Redact sensitive Paymos credentials and strip unsafe control characters.
     */
    public static function redact(string $text): string
    {
        if ($text === '') {
            return '';
        }

        $clean = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $text) ?? $text;
        $clean = str_replace(["\r", "\n"], ' ', $clean);

        $patterns = [
            '/\b(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9._-]+\b/i' => '[REDACTED_CREDENTIAL]',
            '/\bwgt_[A-Za-z0-9._-]+\b/i' => '[REDACTED_WIDGET_KEY]',
            '/\bwhsec_[A-Za-z0-9._-]+\b/i' => '[REDACTED_WEBHOOK_SECRET]',
            '/HMAC-SHA256\s+[^\s,;"\']+/i' => 'HMAC-SHA256 [REDACTED]',
            '/\bv1=[0-9a-fA-F]{32,128}\b/' => 'v1=[REDACTED]',
            '/"(api[_-]?secret|webhook[_-]?secret|secondary[_-]?webhook[_-]?secret|secret|password)"\s*:\s*"[^"]*"/i' => '"$1":"[REDACTED]"',
            "/\'(api[_-]?secret|webhook[_-]?secret|secondary[_-]?webhook[_-]?secret|secret|password)\'\s*:\s*\'[^\']*\'/i" => "'$1':'[REDACTED]'",
            '/\b(api[_-]?secret|webhook[_-]?secret|secondary[_-]?webhook[_-]?secret|secret|password)\s*[:=]\s*["\']?[^\s,;"\'}]+["\']?/i' => '$1=[REDACTED]',
        ];

        foreach ($patterns as $pattern => $replacement) {
            $replaced = preg_replace($pattern, $replacement, $clean);
            if ($replaced !== null) {
                $clean = $replaced;
            }
        }

        return $clean;
    }
}
